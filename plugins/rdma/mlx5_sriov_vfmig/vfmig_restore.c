/*
 * mlx5_sriov_vfmig restore-side path.
 *
 * The VF firmware layer here is the LOAD counterpart to the dump-side
 * SAVE (RDMA_SAVE_IBDEV hook) in vfmig_dump.c: it matches each image entry's vf_uuid to
 * a destination VF, and -- unless the VF already came up from a LOAD -- drives
 * ENABLE_MIGRATABLE + SET_TRACKED + LOAD_VHCA_STATE (streaming the
 * firmware blob off the image dir) + MARK_RESTORED and binds it to
 * mlx5_core, then waits for and resolves the destination ibdev and
 * uverbs cdev.
 *
 * Two callers drive that firmware layer (both via
 * vfmig_restore_init_all_vfs_internal):
 *
 *   - the standalone mlx5_vfmig_restore_vf tool, through the exported
 *     mlx5_vfmig_plugin_restore_vf_only() symbol. Firmware layer only
 *     (Phase A): it stops once the destination VFs are bound and their
 *     ibdev/cdev are up.
 *
 *   - the plugin's own init(RESTORE), through
 *     vfmig_restore_init_all_vfs(). It runs the same Phase A and then a
 *     Phase B that parses + validates each image entry's ucontext
 *     snapshot and builds a per-context cache keyed by the source ctxn.
 *     The RDMA_OPEN_UVERBS_CDEV hook consumes that cache to open the
 *     destination cdev and replay the ucontext (GET_CONTEXT(VFMIG_
 *     RESTORE) + RESTORE_UCONTEXT or RESTORE_DYN_UARS) on first use,
 *     returning a dup'd fd for core RDMA restore to install.
 *
 * The prerestore contract for `criu restore`: the standalone tool (or
 * the orchestrator) has already loaded the VF firmware and bound the
 * VF, so init(RESTORE)'s Phase A finds every VF bound and reported by
 * QUERY_VF as having come up from LOAD_VHCA_STATE, and skips LOAD -- it
 * only re-discovers + caches. A destination that is bound but did not
 * come up from a LOAD, or whose LOAD a restore already used, is refused
 * (vfmig_dest_decide). Both static-UAR
 * (RESTORE_UCONTEXT) and dynamic-UAR (RESTORE_DYN_UARS) source
 * ucontexts are supported; the two modes are mutually exclusive per
 * entry.
 *
 * Identity model: the destination VF is found by matching the image
 * entry's 16-byte vf_uuid against MLX5_VFMIG_IOC_QUERY_VF on every VF
 * of every PF cdev under /dev/mlx5_vfmig. The orchestrator stamps the
 * same UUID on the source VF (consumed by the dump path) and on the
 * destination VF (consumed here). vhca_id is a per-PF allocator value
 * that is not stable across SAVE/LOAD, and vf_id is a per-PF slot that
 * the orchestrator may place differently on the destination, so the
 * UUID is the only key we bind on. CRIU never calls SET_VF_UUID: it is
 * purely the passive matcher.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <linux/mlx5_vfmig.h>

#include "criu-log.h"

#include "vfmig_internal.h"

#ifdef LOG_PREFIX
#undef LOG_PREFIX
#endif
#define LOG_PREFIX "rdma_mlx5_vfmig_plugin: "

/*
 * One entry per unique vf_uuid the image references. Carries the
 * destination-side tuple the UUID resolved to on this host plus the
 * post-bind ibdev and cdev path. The list is process-global and freed
 * by vfmig_restore_fini_close_all().
 */
struct vfmig_restored_vf {
	struct vfmig_restored_vf *next;
	uint8_t vf_uuid[16];
	char pf_bdf[64];
	uint32_t vf_id;
	char vf_bdf[64];
	char dest_ibdev[64];
	char dest_cdev_path[PATH_MAX];

	/*
	 * Cross-host barrier state, armed after the VF is bound
	 * (vfmig_barrier_arm): barrier_mode iff a rendezvous descriptor
	 * exists for this VHCA, with the parsed descriptor cached in rz
	 * for the restore-side rendezvous. barrier_done latches once the
	 * R1 rendezvous has completed, so the host-global resume-late hook
	 * runs it exactly once per VF.
	 */
	struct vfmig_rendezvous rz;
	bool barrier_mode;
	bool barrier_done;

	/*
	 * The source's RoCE RX fence, which LOAD brought back with the VF.
	 * @fenced is false when the source was not fenced, but a restored VF
	 * has its steering held off either way, so RDMA_RESUME_IBDEV always
	 * lifts it, once, and latches @fence_lifted.
	 */
	bool fenced;
	struct vfmig_rx_fence_handles fence;
	bool fence_lifted;
};
static struct vfmig_restored_vf *vfmig_restored_vfs;

static struct vfmig_restored_vf *vfmig_restored_vf_lookup_by_uuid(const uint8_t uuid[16])
{
	struct vfmig_restored_vf *p;

	for (p = vfmig_restored_vfs; p; p = p->next)
		if (!memcmp(p->vf_uuid, uuid, 16))
			return p;
	return NULL;
}

/*
 * One entry per source ucontext the image carries. Built by Phase B of
 * vfmig_restore_init_all_vfs() from the image's ucontext snapshot and
 * the destination cdev resolved for the entry's vf_uuid. Holds the
 * parsed snapshot plus the resolved destination cdev path; the cdev
 * open + ucontext replay are deferred to first use
 * (vfmig_ensure_cdev_open), fired by the OPEN_UVERBS_CDEV hook.
 * Process-global, keyed by (source ibdev, source ctxn) -- ctxn is a
 * per-ibdev restrack id, so contexts on two VFs can share one. A VF can
 * have several; @mmaps and @owner_pid tell their device VMAs apart (see
 * vfmig_ctx_for_vma). Freed by vfmig_restore_fini_close_all().
 *
 * mlx5 refuses a further restore-mode GET_CONTEXT for a LOAD once any
 * context from it has been destroyed, so a context must stay alive
 * until its siblings are open. The cached fd keeps it alive until the
 * OPEN_UVERBS_CDEV hook hands a dup to the workload, which then holds
 * it; the hook closes the cached fd there, as the restoring task would
 * otherwise keep it for good. Later VMAs of the context are mapped
 * through the workload's fd, found by @dest_ibdev and @dest_ctxn.
 *
 * Exactly one of the two snapshot arms is valid per entry, selected by
 * @is_dyn: the static-UAR (lib_uar_dyn=false) {meta, uar_table,
 * bfreg_count} or the dyn-UAR (lib_uar_dyn=true) record array.
 */
struct vfmig_restored_ctx {
	struct vfmig_restored_ctx *next;
	uint32_t source_ctxn;
	char source_ibdev[64];
	char source_cdev_path[PATH_MAX];
	char dest_cdev_path[PATH_MAX];
	int dest_cdev_fd;

	/* Set once the workload holds the context; @dest_cdev_fd is then -1. */
	bool handed_off;
	char dest_ibdev[64];
	uint32_t dest_ctxn;

	bool is_dyn;
	/*
	 * The source meta. For a dyn ucontext only its TD fields are set,
	 * and only if the image carried them; otherwise all zero.
	 */
	struct mlx5_ib_vfmig_ucontext_meta_local meta;
	/* Static (lib_uar_dyn=false) snapshot, valid iff !is_dyn. */
	uint32_t *uar_table;
	size_t uar_n;
	uint32_t *bfreg_count;
	size_t bfreg_n;
	/* Dyn (lib_uar_dyn=true) snapshot, valid iff is_dyn. */
	struct mlx5_ib_vfmig_dyn_uar_record_local *dyn_records;
	size_t dyn_n;

	/*
	 * Source-side mlx5_ib_ucontext.devx_uid (see
	 * mlx5_vfmig.proto::source_devx_uid). Commonly non-zero: the
	 * default libmlx5 ucontext auto-allocates a DEVX uid on every
	 * ibv_open_device. Carried as image-only diagnostic metadata;
	 * the restore path opens the destination without DEVX and never
	 * consumes it -- RESTORE_UCONTEXT tolerates the resulting
	 * mismatch, so no devx_uid is enforced across the seam.
	 */
	uint32_t source_devx_uid;

	/* The source context's mappings of its cdev, and its owner's pid. */
	struct vfmig_mmap *mmaps;
	size_t n_mmaps;
	uint32_t owner_pid;
};
static struct vfmig_restored_ctx *vfmig_restored_ctxs;

static bool vfmig_ctx_maps(const struct vfmig_restored_ctx *c, uint64_t addr, uint64_t offset)
{
	size_t i;

	for (i = 0; i < c->n_mmaps; i++) {
		const struct vfmig_mmap *m = &c->mmaps[i];

		if (addr >= m->start && addr < m->end && m->offset + (addr - m->start) == offset)
			return true;
	}
	return false;
}

/*
 * The cached context a device VMA at @addr, @offset bytes into source
 * cdev @path, belongs to. A VF with one context takes every VMA of its
 * cdev. With several, it is the context whose recorded mapping covers
 * the VMA; contexts of two processes can map the same address, and the
 * one the restoring task owns wins. A VMA no context lists, such as
 * mlx5's per-device clock info page, goes to the restoring task's
 * context on the device, or any. Sets *@why for the log. Returns NULL
 * for a path we do not own, with *@err set (logged) for a VMA several
 * contexts claim.
 */
static struct vfmig_restored_ctx *vfmig_ctx_for_vma(const char *path, uint64_t addr, uint64_t offset,
						    const char **why, bool *err)
{
	struct vfmig_restored_ctx *p, *any = NULL, *own = NULL, *hit = NULL, *own_hit = NULL;
	int n_path = 0, n_hit = 0, n_own_hit = 0;
	uint32_t me = getpid();

	*err = false;
	for (p = vfmig_restored_ctxs; p; p = p->next) {
		if (strcmp(p->source_cdev_path, path))
			continue;
		n_path++;
		any = p;
		if (p->owner_pid == me && !own)
			own = p;
		if (!vfmig_ctx_maps(p, addr, offset))
			continue;
		n_hit++;
		hit = p;
		if (p->owner_pid == me) {
			n_own_hit++;
			own_hit = p;
		}
	}

	if (n_path <= 1) {
		*why = "the cdev's only context";
		return any;
	}
	if (n_hit == 1) {
		*why = "its mapping";
		return hit;
	}
	if (n_own_hit == 1) {
		*why = "its mapping in this task";
		return own_hit;
	}
	if (n_hit) {
		pr_err("vfmig: update_vma_map path=%s addr=%#llx offset=%#llx: %d contexts mapped it, %d of them in "
		       "pid %u; cannot tell which this VMA belongs to\n",
		       path, (unsigned long long)addr, (unsigned long long)offset, n_hit, n_own_hit, me);
		*err = true;
		return NULL;
	}
	*why = own ? "unlisted, this task's context" : "unlisted, any context on the cdev";
	return own ? own : any;
}

static struct vfmig_restored_ctx *vfmig_ctx_lookup_by_source(const char *source_ibdev, uint32_t source_ctxn)
{
	struct vfmig_restored_ctx *p;

	for (p = vfmig_restored_ctxs; p; p = p->next)
		if (p->source_ctxn == source_ctxn && !strcmp(p->source_ibdev, source_ibdev))
			return p;
	return NULL;
}

/*
 * Format a 16-byte UUID into the canonical 8-4-4-4-12 hex form so log
 * lines are greppable and round-trippable through the orchestrator's
 * set-uuid tooling. @out must hold at least VFMIG_UUID_STR_LEN bytes.
 */
#define VFMIG_UUID_STR_LEN 37
static void vfmig_uuid_to_str(const uint8_t u[16], char out[VFMIG_UUID_STR_LEN])
{
	snprintf(out, VFMIG_UUID_STR_LEN,
		 "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
		 "%02x%02x%02x%02x%02x%02x",
		 u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14],
		 u[15]);
}

/*
 * Scan every PF cdev under /dev/mlx5_vfmig, run QUERY_VF on every VF,
 * and return the one (pf_bdf, vf_id) whose vf_uuid bitwise-matches
 * @target.
 *
 * QUERY_VF with vf_id=0 always populates @num_vfs even when it returns
 * -ERANGE (no VFs provisioned), so one ioctl tells us the iteration
 * bound; the per-vf outputs (including vf_uuid) are valid only when the
 * ioctl returned 0. A per-PF cdev that fails to open or errors on its
 * first ioctl is logged and skipped so one misbehaving PF does not
 * poison the search across the whole host.
 *
 * The kernel refuses a UUID another VF of the same PF holds, but not
 * one held on another PF, so two matches on one host are possible: a
 * source VF that kept the UUID after its dump, or an orchestrator bug.
 * Either way picking one could restore onto the wrong VF, so the whole
 * host is scanned and more than one match is refused, listing them.
 *
 * Returns 0 on a single match (with @pf_bdf_out / @vf_id_out set),
 * -ENOENT if no VF carries @target, or -1 on several matches or a hard
 * error (e.g. /dev/mlx5_vfmig unreadable).
 */
#define VFMIG_UUID_MATCHES_LISTED 8
static int vfmig_resolve_uuid_to_pf_vf(const uint8_t target[16], char *pf_bdf_out, size_t pf_bdf_sz,
				       uint32_t *vf_id_out)
{
	struct {
		char pf_bdf[NAME_MAX + 1];
		uint32_t vf_id;
	} match[VFMIG_UUID_MATCHES_LISTED];
	unsigned int n_match = 0, i;
	char uuid_str[VFMIG_UUID_STR_LEN];
	DIR *d;
	struct dirent *de;

	d = opendir(MLX5_VFMIG_DEV_DIR);
	if (!d) {
		pr_perror("vfmig: opendir(%s)", MLX5_VFMIG_DEV_DIR);
		return -1;
	}

	while ((de = readdir(d)) != NULL) {
		char path[PATH_MAX];
		struct mlx5_vfmig_query_vf q;
		int fd, rc;
		uint32_t num_vfs, vf;

		if (de->d_name[0] == '.')
			continue;
		if (snprintf(path, sizeof(path), "%s/%s", MLX5_VFMIG_DEV_DIR, de->d_name) >= (int)sizeof(path))
			continue;

		fd = open(path, O_RDWR | O_CLOEXEC);
		if (fd < 0) {
			pr_warn("vfmig: open(%s) for UUID resolve: %s\n", path, strerror(errno));
			continue;
		}

		memset(&q, 0, sizeof(q));
		q.vf_id = 0;
		rc = ioctl(fd, MLX5_VFMIG_IOC_QUERY_VF, &q);
		if (rc != 0 && errno != ERANGE) {
			pr_warn("vfmig: QUERY_VF(%s, vf_id=0) for UUID resolve: %s\n", path, strerror(errno));
			close(fd);
			continue;
		}
		num_vfs = q.num_vfs;

		for (vf = 0; vf < num_vfs; vf++) {
			if (vf > 0) {
				memset(&q, 0, sizeof(q));
				q.vf_id = vf;
				if (ioctl(fd, MLX5_VFMIG_IOC_QUERY_VF, &q) != 0) {
					pr_warn("vfmig: QUERY_VF(%s, vf_id=%u) for UUID resolve: %s\n", path, vf,
						strerror(errno));
					continue;
				}
			} else if (rc != 0) {
				continue;
			}
			if (memcmp(q.vf_uuid, target, sizeof(q.vf_uuid)))
				continue;
			if (n_match < VFMIG_UUID_MATCHES_LISTED) {
				snprintf(match[n_match].pf_bdf, sizeof(match[n_match].pf_bdf), "%s", de->d_name);
				match[n_match].vf_id = vf;
			}
			n_match++;
		}
		close(fd);
	}

	closedir(d);

	if (n_match == 0)
		return -ENOENT;
	if (n_match > 1) {
		vfmig_uuid_to_str(target, uuid_str);
		pr_err("vfmig: vf_uuid=%s is stamped on %u VFs on this host; refusing to pick one. The "
		       "orchestrator must leave it on the destination only (SET_VF_UUID F_CLEAR on the others):\n",
		       uuid_str, n_match);
		for (i = 0; i < n_match && i < VFMIG_UUID_MATCHES_LISTED; i++)
			pr_err("vfmig:   pf=%s vf_id=%u\n", match[i].pf_bdf, match[i].vf_id);
		if (n_match > VFMIG_UUID_MATCHES_LISTED)
			pr_err("vfmig:   ... and %u more\n", n_match - VFMIG_UUID_MATCHES_LISTED);
		return -1;
	}

	snprintf(pf_bdf_out, pf_bdf_sz, "%s", match[0].pf_bdf);
	*vf_id_out = match[0].vf_id;
	return 0;
}

/*
 * Resolve a VF's PCI BDF on the current host from (pf_bdf, vf_id) via
 * the standard SR-IOV virtfn symlink.
 */
static int vfmig_resolve_vf_bdf(const char *pf_bdf, uint32_t vf_id, char *out, size_t outsz)
{
	char path[PATH_MAX], target[PATH_MAX];
	const char *base;
	ssize_t n;

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/virtfn%u", pf_bdf, vf_id);
	n = readlink(path, target, sizeof(target) - 1);
	if (n <= 0) {
		pr_perror("vfmig: readlink(%s)", path);
		return -1;
	}
	target[n] = '\0';
	base = strrchr(target, '/');
	if (base)
		base++;
	else
		base = target;
	snprintf(out, outsz, "%s", base);
	return 0;
}

/*
 * Is @vf_bdf bound to any kernel driver?
 *
 * Returns 1 if /sys/bus/pci/devices/<vf_bdf>/driver exists, 0 if it
 * does not, or -1 on a sysfs error the caller should treat as fatal.
 * vfmig_dest_decide() only uses it to recognise a kernel whose QUERY_VF
 * predates vf_state.
 */
static int vfmig_is_vf_bound(const char *vf_bdf)
{
	char path[PATH_MAX];
	struct stat st;

	if (snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver", vf_bdf) >= (int)sizeof(path)) {
		pr_err("vfmig: vf_bdf=%s too long for sysfs path\n", vf_bdf);
		return -1;
	}
	if (lstat(path, &st) == 0)
		return 1;
	if (errno == ENOENT)
		return 0;
	pr_perror("vfmig: lstat(%s) for bind check", path);
	return -1;
}

static int vfmig_query_one_vf(const char *pf_bdf, uint32_t vf_id, struct mlx5_vfmig_query_vf *q)
{
	char path[PATH_MAX];
	int fd, rc;

	snprintf(path, sizeof(path), "%s/%s", MLX5_VFMIG_DEV_DIR, pf_bdf);
	fd = open(path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("vfmig: open(%s)", path);
		return -1;
	}
	memset(q, 0, sizeof(*q));
	q->vf_id = vf_id;
	rc = ioctl(fd, MLX5_VFMIG_IOC_QUERY_VF, q);
	if (rc)
		pr_perror("vfmig: QUERY_VF(pf=%s vf_id=%u)", pf_bdf, vf_id);
	close(fd);
	return rc ? -1 : 0;
}

#define VFMIG_VF_STATE_FMT \
	"vf_state=0x%x (bound=%u from_load=%u claimed=%u unknown=%u) restored=%u tracked=%u"
#define VFMIG_VF_STATE_ARGS(q)                                                                        \
	(q)->vf_state, !!((q)->vf_state & MLX5_VFMIG_VF_STATE_BOUND),                                 \
		!!((q)->vf_state & MLX5_VFMIG_VF_STATE_FROM_LOAD),                                    \
		!!((q)->vf_state & MLX5_VFMIG_VF_STATE_CLAIMED),                                      \
		!!((q)->vf_state & MLX5_VFMIG_VF_STATE_UNKNOWN), (q)->restored, (q)->tracked

/*
 * QUERY_VF @vf_id until its vf_state is known. The kernel reports
 * UNKNOWN while a probe or remove of the VF holds its device lock, and
 * also when the VF's pci_dev is missing.
 */
#define VFMIG_VF_STATE_TRIES 20
static int vfmig_query_vf_state(const char *pf_bdf, uint32_t vf_id, const char *vf_bdf,
				struct mlx5_vfmig_query_vf *q)
{
	int tries;

	for (tries = 0; tries < VFMIG_VF_STATE_TRIES; tries++) {
		if (vfmig_query_one_vf(pf_bdf, vf_id, q))
			return -1;
		if (!(q->vf_state & MLX5_VFMIG_VF_STATE_UNKNOWN))
			return 0;
		usleep(100 * 1000);
	}
	pr_err("vfmig: dest vf_id=%u (vf_bdf=%s): QUERY_VF still reports an unknown state after %d tries: a "
	       "probe or remove of the VF is in progress, or its PCI device is gone\n",
	       vf_id, vf_bdf, VFMIG_VF_STATE_TRIES);
	return -1;
}

enum vfmig_dest_action {
	VFMIG_DEST_LOAD,	/* unbound and nothing staged: LOAD + bind */
	VFMIG_DEST_RESTORED,	/* already came up from a LOAD: skip it */
};

/*
 * Decide what to do with the destination VF a vf_uuid resolved to.
 *
 * "Bound" alone does not mean "restored": a VF bound by autoprobe, a
 * restored VF unbound and bound again, or a source VF left bound after
 * its dump are all bound without holding the image's state, and a
 * restore-mode ucontext on any of them is refused by the kernel only in
 * Phase B, as an opaque GET_CONTEXT EINVAL. QUERY_VF's FROM_LOAD says
 * whether the VF's current probe came up from LOAD_VHCA_STATE, so
 * refuse here, before anything is loaded or replayed.
 *
 * FROM_LOAD alone does not say whose LOAD it was: a restored VF whose
 * process was killed, or dumped again, stays FROM_LOAD until it is
 * unbound. CLAIMED says a restore already opened a restore-mode
 * ucontext on it, so only an unclaimed FROM_LOAD VF holds state no
 * restore has used yet.
 *
 * A kernel without vf_state reports 0 for every VF. If sysfs shows the
 * VF bound while QUERY_VF does not, query again, since it may have
 * bound in between; if it still does not, the kernel is that old one
 * and the bound VF is taken as restored, as before vf_state existed.
 *
 * Returns 0 with *@action set, or -1 (logged) to refuse.
 */
static int vfmig_dest_decide(const char *pf_bdf, uint32_t vf_id, const char *vf_bdf, enum vfmig_dest_action *action)
{
	struct mlx5_vfmig_query_vf q;
	int sysfs_bound;

	if (vfmig_query_vf_state(pf_bdf, vf_id, vf_bdf, &q))
		return -1;
	sysfs_bound = vfmig_is_vf_bound(vf_bdf);
	if (sysfs_bound < 0)
		return -1;
	if (sysfs_bound && !(q.vf_state & MLX5_VFMIG_VF_STATE_BOUND)) {
		if (vfmig_query_vf_state(pf_bdf, vf_id, vf_bdf, &q))
			return -1;
		if (!(q.vf_state & MLX5_VFMIG_VF_STATE_BOUND)) {
			pr_warn("vfmig: dest vf_id=%u (vf_bdf=%s) is bound but QUERY_VF reports no vf_state: this "
				"kernel predates it, so the VF cannot be verified as restored. Skipping "
				"LOAD_VHCA_STATE on trust\n",
				vf_id, vf_bdf);
			*action = VFMIG_DEST_RESTORED;
			return 0;
		}
	}

	if (!(q.vf_state & MLX5_VFMIG_VF_STATE_BOUND)) {
		if (q.restored) {
			pr_err("vfmig: dest vf_id=%u (vf_bdf=%s) " VFMIG_VF_STATE_FMT ": unbound but a "
			       "LOAD_VHCA_STATE is already staged on it. Another restore got there first, or an "
			       "earlier one failed before the bind. RECYCLE_VF it and restamp its UUID before "
			       "retrying\n",
			       vf_id, vf_bdf, VFMIG_VF_STATE_ARGS(&q));
			return -1;
		}
		pr_info("vfmig: dest vf_id=%u (vf_bdf=%s) " VFMIG_VF_STATE_FMT ": unbound -> LOAD_VHCA_STATE + bind\n",
			vf_id, vf_bdf, VFMIG_VF_STATE_ARGS(&q));
		*action = VFMIG_DEST_LOAD;
		return 0;
	}

	if ((q.vf_state & MLX5_VFMIG_VF_STATE_FROM_LOAD) && (q.vf_state & MLX5_VFMIG_VF_STATE_CLAIMED)) {
		pr_err("vfmig: dest vf_id=%u (vf_bdf=%s) " VFMIG_VF_STATE_FMT ": came up from LOAD_VHCA_STATE, but "
		       "a restore already used that LOAD, so the VF no longer holds this image's state. Unbind it, "
		       "clear its UUID (SET_VF_UUID F_CLEAR) and RECYCLE_VF it, then SET_TRACKED + "
		       "ENABLE_MIGRATABLE and restamp the UUID\n",
		       vf_id, vf_bdf, VFMIG_VF_STATE_ARGS(&q));
		return -1;
	}

	if (q.vf_state & MLX5_VFMIG_VF_STATE_FROM_LOAD) {
		pr_info("vfmig: dest vf_id=%u (vf_bdf=%s) " VFMIG_VF_STATE_FMT ": came up from LOAD_VHCA_STATE -> "
			"skipping LOAD_VHCA_STATE\n",
			vf_id, vf_bdf, VFMIG_VF_STATE_ARGS(&q));
		*action = VFMIG_DEST_RESTORED;
		return 0;
	}

	pr_err("vfmig: dest vf_id=%u (vf_bdf=%s) " VFMIG_VF_STATE_FMT ": bound but did not come up from "
	       "LOAD_VHCA_STATE. Unbind it, clear its UUID (SET_VF_UUID F_CLEAR) and RECYCLE_VF it, then "
	       "SET_TRACKED + ENABLE_MIGRATABLE and restamp the UUID\n",
	       vf_id, vf_bdf, VFMIG_VF_STATE_ARGS(&q));
	return -1;
}

/*
 * @step failed on a destination VF. Most such failures come from a
 * destination that was not freshly created or recycled, and the kernel
 * logs the reason, so print the VF's state and point there.
 */
static void vfmig_report_dest_failure(const char *pf_bdf, uint32_t vf_id, const char *vf_bdf, const char *step)
{
	struct mlx5_vfmig_query_vf q;

	if (!vfmig_query_one_vf(pf_bdf, vf_id, &q))
		pr_err("vfmig: %s failed on dest pf=%s vf_id=%u (vf_bdf=%s): " VFMIG_VF_STATE_FMT "\n", step, pf_bdf,
		       vf_id, vf_bdf, VFMIG_VF_STATE_ARGS(&q));
	else
		pr_err("vfmig: %s failed on dest pf=%s vf_id=%u (vf_bdf=%s)\n", step, pf_bdf, vf_id, vf_bdf);
	pr_err("vfmig: a destination VF must be freshly created (sriov_numvfs) or recycled (unbind, SET_VF_UUID "
	       "F_CLEAR, RECYCLE_VF, SET_TRACKED + ENABLE_MIGRATABLE, SET_VF_UUID) before restore; dmesg has the "
	       "kernel's reason\n");
}

/*
 * Drive ENABLE_MIGRATABLE + SET_TRACKED + LOAD_VHCA_STATE +
 * MARK_RESTORED on a single (pf_bdf, vf_id), streaming the firmware
 * blob at @blob_path (relative to the image dir) into the load fd.
 *
 * ENABLE_MIGRATABLE is idempotent per the kernel UAPI: the orchestrator
 * may already have run it on the destination VF, in which case the
 * kernel returns 0 with no firmware traffic.
 *
 * The blob replays only onto a VF tracked with the source's IOVA window
 * (@iova_bits, from the image). An untracked VF is tracked with it here,
 * so a minimal orchestrator that only does sriov_numvfs + SET_VF_UUID
 * still works. A VF the orchestrator already tracked with another
 * window is refused before anything is sent to it: re-windowing means
 * untracking it, which is the orchestrator's call, not the plugin's.
 */
static int vfmig_load_one_vf(const char *pf_bdf, uint32_t vf_id, const char *blob_path, uint64_t blob_size,
			     uint32_t iova_bits)
{
	char cdev_path[PATH_MAX];
	char buf[65536];
	int cdev_fd, blob_fd, img_dir, load_fd;
	struct mlx5_vfmig_enable_migratable em;
	struct mlx5_vfmig_set_tracked sttr;
	struct mlx5_vfmig_query_vf qv;
	struct mlx5_vfmig_load_state ls;
	struct mlx5_vfmig_mark_restored mr;
	uint64_t total_written = 0;

	memset(&em, 0, sizeof(em));
	memset(&sttr, 0, sizeof(sttr));
	memset(&ls, 0, sizeof(ls));
	memset(&mr, 0, sizeof(mr));

	snprintf(cdev_path, sizeof(cdev_path), "%s/%s", MLX5_VFMIG_DEV_DIR, pf_bdf);
	cdev_fd = open(cdev_path, O_RDWR | O_CLOEXEC);
	if (cdev_fd < 0) {
		pr_perror("vfmig: open(%s)", cdev_path);
		return -1;
	}

	memset(&qv, 0, sizeof(qv));
	qv.vf_id = vf_id;
	if (ioctl(cdev_fd, MLX5_VFMIG_IOC_QUERY_VF, &qv)) {
		pr_perror("vfmig: QUERY_VF pf=%s vf_id=%u", pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}
	if (qv.tracked && qv.iova_bits != iova_bits) {
		pr_err("vfmig: pf=%s vf_id=%u is tracked with iova_bits=%u but the image was saved with iova_bits=%u; "
		       "untrack the VF and SET_TRACKED it with iova_bits=%u before restore\n",
		       pf_bdf, vf_id, qv.iova_bits, iova_bits, iova_bits);
		close(cdev_fd);
		return -1;
	}

	em.vf_id = vf_id;
	if (ioctl(cdev_fd, MLX5_VFMIG_IOC_ENABLE_MIGRATABLE, &em)) {
		pr_perror("vfmig: ENABLE_MIGRATABLE pf=%s vf_id=%u", pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}

	if (!qv.tracked) {
		sttr.vf_id = vf_id;
		sttr.enable = 1;
		sttr.iova_bits = iova_bits;
		if (ioctl(cdev_fd, MLX5_VFMIG_IOC_SET_TRACKED, &sttr)) {
			pr_perror("vfmig: SET_TRACKED pf=%s vf_id=%u iova_bits=%u", pf_bdf, vf_id, iova_bits);
			close(cdev_fd);
			return -1;
		}
		pr_info("vfmig: pf=%s vf_id=%u was not tracked; tracked it with the image's iova_bits=%u\n", pf_bdf,
			vf_id, iova_bits);
	}

	ls.vf_id = vf_id;
	if (ioctl(cdev_fd, MLX5_VFMIG_IOC_LOAD_VHCA_STATE, &ls)) {
		pr_perror("vfmig: LOAD_VHCA_STATE pf=%s vf_id=%u", pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}
	load_fd = ls.load_fd;

	img_dir = vfmig_get_image_dir();
	if (img_dir < 0) {
		pr_err("vfmig: vfmig_get_image_dir() returned %d loading blob for pf=%s vf_id=%u\n", img_dir, pf_bdf,
		       vf_id);
		close(load_fd);
		close(cdev_fd);
		return -1;
	}
	blob_fd = openat(img_dir, blob_path, O_RDONLY | O_CLOEXEC);
	if (blob_fd < 0) {
		pr_perror("vfmig: openat(image_dir/%s) for blob", blob_path);
		close(load_fd);
		close(cdev_fd);
		return -1;
	}

	while (total_written < blob_size) {
		ssize_t r = read(blob_fd, buf, sizeof(buf));
		ssize_t w;

		if (r < 0) {
			pr_perror("vfmig: read(%s)", blob_path);
			close(blob_fd);
			close(load_fd);
			close(cdev_fd);
			return -1;
		}
		if (r == 0)
			break;
		for (w = 0; w < r;) {
			ssize_t k = write(load_fd, buf + w, r - w);

			if (k <= 0) {
				pr_perror("vfmig: write(load_fd) pf=%s vf_id=%u", pf_bdf, vf_id);
				close(blob_fd);
				close(load_fd);
				close(cdev_fd);
				return -1;
			}
			w += k;
		}
		total_written += r;
	}
	close(blob_fd);

	/*
	 * Closing load_fd commits the staged blob: per the UAPI the driver
	 * issues no firmware command against the destination VHCA until
	 * close(), so a failure here is meaningful and surfaces errors in
	 * the blob's DMA pipeline.
	 */
	if (close(load_fd)) {
		pr_perror("vfmig: close(load_fd) pf=%s vf_id=%u", pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}

	/*
	 * MARK_RESTORED latches the "skip re-init on next probe" bit. On
	 * current firmware, staging a LOAD_VHCA_STATE blob already sets that
	 * bit (QUERY_VF.restored reads 1 after the load fd is committed), so
	 * an explicit MARK_RESTORED here returns -EALREADY. That is the
	 * desired end state -- the bit is set -- so tolerate it; still issue
	 * the ioctl so the path also works on a kernel where LOAD does not
	 * implicitly latch the bit.
	 */
	mr.vf_id = vf_id;
	if (ioctl(cdev_fd, MLX5_VFMIG_IOC_MARK_RESTORED, &mr) && errno != EALREADY) {
		pr_perror("vfmig: MARK_RESTORED pf=%s vf_id=%u", pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}

	close(cdev_fd);
	pr_info("vfmig: loaded pf=%s vf_id=%u (%llu bytes)\n", pf_bdf, vf_id, (unsigned long long)total_written);
	return 0;
}

/*
 * Set the VF's driver_override to mlx5_core and bind it. The
 * orchestrator left autoprobe disabled and the VF unbound; this is the
 * step that makes the kernel mlx5_core probe run against the loaded
 * VHCA blob.
 */
static int vfmig_driver_override_and_bind(const char *vf_bdf)
{
	char path[PATH_MAX];
	int fd;
	size_t bdf_len;

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/driver_override", vf_bdf);
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("vfmig: open(%s)", path);
		return -1;
	}
	if (write(fd, "mlx5_core\n", 10) != 10) {
		pr_perror("vfmig: write(%s)", path);
		close(fd);
		return -1;
	}
	close(fd);

	snprintf(path, sizeof(path), "/sys/bus/pci/drivers/mlx5_core/bind");
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("vfmig: open(%s)", path);
		return -1;
	}
	bdf_len = strlen(vf_bdf);
	if (write(fd, vf_bdf, bdf_len) != (ssize_t)bdf_len) {
		pr_perror("vfmig: write(bind, %s)", vf_bdf);
		close(fd);
		return -1;
	}
	close(fd);

	pr_info("vfmig: bound %s to mlx5_core\n", vf_bdf);
	return 0;
}

/*
 * Wait up to ~10s for /sys/bus/pci/devices/<vf_bdf>/infiniband/ to
 * appear and hold at least one entry, then resolve the dest ibdev
 * (basename of the first directory entry) into @out. mlx5_core probe is
 * asynchronous: the bind write returns as soon as the probe is
 * scheduled and the ibdev shows up some milliseconds later.
 */
static int vfmig_wait_for_dest_ibdev(const char *vf_bdf, char *out, size_t outsz)
{
	char path[PATH_MAX];
	int tries = 100;
	DIR *d;
	struct dirent *de;

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/infiniband", vf_bdf);

	while (tries-- > 0) {
		d = opendir(path);
		if (d) {
			while ((de = readdir(d)) != NULL) {
				if (de->d_name[0] == '.')
					continue;
				snprintf(out, outsz, "%s", de->d_name);
				closedir(d);
				pr_info("vfmig: dest ibdev for %s -> %s\n", vf_bdf, out);
				return 0;
			}
			closedir(d);
		}
		usleep(100 * 1000);
	}
	pr_err("vfmig: timed out waiting for ibdev under %s\n", path);
	return -1;
}

/*
 * Resolve the dest uverbs cdev path for @ibdev by walking
 * /sys/class/infiniband_verbs/uverbs* /ibdev.
 */
static int vfmig_resolve_dest_cdev_path(const char *ibdev, char *out, size_t outsz)
{
	DIR *d;
	struct dirent *de;
	char path[PATH_MAX], buf[64];
	int fd;
	ssize_t n;

	d = opendir("/sys/class/infiniband_verbs");
	if (!d) {
		pr_perror("vfmig: opendir(/sys/class/infiniband_verbs)");
		return -1;
	}
	while ((de = readdir(d)) != NULL) {
		if (strncmp(de->d_name, "uverbs", 6) != 0)
			continue;
		snprintf(path, sizeof(path), "/sys/class/infiniband_verbs/%s/ibdev", de->d_name);
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n <= 0)
			continue;
		buf[n] = '\0';
		if (buf[n - 1] == '\n')
			buf[--n] = '\0';
		if (strcmp(buf, ibdev) != 0)
			continue;
		snprintf(out, outsz, "/dev/infiniband/%s", de->d_name);
		closedir(d);
		return 0;
	}
	closedir(d);
	pr_err("vfmig: no uverbsN matches ibdev=%s\n", ibdev);
	return -1;
}

/*
 * Move a cached destination-cdev fd up into a high range so the
 * workload's fd-install pass (criu/util.c) does not trip over us
 * occupying the low slot it wants for this same uverbs fd. Returns the
 * new (high) fd on success and closes the original; -1 on failure.
 */
#define VFMIG_CACHED_FD_FLOOR 1024
static int vfmig_park_fd_high(int fd)
{
	int hi = fcntl(fd, F_DUPFD_CLOEXEC, VFMIG_CACHED_FD_FLOOR);

	if (hi < 0) {
		pr_perror("vfmig: F_DUPFD_CLOEXEC(%d, >=%d)", fd, VFMIG_CACHED_FD_FLOOR);
		return -1;
	}
	close(fd);
	return hi;
}

/*
 * Lazily open the destination cdev for a cached context and replay its
 * ucontext snapshot. Both modes allocate a fresh restore-pending
 * ucontext with GET_CONTEXT(VFMIG_RESTORE), then seed it from the image
 * and re-QUERY to confirm the kernel reproduced the snapshot before the
 * fd is cached (parked high) for the OPEN_UVERBS_CDEV consumer:
 *
 *   - static (lib_uar_dyn=false): GET_CONTEXT mirrors the source's
 *     resolved lib_caps / bfreg counts / cqe_version verbatim so the
 *     destination meta bitwise-matches; RESTORE_UCONTEXT seeds the UAR
 *     table + bfreg counts; re-QUERY compares meta + UAR table.
 *
 *   - dyn (lib_uar_dyn=true): GET_CONTEXT opens with 4K_UAR | DYN_UAR
 *     and libmlx5-default payloads so the kernel leaves the UAR uobject
 *     list empty for RESTORE_DYN_UARS to seed; re-QUERY compares the
 *     record array by handle (kernel emit order is not guaranteed).
 *
 * v0 contract: the destination is always opened without DEVX, so
 * c->source_devx_uid (commonly non-zero -- default libmlx5 auto-DEVX)
 * is not consumed, only logged for diagnostics. RESTORE_UCONTEXT
 * tolerates the source/dest devx_uid mismatch, so no devx_uid is
 * enforced. A no-op once the fd is cached (dest_cdev_fd >= 0). Returns
 * 0 on success, -1 on any failure.
 */
static void vfmig_explain_get_context_einval(const struct vfmig_restored_ctx *c, int rc)
{
	if (rc != -EINVAL)
		return;
	pr_err("vfmig: %s ctxn=%u: the kernel refuses a restore-mode ucontext on a VF that did not come up from "
	       "LOAD_VHCA_STATE, or whose LOAD another restore already used; dmesg 'VFMIG_RESTORE ucontext "
	       "refused' says which. Recycle the VF and restore again\n",
	       c->dest_cdev_path, c->source_ctxn);
}

/*
 * GET_CONTEXT(VFMIG_RESTORE), adopting the source's transport domain
 * when the image names one. A kernel that predates ADOPT_TD rejects it
 * with -EOPNOTSUPP; the ucontext then gets a fresh TD, and the source's
 * stays allocated in the VF's later SAVEs. *@adopted says which.
 */
static int vfmig_get_restore_context(const struct vfmig_restored_ctx *c, int fd, uint64_t lib_caps,
				     uint32_t total_bfregs, uint32_t ll_bfregs, uint8_t max_cqe_version,
				     bool *adopted)
{
	const struct mlx5_ib_vfmig_ucontext_meta_local *td = NULL;
	int rc;

	if (c->meta.flags & MLX5_IB_VFMIG_UCTX_META_F_TDN)
		td = &c->meta;

	rc = vfmig_send_get_context_v2(fd, MLX5_IB_ALLOC_UCTX_VFMIG_RESTORE, lib_caps, total_bfregs, ll_bfregs,
				       max_cqe_version, td);
	if (rc == -EOPNOTSUPP && td) {
		pr_warn("vfmig: %s ctxn=%u: the kernel cannot adopt the source's transport domain 0x%x; "
			"allocating a fresh one, so the source's stays in this VF's later SAVEs\n",
			c->dest_cdev_path, c->source_ctxn, td->tdn);
		td = NULL;
		rc = vfmig_send_get_context_v2(fd, MLX5_IB_ALLOC_UCTX_VFMIG_RESTORE, lib_caps, total_bfregs,
					       ll_bfregs, max_cqe_version, NULL);
	}
	*adopted = td != NULL;
	return rc;
}

static void vfmig_meta_clear_td(struct mlx5_ib_vfmig_ucontext_meta_local *m)
{
	m->tdn = 0;
	m->td_uid = 0;
	m->flags &= ~MLX5_IB_VFMIG_UCTX_META_F_TDN;
}

/* An adopted TD must read back as the source's. */
static bool vfmig_td_matches(const struct vfmig_restored_ctx *c, const struct mlx5_ib_vfmig_ucontext_meta_local *got)
{
	return (got->flags & MLX5_IB_VFMIG_UCTX_META_F_TDN) && got->tdn == c->meta.tdn &&
	       got->td_uid == c->meta.td_uid;
}

static void vfmig_log_td(const struct vfmig_restored_ctx *c, bool adopted)
{
	if (adopted)
		pr_info("vfmig: ctxn=%u: td adopted (tdn=0x%x td_uid=%u)\n", c->source_ctxn, c->meta.tdn,
			c->meta.td_uid);
	else if (c->meta.flags & MLX5_IB_VFMIG_UCTX_META_F_TDN)
		pr_info("vfmig: ctxn=%u: td fresh (kernel lacks ADOPT_TD; source tdn=0x%x left allocated)\n",
			c->source_ctxn, c->meta.tdn);
	else
		pr_info("vfmig: ctxn=%u: td fresh (image names no source td)\n", c->source_ctxn);
}

static int vfmig_ensure_cdev_open(struct vfmig_restored_ctx *c)
{
	bool adopted;
	int fd, rc;

	if (c->dest_cdev_fd >= 0)
		return 0;
	if (c->handed_off) {
		pr_err("vfmig: ctxn=%u was already handed to the workload; cannot open it again\n", c->source_ctxn);
		return -1;
	}

	fd = open(c->dest_cdev_path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("vfmig: open(%s) for ctxn=%u", c->dest_cdev_path, c->source_ctxn);
		return -1;
	}

	if (!c->is_dyn) {
		const struct mlx5_ib_vfmig_ucontext_meta_local *m = &c->meta;
		struct mlx5_ib_vfmig_ucontext_meta_local meta_a, meta_b = {};
		uint32_t *uar_b = NULL, *cnt_b = NULL;
		size_t uar_bn = 0, cnt_bn = 0;

		rc = vfmig_get_restore_context(c, fd, m->lib_caps, m->total_num_bfregs, m->num_low_latency_bfregs,
					       m->cqe_version, &adopted);
		if (rc) {
			pr_err("vfmig: GET_CONTEXT(VFMIG_RESTORE, static) on %s ctxn=%u failed: %d (%s) "
			       "[source_devx_uid=%u (image-only, not consumed at restore)]\n",
			       c->dest_cdev_path, c->source_ctxn, rc, strerror(-rc), c->source_devx_uid);
			vfmig_explain_get_context_einval(c, rc);
			close(fd);
			return -1;
		}

		rc = vfmig_restore_uctx(fd, c->uar_table, c->uar_n, c->bfreg_count, c->bfreg_n, m);
		if (rc) {
			pr_err("vfmig: RESTORE_UCONTEXT on %s ctxn=%u failed: %d (%s)\n", c->dest_cdev_path,
			       c->source_ctxn, rc, strerror(-rc));
			close(fd);
			return -1;
		}

		rc = vfmig_snapshot_uctx(fd, &meta_b, &uar_b, &uar_bn, &cnt_b, &cnt_bn);
		if (rc) {
			pr_err("vfmig: post-restore re-QUERY on %s ctxn=%u failed: %d (%s)\n", c->dest_cdev_path,
			       c->source_ctxn, rc, strerror(-rc));
			close(fd);
			return -1;
		}
		meta_a = *m;
		if (!adopted) {
			/* A fresh TD legitimately differs from the source's. */
			vfmig_meta_clear_td(&meta_a);
			vfmig_meta_clear_td(&meta_b);
		}
		if (memcmp(&meta_b, &meta_a, sizeof(meta_a)) != 0 || uar_bn != c->uar_n ||
		    memcmp(uar_b, c->uar_table, c->uar_n * sizeof(*uar_b)) != 0) {
			pr_err("vfmig: post-restore re-QUERY on %s ctxn=%u diverged from snapshot%s\n",
			       c->dest_cdev_path, c->source_ctxn,
			       adopted && !vfmig_td_matches(c, &meta_b) ? " (adopted transport domain not reported)" :
									  "");
			free(uar_b);
			free(cnt_b);
			close(fd);
			return -1;
		}
		free(uar_b);
		free(cnt_b);
		pr_info("vfmig: post-restore re-QUERY ctxn=%u (static): bitwise match (num_sys_pages=%zu)\n",
			c->source_ctxn, c->uar_n);
		vfmig_log_td(c, adopted);
	} else {
		struct mlx5_ib_vfmig_dyn_uar_record_local *recs_b = NULL;
		struct mlx5_ib_vfmig_ucontext_meta_local meta_b;
		size_t recs_bn = 0, i_a;
		bool ok = true;

		rc = vfmig_get_restore_context(c, fd, MLX5_LIB_CAP_4K_UAR | MLX5_LIB_CAP_DYN_UAR,
					       /* total_num_bfregs */ 8, /* num_low_latency_bfregs */ 0,
					       /* max_cqe_version */ 1, &adopted);
		if (rc) {
			pr_err("vfmig: GET_CONTEXT(VFMIG_RESTORE|DYN_UAR) on %s ctxn=%u failed: %d (%s) "
			       "[source_devx_uid=%u (image-only, not consumed at restore)]\n",
			       c->dest_cdev_path, c->source_ctxn, rc, strerror(-rc), c->source_devx_uid);
			vfmig_explain_get_context_einval(c, rc);
			close(fd);
			return -1;
		}

		rc = vfmig_restore_dyn_uars(fd, c->dyn_records, c->dyn_n);
		if (rc) {
			pr_err("vfmig: RESTORE_DYN_UARS(%zu) on %s ctxn=%u failed: %d (%s)\n", c->dyn_n,
			       c->dest_cdev_path, c->source_ctxn, rc, strerror(-rc));
			close(fd);
			return -1;
		}

		rc = vfmig_snapshot_dyn_uars(fd, &recs_b, &recs_bn, &meta_b);
		if (rc) {
			pr_err("vfmig: post-restore QUERY_DYN_UARS on %s ctxn=%u failed: %d (%s)\n",
			       c->dest_cdev_path, c->source_ctxn, rc, strerror(-rc));
			close(fd);
			return -1;
		}
		if (recs_bn != c->dyn_n) {
			pr_err("vfmig: post-restore QUERY_DYN_UARS on %s ctxn=%u count mismatch: got %zu, "
			       "expected %zu\n",
			       c->dest_cdev_path, c->source_ctxn, recs_bn, c->dyn_n);
			free(recs_b);
			close(fd);
			return -1;
		}
		for (i_a = 0; ok && i_a < c->dyn_n; i_a++) {
			const struct mlx5_ib_vfmig_dyn_uar_record_local *a = &c->dyn_records[i_a];
			const struct mlx5_ib_vfmig_dyn_uar_record_local *b = NULL;
			size_t i_b;

			for (i_b = 0; i_b < recs_bn; i_b++) {
				if (recs_b[i_b].handle == a->handle) {
					b = &recs_b[i_b];
					break;
				}
			}
			if (!b || b->uar_index != a->uar_index || b->mmap_offset != a->mmap_offset ||
			    b->alloc_type != a->alloc_type) {
				pr_err("vfmig: post-restore dyn record drift on %s ctxn=%u handle=%u\n",
				       c->dest_cdev_path, c->source_ctxn, a->handle);
				ok = false;
			}
		}
		free(recs_b);
		if (ok && adopted && !vfmig_td_matches(c, &meta_b)) {
			pr_err("vfmig: post-restore QUERY_DYN_UARS on %s ctxn=%u: adopted transport domain 0x%x "
			       "uid %u reads back as 0x%x uid %u (flags 0x%x)\n",
			       c->dest_cdev_path, c->source_ctxn, c->meta.tdn, c->meta.td_uid, meta_b.tdn,
			       meta_b.td_uid, meta_b.flags);
			ok = false;
		}
		if (!ok) {
			close(fd);
			return -1;
		}
		pr_info("vfmig: post-restore re-QUERY ctxn=%u (dyn): bitwise match (records=%zu)\n", c->source_ctxn,
			c->dyn_n);
		vfmig_log_td(c, adopted);
	}

	/*
	 * Parked, not closed: it must outlive every sibling context's open
	 * (see struct vfmig_restored_ctx). The OPEN_UVERBS_CDEV hook closes
	 * it once the workload holds the context, or else fini does.
	 */
	fd = vfmig_park_fd_high(fd);
	if (fd < 0)
		return -1;

	c->dest_cdev_fd = fd;
	pr_info("vfmig: lazy-opened ctxn=%u dest_cdev=%s -> dest_fd=%d (parked above %d)\n", c->source_ctxn,
		c->dest_cdev_path, fd, VFMIG_CACHED_FD_FLOOR - 1);
	return 0;
}

/* The "ibdev:" and "ctxn:" lines of this task's uverbs fd @fd. Returns 0 or -1. */
static int vfmig_read_fd_ctx(int fd, char ibdev[64], uint32_t *ctxn)
{
	bool have_ibdev = false, have_ctxn = false;
	char path[64], line[256];
	FILE *f;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
	f = fopen(path, "re");
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "ibdev: %63s", ibdev) == 1)
			have_ibdev = true;
		else if (sscanf(line, "ctxn: %u", ctxn) == 1)
			have_ctxn = true;
	}
	fclose(f);
	return have_ibdev && have_ctxn ? 0 : -1;
}

/*
 * A dup of the workload's fd for handed-off context @c: the uverbs fd in
 * this task whose fdinfo names @c's destination ibdev and ctxn. Returns
 * the fd, or -1 if this task holds none.
 */
static int vfmig_dup_workload_fd(const struct vfmig_restored_ctx *c)
{
	struct dirent *de;
	int dup_fd = -1;
	DIR *d;

	d = opendir("/proc/self/fd");
	if (!d) {
		pr_perror("vfmig: opendir /proc/self/fd");
		return -1;
	}
	while ((de = readdir(d))) {
		char link[PATH_MAX], ibdev[64];
		char path[64];
		uint32_t ctxn;
		ssize_t n;
		int fd;

		if (de->d_name[0] == '.')
			continue;
		fd = atoi(de->d_name);
		if (fd == dirfd(d))
			continue;
		snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
		n = readlink(path, link, sizeof(link) - 1);
		if (n < 0)
			continue;
		link[n] = '\0';
		if (strcmp(link, c->dest_cdev_path))
			continue;
		if (vfmig_read_fd_ctx(fd, ibdev, &ctxn) || ctxn != c->dest_ctxn || strcmp(ibdev, c->dest_ibdev))
			continue;
		dup_fd = dup(fd);
		if (dup_fd < 0)
			pr_perror("vfmig: dup(workload fd=%d) for ctxn=%u", fd, c->source_ctxn);
		break;
	}
	closedir(d);
	return dup_fd;
}

/*
 * RDMA_OPEN_UVERBS_CDEV hook. Core RDMA restore dispatches each source
 * uverbs-file image entry to the plugin that claimed its driver; we map
 * the entry to a cached destination context by its source (ibdev, ctxn),
 * lazily open + replay the ucontext (vfmig_ensure_cdev_open) on first
 * use, and return a dup'd fd for core to install as the workload's
 * uverbs fd. The workload's fd then keeps the context alive, so the
 * cached fd is closed here (see struct vfmig_restored_ctx).
 *
 * Returns the (non-negative) fd on success, -1 on any failure.
 */
int rdma_mlx5_vfmig_plugin_open_uverbs_cdev(const UverbsFileEntry *uvfe)
{
	struct vfmig_restored_ctx *c;
	int dup_fd;

	if (!vfmig_active) {
		pr_err("vfmig: open_uverbs_cdev called but plugin inactive (no tracked VFs at restore-side init?)\n");
		return -1;
	}
	if (!uvfe->has_ctxn || !uvfe->ib_dev) {
		pr_err("vfmig: open_uverbs_cdev: uvfe has no ctxn or ib_dev -- image too old\n");
		return -1;
	}

	c = vfmig_ctx_lookup_by_source(uvfe->ib_dev, uvfe->ctxn);
	if (!c) {
		pr_err("vfmig: open_uverbs_cdev: no cached ctx for source ibdev=%s ctxn=%u\n", uvfe->ib_dev,
		       uvfe->ctxn);
		return -1;
	}

	if (vfmig_ensure_cdev_open(c))
		return -1;

	if (vfmig_read_fd_ctx(c->dest_cdev_fd, c->dest_ibdev, &c->dest_ctxn)) {
		pr_err("vfmig: open_uverbs_cdev: no ibdev/ctxn in the fdinfo of cached fd=%d for ctxn=%u\n",
		       c->dest_cdev_fd, uvfe->ctxn);
		return -1;
	}

	dup_fd = dup(c->dest_cdev_fd);
	if (dup_fd < 0) {
		pr_perror("vfmig: dup(dest_cdev_fd=%d) for ctxn=%u", c->dest_cdev_fd, uvfe->ctxn);
		return -1;
	}

	pr_info("vfmig: open_uverbs_cdev: ctxn=%u -> dest_fd=%d (dup of cached fd=%d, closed) source_ibdev=%s "
		"dest_cdev=%s dest_ibdev=%s dest_ctxn=%u\n",
		uvfe->ctxn, dup_fd, c->dest_cdev_fd, c->source_ibdev, c->dest_cdev_path, c->dest_ibdev, c->dest_ctxn);
	close(c->dest_cdev_fd);
	c->dest_cdev_fd = -1;
	c->handed_off = true;
	return dup_fd;
}

/*
 * UPDATE_VMA_MAP hook. Core restore calls this, in the restoring task,
 * for every device VMA backed by a plugin-claimed file (VMA_EXT_PLUGIN);
 * we find the context the VMA belongs to from its source cdev @path,
 * @addr and offset (vfmig_ctx_for_vma), ensure that destination context
 * is open + replayed (vfmig_ensure_cdev_open), and hand back a dup'd fd
 * plus the page offset so core mmaps the UAR off the restored context:
 * a mapping made through one context's fd belongs to that context.
 *
 * The UAR page offset is stable across the migration: RESTORE_UCONTEXT
 * / RESTORE_DYN_UARS reproduce the same UAR indices on the destination,
 * so the source mmap offset addresses the same UAR -- @new_pgoff is
 * @old_pgoff unchanged.
 *
 * Returns 1 (handled, *new_pgoff + *plugin_fd set) for a path we own,
 * -ENOTSUP to decline a mapping that is not ours, or -1 on failure.
 */
int rdma_mlx5_vfmig_plugin_update_vma_map(const char *path, const uint64_t addr, const uint64_t old_pgoff,
					  uint64_t *new_pgoff, int *plugin_fd)
{
	struct vfmig_restored_ctx *c;
	const char *why = NULL;
	bool err;
	int dup_fd;

	if (!vfmig_active)
		return -ENOTSUP;

	c = vfmig_ctx_for_vma(path, addr, old_pgoff, &why, &err);
	if (err)
		return -1;
	if (!c)
		return -ENOTSUP;

	if (c->handed_off) {
		dup_fd = vfmig_dup_workload_fd(c);
		if (dup_fd < 0) {
			pr_err("vfmig: update_vma_map path=%s addr=%#llx: ctxn=%u was handed to a workload fd this "
			       "task does not hold (dest_ibdev=%s dest_ctxn=%u)\n",
			       path, (unsigned long long)addr, c->source_ctxn, c->dest_ibdev, c->dest_ctxn);
			return -1;
		}
	} else {
		/*
		 * The open hook runs before any mapping in a task, so this task
		 * restored no fd of the context: it shares its source fd with
		 * another task, or had closed it but kept the mapping.
		 */
		if (c->dest_cdev_fd < 0)
			pr_warn("vfmig: update_vma_map path=%s addr=%#llx: this task holds no fd of ctxn=%u, so "
				"it is mapped through a context opened here, which stays open in the workload and "
				"is not the one another task's fd for it has\n",
				path, (unsigned long long)addr, c->source_ctxn);
		if (vfmig_ensure_cdev_open(c))
			return -1;
		dup_fd = dup(c->dest_cdev_fd);
		if (dup_fd < 0) {
			pr_perror("vfmig: dup(dest_cdev_fd=%d) for path=%s", c->dest_cdev_fd, path);
			return -1;
		}
	}

	*new_pgoff = old_pgoff;
	*plugin_fd = dup_fd;
	pr_info("vfmig: update_vma_map path=%s addr=%#llx pgoff=%#llx -> dest_fd=%d ctxn=%u (dup of %s; %s)\n",
		path, (unsigned long long)addr, (unsigned long long)old_pgoff, dup_fd, c->source_ctxn,
		c->handed_off ? "workload fd" : "cached", why);
	return 1;
}

/*
 * RDMA_RESTORE_UOBJ_PD_UHW_PACK hook. The restore-time twin of the PD
 * dump hook: reshapes the per-PD plugin_blob it emitted into the UHW_IN
 * of the UVERBS_METHOD_RESTORE_PD verb core issues, so the kernel adopts
 * the source FW pdn into a fresh mlx5_ib_pd without ALLOC_PD.
 *
 * The blob is already a byte-exact struct mlx5_ib_restore_pd_req (pdn +
 * zeroed reserved/reserved2, as QUERY_PD emitted it), so UHW_IN is the
 * blob verbatim. The kernel's restore_pd rejects any UHW_OUT
 * (udata->outlen must be 0), so no out buffer is declared and no verify
 * template applies. Core owns and frees uhw->in_buf after the ioctl.
 *
 * Returns 0 on success, -errno on a malformed blob or OOM.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_pd_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	const struct mlx5_ib_restore_pd_req_local *pb;
	void *inbuf;

	if (!e || !uhw)
		return -EINVAL;

	if (!e->has_plugin_blob || e->plugin_blob.len != sizeof(*pb)) {
		pr_err("vfmig: RESTORE_PD_UHW_PACK ufile_handle=%u: plugin_blob len=%zu, expected %zu\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, e->has_plugin_blob ? e->plugin_blob.len : (size_t)0,
		       sizeof(*pb));
		return -EINVAL;
	}
	pb = (const struct mlx5_ib_restore_pd_req_local *)e->plugin_blob.data;

	/*
	 * Defence in depth: the kernel re-checks these, but catching a
	 * zero/oversized pdn or a non-zero reserved word here yields a
	 * plugin-side diagnostic instead of an opaque RESTORE_PD -EINVAL.
	 */
	if (pb->pdn == 0 || (pb->pdn & ~0xffffffU) || pb->reserved || pb->reserved2) {
		pr_err("vfmig: RESTORE_PD_UHW_PACK ufile_handle=%u: bad blob (pdn=%u reserved=%u reserved2=%llu)\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, pb->pdn, pb->reserved,
		       (unsigned long long)pb->reserved2);
		return -EINVAL;
	}

	inbuf = malloc(e->plugin_blob.len);
	if (!inbuf) {
		pr_err("vfmig: RESTORE_PD_UHW_PACK out of memory (in_buf %zu bytes)\n", e->plugin_blob.len);
		return -ENOMEM;
	}
	memcpy(inbuf, e->plugin_blob.data, e->plugin_blob.len);
	uhw->in_buf = inbuf;
	uhw->in_len = e->plugin_blob.len;

	pr_debug("vfmig: RESTORE_PD_UHW_PACK ufile_handle=%u pdn=%u (uhw_in=%zu)\n",
		 e->has_ufile_handle ? e->ufile_handle : 0, pb->pdn, uhw->in_len);
	return 0;
}

_Static_assert(sizeof(struct mlx5_ib_restore_mr_req_local) == 16,
	       "mlx5_ib_restore_mr_req_local must be 16 bytes (kernel UAPI)");

/*
 * RDMA_RESTORE_UOBJ_MR_UHW_PACK hook. Shapes the UHW_IN of the
 * UVERBS_METHOD_RESTORE_MR verb core issues (from the pie), so the
 * kernel adopts the source FW mkey preserved across LOAD_VHCA_STATE
 * into a fresh mlx5_ib_mr without CREATE_MKEY.
 *
 * Unlike the PD hook there is no plugin_blob: an MR is dumped by core's
 * generic QUERY_MR, which carries no driver-private bytes. The FW
 * mkey_index is instead derived from the entry's wire-visible lkey --
 * the mlx5 user-MR invariant is lkey == rkey == (mkey_index << 8) |
 * variant, so mkey_index == lkey >> 8. The kernel cross-checks
 * (lkey_hint >> 8) == req.mkey_index && lkey_hint == rkey_hint, so a
 * mismatch (e.g. a stale/rekeyed image) is caught rather than silently
 * adopting the wrong mkey. Core owns and frees uhw->in_buf after the
 * ioctl.
 *
 * Returns 0 on success, -errno on a missing/implausible lkey or OOM.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_mr_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	struct mlx5_ib_restore_mr_req_local req = {};
	void *inbuf;

	if (!e || !uhw)
		return -EINVAL;

	if (!e->mr || !e->mr->has_lkey) {
		pr_err("vfmig: RESTORE_MR_UHW_PACK ufile_handle=%u: entry has no MR lkey to derive mkey_index from\n",
		       e->has_ufile_handle ? e->ufile_handle : 0);
		return -EINVAL;
	}

	/* mlx5 invariant: lkey == rkey == (mkey_index << 8) | variant. */
	req.mkey_index = e->mr->lkey >> 8;
	if (req.mkey_index == 0 || (req.mkey_index & ~0xffffffU)) {
		pr_err("vfmig: RESTORE_MR_UHW_PACK ufile_handle=%u: implausible mkey_index=%u from lkey=%#x\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, req.mkey_index, e->mr->lkey);
		return -EINVAL;
	}

	inbuf = malloc(sizeof(req));
	if (!inbuf) {
		pr_err("vfmig: RESTORE_MR_UHW_PACK out of memory (in_buf %zu bytes)\n", sizeof(req));
		return -ENOMEM;
	}
	memcpy(inbuf, &req, sizeof(req));
	uhw->in_buf = inbuf;
	uhw->in_len = sizeof(req);

	pr_debug("vfmig: RESTORE_MR_UHW_PACK ufile_handle=%u lkey=%#x mkey_index=%u (uhw_in=%zu)\n",
		 e->has_ufile_handle ? e->ufile_handle : 0, e->mr->lkey, req.mkey_index, uhw->in_len);
	return 0;
}

_Static_assert(sizeof(struct mlx5_ib_restore_cq_req_local) == 32,
	       "mlx5_ib_restore_cq_req_local must be 32 bytes (kernel UAPI)");

/*
 * RDMA_RESTORE_UOBJ_CQ_UHW_PACK hook. The restore-time twin of the CQ
 * dump hook: reshapes the per-CQ plugin_blob it emitted (a byte-exact
 * struct mlx5_ib_restore_cq_req) into the UHW_IN of the RESTORE_CQ verb,
 * so the kernel adopts the source FW cqn -- pinning the source CQE-ring
 * and doorbell pages at @buf_addr / @db_addr -- without CREATE_CQ. Like
 * the PD hook the blob is the UHW verbatim; core carries the packed
 * bytes into the pie restorer (RESTORE_CQ pins user pages, so the verb
 * runs post-VMA -- see the NEEDS_PIE hook below). Core owns and frees
 * uhw->in_buf.
 *
 * Returns 0 on success, -errno on a malformed blob or OOM.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_cq_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	const struct mlx5_ib_restore_cq_req_local *pb;
	void *inbuf;

	if (!e || !uhw)
		return -EINVAL;

	if (!e->has_plugin_blob || e->plugin_blob.len != sizeof(*pb)) {
		pr_err("vfmig: RESTORE_CQ_UHW_PACK ufile_handle=%u: plugin_blob len=%zu, expected %zu\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, e->has_plugin_blob ? e->plugin_blob.len : (size_t)0,
		       sizeof(*pb));
		return -EINVAL;
	}
	pb = (const struct mlx5_ib_restore_cq_req_local *)e->plugin_blob.data;

	/*
	 * Defence in depth: the kernel re-checks these, but catching a
	 * zero/oversized cqn, a bad cqe_size or a non-zero reserved word
	 * here yields a plugin-side diagnostic instead of an opaque
	 * RESTORE_CQ -EINVAL from the pie.
	 */
	if (pb->cqn == 0 || (pb->cqn & ~0xffffffU) || (pb->cqe_size != 64 && pb->cqe_size != 128) || pb->reserved ||
	    pb->reserved2) {
		pr_err("vfmig: RESTORE_CQ_UHW_PACK ufile_handle=%u: bad blob (cqn=%u cqe_size=%u reserved=%u "
		       "reserved2=%u)\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, pb->cqn, pb->cqe_size, pb->reserved, pb->reserved2);
		return -EINVAL;
	}

	inbuf = malloc(e->plugin_blob.len);
	if (!inbuf) {
		pr_err("vfmig: RESTORE_CQ_UHW_PACK out of memory (in_buf %zu bytes)\n", e->plugin_blob.len);
		return -ENOMEM;
	}
	memcpy(inbuf, e->plugin_blob.data, e->plugin_blob.len);
	uhw->in_buf = inbuf;
	uhw->in_len = e->plugin_blob.len;

	pr_debug("vfmig: RESTORE_CQ_UHW_PACK ufile_handle=%u cqn=%u cqe_size=%u (uhw_in=%zu)\n",
		 e->has_ufile_handle ? e->ufile_handle : 0, pb->cqn, pb->cqe_size, uhw->in_len);
	return 0;
}

_Static_assert(sizeof(struct mlx5_ib_restore_qp_req_local) == 64,
	       "mlx5_ib_restore_qp_req_local must be 64 bytes (kernel UAPI)");

/*
 * RDMA_RESTORE_UOBJ_QP_UHW_PACK hook. The restore-time twin of the QP
 * dump hook: reshapes the per-QP plugin_blob it emitted (a byte-exact
 * struct mlx5_ib_restore_qp_req) into the UHW_IN of the RESTORE_QP verb,
 * so the kernel adopts the source FW qpn -- pinning the source WQ-ring
 * and doorbell pages at @buf_addr / @db_addr -- without CREATE_QP. Like
 * the CQ hook the blob is the UHW verbatim; core carries the packed bytes
 * into the pie restorer (RESTORE_QP pins user pages, so the verb runs
 * post-VMA -- see the NEEDS_PIE hook below). Core owns and frees
 * uhw->in_buf.
 *
 * Returns 0 on success, -errno on a malformed blob or OOM.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_qp_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	const struct mlx5_ib_restore_qp_req_local *pb;
	void *inbuf;

	if (!e || !uhw)
		return -EINVAL;

	if (!e->has_plugin_blob || e->plugin_blob.len != sizeof(*pb)) {
		pr_err("vfmig: RESTORE_QP_UHW_PACK ufile_handle=%u: plugin_blob len=%zu, expected %zu\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, e->has_plugin_blob ? e->plugin_blob.len : (size_t)0,
		       sizeof(*pb));
		return -EINVAL;
	}
	pb = (const struct mlx5_ib_restore_qp_req_local *)e->plugin_blob.data;

	/*
	 * Defence in depth: the kernel re-checks these, but catching a
	 * zero/oversized qpn or uidx, a v0-illegal split-SQ VA, or a
	 * non-zero reserved word here yields a plugin-side diagnostic
	 * instead of an opaque RESTORE_QP -EINVAL from the pie.
	 */
	if (pb->qpn == 0 || (pb->qpn & ~0xffffffU) || (pb->uidx & ~0xffffffU) || pb->sq_buf_addr || pb->reserved ||
	    pb->reserved2) {
		pr_err("vfmig: RESTORE_QP_UHW_PACK ufile_handle=%u: bad blob (qpn=%u uidx=%u sq_buf_addr=%#llx "
		       "reserved=%u reserved2=%u)\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, pb->qpn, pb->uidx,
		       (unsigned long long)pb->sq_buf_addr, pb->reserved, pb->reserved2);
		return -EINVAL;
	}

	inbuf = malloc(e->plugin_blob.len);
	if (!inbuf) {
		pr_err("vfmig: RESTORE_QP_UHW_PACK out of memory (in_buf %zu bytes)\n", e->plugin_blob.len);
		return -ENOMEM;
	}
	memcpy(inbuf, e->plugin_blob.data, e->plugin_blob.len);
	uhw->in_buf = inbuf;
	uhw->in_len = e->plugin_blob.len;

	pr_debug("vfmig: RESTORE_QP_UHW_PACK ufile_handle=%u qpn=%u sq_wqe=%u rq_wqe=%u (uhw_in=%zu)\n",
		 e->has_ufile_handle ? e->ufile_handle : 0, pb->qpn, pb->sq_wqe_count, pb->rq_wqe_count, uhw->in_len);
	return 0;
}

_Static_assert(sizeof(struct mlx5_ib_restore_srq_req_local) == 40,
	       "mlx5_ib_restore_srq_req_local must be 40 bytes (kernel UAPI)");

/*
 * RDMA_RESTORE_UOBJ_SRQ_UHW_PACK hook: the per-SRQ plugin_blob is the
 * RESTORE_SRQ UHW_IN verbatim. Core issues the verb in the pie, where the
 * WQE buffer and doorbell pages are mapped. Core owns uhw->in_buf.
 *
 * Returns 0 on success, -errno on a malformed blob or OOM.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_srq_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	const struct mlx5_ib_restore_srq_req_local *pb;
	const RdmaSrqAttrs *a;
	void *inbuf;

	if (!e || !uhw || !e->srq)
		return -EINVAL;
	a = e->srq;

	if (!e->has_plugin_blob || e->plugin_blob.len != sizeof(*pb)) {
		pr_err("vfmig: RESTORE_SRQ_UHW_PACK ufile_handle=%u: plugin_blob len=%zu, expected %zu\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, e->has_plugin_blob ? e->plugin_blob.len : (size_t)0,
		       sizeof(*pb));
		return -EINVAL;
	}
	pb = (const struct mlx5_ib_restore_srq_req_local *)e->plugin_blob.data;

	/*
	 * The kernel re-checks these and the WQE geometry; catching them
	 * here names the field instead of an -EINVAL from the pie.
	 */
	if (pb->srqn == 0 || (pb->srqn & ~0xffffffU) || !pb->buf_addr || !pb->db_addr || pb->reserved ||
	    (pb->flags & ~MLX5_SRQ_FLAG_SIGNATURE_LOCAL) || pb->max_wr < 2 || (pb->max_wr & (pb->max_wr - 1)) ||
	    !pb->max_gs) {
		pr_err("vfmig: RESTORE_SRQ_UHW_PACK ufile_handle=%u: bad blob (srqn=%u buf=%#llx db=%#llx "
		       "max_wr=%u max_gs=%u flags=%#x reserved=%u)\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, pb->srqn, (unsigned long long)pb->buf_addr,
		       (unsigned long long)pb->db_addr, pb->max_wr, pb->max_gs, pb->flags, pb->reserved);
		return -EINVAL;
	}
	if (!a->has_max_wr || !a->has_max_sge || a->max_wr != pb->max_wr - 1 || a->max_sge != pb->max_gs) {
		pr_err("vfmig: RESTORE_SRQ_UHW_PACK ufile_handle=%u: image max_wr=%u max_sge=%u do not match the "
		       "blob's ring max_wr=%u max_gs=%u\n",
		       e->has_ufile_handle ? e->ufile_handle : 0, a->max_wr, a->max_sge, pb->max_wr, pb->max_gs);
		return -EINVAL;
	}

	inbuf = malloc(e->plugin_blob.len);
	if (!inbuf) {
		pr_err("vfmig: RESTORE_SRQ_UHW_PACK out of memory (in_buf %zu bytes)\n", e->plugin_blob.len);
		return -ENOMEM;
	}
	memcpy(inbuf, e->plugin_blob.data, e->plugin_blob.len);
	uhw->in_buf = inbuf;
	uhw->in_len = e->plugin_blob.len;

	pr_debug("vfmig: RESTORE_SRQ_UHW_PACK ufile_handle=%u srqn=%u max_wr=%u max_gs=%u (uhw_in=%zu)\n",
		 e->has_ufile_handle ? e->ufile_handle : 0, pb->srqn, pb->max_wr, pb->max_gs, uhw->in_len);
	return 0;
}

/*
 * RDMA_RESTORE_UOBJ_CQ_NEEDS_PIE hook. mlx5's RESTORE_CQ pins the source
 * CQE-ring and doorbell pages (buf_addr / db_addr) via
 * pin_user_pages_fast against current->mm, so -- like RESTORE_MR -- the
 * verb must run in the pie after the VMAs are laid out at their original
 * VAs. Return non-zero to opt every mlx5 CQ into the pie-deferred path.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_cq_needs_pie(void)
{
	return 1;
}

/*
 * RDMA_RESTORE_UOBJ_QP_NEEDS_PIE hook. mlx5's RESTORE_QP pins the source
 * WQ-ring and doorbell pages (buf_addr / db_addr) via pin_user_pages_fast
 * against current->mm, so -- like RESTORE_CQ / RESTORE_MR -- the verb
 * must run in the pie after the VMAs are laid out at their original VAs
 * (and after the QP's send/recv CQs are restored earlier in the pie).
 * Return non-zero to opt every mlx5 QP into the pie-deferred path.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_qp_needs_pie(void)
{
	return 1;
}

/*
 * Arm the cross-host barrier for a freshly-bound VF: load its per-VHCA
 * rendezvous descriptor and, if present, mark the VF barrier-mode and
 * cache the parsed descriptor on @v. Absent descriptor => legacy (no
 * barrier). A malformed descriptor fails closed, so a bad migration
 * config surfaces here at bind rather than mid-restore.
 *
 * Arming only resolves + validates the descriptor; the restore-side
 * rendezvous that consumes @v->rz is layered on top. Returns 0 (both
 * barrier and legacy), -1 on a malformed descriptor.
 */
static int vfmig_barrier_arm(struct vfmig_restored_vf *v)
{
	int rc = vfmig_rendezvous_load(v->vf_uuid, &v->rz);

	if (rc < 0)
		return -1;
	if (rc == 1) {
		v->barrier_mode = false;
		return 0;	/* legacy: no descriptor */
	}

	v->barrier_mode = true;
	pr_info("vfmig: barrier: pf=%s vf_id=%u armed (rendezvous descriptor loaded)\n", v->pf_bdf, v->vf_id);
	return 0;
}

/*
 * RDMA_RESUME_IBDEV hook. Run the R1 rendezvous for the restored VF
 * behind @ibdev, so no host releases its datapath until that VF's peers
 * have reached the barrier, then lift the RX fence the VF came up with
 * from LOAD. A failed rendezvous leaves the fence up.
 *
 * Core dispatches this once per collected ibdev, after
 * rdma_bind_dmabuf_mrs_late(). That ordering is the point: releasing
 * peers means they may start writing to this VF's rkeys immediately, and
 * until the bind pass runs an MR restored over a dma-buf is a key with no
 * memory behind it. The rendezvous used to sit on RESUME_DEVICES_LATE,
 * which runs before the bind -- and which it also consumed, starving the
 * GPU plugin whose own hook recreates the very buffers those MRs bind to.
 *
 * The peer set is per VHCA, not per host: the descriptor names this VF's
 * own endpoint and the VHCAs it exchanges traffic with, so two VFs on one
 * host rendezvous with different peers. Dispatching per ibdev matches
 * that -- a VF is exactly one ibdev -- and replaces the old walk of the
 * whole restored set with barrier_done as a dedup.
 *
 * The rendezvous never re-toggles the datapath. The restored initiator
 * has stayed RUNNING across the whole restore because the uctx replay
 * (GET_CONTEXT) and the PIE RESTORE_MR/RESTORE_QP replay all issue
 * initiator command-ring commands; SUSPEND(INITIATOR) quiesces that ring
 * on today's firmware and would deadlock the restore. A structural hold
 * (initiator parked across the rendezvous) is a kernel/FW follow-up; see
 * the design doc and kernel handoff.
 *
 * Legacy VFs (no descriptor) answer -ENOTSUP: nothing to coordinate. On a
 * rendezvous failure the VF stays RUNNING (no safe hold available) and we
 * surface -1; cr-restore.c does not fail the restore on this hook, so it
 * degrades to a running-but-uncoordinated VF the orchestrator must
 * health-check.
 */
int rdma_mlx5_vfmig_plugin_resume_ibdev(const UverbsFileEntry *uvfe)
{
	struct vfmig_restored_ctx *c;
	struct vfmig_restored_vf *v;

	if (!vfmig_active)
		return -ENOTSUP;
	if (!uvfe->has_ctxn || !uvfe->ib_dev)
		return -ENOTSUP;

	/*
	 * uvfe->ib_dev names the source device, so resolve through the
	 * per-context cache instead: (source ibdev, ctxn) identifies the
	 * context we restored, and its destination cdev path identifies
	 * the local VF.
	 */
	c = vfmig_ctx_lookup_by_source(uvfe->ib_dev, uvfe->ctxn);
	if (!c)
		return -ENOTSUP;

	for (v = vfmig_restored_vfs; v; v = v->next)
		if (!strcmp(v->dest_cdev_path, c->dest_cdev_path))
			break;
	if (!v)
		return -ENOTSUP;

	if (v->barrier_mode && !v->barrier_done) {
		if (vfmig_barrier_run(&v->rz, VFMIG_BARRIER_PHASE_RESTORE)) {
			pr_err("vfmig: barrier[R1]: pf=%s vf_id=%u rendezvous failed; VF left fenced\n", v->pf_bdf,
			       v->vf_id);
			return -1;
		}
		v->barrier_done = true;
		pr_info("vfmig: barrier[R1]: pf=%s vf_id=%u (%s) rendezvous done (initiator already RUNNING)\n",
			v->pf_bdf, v->vf_id, v->dest_ibdev);
	}

	if (!v->fence_lifted) {
		uint32_t flags = v->fenced ? 0 : MLX5_VFMIG_RX_FENCE_F_NO_TABLE;

		if (vfmig_dp_rx_fence(v->pf_bdf, v->vf_id, MLX5_VFMIG_RX_FENCE_LIFT, &flags, &v->fence))
			return -1;
		v->fence_lifted = true;
		pr_info("vfmig: lifted RoCE RX fence pf=%s vf_id=%u (%s)%s\n", v->pf_bdf, v->vf_id, v->dest_ibdev,
			v->fenced ? "" : " (none raised on the source)");
	}
	return 0;
}

/*
 * Read mlx5_vfmig.img and, for each unique vf_uuid, restore the
 * matching destination VF up to "firmware loaded, bound, ibdev up".
 *
 * Per entry: validate the vf_uuid, resolve it to a destination
 * (pf_bdf, vf_id) -- which need not be the source slot: the kernel now
 * gives every VF of a PF the same IOVA window, so a saved image replays
 * onto any VF, not just the index it was dumped from -- resolve the
 * destination VF's PCI BDF, decide from its QUERY_VF state whether it
 * needs the LOAD, already has it, or must be refused
 * (vfmig_dest_decide), and if needed drive LOAD_VHCA_STATE +
 * MARK_RESTORED and bind it to mlx5_core;
 * finally resolve the dest ibdev and cdev path and record the tuple.
 * The source (pf_bdf, vf_id) is kept as checkpoint metadata and in the
 * logs; everything the restore drives is keyed on the destination.
 *
 * Any per-entry failure aborts the whole restore (goto err): a VF-level
 * restore is all-or-nothing from the operator's point of view.
 *
 * @run_phase_b: false for the standalone tool (firmware layer only --
 * stops once the VFs are bound and ibdev/cdev are up); true for the
 * plugin's init(RESTORE), which then runs Phase B to parse each image
 * entry's ucontext snapshot into the per-context cache the
 * OPEN_UVERBS_CDEV hook consumes.
 */
static int vfmig_restore_init_all_vfs_internal(bool run_phase_b)
{
	static const uint8_t zero_uuid[16] = { 0 };
	Mlx5VfmigStateEntry **entries = NULL;
	size_t n_entries = 0, i;

	if (vfmig_read_image(&entries, &n_entries))
		return -1;
	if (n_entries == 0) {
		pr_info("vfmig: restore: no state entries in image; nothing to do\n");
		return 0;
	}

	pr_info("vfmig: restore: %zu state entries to resolve\n", n_entries);

	/*
	 * Pre-flight: every entry must carry a well-formed, non-zero
	 * vf_uuid. The proto field is required so unpack already rejects an
	 * omitted field; what we still guard against is a malformed length
	 * (wire bug) or all-zeros bytes (an orchestrator bug that bypassed
	 * the dump-side capture refusal). The UUID-only identity model has
	 * no fallback for either.
	 */
	for (i = 0; i < n_entries; i++) {
		const Mlx5VfmigStateEntry *e = entries[i];

		if (e->vf_uuid.len != 16) {
			pr_err("vfmig: image entry ctxn=%u has malformed vf_uuid (len=%zu, want 16)\n", e->ctxn,
			       e->vf_uuid.len);
			goto err;
		}
		if (!memcmp(e->vf_uuid.data, zero_uuid, 16)) {
			pr_err("vfmig: image entry ctxn=%u has all-zeros vf_uuid -- malformed image (the dump-side "
			       "capture should have refused it). Cannot match to a destination VF; refusing the "
			       "restore.\n",
			       e->ctxn);
			goto err;
		}
	}

	for (i = 0; i < n_entries; i++) {
		Mlx5VfmigStateEntry *e = entries[i];
		struct vfmig_restored_vf *v;
		char dest_pf_bdf[64];
		uint32_t dest_vf_id;
		enum vfmig_dest_action action;
		char vf_bdf[64], dest_ibdev[64];
		char dest_cdev_path[PATH_MAX];
		char uuid_str[VFMIG_UUID_STR_LEN];
		int rc;

		if (vfmig_restored_vf_lookup_by_uuid(e->vf_uuid.data))
			continue;

		vfmig_uuid_to_str(e->vf_uuid.data, uuid_str);

		if (!e->has_iova_bits || !e->iova_bits) {
			pr_err("vfmig: ctxn=%u source(pf=%s vf_id=%u vf_uuid=%s): image record has no iova_bits; it "
			       "was written by a plugin that predates IOVA window selection and cannot be restored\n",
			       e->ctxn, e->pf_bdf, e->vf_id, uuid_str);
			goto err;
		}

		rc = vfmig_resolve_uuid_to_pf_vf(e->vf_uuid.data, dest_pf_bdf, sizeof(dest_pf_bdf), &dest_vf_id);
		if (rc == -ENOENT) {
			pr_err("vfmig: ctxn=%u source(pf=%s vf_id=%u): no VF on this host has vf_uuid=%s. The "
			       "orchestrator must stamp this UUID on a destination VF (SET_VF_UUID) before "
			       "restore.\n",
			       e->ctxn, e->pf_bdf, e->vf_id, uuid_str);
			goto err;
		}
		if (rc < 0)
			goto err;

		/*
		 * The destination vf_id need not equal the source vf_id.
		 * The kernel reserves the same IOVA window on every VF of a
		 * PF (independent of vf_id), so an image saved on one VF
		 * replays onto any VF of the PF. We keep the source vf_id as
		 * checkpoint metadata (see the mapping log below) but drive
		 * the LOAD, bind and all subsequent restore work against the
		 * resolved destination slot.
		 */

		if (vfmig_resolve_vf_bdf(dest_pf_bdf, dest_vf_id, vf_bdf, sizeof(vf_bdf)))
			goto err;

		pr_info("vfmig: matched ctxn=%u source(pf=%s vf_id=%u) -> dest(pf=%s vf_id=%u vf_bdf=%s) by "
			"vf_uuid=%s\n",
			e->ctxn, e->pf_bdf, e->vf_id, dest_pf_bdf, dest_vf_id, vf_bdf, uuid_str);

		if (vfmig_dest_decide(dest_pf_bdf, dest_vf_id, vf_bdf, &action))
			goto err;

		if (action == VFMIG_DEST_LOAD) {
			if (vfmig_load_one_vf(dest_pf_bdf, dest_vf_id, e->blob_path, e->blob_size, e->iova_bits)) {
				vfmig_report_dest_failure(dest_pf_bdf, dest_vf_id, vf_bdf, "LOAD_VHCA_STATE");
				goto err;
			}
			if (vfmig_driver_override_and_bind(vf_bdf)) {
				vfmig_report_dest_failure(dest_pf_bdf, dest_vf_id, vf_bdf, "bind");
				goto err;
			}
		}

		if (vfmig_wait_for_dest_ibdev(vf_bdf, dest_ibdev, sizeof(dest_ibdev))) {
			vfmig_report_dest_failure(dest_pf_bdf, dest_vf_id, vf_bdf, "waiting for the ib device");
			goto err;
		}
		if (vfmig_resolve_dest_cdev_path(dest_ibdev, dest_cdev_path, sizeof(dest_cdev_path)))
			goto err;

		v = calloc(1, sizeof(*v));
		if (!v)
			goto err;
		memcpy(v->vf_uuid, e->vf_uuid.data, 16);
		snprintf(v->pf_bdf, sizeof(v->pf_bdf), "%s", dest_pf_bdf);
		v->vf_id = dest_vf_id;
		snprintf(v->vf_bdf, sizeof(v->vf_bdf), "%s", vf_bdf);
		snprintf(v->dest_ibdev, sizeof(v->dest_ibdev), "%s", dest_ibdev);
		snprintf(v->dest_cdev_path, sizeof(v->dest_cdev_path), "%s", dest_cdev_path);
		if (e->has_fence_table_id && e->has_fence_group_id) {
			v->fenced = true;
			v->fence.table_id = e->fence_table_id;
			v->fence.group_id = e->fence_group_id;
		}
		v->next = vfmig_restored_vfs;
		vfmig_restored_vfs = v;

		pr_info("vfmig: restored VF: vf_uuid=%s source(pf=%s vf_id=%u) -> dest(pf=%s vf_id=%u vf_bdf=%s) "
			"dest_ibdev=%s dest_cdev=%s\n",
			uuid_str, e->pf_bdf, e->vf_id, v->pf_bdf, v->vf_id, v->vf_bdf, v->dest_ibdev,
			v->dest_cdev_path);

		if (vfmig_barrier_arm(v))
			goto err;
	}

	if (!run_phase_b)
		goto done;

	/*
	 * Phase B: build the per-context restore cache from each entry's
	 * ucontext snapshot. The cdev open + ucontext replay are deferred
	 * to the OPEN_UVERBS_CDEV hook (vfmig_ensure_cdev_open); doing the
	 * fd work here, in criu main, would lose the fd to the fd-table
	 * teardown in every restored task.
	 */
	for (i = 0; i < n_entries; i++) {
		Mlx5VfmigStateEntry *e = entries[i];
		struct vfmig_restored_vf *v;
		struct vfmig_restored_ctx *c;
		bool has_static, has_dyn;

		v = vfmig_restored_vf_lookup_by_uuid(e->vf_uuid.data);
		if (!v) {
			pr_err("vfmig: restored_vf lookup miss for ctxn=%u (vf_uuid not found in cache; Phase A "
			       "logic bug)\n",
			       e->ctxn);
			goto err;
		}

		if (vfmig_ctx_lookup_by_source(e->ibdev, e->ctxn)) {
			pr_err("vfmig: image carries ibdev=%s ctxn=%u twice -- malformed image\n", e->ibdev,
			       e->ctxn);
			goto err;
		}

		/*
		 * The image must carry exactly one of the static pair
		 * {uctx_meta + uctx_uar_table (+ uctx_bfreg_count)} or the
		 * dyn buffer uctx_dyn_uar_records. An entry with neither
		 * predates VFMIG_RESTORE support; one with both is a
		 * malformed image. Which mode the source ran in is decided
		 * by the dump-side capture (static QUERY_UCONTEXT vs
		 * QUERY_DYN_UARS), and the two are mutually exclusive.
		 */
		has_static = e->has_uctx_meta && e->has_uctx_uar_table;
		has_dyn = e->has_uctx_dyn_uar_records;

		if (!has_static && !has_dyn) {
			pr_err("vfmig: image entry ctxn=%u missing uctx snapshot (static=%d dyn=%d) -- image "
			       "predates VFMIG_RESTORE support and is not restorable; re-dump with a current criu "
			       "build\n",
			       e->ctxn, has_static, has_dyn);
			goto err;
		}
		if (has_static && has_dyn) {
			pr_err("vfmig: image entry ctxn=%u carries BOTH static and dyn uctx snapshots -- malformed "
			       "image\n",
			       e->ctxn);
			goto err;
		}
		if (e->has_uctx_meta && e->uctx_meta.len != sizeof(struct mlx5_ib_vfmig_ucontext_meta_local)) {
			pr_err("vfmig: image entry ctxn=%u %s uctx_meta length=%zu != %zu\n", e->ctxn,
			       has_static ? "static" : "dyn", e->uctx_meta.len,
			       sizeof(struct mlx5_ib_vfmig_ucontext_meta_local));
			goto err;
		}
		if (has_dyn && e->uctx_dyn_uar_records.len % sizeof(struct mlx5_ib_vfmig_dyn_uar_record_local)) {
			pr_err("vfmig: image entry ctxn=%u dyn records length=%zu not a multiple of record size "
			       "%zu\n",
			       e->ctxn, e->uctx_dyn_uar_records.len,
			       sizeof(struct mlx5_ib_vfmig_dyn_uar_record_local));
			goto err;
		}

		if (has_static) {
			const struct mlx5_ib_vfmig_ucontext_meta_local *m =
				(const void *)e->uctx_meta.data;
			size_t uar_n = e->uctx_uar_table.len / sizeof(uint32_t);
			size_t cnt_n = e->has_uctx_bfreg_count ? (e->uctx_bfreg_count.len / sizeof(uint32_t)) : 0;

			if (uar_n != m->num_sys_pages) {
				pr_err("vfmig: image entry ctxn=%u uar_table len mismatch: %zu != "
				       "meta.num_sys_pages=%u\n",
				       e->ctxn, uar_n, m->num_sys_pages);
				goto err;
			}
			if (cnt_n && cnt_n != m->total_num_bfregs) {
				pr_err("vfmig: image entry ctxn=%u bfreg_count len mismatch: %zu != "
				       "meta.total_num_bfregs=%u\n",
				       e->ctxn, cnt_n, m->total_num_bfregs);
				goto err;
			}
		}

		c = calloc(1, sizeof(*c));
		if (!c)
			goto err;
		c->source_ctxn = e->ctxn;
		snprintf(c->source_ibdev, sizeof(c->source_ibdev), "%s", e->ibdev);
		snprintf(c->source_cdev_path, sizeof(c->source_cdev_path), "%s", e->source_cdev_path);
		snprintf(c->dest_cdev_path, sizeof(c->dest_cdev_path), "%s", v->dest_cdev_path);
		c->dest_cdev_fd = -1;
		c->source_devx_uid = e->has_source_devx_uid ? e->source_devx_uid : 0;
		c->owner_pid = e->has_owner_pid ? e->owner_pid : 0;
		if (e->n_mmaps) {
			size_t k;

			c->mmaps = calloc(e->n_mmaps, sizeof(*c->mmaps));
			if (!c->mmaps) {
				free(c);
				goto err;
			}
			for (k = 0; k < e->n_mmaps; k++) {
				c->mmaps[k].start = e->mmaps[k]->start;
				c->mmaps[k].end = e->mmaps[k]->end;
				c->mmaps[k].offset = e->mmaps[k]->offset;
			}
			c->n_mmaps = e->n_mmaps;
		}

		if (has_static) {
			c->is_dyn = false;
			c->meta = *(const struct mlx5_ib_vfmig_ucontext_meta_local *)e->uctx_meta.data;
			c->uar_n = e->uctx_uar_table.len / sizeof(uint32_t);
			c->uar_table = malloc(e->uctx_uar_table.len);
			if (!c->uar_table) {
				free(c->mmaps);
				free(c);
				goto err;
			}
			memcpy(c->uar_table, e->uctx_uar_table.data, e->uctx_uar_table.len);
			if (e->has_uctx_bfreg_count) {
				c->bfreg_n = e->uctx_bfreg_count.len / sizeof(uint32_t);
				c->bfreg_count = malloc(e->uctx_bfreg_count.len);
				if (!c->bfreg_count) {
					free(c->uar_table);
					free(c->mmaps);
					free(c);
					goto err;
				}
				memcpy(c->bfreg_count, e->uctx_bfreg_count.data, e->uctx_bfreg_count.len);
			}
		} else {
			c->is_dyn = true;
			c->dyn_n = e->uctx_dyn_uar_records.len / sizeof(struct mlx5_ib_vfmig_dyn_uar_record_local);
			if (c->dyn_n) {
				c->dyn_records = malloc(e->uctx_dyn_uar_records.len);
				if (!c->dyn_records) {
					free(c->mmaps);
					free(c);
					goto err;
				}
				memcpy(c->dyn_records, e->uctx_dyn_uar_records.data, e->uctx_dyn_uar_records.len);
			}
			if (e->has_uctx_meta)
				c->meta = *(const struct mlx5_ib_vfmig_ucontext_meta_local *)e->uctx_meta.data;
		}

		c->next = vfmig_restored_ctxs;
		vfmig_restored_ctxs = c;
		pr_info("vfmig: cached ctxn=%u source_ibdev=%s source_cdev=%s dest_cdev=%s mode=%s "
			"source_devx_uid=%u mmaps=%zu owner_pid=%u (snapshot deferred-open)\n",
			c->source_ctxn, c->source_ibdev, c->source_cdev_path, c->dest_cdev_path,
			c->is_dyn ? "dyn-UAR" : "static", c->source_devx_uid, c->n_mmaps, c->owner_pid);
	}

done:
	for (i = 0; i < n_entries; i++)
		mlx5_vfmig_state_entry__free_unpacked(entries[i], NULL);
	free(entries);
	return 0;

err:
	for (i = 0; i < n_entries; i++)
		mlx5_vfmig_state_entry__free_unpacked(entries[i], NULL);
	free(entries);
	vfmig_restore_fini_close_all();
	return -1;
}

void vfmig_restore_fini_close_all(void)
{
	struct vfmig_restored_vf *v, *vn;
	struct vfmig_restored_ctx *c, *cn;

	for (c = vfmig_restored_ctxs; c; c = cn) {
		cn = c->next;
		if (c->dest_cdev_fd >= 0)
			close(c->dest_cdev_fd);
		free(c->uar_table);
		free(c->bfreg_count);
		free(c->dyn_records);
		free(c->mmaps);
		free(c);
	}
	vfmig_restored_ctxs = NULL;

	for (v = vfmig_restored_vfs; v; v = vn) {
		vn = v->next;
		free(v);
	}
	vfmig_restored_vfs = NULL;
}

/*
 * criu-restore-side entry point, driven from the plugin's
 * init(RESTORE). Runs the full firmware discovery (Phase A) plus the
 * per-context cache build (Phase B) so the OPEN_UVERBS_CDEV hook can
 * lazily open + replay each context. Uses criu's own image dir (no
 * override). Returns 0 on success, -1 on any error.
 */
int vfmig_restore_init_all_vfs(void)
{
	return vfmig_restore_init_all_vfs_internal(true);
}

/*
 * Exported entry point for the standalone mlx5_vfmig_restore_vf tool.
 *
 * Drives the VF firmware restore for every entry in the dump. It
 * restores only the VF firmware layer: uverbs contexts and RDMA objects
 * are a separate layer that needs a real `criu restore` and is not
 * driven here.
 *
 * The caller opens the image dir (typically O_PATH | O_DIRECTORY) and
 * owns the fd; the plugin only reads through it. image_dir_fd < 0
 * returns -1 without touching kernel state. Returns 0 on success, -1 on
 * any error.
 */
int mlx5_vfmig_plugin_restore_vf_only(int image_dir_fd)
{
	int rc;

	if (image_dir_fd < 0) {
		pr_err("vfmig: mlx5_vfmig_plugin_restore_vf_only: invalid image_dir_fd=%d\n", image_dir_fd);
		return -1;
	}

	vfmig_set_image_dir_override(image_dir_fd);
	rc = vfmig_restore_init_all_vfs_internal(false);
	vfmig_clear_image_dir_override();

	/*
	 * Free the in-memory cache so a subsequent caller starts clean; the
	 * tool typically exits right after we return regardless.
	 */
	vfmig_restore_fini_close_all();
	return rc;
}
