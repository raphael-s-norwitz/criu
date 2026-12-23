/*
 * mlx5_sriov_vfmig dump-side state.
 *
 * Two per-VF sets and the hooks that drive them:
 *
 *   - the claimed-VF cache. The claim hook
 *     (CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT) already resolves every
 *     snapshot-tree uverbs context's (ibdev, pf_bdf, vf_id) and confirms
 *     QUERY_VF.tracked=1 before it returns RCD_MLX5_SRIOV_VFMIG.
 *     Recording each VF we win the claim for lets the dump-side hooks
 *     act on exactly that set without re-walking /proc/<pid>/fd or
 *     re-querying sysfs.
 *
 *   - the suspended-VF set. The CHECKPOINT_DEVICES hook parks every
 *     claimed VF's datapath to STOP (SUSPEND_VHCA) at CRIU's freeze
 *     point, before any task memory is copied, so no peer RDMA or VF
 *     self-DMA lands in a pinned MR page mid-snapshot. fini(DUMP)
 *     resumes the set (RESUME_VHCA) once the snapshot is done.
 *
 *   - the SAVE. The RDMA_SAVE_IBDEV hook runs SAVE_VHCA_STATE on each
 *     claimed VF at the end of the dump proper and writes one blob per
 *     VF and one Mlx5VfmigStateEntry per context on it (one for a VF
 *     with none) into the image.
 *
 * Both sets are deduplicated by (pf_bdf, vf_id): a single VF can back
 * several uverbs contexts (e.g. one per worker thread, or across
 * several pids in the snapshot tree), and the firmware SAVE_VHCA_STATE /
 * SUSPEND_VHCA are per-VF, not per-context. Reset at init()/fini() via
 * vfmig_claimed_clear() / vfmig_suspended_clear().
 */

#include "criu-log.h"

#include <linux/mlx5_vfmig.h>

#include "vfmig_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifdef LOG_PREFIX
#undef LOG_PREFIX
#endif
#define LOG_PREFIX "rdma_mlx5_vfmig_plugin: "

/*
 * One ucontext snapshot, attached to its VF's claimed entry by the
 * RDMA_DUMP_UVERBS_CONTEXT hook (rdma_mlx5_vfmig_plugin_dump_uverbs_context)
 * and written as its own image record by the RDMA_SAVE_IBDEV hook. is_dyn
 * selects which of the two shapes below is live.
 */
struct vfmig_dumped_uctx {
	struct vfmig_dumped_uctx *next;
	uint32_t ctxn;
	bool is_dyn;
	uint32_t source_devx_uid;
	uint32_t owner_pid;
	char source_cdev_path[PATH_MAX];

	/*
	 * Both shapes: QUERY_UCONTEXT's meta, or QUERY_DYN_UARS' optional
	 * meta (only its TD fields are meaningful for a dyn ucontext).
	 */
	struct mlx5_ib_vfmig_ucontext_meta_local meta;

	/* static-UAR shape (is_dyn == false) */
	uint32_t *uar_table;
	size_t uar_n;
	uint32_t *bfreg_count;
	size_t bfreg_n;

	/* dyn-UAR shape (is_dyn == true) */
	struct mlx5_ib_vfmig_dyn_uar_record_local *dyn_records;
	size_t dyn_n;

	/* The context's mappings of its cdev, from its fdinfo. */
	struct vfmig_mmap *mmaps;
	size_t n_mmaps;
};

static void vfmig_dumped_uctx_free(struct vfmig_dumped_uctx *u)
{
	free(u->uar_table);
	free(u->bfreg_count);
	free(u->dyn_records);
	free(u->mmaps);
	free(u);
}

struct vfmig_claimed_vf {
	struct vfmig_claimed_vf *next;
	char ibdev[64];
	char pf_bdf[64];
	uint32_t vf_id;

	/*
	 * RoCE RX fence raised by the RDMA_FENCE_IBDEV hook, if any, and
	 * whether that raise also suspended the VF's mlx5e. Only the handles
	 * go into the image: the destination binds a fresh mlx5e.
	 */
	bool fenced;
	bool eth_suspended;
	struct vfmig_rx_fence_handles fence;

	/* The RDMA_SAVE_IBDEV hook wrote this VF's image records. */
	bool saved;

	/* The VF's contexts, in capture order. */
	struct vfmig_dumped_uctx *uctxs;
};

static struct vfmig_claimed_vf *vfmig_claimed_head;

void vfmig_claimed_add(const char *ibdev, const char *pf_bdf, uint32_t vf_id)
{
	struct vfmig_claimed_vf *p;

	for (p = vfmig_claimed_head; p; p = p->next)
		if (p->vf_id == vf_id && !strcmp(p->pf_bdf, pf_bdf))
			return; /* already recorded -- one VF, many contexts */

	p = calloc(1, sizeof(*p));
	if (!p) {
		pr_err("claimed-VF cache: out of memory recording %s (pf=%s vf_id=%u)\n", ibdev, pf_bdf, vf_id);
		return;
	}

	snprintf(p->ibdev, sizeof(p->ibdev), "%s", ibdev);
	snprintf(p->pf_bdf, sizeof(p->pf_bdf), "%s", pf_bdf);
	p->vf_id = vf_id;
	p->next = vfmig_claimed_head;
	vfmig_claimed_head = p;

	pr_debug("claimed-VF cache: recorded %s (pf=%s vf_id=%u)\n", ibdev, pf_bdf, vf_id);
}

void vfmig_claimed_clear(void)
{
	struct vfmig_claimed_vf *p, *n;

	for (p = vfmig_claimed_head; p; p = n) {
		struct vfmig_dumped_uctx *u, *un;

		n = p->next;
		for (u = p->uctxs; u; u = un) {
			un = u->next;
			vfmig_dumped_uctx_free(u);
		}
		free(p);
	}
	vfmig_claimed_head = NULL;
}

/* @pid in its own pid namespace, from the last NSpid field, or @pid without one. */
static uint32_t vfmig_ns_pid(pid_t pid)
{
	char path[64], line[256], *tok, *last = NULL, *save = NULL;
	uint32_t ns_pid = pid;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%d/status", pid);
	f = fopen(path, "re");
	if (!f)
		return ns_pid;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "NSpid:", 6))
			continue;
		for (tok = strtok_r(line + 6, " \t\n", &save); tok; tok = strtok_r(NULL, " \t\n", &save))
			last = tok;
		if (last)
			ns_pid = strtoul(last, NULL, 10);
		break;
	}
	fclose(f);
	return ns_pid;
}

/*
 * The "mmap:" lines of @lfd's fdinfo: every mapping of the context's
 * cdev, in any process, that the driver made with rdma_user_mmap_io().
 * Returns 0 with *@out (caller frees) and *@n set, or -1.
 */
static int vfmig_read_ctx_mmaps(int lfd, struct vfmig_mmap **out, size_t *n)
{
	struct vfmig_mmap *v = NULL, *nv;
	char path[64], line[256];
	size_t cnt = 0;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", lfd);
	f = fopen(path, "re");
	if (!f) {
		pr_perror("vfmig: dump-uctx: open %s", path);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		unsigned long long start, end, off;

		if (sscanf(line, "mmap: %llx-%llx %llx", &start, &end, &off) != 3)
			continue;
		nv = realloc(v, (cnt + 1) * sizeof(*v));
		if (!nv) {
			pr_err("vfmig: dump-uctx: out of memory reading %s\n", path);
			free(v);
			fclose(f);
			return -1;
		}
		v = nv;
		v[cnt].start = start;
		v[cnt].end = end;
		v[cnt].offset = off;
		cnt++;
	}
	fclose(f);
	*out = v;
	*n = cnt;
	return 0;
}

static bool vfmig_uctxs_have_mmaps(const struct vfmig_dumped_uctx *u)
{
	for (; u; u = u->next)
		if (u->n_mmaps)
			return true;
	return false;
}

/*
 * RDMA_DUMP_UVERBS_CONTEXT hook. Core RDMA dump calls this once per
 * uverbs context it walked, handing us @lfd -- a drained cdev fd that
 * shares the source ucontext's object IDR -- so we can snapshot the
 * ucontext's UAR state via the MLX5_IB_OBJECT_VFMIG QUERY verbs, and
 * its mappings of the cdev from the fd's fdinfo. The snapshot is
 * attached to the matching claimed-VF entry; the RDMA_SAVE_IBDEV hook
 * writes it as its own image record. A context seen again, through
 * another fd on the same file, is captured once.
 *
 * The claim hook runs immediately before this one over the same
 * context (both inside core's dump_uverbsfile), so the claimed entry is
 * already present; a missing entry is a structural error, not a
 * runtime condition, and fails the dump (an image record without its
 * ucontext snapshot is unrestorable).
 *
 * Returns 0 on success (including "not our device" / inactive), -1 on a
 * capture failure that must fail the dump. @kernel_driver_id is unused
 * -- the fd already targets the right context; @pid names its owner in
 * the record.
 */
int rdma_mlx5_vfmig_plugin_dump_uverbs_context(const char *ibdev, uint32_t kernel_driver_id, uint32_t ctxn, int lfd,
					       pid_t pid)
{
	struct mlx5_ib_vfmig_ucontext_meta_local meta;
	struct mlx5_ib_vfmig_dyn_uar_record_local *dyn = NULL;
	uint32_t *uar = NULL, *cnt = NULL;
	size_t uar_n = 0, cnt_n = 0, dyn_n = 0;
	char link[64], cdev_path[PATH_MAX];
	struct vfmig_dumped_uctx *u, **tail;
	struct vfmig_claimed_vf *c;
	ssize_t ll;
	int rc;

	(void)kernel_driver_id;

	if (!vfmig_active)
		return 0;

	for (c = vfmig_claimed_head; c; c = c->next)
		if (!strcmp(c->ibdev, ibdev))
			break;
	if (!c) {
		pr_err("vfmig: dump-uctx: no claimed VF for ibdev=%s (claim / dump-uctx ordering broken)\n", ibdev);
		return -1;
	}

	for (tail = &c->uctxs; *tail; tail = &(*tail)->next)
		if ((*tail)->ctxn == ctxn)
			return 0;

	u = calloc(1, sizeof(*u));
	if (!u) {
		pr_err("vfmig: dump-uctx: out of memory for ibdev=%s ctxn=%u\n", ibdev, ctxn);
		return -1;
	}

	/*
	 * source_cdev_path via readlink of the drained fd, so the image
	 * records the exact cdev this context was opened against rather
	 * than re-deriving it from the ibdev at drain time.
	 */
	snprintf(link, sizeof(link), "/proc/self/fd/%d", lfd);
	ll = readlink(link, cdev_path, sizeof(cdev_path) - 1);
	if (ll < 0) {
		pr_perror("vfmig: dump-uctx: readlink(%s)", link);
		free(u);
		return -1;
	}
	cdev_path[ll] = '\0';

	/*
	 * Static-UAR first; -EOPNOTSUPP means a dyn-UAR ucontext, which
	 * QUERY_UCONTEXT rejects and QUERY_DYN_UARS handles instead.
	 * Exactly one of the two applies by construction.
	 */
	rc = vfmig_snapshot_uctx(lfd, &meta, &uar, &uar_n, &cnt, &cnt_n);
	if (rc == -EOPNOTSUPP) {
		rc = vfmig_snapshot_dyn_uars(lfd, &dyn, &dyn_n, &meta);
		if (rc) {
			pr_err("vfmig: dump-uctx: QUERY_DYN_UARS(ibdev=%s ctxn=%u) failed: %s\n", ibdev, ctxn,
			       strerror(-rc));
			free(u);
			return -1;
		}
		u->is_dyn = true;
		u->meta = meta;
		u->dyn_records = dyn;
		u->dyn_n = dyn_n;
		u->source_devx_uid = 0; /* dyn QUERY carries no meta.devx_uid */
	} else if (rc) {
		pr_err("vfmig: dump-uctx: QUERY_UCONTEXT(ibdev=%s ctxn=%u) failed: %s\n", ibdev, ctxn, strerror(-rc));
		free(u);
		return -1;
	} else {
		u->is_dyn = false;
		u->meta = meta;
		u->uar_table = uar;
		u->uar_n = uar_n;
		u->bfreg_count = cnt;
		u->bfreg_n = cnt_n;
		u->source_devx_uid = meta.devx_uid;
	}

	snprintf(u->source_cdev_path, sizeof(u->source_cdev_path), "%s", cdev_path);
	u->ctxn = ctxn;
	u->owner_pid = vfmig_ns_pid(pid);
	if (vfmig_read_ctx_mmaps(lfd, &u->mmaps, &u->n_mmaps)) {
		vfmig_dumped_uctx_free(u);
		return -1;
	}

	/*
	 * Restore tells a VF's contexts' mappings apart only by these
	 * lines, which a kernel without them does not print.
	 */
	if (c->uctxs && !u->n_mmaps && !vfmig_uctxs_have_mmaps(c->uctxs)) {
		pr_err("vfmig: dump-uctx: ibdev=%s holds contexts ctxn=%u and ctxn=%u, and the kernel lists no "
		       "mappings in their fdinfo; restoring more than one uverbs context per VF needs the "
		       "\"mmap:\" lines\n",
		       ibdev, c->uctxs->ctxn, ctxn);
		vfmig_dumped_uctx_free(u);
		return -1;
	}
	*tail = u;

	if (u->meta.flags & MLX5_IB_VFMIG_UCTX_META_F_TDN)
		pr_info("vfmig: dump-uctx: captured %s ucontext for ibdev=%s ctxn=%u devx_uid=%u td=0x%x td_uid=%u "
			"mmaps=%zu owner_pid=%u\n",
			u->is_dyn ? "dyn-UAR" : "static-UAR", ibdev, ctxn, u->source_devx_uid, u->meta.tdn,
			u->meta.td_uid, u->n_mmaps, u->owner_pid);
	else
		pr_info("vfmig: dump-uctx: captured %s ucontext for ibdev=%s ctxn=%u devx_uid=%u (no td reported) "
			"mmaps=%zu owner_pid=%u\n",
			u->is_dyn ? "dyn-UAR" : "static-UAR", ibdev, ctxn, u->source_devx_uid, u->n_mmaps,
			u->owner_pid);
	return 0;
}

/*
 * RDMA_DUMP_UOBJ_PD hook. Core's PD walker dispatches this once per mlx5
 * PD (keyed by criu_driver), handing us @lfd -- CRIU's dup of the
 * dumpee's uverbs cdev fd, sharing the source ucontext's object IDR --
 * and the PD's @ufile_handle. We QUERY_PD that handle for the source FW
 * pdn and pack it (as the verbatim RESTORE_PD UHW payload) into
 * @plugin_blob for the restore side to adopt.
 *
 * Unlike the per-ucontext hook this needs no claimed-VF bookkeeping: the
 * blob is self-contained and rides on the core RdmaUobjEntry, not the
 * per-VF image record. The by-driver dispatch already guarantees the PD
 * is ours, so there is no ibdev match to redo.
 *
 * QUERY_PD's RESP_UID (the source PD's mpd->uid) is dump-side diagnostic
 * only: PD dump does NOT refuse a non-zero uid. The default libmlx5
 * ucontext auto-allocates a DEVX uid on every ibv_open_device (so uid != 0
 * is the common case), and cross-uid PD teardown survives on restore --
 * mlx5_ib_dealloc_pd tolerates the "unknown PDN" syndrome on vfmig_restored
 * PDs, and RESTORE_UCONTEXT tolerates a devx_uid mismatch. RESTORE_PD takes
 * uid from the adopted (uid=0) destination ucontext, not from this value.
 * DEVX-direct manipulation of restored objects stays out of scope for v0.
 *
 * Returns 0 on success, -errno on failure (aborts the dump).
 * @kernel_driver_id and @pid are unused -- @lfd already targets the
 * right context.
 */
int rdma_mlx5_vfmig_plugin_dump_uobj_pd(const char *ibdev, uint32_t kernel_driver_id, int lfd, uint32_t ufile_handle,
					pid_t pid, ProtobufCBinaryData *plugin_blob)
{
	struct mlx5_ib_restore_pd_req_local blob = {};
	struct mlx5_ib_restore_pd_req_local *out;
	uint32_t uid = 0;
	int rc;

	(void)kernel_driver_id;
	(void)pid;

	if (lfd < 0) {
		pr_err("vfmig: dump-pd: ibdev=%s handle=%u has no holder cdev fd (dup failed at dump); "
		       "cannot QUERY_PD\n",
		       ibdev, ufile_handle);
		return -EBADF;
	}

	rc = vfmig_query_pd(lfd, ufile_handle, &blob, &uid);
	if (rc) {
		pr_err("vfmig: dump-pd: QUERY_PD(ibdev=%s handle=%u) failed: %d (%s)\n", ibdev, ufile_handle, rc,
		       strerror(-rc));
		return rc;
	}

	out = malloc(sizeof(*out));
	if (!out) {
		pr_err("vfmig: dump-pd: out of memory packing plugin_blob (handle=%u)\n", ufile_handle);
		return -ENOMEM;
	}
	*out = blob;

	plugin_blob->data = (uint8_t *)out;
	plugin_blob->len = sizeof(*out);

	pr_info("vfmig: dump-pd: ibdev=%s handle=%u pdn=%u uid=%u%s\n", ibdev, ufile_handle, blob.pdn, uid,
		uid ? " (DEVX lane; uid is dump-side diagnostic only, RESTORE_PD adopts under the dest ucontext)" : "");
	return 0;
}

/*
 * RDMA_DUMP_UOBJ_CQ hook. Core's CQ walker dispatches this per mlx5 CQ
 * with a shared-IDR cdev fd and the CQ's ufile handle; QUERY_CQ reads
 * the restore payload the destination cannot re-derive. Unlike PD, a CQ
 * has hw-agnostic per-class attrs NLDEV omits (comp_vector, flags) that
 * the plugin fills into @cq_attrs -- core has already stamped cqe_count
 * from NLDEV RES_CQE and we must not touch it (we cross-check it against
 * QUERY_CQ's RESP_CQE and warn on drift). The 32-byte
 * mlx5_ib_restore_cq_req (cqn, cqe_size, buf_addr, db_addr) rides in
 * @plugin_blob, byte-equal to what the restore UHW-pack hook re-emits.
 *
 * Returns 0 on success, -errno on failure (aborts the dump).
 * @kernel_driver_id and @pid are unused -- @lfd already targets the
 * right context.
 */
int rdma_mlx5_vfmig_plugin_dump_uobj_cq(const char *ibdev, uint32_t kernel_driver_id, int lfd, uint32_t ufile_handle,
					pid_t pid, RdmaCqAttrs *cq_attrs, ProtobufCBinaryData *plugin_blob)
{
	struct mlx5_ib_restore_cq_req_local blob = {};
	struct mlx5_ib_restore_cq_req_local *out;
	uint32_t resp_cqe = 0, comp_vector = 0, flags = 0;
	int rc;

	(void)kernel_driver_id;
	(void)pid;

	if (lfd < 0) {
		pr_err("vfmig: dump-cq: ibdev=%s handle=%u has no holder cdev fd (dup failed at dump); "
		       "cannot QUERY_CQ\n",
		       ibdev, ufile_handle);
		return -EBADF;
	}

	rc = vfmig_query_cq(lfd, ufile_handle, &blob, &resp_cqe, &comp_vector, &flags);
	if (rc) {
		pr_err("vfmig: dump-cq: QUERY_CQ(ibdev=%s handle=%u) failed: %d (%s)\n", ibdev, ufile_handle, rc,
		       strerror(-rc));
		return rc;
	}

	/*
	 * cqe_count is core's from NLDEV; leave it. A drift vs QUERY_CQ's
	 * RESP_CQE would mean the two sources disagree on the ring size --
	 * warn but keep the NLDEV value the restore verb's CQE attr uses.
	 */
	if (cq_attrs->has_cqe_count && cq_attrs->cqe_count != resp_cqe)
		pr_warn("vfmig: dump-cq: handle=%u NLDEV cqe_count=%u != QUERY_CQ resp_cqe=%u\n", ufile_handle,
			cq_attrs->cqe_count, resp_cqe);

	cq_attrs->has_comp_vector = true;
	cq_attrs->comp_vector = comp_vector;
	cq_attrs->has_flags = true;
	cq_attrs->flags = flags;

	out = malloc(sizeof(*out));
	if (!out) {
		pr_err("vfmig: dump-cq: out of memory packing plugin_blob (handle=%u)\n", ufile_handle);
		return -ENOMEM;
	}
	*out = blob;

	plugin_blob->data = (uint8_t *)out;
	plugin_blob->len = sizeof(*out);

	pr_info("vfmig: dump-cq: ibdev=%s handle=%u cqn=%u cqe_size=%u cqe=%u comp_vector=%u flags=%#x\n", ibdev,
		ufile_handle, blob.cqn, blob.cqe_size, resp_cqe, comp_vector, flags);
	return 0;
}

/*
 * RDMA_DUMP_UOBJ_SRQ hook: QUERY_SRQ the 40-byte mlx5_ib_restore_srq_req
 * into @plugin_blob, byte-equal to what the restore UHW-pack hook
 * re-emits. RESTORE_SRQ requires core's max_wr / max_sge to be the ring's
 * max_wr - 1 / max_gs, so a mismatch with @srq_attrs fails the dump here.
 */
int rdma_mlx5_vfmig_plugin_dump_uobj_srq(const char *ibdev, uint32_t kernel_driver_id, int lfd,
					 uint32_t ufile_handle, pid_t pid, const RdmaSrqAttrs *srq_attrs,
					 ProtobufCBinaryData *plugin_blob)
{
	struct mlx5_ib_restore_srq_req_local blob = {};
	struct mlx5_ib_restore_srq_req_local *out;
	uint64_t user_handle = 0;
	int rc;

	(void)kernel_driver_id;
	(void)pid;

	if (lfd < 0) {
		pr_err("vfmig: dump-srq: ibdev=%s handle=%u has no holder cdev fd; cannot QUERY_SRQ\n", ibdev,
		       ufile_handle);
		return -EBADF;
	}

	rc = vfmig_query_srq(lfd, ufile_handle, &blob, &user_handle);
	if (rc) {
		pr_err("vfmig: dump-srq: QUERY_SRQ(ibdev=%s handle=%u) failed: %d (%s)\n", ibdev, ufile_handle, rc,
		       strerror(-rc));
		return rc;
	}

	if (!srq_attrs->has_max_wr || !srq_attrs->has_max_sge || blob.max_wr != srq_attrs->max_wr + 1 ||
	    blob.max_gs != srq_attrs->max_sge) {
		pr_err("vfmig: dump-srq: ibdev=%s handle=%u: QUERY_SRQ ring max_wr=%u max_gs=%u does not match "
		       "QUERY_SRQ verb max_wr=%u max_sge=%u (want max_wr + 1 and max_sge)\n",
		       ibdev, ufile_handle, blob.max_wr, blob.max_gs, srq_attrs->max_wr, srq_attrs->max_sge);
		return -EINVAL;
	}
	if (srq_attrs->has_user_handle && srq_attrs->user_handle != user_handle)
		pr_warn("vfmig: dump-srq: handle=%u core user_handle=%#llx != QUERY_SRQ user_handle=%#llx\n",
			ufile_handle, (unsigned long long)srq_attrs->user_handle, (unsigned long long)user_handle);

	out = malloc(sizeof(*out));
	if (!out) {
		pr_err("vfmig: dump-srq: out of memory packing plugin_blob (handle=%u)\n", ufile_handle);
		return -ENOMEM;
	}
	*out = blob;
	plugin_blob->data = (uint8_t *)out;
	plugin_blob->len = sizeof(*out);

	pr_info("vfmig: dump-srq: ibdev=%s handle=%u srqn=%u max_wr=%u max_gs=%u wqe_shift=%u flags=%#x\n", ibdev,
		ufile_handle, blob.srqn, blob.max_wr, blob.max_gs, blob.wqe_shift, blob.flags);
	return 0;
}

/*
 * RDMA_DUMP_UOBJ_QP hook. Core's QP walker dispatches this per mlx5 QP
 * with a shared-IDR cdev fd and the QP's ufile handle; QUERY_QP reads the
 * restore payload the destination cannot re-derive. Core has already
 * stamped the NLDEV-derived qp_type / qp_state / qpn / psns / port into
 * @qp_attrs and we must not touch them; the plugin fills the hw-agnostic
 * create user_handle (the async-event cookie NLDEV omits) and the
 * create-time cap, which the blob's WQ sizing already gives, so core
 * skips its own QUERY_QP. The 64-byte mlx5_ib_restore_qp_req (WQ-ring / doorbell source
 * VAs, FW qpn, WQ sizing) rides in @plugin_blob, byte-equal to what the
 * restore UHW-pack hook re-emits.
 *
 * v0 restores flag-less RC/UD QPs: create_flags is captured for
 * diagnostics but CRIU's RESTORE_QP path does not carry an IB_QP_CREATE_*
 * attr, so a non-zero value cannot round-trip -- warn if the source QP
 * had one.
 *
 * Returns 0 on success, -errno on failure (aborts the dump).
 * @kernel_driver_id and @pid are unused -- @lfd already targets the right
 * context.
 */
/*
 * How long a QP may take to have everything it sent acknowledged. Long: a
 * healthy QP needs one round trip or a few retransmits, and this only
 * bounds a peer that has stopped answering, which must abort the dump
 * rather than hang it.
 */
#define VFMIG_QP_DRAIN_TIMEOUT_S	60

static double vfmig_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

/*
 * Wait until everything an RC QP has sent is acknowledged: last_acked_psn
 * == next_send_psn - 1, modulo 2^24, with a READ acknowledged by its
 * responses. The dumpee is frozen and posts nothing new, so this ends once
 * the peer has answered what is already in flight. It must end before the
 * MR walk: an unacknowledged WRITE can be retransmitted, reading its MR
 * again, and the walk unbinds DMA-BUF MRs. It must also come before the
 * VF's fence, which would drop the ACKs.
 *
 * An RNR NAK rewinds next_send_psn, so a send held by RNR NAKs passes the
 * PSN check; it shows instead as hw_sq_wqebb_counter != sw_sq_wqebb_counter.
 * Such a QP fails the dump rather than being waited for: its responder may
 * be frozen in this same dump, and the send would never drain. Restored, it
 * would reach ERR on the destination with no completion and no event.
 *
 * Only RC QPs in RTS or SQD have anything to wait for. A kernel without
 * VFMIG_QUERY_QP's RESP_SQ_PSN and RESP_SQ_STATE cannot say; the QP is
 * dumped without waiting.
 */
static int vfmig_wait_qp_acked(const char *ibdev, int lfd, uint32_t ufile_handle, const RdmaQpAttrs *qp_attrs)
{
	enum { IB_QPT_RC_LOCAL = 2, IB_QPS_RTS_LOCAL = 3, IB_QPS_SQD_LOCAL = 4 };
	struct mlx5_ib_vfmig_qp_sq_state_local state;
	struct mlx5_ib_vfmig_qp_sq_psn_local psn;
	double start = vfmig_now(), next_report = start + 5;
	unsigned int outstanding, first_outstanding = 0, polls = 0, sleep_us = 100;
	int rc;

	if (!qp_attrs->has_qp_type || qp_attrs->qp_type != IB_QPT_RC_LOCAL || !qp_attrs->has_state ||
	    (qp_attrs->state != IB_QPS_RTS_LOCAL && qp_attrs->state != IB_QPS_SQD_LOCAL)) {
		pr_info("vfmig: dump-qp: ibdev=%s handle=%u: not an RC QP in RTS/SQD (type %d state %d); no drain\n",
			ibdev, ufile_handle, qp_attrs->has_qp_type ? (int)qp_attrs->qp_type : -1,
			qp_attrs->has_state ? (int)qp_attrs->state : -1);
		return 0;
	}

	for (;;) {
		rc = vfmig_query_qp_sq(lfd, ufile_handle, &psn, &state);
		if (rc == -EPROTONOSUPPORT) {
			pr_warn("vfmig: dump-qp: ibdev=%s handle=%u: kernel reports no SQ PSNs and state; "
				"not waiting for outstanding sends\n",
				ibdev, ufile_handle);
			return 0;
		}
		if (rc) {
			pr_err("vfmig: dump-qp: QUERY_QP(ibdev=%s handle=%u) for SQ PSNs and state failed: %d (%s)\n",
			       ibdev, ufile_handle, rc, strerror(-rc));
			return rc;
		}
		outstanding = (psn.next_send_psn - 1 - psn.last_acked_psn) & 0xffffff;
		if (!polls++)
			first_outstanding = outstanding;
		if (!outstanding)
			break;

		if (vfmig_now() - start > VFMIG_QP_DRAIN_TIMEOUT_S) {
			pr_err("vfmig: dump-qp: ibdev=%s handle=%u: %u PSNs still unacknowledged after %d s "
			       "(next_send_psn=%#x last_acked_psn=%#x); aborting the dump\n",
			       ibdev, ufile_handle, outstanding, VFMIG_QP_DRAIN_TIMEOUT_S, psn.next_send_psn,
			       psn.last_acked_psn);
			return -ETIMEDOUT;
		}
		if (vfmig_now() > next_report) {
			pr_warn("vfmig: dump-qp: ibdev=%s handle=%u: waiting for %u PSNs to be acknowledged\n", ibdev,
				ufile_handle, outstanding);
			next_report += 5;
		}
		usleep(sleep_us);
		if (sleep_us < 10000)
			sleep_us *= 2;
	}

	if (state.hw_sq_wqebb_counter != state.sw_sq_wqebb_counter) {
		pr_err("vfmig: dump-qp: ibdev=%s handle=%u: a send is held by RNR NAKs (hw_sq_wqebb_counter=%#x "
		       "sw_sq_wqebb_counter=%#x, next_send_psn=%#x); its peer has no receive posted. "
		       "Refusing to dump; retry once the peer posts one\n",
		       ibdev, ufile_handle, state.hw_sq_wqebb_counter, state.sw_sq_wqebb_counter, psn.next_send_psn);
		return -EAGAIN;
	}

	pr_info("vfmig: dump-qp: ibdev=%s handle=%u: %u PSNs outstanding at first check, all acknowledged "
		"after %.6f s and %u queries (next_send_psn=%#x last_acked_psn=%#x)\n",
		ibdev, ufile_handle, first_outstanding, vfmig_now() - start, polls, psn.next_send_psn,
		psn.last_acked_psn);
	return 0;
}

static bool vfmig_env_set(const char *name)
{
	const char *env = getenv(name);

	return env && !strcmp(env, "1");
}

/*
 * Non-default switches that each turn off one piece of the dump, to trade
 * it for time; not the recommended path. Each says what it costs when it
 * fires. None turns off the RoCE RX fence: without it the destination
 * takes RoCE RX before its buffers are bound and acknowledged messages are
 * lost.
 *
 *   CRIU_VFMIG_NO_QP_ACK_WAIT=1  no wait for each RC QP's sends to be
 *                                acknowledged
 *   CRIU_VFMIG_NO_ETH_SUSPEND=1  the fence leaves mlx5e up and mlx5_ib's
 *                                objects in place, so SAVE carries them
 *   CRIU_RDMA_PERF_MAX=1         both of the above
 */
static bool vfmig_no_ack_wait(void)
{
	return vfmig_env_set("CRIU_VFMIG_NO_QP_ACK_WAIT") || vfmig_env_set("CRIU_RDMA_PERF_MAX");
}

static bool vfmig_no_eth_suspend(void)
{
	return vfmig_env_set("CRIU_VFMIG_NO_ETH_SUSPEND") || vfmig_env_set("CRIU_RDMA_PERF_MAX");
}

int rdma_mlx5_vfmig_plugin_dump_uobj_qp(const char *ibdev, uint32_t kernel_driver_id, int lfd, uint32_t ufile_handle,
					pid_t pid, RdmaQpAttrs *qp_attrs, ProtobufCBinaryData *plugin_blob)
{
	struct mlx5_ib_restore_qp_req_local blob = {};
	struct mlx5_ib_restore_qp_req_local *out;
	RdmaQpCap *cap;
	uint64_t user_handle = 0;
	uint32_t create_flags = 0;
	int rc;

	(void)kernel_driver_id;
	(void)pid;

	if (lfd < 0) {
		pr_err("vfmig: dump-qp: ibdev=%s handle=%u has no holder cdev fd (dup failed at dump); "
		       "cannot QUERY_QP\n",
		       ibdev, ufile_handle);
		return -EBADF;
	}

	rc = vfmig_query_qp(lfd, ufile_handle, &blob, &user_handle, &create_flags);
	if (rc) {
		pr_err("vfmig: dump-qp: QUERY_QP(ibdev=%s handle=%u) failed: %d (%s)\n", ibdev, ufile_handle, rc,
		       strerror(-rc));
		return rc;
	}

	if (create_flags)
		pr_warn("vfmig: dump-qp: handle=%u source create_flags=%#x will not round-trip (v0 restores "
			"flag-less QPs)\n",
			ufile_handle, create_flags);

	if (vfmig_no_ack_wait()) {
		static bool warned;

		if (!warned)
			pr_warn("vfmig: dump-qp: not waiting for any QP's sends to be acknowledged "
				"(non-default CRIU_VFMIG_NO_QP_ACK_WAIT or CRIU_RDMA_PERF_MAX); "
				"a send still unacknowledged at SAVE "
				"is retried on the destination before its buffers are bound, and can leave the QP "
				"in ERR with no completion\n");
		warned = true;
	} else {
		rc = vfmig_wait_qp_acked(ibdev, lfd, ufile_handle, qp_attrs);
		if (rc)
			return rc;
	}

	qp_attrs->has_user_handle = true;
	qp_attrs->user_handle = user_handle;

	/*
	 * What the kernel's query_qp reports for a user QP: no SQ sizes or
	 * inline size, and the RQ sized as set_rq_size() did at create (a
	 * scatter entry is a 16-byte mlx5_wqe_data_seg, and a signature
	 * takes one).
	 */
	cap = qp_attrs->cap;
	cap->has_max_send_wr = true;
	cap->max_send_wr = 0;
	cap->has_max_send_sge = true;
	cap->max_send_sge = 0;
	cap->has_max_inline_data = true;
	cap->max_inline_data = 0;
	cap->has_max_recv_wr = true;
	cap->max_recv_wr = blob.rq_wqe_count;
	cap->has_max_recv_sge = true;
	cap->max_recv_sge = blob.rq_wqe_count ?
		(1u << blob.rq_wqe_shift) / 16 - !!(blob.flags & MLX5_QP_FLAG_SIGNATURE_LOCAL) : 0;

	out = malloc(sizeof(*out));
	if (!out) {
		pr_err("vfmig: dump-qp: out of memory packing plugin_blob (handle=%u)\n", ufile_handle);
		return -ENOMEM;
	}
	*out = blob;

	plugin_blob->data = (uint8_t *)out;
	plugin_blob->len = sizeof(*out);

	pr_info("vfmig: dump-qp: ibdev=%s handle=%u qpn=%u sq_wqe=%u rq_wqe=%u rq_shift=%u flags=%#x user_handle=%#llx\n",
		ibdev, ufile_handle, blob.qpn, blob.sq_wqe_count, blob.rq_wqe_count, blob.rq_wqe_shift, blob.flags,
		(unsigned long long)user_handle);
	return 0;
}

/*
 * The suspended-VF set: the (pf_bdf, vf_id) pairs CHECKPOINT_DEVICES
 * parked to STOP, so we suspend each VF exactly once (a VF backs several
 * contexts across several pids) and fini(DUMP) resumes exactly what we
 * parked.
 */
struct vfmig_suspended_vf {
	struct vfmig_suspended_vf *next;
	char pf_bdf[64];
	uint32_t vf_id;
};

static struct vfmig_suspended_vf *vfmig_suspended_head;

static struct vfmig_suspended_vf *vfmig_suspended_lookup(const char *pf_bdf, uint32_t vf_id)
{
	struct vfmig_suspended_vf *p;

	for (p = vfmig_suspended_head; p; p = p->next)
		if (p->vf_id == vf_id && !strcmp(p->pf_bdf, pf_bdf))
			return p;
	return NULL;
}

static int vfmig_suspended_add(const char *pf_bdf, uint32_t vf_id)
{
	struct vfmig_suspended_vf *p = calloc(1, sizeof(*p));

	if (!p)
		return -1;
	snprintf(p->pf_bdf, sizeof(p->pf_bdf), "%s", pf_bdf);
	p->vf_id = vf_id;
	p->next = vfmig_suspended_head;
	vfmig_suspended_head = p;
	return 0;
}

static void vfmig_suspended_remove(struct vfmig_suspended_vf *victim)
{
	struct vfmig_suspended_vf **pp;

	for (pp = &vfmig_suspended_head; *pp; pp = &(*pp)->next) {
		if (*pp == victim) {
			*pp = victim->next;
			free(victim);
			return;
		}
	}
}

void vfmig_suspended_clear(void)
{
	struct vfmig_suspended_vf *p, *n;

	for (p = vfmig_suspended_head; p; p = n) {
		n = p->next;
		free(p);
	}
	vfmig_suspended_head = NULL;
}

/* Read the orchestrator-stamped vf_uuid for one VF (QUERY_VF). */
static int vfmig_query_vf_uuid(const char *pf_bdf, uint32_t vf_id, uint8_t out[16])
{
	struct mlx5_vfmig_query_vf qv;
	char cdev_path[PATH_MAX];
	int fd, rc;

	snprintf(cdev_path, sizeof(cdev_path), "%s/%s", MLX5_VFMIG_DEV_DIR, pf_bdf);
	fd = open(cdev_path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		pr_perror("vfmig: query_vf_uuid: open(%s)", cdev_path);
		return -1;
	}

	memset(&qv, 0, sizeof(qv));
	qv.vf_id = vf_id;
	rc = ioctl(fd, MLX5_VFMIG_IOC_QUERY_VF, &qv);
	close(fd);
	if (rc) {
		pr_perror("vfmig: query_vf_uuid: QUERY_VF(pf=%s vf_id=%u)", pf_bdf, vf_id);
		return -1;
	}

	memcpy(out, qv.vf_uuid, 16);
	return 0;
}

/*
 * Park one claimed VF's datapath to STOP with the fused RUNNING -> STOP
 * suspend (all-or-nothing), and record it in the suspended set so
 * fini(DUMP) resumes exactly what we parked. The cross-host rendezvous no
 * longer splits it: by now the VF's QPs have nothing outstanding and its
 * fence drops everything arriving, so no peer traffic is left for the
 * suspend's order to protect. The rendezvous runs before the fence, in
 * rdma_mlx5_vfmig_plugin_fence_ibdev().
 *
 * If we park a VF but cannot remember it (OOM), roll the suspend back and
 * fail rather than strand the source in STOP -- the kernel's
 * SR-IOV-teardown force-resume is only a last resort. Returns 0 on
 * success, -1 on suspend/tracking failure.
 */
static int vfmig_suspend_one_vf(const char *pf_bdf, uint32_t vf_id)
{
	if (vfmig_dp_suspend(pf_bdf, vf_id, 0))
		return -1;

	if (vfmig_suspended_add(pf_bdf, vf_id)) {
		pr_err("vfmig: checkpoint: OOM tracking suspended pf=%s vf_id=%u; rolling back suspend\n", pf_bdf,
		       vf_id);
		(void)vfmig_dp_resume(pf_bdf, vf_id, 0);
		return -1;
	}
	return 0;
}

/*
 * CHECKPOINT_DEVICES hook. Fires at CRIU's freeze point (seize.c), once
 * per alive task, before any task memory is copied into the image. Park
 * every claimed VF's datapath to STOP via SUSPEND_VHCA so no peer RDMA
 * WRITE/SEND and no VF self-DMA can land in a pinned MR page mid-
 * snapshot. The claimed set is tree-wide (the pre-suspend coverage check
 * already ran the claim hook over every context), so the whole set is
 * parked on the first call and later calls dedup via the suspended set;
 * @pid is unused.
 *
 * Returns -ENOTSUP when the plugin is inactive (so CRIU's hook chain
 * treats it as absent), 0 on success ("nothing to do" included), or -1
 * if a VF that must be parked fails to suspend -- a dump that cannot
 * quiesce the datapath must fail rather than snapshot a live one.
 */
/*
 * Park the VF behind @ibdev before the memory snapshot.
 *
 * One device, one call: core dispatches this once per ibdev it captured a
 * context on, so the de-duplication that used to live here -- this ran per
 * pid, and a VF backs many contexts across many processes -- is gone. What
 * a VF corresponds to in verbs terms is exactly an ib_device, which is why
 * the core can key the dispatch on @ibdev and leave the VF to us.
 *
 * Every user of this VF is inside the snapshot tree by the time we get
 * here: the plugin declares CR_RDMA_SHARING_EXCLUSIVE and
 * rdma_check_cross_tree_exclusivity() has already refused the dump
 * otherwise. So parking cannot stall a process that is not being
 * checkpointed.
 */
int rdma_mlx5_vfmig_plugin_suspend_ibdev(const char *ibdev, bool resume)
{
	struct vfmig_claimed_vf *c;
	struct vfmig_suspended_vf *p;

	if (!vfmig_active)
		return -ENOTSUP;

	for (c = vfmig_claimed_head; c; c = c->next)
		if (!strcmp(c->ibdev, ibdev))
			break;
	if (!c)
		return -ENOTSUP;

	p = vfmig_suspended_lookup(c->pf_bdf, c->vf_id);
	if (resume) {
		/* Aborted dump: un-park now, so core can rebind the MRs. */
		if (!p)
			return 0;
		if (vfmig_dp_resume(c->pf_bdf, c->vf_id, 0))
			return -1;
		vfmig_suspended_remove(p);
		pr_info("vfmig: resumed VF datapath pf=%s vf_id=%u (%s) after an aborted dump\n", c->pf_bdf,
			c->vf_id, ibdev);
		return 0;
	}

	if (p)
		return 0;
	if (vfmig_suspend_one_vf(c->pf_bdf, c->vf_id))
		return -1;

	pr_info("vfmig: parked VF datapath pf=%s vf_id=%u (%s) before memory dump\n", c->pf_bdf, c->vf_id, ibdev);
	return 0;
}

#define VFMIG_PORT_ACTIVE_TIMEOUT_S 10

/*
 * Wait for port 1 of @ibdev to come back ACTIVE after mlx5e resumed, so
 * the tasks we hand back can pass traffic straight away. Only warns: the
 * link may come up later, and the tasks run either way.
 */
static void vfmig_wait_port_active(const char *ibdev)
{
	double deadline = vfmig_now() + VFMIG_PORT_ACTIVE_TIMEOUT_S;
	char path[PATH_MAX], state[64] = "";
	FILE *f;

	snprintf(path, sizeof(path), "/sys/class/infiniband/%s/ports/1/state", ibdev);
	do {
		f = fopen(path, "r");
		if (f) {
			if (!fgets(state, sizeof(state), f))
				state[0] = '\0';
			fclose(f);
			if (strstr(state, "ACTIVE"))
				return;
		}
		usleep(100 * 1000);
	} while (vfmig_now() < deadline);

	state[strcspn(state, "\n")] = '\0';
	pr_warn("vfmig: %s port 1 not ACTIVE %ds after mlx5e resumed (state '%s')\n", ibdev,
		VFMIG_PORT_ACTIVE_TIMEOUT_S, state);
}

/*
 * Fence the VF behind @ibdev: from here on no RoCE packet reaches its QPs.
 * Core calls this after the uobject walk has waited for the VF's QPs to
 * have their sends acknowledged, and before it unbinds the VF's DMA-BUF
 * MRs, which peers may still be writing to.
 *
 * In barrier mode (a rendezvous descriptor exists for the VF), first wait
 * for every peer VF to reach this point too. A fence drops the ACKs a
 * peer's outstanding sends are waiting for, so no VF may fence while a
 * peer is still draining. Barrier mode is resolved by vf_uuid ->
 * descriptor: an unreadable uuid is treated as legacy (the capture path
 * refuses an unstamped VF anyway) and a malformed descriptor fails closed.
 *
 * The raise also suspends the VF's mlx5e (F_ETH_SUSPEND), so the firmware
 * objects it owns are gone before SAVE and are not carried to the
 * destination. Its netdev stays registered, keeping the addresses and RoCE
 * GIDs the dumpee's QPs use. A kernel without the flag gets the fence
 * alone, with a warning. CRIU_VFMIG_NO_ETH_SUSPEND=1 (or
 * CRIU_RDMA_PERF_MAX=1) raises the fence alone, with neither this nor the
 * mlx5_ib release below.
 *
 * TODO: the mlx5e suspend is most of the raise's time; a kernel that kept
 * mlx5e's objects out of SAVE without tearing mlx5e down would make it
 * cheap. A fence installed by LOAD on the destination, and a source VF
 * left suspended after SAVE when its tasks are killed, would also free the
 * source from fencing at all.
 *
 * It also has mlx5_ib release its cached mkeys and UMR QP and CQ
 * (F_IB_RELEASE), which the first MR registration creates and which the
 * destination's mlx5_ib would otherwise create again next to the loaded
 * ones. mlx5_ib recreates them on its next MR operation, so the lift does
 * not undo it. A kernel without the flag is warned about once per dump.
 *
 * The fence is lifted only when the tasks keep running. Otherwise the
 * source runs again after fini(DUMP) resumes it, until the dumpee is
 * killed, and anything it took in then would move its QPs past the saved
 * state. SAVE carries the fence to the destination, which lifts it with
 * the handles kept here and written into the VF's image record.
 *
 * With @lift, the tasks keep running -- the dump failed, a post-dump
 * script asked for it, or --leave-running -- and core has resumed the VF
 * and rebound its MRs: resume mlx5e and let the dumpee's traffic back in.
 */
static bool vfmig_ib_release_unsupported;

int rdma_mlx5_vfmig_plugin_fence_ibdev(const char *ibdev, bool lift)
{
	struct vfmig_claimed_vf *c;
	struct vfmig_rendezvous rz;
	const char *eth = NULL, *ib = NULL;
	uint8_t vf_uuid[16];
	uint32_t flags;
	int mode, r;

	if (!vfmig_active)
		return -ENOTSUP;

	for (c = vfmig_claimed_head; c; c = c->next)
		if (!strcmp(c->ibdev, ibdev))
			break;
	if (!c)
		return -ENOTSUP;

	if (lift) {
		if (!c->fenced)
			return 0;
		flags = c->eth_suspended ? MLX5_VFMIG_RX_FENCE_F_ETH_SUSPEND : 0;
		if (vfmig_dp_rx_fence(c->pf_bdf, c->vf_id, MLX5_VFMIG_RX_FENCE_LIFT, &flags, &c->fence))
			return -1;
		c->fenced = false;
		pr_info("vfmig: lifted RoCE RX fence pf=%s vf_id=%u (%s)%s; the tasks keep running\n", c->pf_bdf,
			c->vf_id, ibdev, c->eth_suspended ? ", mlx5e resumed" : "");
		if (c->eth_suspended) {
			c->eth_suspended = false;
			vfmig_wait_port_active(ibdev);
		}
		return 0;
	}

	if (c->fenced)
		return 0;

	if (vfmig_query_vf_uuid(c->pf_bdf, c->vf_id, vf_uuid))
		mode = 1; /* unreadable uuid -> legacy: no rendezvous */
	else
		mode = vfmig_rendezvous_load(vf_uuid, &rz);
	if (mode < 0)
		return -1;
	if (mode == 0 && vfmig_barrier_run(&rz, VFMIG_BARRIER_PHASE_DUMP)) {
		pr_err("vfmig: barrier[D1]: pf=%s vf_id=%u (%s) rendezvous failed; failing dump\n", c->pf_bdf,
		       c->vf_id, ibdev);
		return -1;
	}

	if (vfmig_no_eth_suspend()) {
		pr_warn("vfmig: pf=%s vf_id=%u (%s): fencing RoCE RX alone, mlx5e left up and mlx5_ib's objects "
			"kept (non-default CRIU_VFMIG_NO_ETH_SUSPEND or CRIU_RDMA_PERF_MAX); SAVE carries their "
			"firmware objects, and the image grows with each hop\n",
			c->pf_bdf, c->vf_id, ibdev);
		flags = 0;
		eth = ", mlx5e left up";
		ib = ", mlx5_ib kept";
	} else if (vfmig_ib_release_unsupported) {
		flags = MLX5_VFMIG_RX_FENCE_F_ETH_SUSPEND;
		ib = ", mlx5_ib kept (kernel lacks F_IB_RELEASE)";
	} else {
		flags = MLX5_VFMIG_RX_FENCE_F_ETH_SUSPEND | MLX5_VFMIG_RX_FENCE_F_IB_RELEASE;
	}
	r = vfmig_dp_rx_fence(c->pf_bdf, c->vf_id, MLX5_VFMIG_RX_FENCE_RAISE, &flags, &c->fence);
	if (r == -EINVAL && (flags & MLX5_VFMIG_RX_FENCE_F_IB_RELEASE)) {
		pr_warn("vfmig: kernel does not take RX_FENCE_F_IB_RELEASE; fencing without it, so SAVE carries "
			"mlx5_ib's UMR QP and CQ once an MR has been registered\n");
		vfmig_ib_release_unsupported = true;
		flags &= ~MLX5_VFMIG_RX_FENCE_F_IB_RELEASE;
		ib = ", mlx5_ib kept (kernel lacks F_IB_RELEASE)";
		r = vfmig_dp_rx_fence(c->pf_bdf, c->vf_id, MLX5_VFMIG_RX_FENCE_RAISE, &flags, &c->fence);
	}
	if (r == -EINVAL && flags) {
		pr_warn("vfmig: pf=%s vf_id=%u (%s): kernel does not take RX_FENCE_F_ETH_SUSPEND; fencing without "
			"it, so SAVE carries mlx5e's firmware objects\n",
			c->pf_bdf, c->vf_id, ibdev);
		flags = 0;
		eth = ", mlx5e left up (kernel lacks F_ETH_SUSPEND)";
		r = vfmig_dp_rx_fence(c->pf_bdf, c->vf_id, MLX5_VFMIG_RX_FENCE_RAISE, &flags, &c->fence);
	}
	if (r)
		return -1;
	c->fenced = true;
	c->eth_suspended = flags & MLX5_VFMIG_RX_FENCE_F_ETH_SUSPEND;
	if (c->eth_suspended)
		eth = ", mlx5e suspended";
	else if (!eth)
		eth = ", mlx5e not bound";
	if (flags & MLX5_VFMIG_RX_FENCE_F_IB_RELEASE)
		ib = ", mlx5_ib released";
	else if (!ib)
		ib = ", mlx5_ib kept (not bound, or it holds an ODP or dma-buf MR)";
	pr_info("vfmig: fenced RoCE RX pf=%s vf_id=%u (%s): table 0x%x group 0x%x%s%s\n", c->pf_bdf, c->vf_id,
		ibdev, c->fence.table_id, c->fence.group_id, eth, ib);
	return 0;
}

/*
 * Resume every VF this dump parked at CHECKPOINT_DEVICES. Called from
 * fini(DUMP), after SAVE has run in RDMA_SAVE_IBDEV, on both the success and failure
 * paths: the snapshot is complete (or lost) either way, and a VF left in
 * STOP would make the orchestrator's sriov_numvfs=0 teardown walk a dead
 * command ring. RESUME_VHCA is idempotent, so a VF the kernel already
 * force-resumed is harmless. Best-effort: a failed resume is logged but
 * we still drop the entry and free the set.
 */
void vfmig_resume_suspended_vfs(void)
{
	struct vfmig_suspended_vf *p, *n;
	int resumed = 0, failed = 0;

	for (p = vfmig_suspended_head; p; p = n) {
		n = p->next;
		if (vfmig_dp_resume(p->pf_bdf, p->vf_id, 0))
			failed++;
		else
			resumed++;
		free(p);
	}
	vfmig_suspended_head = NULL;

	if (resumed || failed)
		pr_info("fini-DUMP resume: resumed=%d resume_failed=%d\n", resumed, failed);
}

/*
 * Per-VF capture result, produced by vfmig_capture_one_vf() and consumed
 * by vfmig_save_claimed_vf() to build one image record.
 */
struct vfmig_saved_vf {
	uint32_t vhca_id;
	uint8_t vf_uuid[16];
	char blob_path[128];
	uint64_t blob_size;
	uint32_t iova_bits;
};

/*
 * Capture the firmware blob for one (pf_bdf, vf_id) pair. Steps mirror
 * the source-side lifecycle in the kernel UAPI doc for
 * MLX5_VFMIG_IOC_SAVE_VHCA_STATE:
 *   1. open /dev/mlx5_vfmig/<pf_bdf>
 *   2. GET_VHCA_ID  (record vhca_id for diagnostics)
 *   3. QUERY_VF     (read the orchestrator-stamped vf_uuid; hard-refuse
 *      if all-zeros, BEFORE the expensive SAVE, since vf_uuid is the
 *      sole stable restore-side match key)
 *   4. SAVE_VHCA_STATE { vf_id, flags = 0 } -> read-only save_fd
 *   5. drain save_fd into a per-VF blob under the image dir
 *
 * flags=0 is correct in both cases the plugin produces. When the VF was
 * already parked to STOP by CHECKPOINT_DEVICES (the normal path -- that
 * hook runs at freeze, before SAVE), SAVE captures it as-is and
 * leaves the resume to our fini RESUME_VHCA; KEEP_SUSPENDED would be a
 * no-op for a caller-parked VF. When the VF was not pre-parked, SAVE
 * transiently self-suspends and resumes it on close, leaving the source
 * runnable. Either way SAVE never changes the persistent SUSPEND_VHCA
 * datapath state this plugin owns.
 */
static int vfmig_capture_one_vf(const char *pf_bdf, uint32_t vf_id, struct vfmig_saved_vf *out)
{
	struct mlx5_vfmig_get_vhca_id gv;
	struct mlx5_vfmig_query_vf qv;
	struct mlx5_vfmig_save_state ss;
	uint8_t zero_uuid[16] = { 0 };
	char cdev_path[PATH_MAX];
	int cdev_fd;

	snprintf(cdev_path, sizeof(cdev_path), "%s/%s", MLX5_VFMIG_DEV_DIR, pf_bdf);
	cdev_fd = open(cdev_path, O_RDWR | O_CLOEXEC);
	if (cdev_fd < 0) {
		pr_perror("vfmig: open(%s)", cdev_path);
		return -1;
	}

	memset(&gv, 0, sizeof(gv));
	gv.vf_id = vf_id;
	if (ioctl(cdev_fd, MLX5_VFMIG_IOC_GET_VHCA_ID, &gv)) {
		pr_perror("vfmig: GET_VHCA_ID(pf=%s vf_id=%u)", pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}
	out->vhca_id = gv.vhca_id;

	memset(&qv, 0, sizeof(qv));
	qv.vf_id = vf_id;
	if (ioctl(cdev_fd, MLX5_VFMIG_IOC_QUERY_VF, &qv)) {
		pr_perror("vfmig: QUERY_VF(pf=%s vf_id=%u)", pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}
	if (!memcmp(qv.vf_uuid, zero_uuid, sizeof(zero_uuid))) {
		pr_err("vfmig: refusing to dump pf=%s vf_id=%u: orchestrator has not stamped a vf_uuid on this VF "
		       "(QUERY_VF.vf_uuid is all-zeros). It must call MLX5_VFMIG_IOC_SET_VF_UUID with a stable "
		       "16-byte identity on this PF cdev before the workload binds the VF, so restore can match the "
		       "dumped image to a destination VF by UUID.\n",
		       pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}
	memcpy(out->vf_uuid, qv.vf_uuid, sizeof(out->vf_uuid));
	if (!qv.tracked || !qv.iova_bits) {
		pr_err("vfmig: refusing to dump pf=%s vf_id=%u: QUERY_VF reports no IOVA window (tracked=%u "
		       "iova_bits=%u); the VF must be tracked (SET_TRACKED) by a kernel that reports its window\n",
		       pf_bdf, vf_id, qv.tracked, qv.iova_bits);
		close(cdev_fd);
		return -1;
	}
	out->iova_bits = qv.iova_bits;

	memset(&ss, 0, sizeof(ss));
	ss.vf_id = vf_id;
	ss.flags = 0;
	if (ioctl(cdev_fd, MLX5_VFMIG_IOC_SAVE_VHCA_STATE, &ss)) {
		pr_perror("vfmig: SAVE_VHCA_STATE(pf=%s vf_id=%u)", pf_bdf, vf_id);
		close(cdev_fd);
		return -1;
	}

	snprintf(out->blob_path, sizeof(out->blob_path), "mlx5_vfmig-pf%s-vf%u.blob", pf_bdf, vf_id);
	if (vfmig_drain_save_fd_to_blob(ss.save_fd, out->blob_path, &out->blob_size)) {
		close(ss.save_fd);
		close(cdev_fd);
		return -1;
	}
	close(ss.save_fd);
	close(cdev_fd);

	pr_info("vfmig: captured pf=%s vf_id=%u vhca_id=%u iova_bits=%u blob='%s' size=%llu\n", pf_bdf, vf_id,
		out->vhca_id, out->iova_bits, out->blob_path, (unsigned long long)out->blob_size);
	return 0;
}

/* @u's snapshot in the image writer's shape. */
static void vfmig_uctx_to_blob(const struct vfmig_dumped_uctx *u, struct vfmig_uctx_image_blob *b)
{
	memset(b, 0, sizeof(*b));
	if (u->is_dyn) {
		b->dyn_uar_records = u->dyn_records;
		b->dyn_uar_records_len = u->dyn_n * sizeof(*u->dyn_records);
		/* Restore takes only the transport domain from a dyn meta. */
		if (u->meta.flags & MLX5_IB_VFMIG_UCTX_META_F_TDN) {
			b->meta = &u->meta;
			b->meta_len = sizeof(u->meta);
		}
	} else {
		b->meta = &u->meta;
		b->meta_len = sizeof(u->meta);
		b->uar_table = u->uar_table;
		b->uar_table_len = u->uar_n * sizeof(*u->uar_table);
		b->bfreg_count = u->bfreg_count;
		b->bfreg_count_len = u->bfreg_n * sizeof(*u->bfreg_count);
	}
	b->source_devx_uid = u->source_devx_uid;
	b->has_source_devx_uid = true;
	b->mmaps = u->mmaps;
	b->n_mmaps = u->n_mmaps;
	b->owner_pid = u->owner_pid;
}

/*
 * Capture @c's firmware blob and append one Mlx5VfmigStateEntry per
 * context on it to mlx5_vfmig.img, or one without a snapshot for a VF
 * with no context. Returns 0, or -1 (logged); records already appended
 * stay, but the failure fails the dump.
 */
static int vfmig_save_claimed_vf(struct vfmig_claimed_vf *c)
{
	struct vfmig_uctx_image_blob uctx_blob;
	const struct vfmig_dumped_uctx *u;
	struct vfmig_saved_vf sv;
	char cdev_path[PATH_MAX];

	memset(&sv, 0, sizeof(sv));
	if (vfmig_capture_one_vf(c->pf_bdf, c->vf_id, &sv)) {
		pr_err("vfmig: capture failed for pf=%s vf_id=%u; no image record written\n", c->pf_bdf, c->vf_id);
		return -1;
	}

	/*
	 * A firmware-only VF (no seed context) re-resolves the cdev from
	 * the ibdev; a miss there is not fatal, so use an empty string.
	 */
	if (!c->uctxs) {
		if (find_uverbs_cdev_for_ibdev(c->ibdev, cdev_path, sizeof(cdev_path)))
			cdev_path[0] = '\0';
		if (vfmig_append_state_entry(0, c->ibdev, cdev_path, c->pf_bdf, c->vf_id, sv.vhca_id, sv.vf_uuid,
					     sv.blob_path, sv.blob_size, sv.iova_bits, NULL,
					     c->fenced ? &c->fence : NULL)) {
			pr_err("vfmig: failed to append state entry for pf=%s vf_id=%u\n", c->pf_bdf, c->vf_id);
			return -1;
		}
		return 0;
	}

	for (u = c->uctxs; u; u = u->next) {
		vfmig_uctx_to_blob(u, &uctx_blob);
		if (vfmig_append_state_entry(u->ctxn, c->ibdev, u->source_cdev_path, c->pf_bdf, c->vf_id, sv.vhca_id,
					     sv.vf_uuid, sv.blob_path, sv.blob_size, sv.iova_bits, &uctx_blob,
					     c->fenced ? &c->fence : NULL)) {
			pr_err("vfmig: failed to append state entry for pf=%s vf_id=%u ctxn=%u\n", c->pf_bdf,
			       c->vf_id, u->ctxn);
			return -1;
		}
	}
	return 0;
}

/*
 * Save the VF behind @ibdev into the image.
 *
 * Core dispatches this once per ibdev it fenced or suspended, at the end
 * of the dump proper, so the VF is still parked from the suspend hook and
 * SAVE captures it as the memory snapshot left it. A failure fails the
 * dump: an image missing one of the VFs its contexts ran on cannot be
 * restored, and failing lets core put every VF back as it was.
 */
int rdma_mlx5_vfmig_plugin_save_ibdev(const char *ibdev)
{
	struct vfmig_claimed_vf *c;

	if (!vfmig_active)
		return -ENOTSUP;

	for (c = vfmig_claimed_head; c; c = c->next)
		if (!strcmp(c->ibdev, ibdev))
			break;
	if (!c)
		return -ENOTSUP;
	if (c->saved)
		return 0;

	if (vfmig_save_claimed_vf(c))
		return -1;
	c->saved = true;
	return 0;
}

/*
 * After a successful dump, check that every claimed VF reached the
 * image. One whose ibdev core never dispatched for is an image that
 * cannot be fully restored, and the only place left to say so.
 */
void vfmig_report_saves(void)
{
	struct vfmig_claimed_vf *c;
	int total = 0, written = 0;

	for (c = vfmig_claimed_head; c; c = c->next) {
		total++;
		if (c->saved)
			written++;
		else
			pr_err("vfmig: pf=%s vf_id=%u (%s) was claimed but never saved; the image lacks it\n",
			       c->pf_bdf, c->vf_id, c->ibdev);
	}

	if (total)
		pr_info("vfmig SAVE: claimed_vfs=%d records_written=%d failed=%d\n", total, written, total - written);
}
