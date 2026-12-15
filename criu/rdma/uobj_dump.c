/*
 * Dump-side: per-ucontext uobject DAG walker (two-phase).
 *
 * Phase 1 -- capture (rdma_capture_uobj_dag), driven from the early
 * uverbs-context capture pass in uverbsfd.c *before* the datapath
 * freeze: for each in-tree ucontext, asks NLDEV to enumerate its
 * uobjects and, per class, issues the live queries the entry needs
 * (core QUERY_MR, the standard QUERY_QP for cap where the plugin does not
 * supply it, QUERY_SRQ for sizes,
 * core CHECKPOINT_QUERY_EVENTS for CQ, QP and SRQ event state, and the
 * owning plugin's per-object queries). Each built rdma_uobj_entry is packed
 * into an in-memory capture list with its ufile_id deferred.
 *
 * Phase 2 -- emit (rdma_emit_uobj_dag), at end-of-dump, after every
 * pstree task has been dump_one_task'd so dump_uverbsfile() has
 * back-filled each context's image id (uvfe_id): serializes the capture
 * list to rdma_uobj.img, late-binding each entry's ufile_id.
 *
 * The split exists because the capture queries must hit a *live*
 * command ring: on a migration VF, checkpoint_devices() parks the
 * datapath to STOP before the per-task dump, so a QP QUERY_QP issued
 * after the freeze (the old single-pass design) times out against the
 * suspended FW. Capturing before the freeze -- and emitting after file
 * collection assigns uvfe_id -- keeps both halves correct.
 *
 * v0 scope (rxe PD + MR + CQ + QP): PD, MR, CQ and QP discovery +
 * image emission. PD carries no per-driver state (empty plugin_blob);
 * MR is queried in core (QUERY_MR is a generic core uverb); CQ is the
 * first type with driver-private per-uobject state, so it dispatches to
 * the owning plugin (RDMA_DUMP_UOBJ_CQ) for its QUERY_CQ. QP mirrors
 * CQ: NLDEV supplies identity + the parent-PD/send-CQ/recv-CQ xrefs,
 * and the owning plugin (RDMA_DUMP_UOBJ_QP) supplies the driver-private
 * wire state + user_handle via QUERY_QP. The hw-agnostic create-time cap
 * comes from the plugin when its query sizes the rings (mlx5), else from
 * the standard QUERY_QP verb issued in core (rxe).
 *
 * Field provenance is documented inline in images/rdma_uobj.proto.
 * Briefly:
 *   * PD has a direct CTXN (RES_CTXN), a restrack id (RES_PDN), and --
 *     on a K8a kernel -- the ufile handle (RES_HANDLE) restore
 *     reinstalls the uobject at.
 *   * MR carries no CTXN in NLDEV, so it joins to its owning ufile
 *     through its parent PD's restrack id (RES_PDN): the PD walk builds
 *     a pdn -> ufile map that the MR walk resolves against, and records
 *     the same pdn as the entry's R3XR_PARENT_PD xref. Its wire keys
 *     (lkey/rkey), shape (length/iova), and registration provenance
 *     (user_addr/access_flags) come from a QUERY_MR ioctl issued on the
 *     holder's dup'd cdev fd -- NLDEV exposes only len/lkey/rkey.
 *   * CQ has a direct CTXN (like PD) and a restrack id (RES_CQN);
 *     cqe_count comes from NLDEV (RES_CQE). Its driver-private ring
 *     state (rxe: the source ring mmap vm_pgoff) is not in NLDEV, so
 *     the owning plugin QUERY_CQ's the holder's dup'd cdev fd and packs
 *     it into the entry's plugin_blob.
 *   * SRQ, like MR, joins through its parent pdn; its sizes and armed
 *     limit come from the standard QUERY_SRQ, its queue state from the
 *     owning plugin. A QP on an SRQ names it by RES_SRQN, which the QP
 *     walk records as an R3XR_SRQ xref.
 *
 * Failure policy:
 *   * Netlink failure on a PD/MR/CQ/QP walk -> hard fail. We've already
 *     accepted the cost of the pre-suspend coverage netlink dump;
 *     failing closed here is consistent.
 *   * QUERY_MR / per-CQ plugin dispatch failure on an in-tree uobject
 *     -> hard fail (we cannot emit a restorable entry without it).
 *   * An in-tree QP missing a restore prerequisite (RES_HANDLE, or
 *     either RES_SEND_CQN/RES_RECV_CQN) -> hard fail, surfacing the
 *     kernel-version requirement at dump time.
 *   * A non-basic SRQ, or an SRQ with QPs that no QP entry names (the
 *     kernel lacks RES_SRQN on QPs) -> hard fail.
 *   * Image open / write failure -> hard fail.
 *   * An NLDEV PD/MR/CQ/QP that doesn't map to any in-tree ufile ->
 *     silently dropped (kernel resource, or a userspace resource
 *     belonging to a non-snapshot-tree ucontext sharing the ibdev;
 *     the coverage check has already proven any in-tree ucontext is
 *     claimable).
 */

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <unistd.h>

#include <rdma/rdma_user_ioctl_cmds.h>
#include <rdma/ib_user_ioctl_cmds.h>
#include <rdma/ib_user_verbs.h>

#include "common/compiler.h"
#include "common/list.h"
#include "image.h"
#include "log.h"
#include "protobuf.h"
#include "rdma.h"
#include "rdma/internal.h"
#include "rdma_netlink.h"
#include "servicefd.h"
#include "xmalloc.h"

#include "images/rdma_uobj.pb-c.h"

#undef LOG_PREFIX
#define LOG_PREFIX "rdma: "

LIST_HEAD(rdma_dumped_ufiles);

int rdma_note_dumped_ufile(uint32_t uvfe_id, bool has_ctxn, uint32_t ctxn, uint32_t criu_driver,
			   uint32_t kernel_driver_id, pid_t pid, const char *ibdev, int holder_uctx_fd,
			   int holder_fd_no)
{
	struct rdma_dumped_ufile *uf = xzalloc(sizeof(*uf));

	if (!uf) {
		if (holder_uctx_fd >= 0)
			close(holder_uctx_fd);
		return -1;
	}
	uf->uvfe_id = uvfe_id;
	uf->has_ctxn = has_ctxn;
	uf->ctxn = ctxn;
	uf->criu_driver = criu_driver;
	uf->kernel_driver_id = kernel_driver_id;
	uf->pid = pid;
	uf->holder_uctx_fd = holder_uctx_fd;
	uf->holder_fd_no = holder_fd_no;
	snprintf(uf->ibdev, sizeof(uf->ibdev), "%.*s", (int)(sizeof(uf->ibdev) - 1), ibdev);
	INIT_LIST_HEAD(&uf->link);
	list_add_tail(&uf->link, &rdma_dumped_ufiles);
	return 0;
}

static void rdma_drop_dumped_ufiles(void)
{
	struct rdma_dumped_ufile *uf, *n;

	list_for_each_entry_safe(uf, n, &rdma_dumped_ufiles, link) {
		list_del(&uf->link);
		if (uf->holder_uctx_fd >= 0)
			close(uf->holder_uctx_fd);
		xfree(uf->event_files);
		xfree(uf);
	}
}

int rdma_bind_dumped_ufile_id(pid_t pid, const char *ibdev, bool has_ctxn, uint32_t ctxn, uint32_t uvfe_id,
			      const struct rdma_dumped_ufile **uf_out)
{
	struct rdma_dumped_ufile *uf;

	list_for_each_entry(uf, &rdma_dumped_ufiles, link) {
		if (uf->pid != pid || uf->has_ctxn != has_ctxn || strcmp(uf->ibdev, ibdev))
			continue;
		if (has_ctxn && uf->ctxn != ctxn)
			continue;
		/*
		 * First fd to a shared context wins: a process can hold several
		 * fds (dup / fork-shared table) to one ucontext, but the
		 * uobjects restore under a single ufile.
		 */
		if (!uf->has_uvfe_id) {
			uf->uvfe_id = uvfe_id;
			uf->has_uvfe_id = true;
		}
		*uf_out = uf;
		return 0;
	}

	pr_err("uobj DAG: no captured uverbs context for pid=%d ibdev=%s ctxn=%u to bind image id %#x "
	       "(early capture missed it?)\n",
	       pid, ibdev, has_ctxn ? ctxn : 0, uvfe_id);
	return -1;
}

/*
 * A single uobject captured during the walk, packed to an owned byte
 * buffer with its RdmaUobjEntry.ufile_id deliberately left 0. Capture
 * runs early -- before CRIU's file collection has assigned the owning
 * ucontext its uverbs-file id -- so everything except ufile_id is known
 * now; we snapshot the packed entry here and late-bind ufile_id at emit
 * time (rdma_emit_uobj_dag), reading it off @uf->uvfe_id once
 * dump_uverbsfile() has back-filled it. @uf outlives both phases
 * (rdma_dumped_ufiles is freed only after emit). Packing rather than
 * deep-copying the message keeps the nested attrs / plugin_blob lifetime
 * trivial: the caller's stack-local entry can be torn down immediately.
 */
/* struct ib_uverbs_uobj_events (ib_user_ioctl_verbs.h). */
struct rdma_uobj_events {
	uint64_t user_handle;
	uint32_t async_file_id; /* 0: the object has no async event file */
	uint32_t comp_channel_id;
	uint32_t async_events_reported;
	uint32_t comp_events_reported;
	uint32_t async_events_queued;
	uint32_t comp_events_queued;
};
_Static_assert(sizeof(struct rdma_uobj_events) == 32, "struct ib_uverbs_uobj_events is 32 bytes");

/*
 * @ev is a CQ's, QP's or SRQ's event state as rdma_capture_event_state() read
 * it after the suspend (@has_ev), which emit writes over the packed
 * entry's.
 */
struct rdma_captured_uobj {
	struct list_head link;
	const struct rdma_dumped_ufile *uf;
	void *packed;
	size_t packed_len;
	int type; /* R3UobjType */
	uint32_t handle;
	struct rdma_uobj_events ev;
	bool has_ev;
};

static LIST_HEAD(rdma_captured_uobjs);

static void rdma_drop_captured_uobjs(void)
{
	struct rdma_captured_uobj *c, *n;

	list_for_each_entry_safe(c, n, &rdma_captured_uobjs, link) {
		list_del(&c->link);
		xfree(c->packed);
		xfree(c);
	}
}

/*
 * UAPI lag shim for the two QUERY_MR response attrs CRIU added to the
 * kernel (35fb92467f68). The object/method and the four legacy attrs
 * (LKEY/RKEY/LENGTH/IOVA) predate this and ship in every rdma-core we
 * build against, so only USER_ADDR (5) and ACCESS_FLAGS (6) need a
 * numeric fallback. uverbs matches attrs by integer at wire time, so a
 * stable copy is enough on a kernel that has the support; a pre-35fb92
 * kernel rejects the unknown attr and rdma_send_query_mr returns the
 * error. Drop once the build's minimum rdma-core ships these symbols.
 */
#ifndef UVERBS_ATTR_QUERY_MR_RESP_USER_ADDR
#define UVERBS_ATTR_QUERY_MR_RESP_USER_ADDR 5
#endif
#ifndef UVERBS_ATTR_QUERY_MR_RESP_ACCESS_FLAGS
#define UVERBS_ATTR_QUERY_MR_RESP_ACCESS_FLAGS 6
#endif

/*
 * Six-OUT reply payload for rdma_send_query_mr. All six attrs are
 * MANDATORY-from-userspace in the request, so a current kernel writes
 * them all or rejects the ioctl entirely (no partial-write outcome).
 */
struct rdma_query_mr_resp {
	uint32_t lkey;
	uint32_t rkey;
	uint64_t length;
	uint64_t iova;
	uint64_t user_addr;
	uint32_t access_flags;
};

/*
 * DMA-BUF-backed MRs: the "dmabuf_fds" image file.
 *
 * A dma-buf MR's pages belong to an exporter, not to the address space
 * being dumped, so nothing in the process image describes them and
 * RESTORE_MR has nothing to pin -- it adopts the mkey as a bare identity.
 * Re-pointing it at the recreated buffer after restore needs a way to get
 * from "the Nth dma-buf this checkpoint referenced" to "the fd it came back
 * as", because a recreated dma_buf has no recognisable relationship to the
 * original: same buffer, fresh fd number, fresh inode.
 *
 * The convention is deliberately minimal: one decimal fd per line, in the
 * order the MR walk exported them. Whoever recreates the buffers rewrites
 * each line's fd in place -- never reordering, never dropping -- and the
 * binder walks dma-buf MRs in this same order.
 *
 * Position is the only link, so the order here and the order the binder
 * uses must both be the MR walk's. That is NLDEV enumeration order,
 * deterministic for a given image, and the binder cross-checks the line
 * count against the number of dma-buf MRs it finds.
 *
 * The exported fds stay open until the recreator has recorded them --
 * closing them here would invalidate the file before anyone read it --
 * and are not CLOEXEC, because the recreator is reached by exec and the
 * numbers have to still name the same buffers on the far side of it. The
 * kernel hands them out CLOEXEC, so that has to be undone explicitly.
 *
 * Whoever drives the recreator closes them once it returns; each one is a
 * reference on the exporter's buffer, and the checkpoint exists to let
 * that memory go.
 */
#define DMABUF_FDS_IMG "dmabuf_fds"

/*
 * Append @fd and return the zero-based line it landed on, which the MR's
 * image entry records as its dmabuf_index. An explicit index rather than
 * "the Nth dma-buf MR you happen to walk": the dump-side and restore-side
 * orders would otherwise have to agree with nothing enforcing it, and a
 * divergence binds each MR to the wrong buffer without failing.
 */
static int dmabuf_fds_append(int fd, uint32_t *index_out)
{
	static uint32_t next_index;
	char line[32];
	int img_fd, len, ret;

	img_fd = openat(get_service_fd(IMG_FD_OFF), DMABUF_FDS_IMG,
			O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
	if (img_fd < 0) {
		pr_perror("uobj DAG: open %s", DMABUF_FDS_IMG);
		return -1;
	}

	len = snprintf(line, sizeof(line), "%d\n", fd);
	ret = write(img_fd, line, len) == len ? 0 : -1;
	if (ret)
		pr_perror("uobj DAG: write %s", DMABUF_FDS_IMG);
	close(img_fd);

	if (ret)
		return -1;

	*index_out = next_index++;
	return 0;
}

/*
 * UAPI lag shim for the DMA-BUF MR methods on UVERBS_OBJECT_MR (enum
 * uverbs_methods_mr / uverbs_attrs_mr_*_dmabuf_ids in the kernel's
 * include/uapi/rdma/ib_user_ioctl_cmds.h), same numeric-copy rationale as
 * the RESTORE_* blocks in uobj_restore.c: the kernel matches by integer at
 * wire time, never by enumerator name, so a stable copy here is enough to
 * drive a kernel that has the support, and one that does not returns
 * -EOPNOTSUPP for the unknown method -- the already-handled "kernel too
 * old" signal. Without these, criu builds only against freshly installed
 * kernel headers, which is not a requirement anywhere else in the tree.
 */
#ifndef UVERBS_METHOD_MR_EXPORT_DMABUF_FD
#define UVERBS_METHOD_MR_EXPORT_DMABUF_FD 6
#endif
#ifndef UVERBS_ATTR_MR_EXPORT_DMABUF_FD_HANDLE
#define UVERBS_ATTR_MR_EXPORT_DMABUF_FD_HANDLE 0
#endif
#ifndef UVERBS_ATTR_MR_EXPORT_DMABUF_FD_RESP_FD
#define UVERBS_ATTR_MR_EXPORT_DMABUF_FD_RESP_FD 1
#endif
#ifndef UVERBS_METHOD_MR_UNBIND_DMABUF
#define UVERBS_METHOD_MR_UNBIND_DMABUF 7
#endif
#ifndef UVERBS_ATTR_MR_UNBIND_DMABUF_HANDLE
#define UVERBS_ATTR_MR_UNBIND_DMABUF_HANDLE 0
#endif

/*
 * UAPI lag shim for UVERBS_METHOD_CHECKPOINT_QUERY_EVENTS (enum
 * uverbs_methods_restore / uverbs_attrs_checkpoint_query_events) and its
 * response, struct ib_uverbs_uobj_events (ib_user_ioctl_verbs.h). Same
 * numeric-copy rationale as above; a kernel without the method fails it
 * with -EPROTONOSUPPORT.
 */
#ifndef CONFIG_HAS_UVERBS_OBJECT_RESTORE
#define RDMA_UVERBS_OBJECT_RESTORE 20
#else
#define RDMA_UVERBS_OBJECT_RESTORE UVERBS_OBJECT_RESTORE
#endif
#ifndef UVERBS_METHOD_CHECKPOINT_QUERY_EVENTS
#define UVERBS_METHOD_CHECKPOINT_QUERY_EVENTS 4
#endif
#ifndef UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_CQ_HANDLE
#define UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_CQ_HANDLE 0
#endif
#ifndef UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_QP_HANDLE
#define UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_QP_HANDLE 1
#endif
#ifndef UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_RESP
#define UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_RESP 2
#endif
#ifndef UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_SRQ_HANDLE
#define UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_SRQ_HANDLE 3
#endif

#ifndef UVERBS_METHOD_CHECKPOINT_PEEK_EVENTS
#define UVERBS_METHOD_CHECKPOINT_PEEK_EVENTS 6
#endif
#ifndef UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_FD
#define UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_FD 0
#endif
#ifndef UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_LIST
#define UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_LIST 1
#endif
#ifndef UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_TOTAL
#define UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_TOTAL 2
#endif

_Static_assert(sizeof(struct rdma_queued_event) == 24, "struct ib_uverbs_queued_event is 24 bytes");

int rdma_peek_async_events(const struct rdma_dumped_ufile *uf, int async_fd, struct rdma_queued_event *buf,
			   uint32_t max, uint32_t *total)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[3];
	} cmd = {};

	*total = 0;
	cmd.hdr.object_id = RDMA_UVERBS_OBJECT_RESTORE;
	cmd.hdr.method_id = UVERBS_METHOD_CHECKPOINT_PEEK_EVENTS;
	cmd.hdr.driver_id = uf->kernel_driver_id;

	cmd.attrs[0].attr_id = UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_FD;
	cmd.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[0].data = async_fd;

	cmd.attrs[1].attr_id = UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_LIST;
	cmd.attrs[1].len = max * sizeof(*buf);
	cmd.attrs[1].data = (uintptr_t)buf;

	cmd.attrs[2].attr_id = UVERBS_ATTR_CHECKPOINT_PEEK_EVENTS_TOTAL;
	cmd.attrs[2].len = sizeof(*total);
	cmd.attrs[2].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[2].data = (uintptr_t)total;

	cmd.hdr.num_attrs = 3;
	cmd.hdr.length = sizeof(cmd.hdr) + 3 * sizeof(cmd.attrs[0]);

	return ioctl(uf->holder_uctx_fd, RDMA_VERBS_IOCTL, &cmd) < 0 ? -errno : 0;
}

#ifndef UVERBS_METHOD_CHECKPOINT_QUERY_DEFAULT_ASYNC
#define UVERBS_METHOD_CHECKPOINT_QUERY_DEFAULT_ASYNC 5
#endif
#ifndef UVERBS_ATTR_CHECKPOINT_QUERY_DEFAULT_ASYNC_ID
#define UVERBS_ATTR_CHECKPOINT_QUERY_DEFAULT_ASYNC_ID 0
#endif

/*
 * CHECKPOINT_QUERY_DEFAULT_ASYNC on @uf's context: the event_file_id of
 * its default async event file, 0 if it has none. Returns 0 or -errno.
 */
static int rdma_query_default_async(const struct rdma_dumped_ufile *uf, uint32_t *id)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[1];
	} cmd = {};

	*id = 0;
	cmd.hdr.object_id = RDMA_UVERBS_OBJECT_RESTORE;
	cmd.hdr.method_id = UVERBS_METHOD_CHECKPOINT_QUERY_DEFAULT_ASYNC;
	cmd.hdr.driver_id = uf->kernel_driver_id;

	cmd.attrs[0].attr_id = UVERBS_ATTR_CHECKPOINT_QUERY_DEFAULT_ASYNC_ID;
	cmd.attrs[0].len = sizeof(*id);
	cmd.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[0].data = (uintptr_t)id;

	cmd.hdr.num_attrs = 1;
	cmd.hdr.length = sizeof(cmd.hdr) + sizeof(cmd.attrs[0]);

	return ioctl(uf->holder_uctx_fd, RDMA_VERBS_IOCTL, &cmd) < 0 ? -errno : 0;
}

/* The objects with event state: CQs, QPs and SRQs. */
static const char *uobj_event_obj_name(int type)
{
	switch (type) {
	case R3_UOBJ_TYPE__R3UT_CQ:
		return "CQ";
	case R3_UOBJ_TYPE__R3UT_QP:
		return "QP";
	case R3_UOBJ_TYPE__R3UT_SRQ:
		return "SRQ";
	}
	return NULL;
}

/*
 * CHECKPOINT_QUERY_EVENTS on @cmd_fd (a dup sharing the dumpee's
 * ucontext) for the CQ, QP or SRQ (@type) at ufile handle @handle. Core
 * uverb, so driver-agnostic; @driver_id must still match the context.
 * Returns 0 or -errno.
 */
static int rdma_query_uobj_events(int cmd_fd, uint32_t driver_id, int type, uint32_t handle,
				  struct rdma_uobj_events *resp)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[2];
	} cmd = {};

	memset(resp, 0, sizeof(*resp));
	cmd.hdr.object_id = RDMA_UVERBS_OBJECT_RESTORE;
	cmd.hdr.method_id = UVERBS_METHOD_CHECKPOINT_QUERY_EVENTS;
	cmd.hdr.driver_id = driver_id;

	switch (type) {
	case R3_UOBJ_TYPE__R3UT_CQ:
		cmd.attrs[0].attr_id = UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_CQ_HANDLE;
		break;
	case R3_UOBJ_TYPE__R3UT_QP:
		cmd.attrs[0].attr_id = UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_QP_HANDLE;
		break;
	case R3_UOBJ_TYPE__R3UT_SRQ:
		cmd.attrs[0].attr_id = UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_SRQ_HANDLE;
		break;
	default:
		return -EINVAL;
	}
	cmd.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[0].data = handle;

	cmd.attrs[1].attr_id = UVERBS_ATTR_CHECKPOINT_QUERY_EVENTS_RESP;
	cmd.attrs[1].len = sizeof(*resp);
	cmd.attrs[1].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[1].data = (uintptr_t)resp;

	cmd.hdr.num_attrs = 2;
	cmd.hdr.length = sizeof(cmd.hdr) + 2 * sizeof(cmd.attrs[0]);

	return ioctl(cmd_fd, RDMA_VERBS_IOCTL, &cmd) < 0 ? -errno : 0;
}

/*
 * Read the event state of the CQ, QP or SRQ (@type) at @handle into @ev,
 * refusing an object with no async event file: its events are dropped
 * on the source, and the restore verbs need one.
 */
static int uobj_capture_events(const struct rdma_dumped_ufile *uf, int type, uint32_t handle,
			       struct rdma_uobj_events *ev)
{
	const char *what = uobj_event_obj_name(type);
	int rc;

	rc = rdma_query_uobj_events(uf->holder_uctx_fd, uf->kernel_driver_id, type, handle, ev);
	if (rc) {
		pr_err("uobj DAG: CHECKPOINT_QUERY_EVENTS(%s handle=%u) on ibdev=%s ctxn=%u failed: %s%s\n", what,
		       handle, uf->ibdev, uf->ctxn, strerror(-rc),
		       rc == -EPROTONOSUPPORT ? " (kernel lacks the checkpoint queries)" : "");
		return -1;
	}
	if (!ev->async_file_id) {
		pr_err("uobj DAG: %s handle=%u on ibdev=%s ctxn=%u has no async event file; refusing to dump: "
		       "its events are dropped, and restore requires one\n",
		       what, handle, uf->ibdev, uf->ctxn);
		return -1;
	}
	return 0;
}

static void uobj_cq_set_events(RdmaCqAttrs *a, const struct rdma_uobj_events *ev)
{
	a->has_user_handle = a->has_async_file_id = a->has_comp_channel_id = true;
	a->has_async_events_reported = a->has_comp_events_reported = a->has_comp_events_queued = true;
	a->user_handle = ev->user_handle;
	a->async_file_id = ev->async_file_id;
	a->comp_channel_id = ev->comp_channel_id;
	a->async_events_reported = ev->async_events_reported;
	a->comp_events_reported = ev->comp_events_reported;
	a->comp_events_queued = ev->comp_events_queued;
}

static void uobj_qp_set_events(RdmaQpAttrs *a, const struct rdma_uobj_events *ev)
{
	a->has_async_file_id = a->has_async_events_reported = true;
	a->async_file_id = ev->async_file_id;
	a->async_events_reported = ev->async_events_reported;
}

static void uobj_srq_set_events(RdmaSrqAttrs *a, const struct rdma_uobj_events *ev)
{
	a->has_user_handle = a->has_async_file_id = a->has_async_events_reported = true;
	a->user_handle = ev->user_handle;
	a->async_file_id = ev->async_file_id;
	a->async_events_reported = ev->async_events_reported;
}

/*
 * Detach MR @handle from its dma-buf, keeping the key. Core uverb, so it
 * is driver-agnostic; a driver that does not implement it answers
 * -EOPNOTSUPP, same as a kernel too old to know the method at all.
 */
/*
 * Every ibdev this dump has parked or fenced, so a dump whose tasks keep
 * running can undo both, in order, while the plugins are still loaded. @unbacked marks an
 * ibdev with an MR the rollback could not rebind, or whose buffers were
 * already released: its fence must stay up.
 */
struct rdma_held_ibdev {
	struct rdma_held_ibdev *next;
	uint32_t criu_driver;
	char ibdev[64];
	bool suspended;
	bool fenced;
	bool unbacked;
};

static struct rdma_held_ibdev *rdma_held_ibdevs;

static struct rdma_held_ibdev *rdma_find_held_ibdev(const char *ibdev)
{
	struct rdma_held_ibdev *h;

	for (h = rdma_held_ibdevs; h; h = h->next)
		if (!strcmp(h->ibdev, ibdev))
			return h;
	return NULL;
}

/*
 * Find or add @ibdev's record. Called before the device is changed, so
 * that running out of memory fails the dump with nothing to undo.
 */
static struct rdma_held_ibdev *rdma_hold_ibdev(uint32_t criu_driver, const char *ibdev)
{
	struct rdma_held_ibdev *h = rdma_find_held_ibdev(ibdev);

	if (h)
		return h;
	h = xzalloc(sizeof(*h));
	if (!h)
		return NULL;
	h->criu_driver = criu_driver;
	snprintf(h->ibdev, sizeof(h->ibdev), "%s", ibdev);
	h->next = rdma_held_ibdevs;
	rdma_held_ibdevs = h;
	return h;
}

/*
 * Every MR this dump has unbound, with the fd its buffer was exported to
 * and the line of dmabuf_fds that fd was recorded on.
 *
 * The unbind is the one step of the dump that changes the dumpee: its MR
 * stops describing anything. Every other device-side change we make is
 * undone when the tasks keep running -- vfmig un-parks the VF, the cuda
 * plugin unwinds its checkpoint -- so this follows the same convention
 * rather than leaving a resumed process holding dead lkeys.
 *
 * What to rebind to depends on how far the dump got. Before a device
 * plugin checkpointed the buffer, the exported fd still names the memory
 * the process uses. After, the plugin's rollback recreates the buffer and
 * rewrites the MR's line of dmabuf_fds with the fd it came back as, and
 * that is the one to bind -- the exported fd names memory the process no
 * longer has. So the record outlives the release of the
 * exported fd (@dmabuf_fd becomes -1 then), and is dropped only when the
 * dump finishes.
 */
struct rdma_unbound_mr {
	struct rdma_unbound_mr *next;
	int uctx_fd;
	uint32_t driver_id;
	uint32_t handle;
	int dmabuf_fd;
	uint32_t index;
	char ibdev[64];
};

static struct rdma_unbound_mr *rdma_unbound_mrs;

static void rdma_note_unbound_mr(int uctx_fd, uint32_t driver_id, uint32_t handle, int dmabuf_fd, uint32_t index,
				 const char *ibdev)
{
	struct rdma_unbound_mr *u = xzalloc(sizeof(*u));

	if (!u) {
		pr_err("uobj DAG: out of memory recording unbound MR handle=%u for rollback\n", handle);
		return;
	}
	/*
	 * Our own dup of the holder cdev, not @uctx_fd itself: the walk's
	 * dups are closed at emit (see rdma_emit_uobj_dag), before the
	 * abort path could want to rebind, and by then the
	 * number may name something else entirely -- another ufile, whose
	 * MR handles mean something different.
	 */
	u->uctx_fd = fcntl(uctx_fd, F_DUPFD_CLOEXEC, 0);
	if (u->uctx_fd < 0) {
		pr_perror("uobj DAG: dup holder cdev for rollback of MR handle=%u", handle);
		xfree(u);
		return;
	}
	u->driver_id = driver_id;
	u->handle = handle;
	u->dmabuf_fd = dmabuf_fd;
	u->index = index;
	snprintf(u->ibdev, sizeof(u->ibdev), "%s", ibdev);
	u->next = rdma_unbound_mrs;
	rdma_unbound_mrs = u;
}

static int rdma_send_unbind_dmabuf_mr(int cmd_fd, uint32_t driver_id, uint32_t handle)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[1];
	} cmd = {};

	cmd.hdr.length = sizeof(cmd.hdr) + sizeof(cmd.attrs[0]);
	cmd.hdr.object_id = UVERBS_OBJECT_MR;
	cmd.hdr.method_id = UVERBS_METHOD_MR_UNBIND_DMABUF;
	cmd.hdr.num_attrs = 1;
	cmd.hdr.driver_id = driver_id;

	cmd.attrs[0].attr_id = UVERBS_ATTR_MR_UNBIND_DMABUF_HANDLE;
	cmd.attrs[0].len = 0;
	cmd.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[0].data = handle;

	if (ioctl(cmd_fd, RDMA_VERBS_IOCTL, &cmd))
		return -errno;
	return 0;
}

/*
 * Export the dma_buf behind MR @handle, if it has one.
 *
 * Doubles as the "is this a dma-buf MR?" test: the verb answers
 * -EOPNOTSUPP for an MR that is not DMA-BUF-backed, so no separate query
 * is needed. Returns the new fd, -ENOTSUP for an ordinary MR, or -errno.
 */
static int rdma_export_mr_dmabuf_fd(int cmd_fd, uint32_t driver_id, uint32_t handle)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[2];
	} cmd = {};
	int32_t out_fd = -1;

	cmd.hdr.length = sizeof(cmd.hdr) + 2 * sizeof(cmd.attrs[0]);
	cmd.hdr.object_id = UVERBS_OBJECT_MR;
	cmd.hdr.method_id = UVERBS_METHOD_MR_EXPORT_DMABUF_FD;
	cmd.hdr.num_attrs = 2;
	/* Core uverb, but the dispatcher validates driver_id regardless. */
	cmd.hdr.driver_id = driver_id;

	cmd.attrs[0].attr_id = UVERBS_ATTR_MR_EXPORT_DMABUF_FD_HANDLE;
	cmd.attrs[0].len = 0;
	cmd.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[0].data = handle;

	cmd.attrs[1].attr_id = UVERBS_ATTR_MR_EXPORT_DMABUF_FD_RESP_FD;
	cmd.attrs[1].len = sizeof(out_fd);
	cmd.attrs[1].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[1].data = (uintptr_t)&out_fd;

	if (ioctl(cmd_fd, RDMA_VERBS_IOCTL, &cmd))
		return -errno;
	return out_fd;
}

/*
 * Issue UVERBS_METHOD_QUERY_MR on @cmd_fd (the holder's dup'd uverbs
 * cdev) for MR ufile-handle @handle. Harvests the MR's wire identity
 * (lkey, rkey), shape (length, iova), and registration provenance (user
 * VA, access_flags) so the destination's RESTORE_MR can replay them
 * verbatim.
 *
 * @cmd_fd MUST share the holder's ucontext IDR (it is a dup of the
 * dumpee's real struct file) so @handle resolves; the per-IDR access
 * check ("this MR belongs to that ucontext") is the security boundary
 * -- strictly tighter than NLDEV's CAP_NET_ADMIN gate, see kernel
 * commit 35fb92467f68.
 *
 * Returns 0 on success (with @resp populated); -errno on ioctl failure.
 * A kernel lacking the user_addr/access_flags attrs rejects the ioctl,
 * which the caller treats as a hard "kernel too old for MR restore".
 */
static int rdma_send_query_mr(int cmd_fd, uint32_t driver_id, uint32_t handle, struct rdma_query_mr_resp *resp)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[7];
	} cmd = {};
	unsigned int n = 0;

	memset(resp, 0, sizeof(*resp));

	cmd.hdr.object_id = UVERBS_OBJECT_MR;
	cmd.hdr.method_id = UVERBS_METHOD_QUERY_MR;
	/*
	 * QUERY_MR is a generic core uverb, but the ioctl dispatcher still
	 * validates @driver_id against the per-ucontext rdma_driver_id
	 * (uverbs_ioctl.c): a mismatch returns -EINVAL. Pass the ibdev's
	 * kernel driver id (RDMA_DRIVER_RXE / ...) so validation succeeds.
	 */
	cmd.hdr.driver_id = driver_id;

	/* HANDLE: IDR(MR) -- attr->data carries the per-ufile handle inline. */
	cmd.attrs[n].attr_id = UVERBS_ATTR_QUERY_MR_HANDLE;
	cmd.attrs[n].len = 0;
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = handle;
	n++;

	cmd.attrs[n].attr_id = UVERBS_ATTR_QUERY_MR_RESP_LKEY;
	cmd.attrs[n].len = sizeof(resp->lkey);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)&resp->lkey;
	n++;

	cmd.attrs[n].attr_id = UVERBS_ATTR_QUERY_MR_RESP_RKEY;
	cmd.attrs[n].len = sizeof(resp->rkey);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)&resp->rkey;
	n++;

	cmd.attrs[n].attr_id = UVERBS_ATTR_QUERY_MR_RESP_LENGTH;
	cmd.attrs[n].len = sizeof(resp->length);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)&resp->length;
	n++;

	cmd.attrs[n].attr_id = UVERBS_ATTR_QUERY_MR_RESP_IOVA;
	cmd.attrs[n].len = sizeof(resp->iova);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)&resp->iova;
	n++;

	/* Two CRIU additions (kernel 35fb92467f68): user VA + access flags. */
	cmd.attrs[n].attr_id = UVERBS_ATTR_QUERY_MR_RESP_USER_ADDR;
	cmd.attrs[n].len = sizeof(resp->user_addr);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)&resp->user_addr;
	n++;

	cmd.attrs[n].attr_id = UVERBS_ATTR_QUERY_MR_RESP_ACCESS_FLAGS;
	cmd.attrs[n].len = sizeof(resp->access_flags);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)&resp->access_flags;
	n++;

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	return ioctl(cmd_fd, RDMA_VERBS_IOCTL, &cmd) < 0 ? -errno : 0;
}

/*
 * Issue the standard QUERY_QP verb on @cmd_fd (the holder's dup'd uverbs
 * cdev) for QP ufile-handle @handle, harvesting the create-time cap
 * (init_attr->cap) RESTORE_QP needs to size the recreated QP's rings.
 *
 * Unlike QUERY_MR, there is no ioctl QUERY_QP method upstream (the
 * UVERBS_OBJECT_QP ioctl namespace has only CREATE/DESTROY), so this
 * goes through the legacy write() ABI's IB_USER_VERBS_CMD_QUERY_QP --
 * the same path rdma-core's ibv_query_qp uses, and the path the rxe
 * QUERY_QP UAPI explicitly defers cap/qp_type/qp_state to. The verb is
 * hw-agnostic: the driver fills init_attr->cap unconditionally, so
 * attr_mask is 0 (we want no qp_attr fields, only the always-populated
 * init_attr). @cmd_fd MUST share the holder's ucontext IDR so @handle
 * resolves; the per-IDR ownership check is the security boundary.
 *
 * The write ABI (drivers/infiniband/core/uverbs_main.c): the request is
 * a struct ib_uverbs_cmd_hdr followed by the command body, in_words
 * counts the whole request in 4-byte units (in_len = in_words*4 -
 * sizeof(hdr)), out_words sizes the reply, and the reply is written to
 * the userspace pointer in the command's leading @response field.
 *
 * Returns 0 on success (with @resp populated); -errno on failure. A
 * short write (kernel wrote fewer bytes than asked) is mapped to -EIO.
 */
static int rdma_send_query_qp(int cmd_fd, uint32_t handle, struct ib_uverbs_query_qp_resp *resp)
{
	struct {
		struct ib_uverbs_cmd_hdr hdr;
		struct ib_uverbs_query_qp cmd;
	} req = {};
	ssize_t rc;

	_Static_assert(sizeof(req) % 4 == 0, "QUERY_QP request must be a whole number of 4-byte words");
	_Static_assert(sizeof(*resp) % 4 == 0, "QUERY_QP response must be a whole number of 4-byte words");

	memset(resp, 0, sizeof(*resp));

	req.hdr.command = IB_USER_VERBS_CMD_QUERY_QP;
	req.hdr.in_words = sizeof(req) / 4;
	req.hdr.out_words = sizeof(*resp) / 4;
	req.cmd.response = (uintptr_t)resp;
	req.cmd.qp_handle = handle;
	req.cmd.attr_mask = 0;

	rc = write(cmd_fd, &req, sizeof(req));
	if (rc < 0)
		return -errno;
	if (rc != sizeof(req))
		return -EIO;
	return 0;
}

/*
 * The standard QUERY_SRQ verb, write ABI like QUERY_QP (there is no ioctl
 * method). Returns the SRQ's usable max_wr and max_sge and its armed
 * limit (0 once the limit event has fired). Returns 0 or -errno.
 */
static int rdma_send_query_srq(int cmd_fd, uint32_t handle, struct ib_uverbs_query_srq_resp *resp)
{
	struct {
		struct ib_uverbs_cmd_hdr hdr;
		struct ib_uverbs_query_srq cmd;
	} req = {};
	ssize_t rc;

	_Static_assert(sizeof(req) % 4 == 0, "QUERY_SRQ request must be a whole number of 4-byte words");
	_Static_assert(sizeof(*resp) % 4 == 0, "QUERY_SRQ response must be a whole number of 4-byte words");

	memset(resp, 0, sizeof(*resp));

	req.hdr.command = IB_USER_VERBS_CMD_QUERY_SRQ;
	req.hdr.in_words = sizeof(req) / 4;
	req.hdr.out_words = sizeof(*resp) / 4;
	req.cmd.response = (uintptr_t)resp;
	req.cmd.srq_handle = handle;

	rc = write(cmd_fd, &req, sizeof(req));
	if (rc < 0)
		return -errno;
	if (rc != sizeof(req))
		return -EIO;
	return 0;
}

/* pdn -> owning in-tree ufile, built by the PD walk for the MR join. */
struct uobj_pd_ref {
	uint32_t pdn;
	struct rdma_dumped_ufile *uf;
};

/*
 * An SRQ the SRQ walk emitted. The QP walk marks it @named when a QP
 * entry carries its srqn; one with @has_qps left unnamed means the
 * kernel does not put RES_SRQN on QP entries.
 */
struct uobj_srq_ref {
	uint32_t srqn;
	const struct rdma_dumped_ufile *uf;
	bool has_qps;
	bool named;
};

/* Per-ibdev book-keeping built up during a uobj DAG dump. */
struct uobj_ibdev {
	char ibdev[64];
	uint32_t dev_index;
	bool has_dev_index;

	/* In-tree ufiles using this ibdev. */
	struct rdma_dumped_ufile **ufiles;
	size_t n_ufiles;

	/* pdn -> ufile map, populated by the PD walk, read by the MR walk. */
	struct uobj_pd_ref *pd_map;
	size_t n_pd_map;

	/* SRQs, populated by the SRQ walk, read by the QP walk. */
	struct uobj_srq_ref *srq_map;
	size_t n_srq_map;

	struct list_head link;
};

/* Cross-walk state shared with the per-resource callbacks. */
struct uobj_walk_ctx {
	struct uobj_ibdev *ib;
	int n_emitted;
	int n_dropped;
	int err;
};

/*
 * Terminal step for every per-resource callback: snapshot the built
 * entry into the capture list. Packs @e (with ufile_id still 0) into an
 * owned buffer keyed to @uf, so the caller's stack-local entry and its
 * nested attrs / plugin_blob can be freed immediately, exactly as the
 * pb_write_one() it replaces allowed. ufile_id is late-bound in
 * rdma_emit_uobj_dag() from @uf->uvfe_id. Does not touch n_emitted --
 * callers keep their own accounting.
 */
static int uobj_emit(struct uobj_walk_ctx *w, const struct rdma_dumped_ufile *uf, RdmaUobjEntry *e)
{
	struct rdma_captured_uobj *c;
	size_t len = rdma_uobj_entry__get_packed_size(e);
	void *buf;

	buf = xmalloc(len);
	if (!buf)
		return (w->err = -1);
	rdma_uobj_entry__pack(e, buf);

	c = xzalloc(sizeof(*c));
	if (!c) {
		xfree(buf);
		return (w->err = -1);
	}
	c->uf = uf;
	c->packed = buf;
	c->packed_len = len;
	c->type = e->type;
	c->handle = e->ufile_handle;
	INIT_LIST_HEAD(&c->link);
	list_add_tail(&c->link, &rdma_captured_uobjs);
	return 0;
}

static struct uobj_ibdev *uobj_ibdev_find(struct list_head *head, const char *ibdev)
{
	struct uobj_ibdev *ib;

	list_for_each_entry(ib, head, link)
		if (strcmp(ib->ibdev, ibdev) == 0)
			return ib;
	return NULL;
}

static struct uobj_ibdev *uobj_ibdev_get_or_add(struct list_head *head, const char *ibdev)
{
	struct uobj_ibdev *ib = uobj_ibdev_find(head, ibdev);

	if (ib)
		return ib;
	ib = xzalloc(sizeof(*ib));
	if (!ib)
		return NULL;
	snprintf(ib->ibdev, sizeof(ib->ibdev), "%.*s", (int)(sizeof(ib->ibdev) - 1), ibdev);
	INIT_LIST_HEAD(&ib->link);
	list_add_tail(&ib->link, head);
	return ib;
}

/* Look up an in-tree ufile on this ibdev by ctxn. */
static struct rdma_dumped_ufile *uobj_ibdev_ufile_by_ctxn(const struct uobj_ibdev *ib, uint32_t ctxn)
{
	for (size_t i = 0; i < ib->n_ufiles; i++) {
		struct rdma_dumped_ufile *u = ib->ufiles[i];

		if (u->has_ctxn && u->ctxn == ctxn)
			return u;
	}
	return NULL;
}

/* Record a pdn -> ufile edge for the MR walk to resolve against. */
static int uobj_ibdev_pd_map_add(struct uobj_ibdev *ib, uint32_t pdn, struct rdma_dumped_ufile *uf)
{
	void *p = xrealloc(ib->pd_map, (ib->n_pd_map + 1) * sizeof(*ib->pd_map));

	if (!p)
		return -1;
	ib->pd_map = p;
	ib->pd_map[ib->n_pd_map].pdn = pdn;
	ib->pd_map[ib->n_pd_map].uf = uf;
	ib->n_pd_map++;
	return 0;
}

/* Resolve an MR's parent pdn to its owning in-tree ufile. */
static struct rdma_dumped_ufile *uobj_ibdev_ufile_by_pdn(const struct uobj_ibdev *ib, uint32_t pdn)
{
	for (size_t i = 0; i < ib->n_pd_map; i++)
		if (ib->pd_map[i].pdn == pdn)
			return ib->pd_map[i].uf;
	return NULL;
}

static int uobj_ibdev_srq_map_add(struct uobj_ibdev *ib, uint32_t srqn, const struct rdma_dumped_ufile *uf,
				  bool has_qps)
{
	void *p = xrealloc(ib->srq_map, (ib->n_srq_map + 1) * sizeof(*ib->srq_map));

	if (!p)
		return -1;
	ib->srq_map = p;
	ib->srq_map[ib->n_srq_map] = (struct uobj_srq_ref){ .srqn = srqn, .uf = uf, .has_qps = has_qps };
	ib->n_srq_map++;
	return 0;
}

static struct uobj_srq_ref *uobj_ibdev_srq_by_srqn(const struct uobj_ibdev *ib, uint32_t srqn)
{
	for (size_t i = 0; i < ib->n_srq_map; i++)
		if (ib->srq_map[i].srqn == srqn)
			return &ib->srq_map[i];
	return NULL;
}

/*
 * PD callback: direct CTXN join, emit one R3UT_PD entry. Single-pass,
 * so ufile_id is known now (uf->uvfe_id) and written straight into the
 * entry -- no capture buffer, no late-bind.
 */
static int uobj_pd_cb(const struct rdma_nl_res_entry *e, void *arg)
{
	struct uobj_walk_ctx *w = arg;
	struct rdma_dumped_ufile *uf;
	ProtobufCBinaryData plugin_blob = {};
	RdmaUobjEntry pe;
	RdmaPdAttrs attrs;
	int rc;

	if (!e->has_ctxn || !e->has_restrack_id) {
		w->n_dropped++;
		return 0;
	}
	uf = uobj_ibdev_ufile_by_ctxn(w->ib, e->ctxn);
	if (!uf) {
		w->n_dropped++;
		return 0;
	}

	rdma_uobj_entry__init(&pe);
	pe.hw_driver_id = uf->criu_driver;
	pe.type = R3_UOBJ_TYPE__R3UT_PD;
	pe.has_restrack_id = true;
	pe.restrack_id = e->restrack_id;
	if (e->has_ufile_handle) {
		pe.has_ufile_handle = true;
		pe.ufile_handle = e->ufile_handle;
	} else {
		/*
		 * RES_HANDLE is the value restore reinstalls the uobject
		 * at (RESTORE_PD's target handle). Without it the entry is
		 * unrestorable, so surface the kernel-version requirement
		 * at dump time rather than as a mid-restore failure.
		 */
		pr_warn("uobj DAG: PD pdn=%u on ibdev=%s ctxn=%u has no RES_HANDLE "
			"(kernel pre-K8a); the entry cannot be restored\n",
			e->restrack_id, uf->ibdev, e->ctxn);
	}

	rdma_pd_attrs__init(&attrs);
	pe.pd = &attrs;

	/*
	 * Per-driver PD payload: the plugin issues its QUERY_PD on the
	 * holder's dup'd cdev fd and mallocs the source FW pdn schema
	 * into @plugin_blob. A provider with no per-PD state (rxe) yields
	 * an empty blob and the PD restores handle-only. We attach any
	 * bytes onto the entry and free them after the write.
	 */
	rc = rdma_dispatch_dump_uobj_pd(uf->criu_driver, uf->ibdev, uf->kernel_driver_id, uf->holder_uctx_fd,
					e->has_ufile_handle ? e->ufile_handle : 0, uf->pid, &plugin_blob);
	if (rc) {
		pr_err("uobj DAG: per-PD dispatch failed for pdn=%u on ibdev=%s handle=%u: %d (%s)\n", e->restrack_id,
		       uf->ibdev, e->has_ufile_handle ? e->ufile_handle : 0, rc, strerror(rc < 0 ? -rc : rc));
		free(plugin_blob.data);
		return (w->err = -1);
	}

	if (plugin_blob.data && plugin_blob.len > 0) {
		pe.has_plugin_blob = true;
		pe.plugin_blob = plugin_blob;
	}

	if (uobj_emit(w, uf, &pe) < 0) {
		pr_err("uobj DAG: capture(pack) failed for PD pdn=%u on ibdev=%s\n", e->restrack_id, uf->ibdev);
		free(plugin_blob.data);
		return (w->err = -1);
	}

	free(plugin_blob.data);

	/*
	 * Remember pdn -> ufile so the MR walk (which sees only the parent
	 * pdn, no ctxn) can join each MR to this same context.
	 */
	if (uobj_ibdev_pd_map_add(w->ib, e->restrack_id, uf) < 0)
		return (w->err = -1);

	w->n_emitted++;
	return 0;
}

/*
 * MR callback: join to the owning ufile through the parent pdn (MRs
 * carry no ctxn in NLDEV), QUERY_MR the holder's cdev for the fields
 * NLDEV omits, and emit one R3UT_MR entry with a R3XR_PARENT_PD xref.
 */
static int uobj_mr_cb(const struct rdma_nl_res_entry *e, void *arg)
{
	struct uobj_walk_ctx *w = arg;
	struct rdma_dumped_ufile *uf;
	struct rdma_query_mr_resp resp;
	RdmaUobjEntry pe;
	RdmaMrAttrs attrs;
	RdmaUobjXref xref;
	RdmaUobjXref *xrefs[1];
	bool has_dmabuf_index = false;
	uint32_t dmabuf_index = 0;
	int rc;

	if (!e->has_restrack_id || !e->mr.has_pdn) {
		w->n_dropped++;
		return 0;
	}
	uf = uobj_ibdev_ufile_by_pdn(w->ib, e->mr.pdn);
	if (!uf) {
		/* Parent PD not in-tree (kernel/other-ucontext MR): drop. */
		w->n_dropped++;
		return 0;
	}

	/*
	 * ufile_handle is both the QUERY_MR target and the value restore
	 * reinstalls the uobject at; without it (pre-K8a kernel) the MR is
	 * unrestorable, so fail the dump rather than emit a dead entry.
	 */
	if (!e->has_ufile_handle) {
		pr_err("uobj DAG: MR mrn=%u on ibdev=%s (pdn=%u) has no RES_HANDLE "
		       "(kernel pre-K8a); cannot restore\n",
		       e->restrack_id, w->ib->ibdev, e->mr.pdn);
		return (w->err = -1);
	}
	if (uf->holder_uctx_fd < 0) {
		pr_err("uobj DAG: MR mrn=%u on ibdev=%s has no holder cdev fd (dup failed at dump); "
		       "cannot QUERY_MR\n",
		       e->restrack_id, w->ib->ibdev);
		return (w->err = -1);
	}

	rc = rdma_send_query_mr(uf->holder_uctx_fd, uf->kernel_driver_id, e->ufile_handle, &resp);
	if (rc) {
		pr_err("uobj DAG: QUERY_MR handle=%u on ibdev=%s driver=%u failed: %d (%s)\n", e->ufile_handle,
		       w->ib->ibdev, uf->kernel_driver_id, rc, strerror(rc < 0 ? -rc : rc));
		return (w->err = -1);
	}

	/*
	 * If this MR is DMA-BUF-backed, record its buffer and then separate
	 * the MR from it. The record is how the restore side finds the
	 * recreated buffer to bind to; the separation is what makes the
	 * device state worth saving at all, since the DMA addresses in the
	 * MR's translations name the exporter's memory and cannot be
	 * reproduced anywhere else.
	 *
	 * Unbinding is criu's job, not the application's. A process being
	 * checkpointed has no reason to know it is being checkpointed, and
	 * an MR left bound is saved describing memory that will be gone --
	 * and comes back as a live mkey, which the device then refuses to
	 * re-point.
	 */
	rc = rdma_export_mr_dmabuf_fd(uf->holder_uctx_fd, uf->kernel_driver_id, e->ufile_handle);
	if (rc >= 0) {
		int dmabuf_fd = rc; /* rc is reused for the unbind below */

		pr_debug("uobj DAG: MR handle=%u on ibdev=%s is dma-buf backed, exported fd=%d\n",
			 e->ufile_handle, w->ib->ibdev, dmabuf_fd);
		if (dmabuf_fds_append(dmabuf_fd, &dmabuf_index))
			return (w->err = -1);
		has_dmabuf_index = true;
		/* Left open, and inheritable -- see DMABUF_FDS_IMG above. */
		if (fcntl(dmabuf_fd, F_SETFD, 0))
			pr_perror("uobj DAG: clear CLOEXEC on exported dma-buf fd %d", dmabuf_fd);

		rc = rdma_send_unbind_dmabuf_mr(uf->holder_uctx_fd, uf->kernel_driver_id,
						e->ufile_handle);
		if (rc) {
			pr_err("uobj DAG: UNBIND_DMABUF handle=%u on ibdev=%s failed: %d (%s)\n",
			       e->ufile_handle, w->ib->ibdev, rc, strerror(-rc));
			return (w->err = -1);
		}
		rdma_note_unbound_mr(uf->holder_uctx_fd, uf->kernel_driver_id, e->ufile_handle, dmabuf_fd,
				     dmabuf_index, w->ib->ibdev);
		pr_debug("uobj DAG: MR handle=%u unbound from its dma-buf\n", e->ufile_handle);
	} else if (rc != -EOPNOTSUPP) {
		pr_err("uobj DAG: MR_EXPORT_DMABUF_FD handle=%u on ibdev=%s failed: %d (%s)\n",
		       e->ufile_handle, w->ib->ibdev, rc, strerror(-rc));
		return (w->err = -1);
	}

	rdma_uobj_entry__init(&pe);
	pe.hw_driver_id = uf->criu_driver;
	pe.type = R3_UOBJ_TYPE__R3UT_MR;
	pe.has_restrack_id = true;
	pe.restrack_id = e->restrack_id;
	pe.has_ufile_handle = true;
	pe.ufile_handle = e->ufile_handle;

	rdma_mr_attrs__init(&attrs);
	attrs.has_virt_addr = true;
	attrs.virt_addr = resp.user_addr;
	attrs.has_length = true;
	attrs.length = resp.length;
	attrs.has_access_flags = true;
	attrs.access_flags = resp.access_flags;
	attrs.has_lkey = true;
	attrs.lkey = resp.lkey;
	attrs.has_rkey = true;
	attrs.rkey = resp.rkey;
	attrs.has_iova = true;
	attrs.iova = resp.iova;
	if (has_dmabuf_index) {
		attrs.has_dmabuf_index = true;
		attrs.dmabuf_index = dmabuf_index;
	}
	pe.mr = &attrs;

	rdma_uobj_xref__init(&xref);
	xref.role = R3_XREF_ROLE__R3XR_PARENT_PD;
	xref.target_type = R3_UOBJ_TYPE__R3UT_PD;
	xref.target_restrack_id = e->mr.pdn;
	xrefs[0] = &xref;
	pe.n_xref = 1;
	pe.xref = xrefs;

	if (uobj_emit(w, uf, &pe) < 0) {
		pr_err("uobj DAG: capture(pack) failed for MR mrn=%u\n",
		       e->restrack_id);
		return (w->err = -1);
	}

	w->n_emitted++;
	return 0;
}

/*
 * CQ callback: direct CTXN join (like PD), then hand off to the owning
 * plugin for the driver-private per-CQ state NLDEV can't express (rxe:
 * the ring mmap vm_pgoff, via QUERY_CQ). Emits one R3UT_CQ entry with
 * the hw-agnostic cqe_count (RES_CQE) plus whatever comp_vector/flags
 * the plugin fills, and the plugin's opaque byte blob.
 */
static int uobj_cq_cb(const struct rdma_nl_res_entry *e, void *arg)
{
	struct uobj_walk_ctx *w = arg;
	struct rdma_dumped_ufile *uf;
	ProtobufCBinaryData plugin_blob = {};
	struct rdma_uobj_events ev;
	RdmaUobjEntry pe;
	RdmaCqAttrs attrs;
	int rc;

	if (!e->has_ctxn || !e->has_restrack_id) {
		w->n_dropped++;
		return 0;
	}
	uf = uobj_ibdev_ufile_by_ctxn(w->ib, e->ctxn);
	if (!uf) {
		w->n_dropped++;
		return 0;
	}

	/*
	 * ufile_handle is both the QUERY_CQ target and the value restore
	 * reinstalls the CQ at; without it (pre-K8a kernel) the CQ is
	 * unrestorable, so fail the dump rather than emit a dead entry.
	 */
	if (!e->has_ufile_handle) {
		pr_err("uobj DAG: CQ cqn=%u on ibdev=%s ctxn=%u has no RES_HANDLE "
		       "(kernel pre-K8a); cannot restore\n",
		       e->restrack_id, w->ib->ibdev, e->ctxn);
		return (w->err = -1);
	}
	if (uf->holder_uctx_fd < 0) {
		pr_err("uobj DAG: CQ cqn=%u on ibdev=%s has no holder cdev fd (dup failed at dump); "
		       "cannot QUERY_CQ\n",
		       e->restrack_id, w->ib->ibdev);
		return (w->err = -1);
	}

	rdma_uobj_entry__init(&pe);
	pe.hw_driver_id = uf->criu_driver;
	pe.type = R3_UOBJ_TYPE__R3UT_CQ;
	pe.has_restrack_id = true;
	pe.restrack_id = e->restrack_id;
	pe.has_ufile_handle = true;
	pe.ufile_handle = e->ufile_handle;

	rdma_cq_attrs__init(&attrs);
	attrs.has_cqe_count = true;
	attrs.cqe_count = e->cq.cqe;
	pe.cq = &attrs;

	/* Rewritten at emit from the state read after the suspend. */
	if (uobj_capture_events(uf, R3_UOBJ_TYPE__R3UT_CQ, e->ufile_handle, &ev))
		return (w->err = -1);
	uobj_cq_set_events(&attrs, &ev);

	/*
	 * Per-driver CQ payload: the plugin issues its QUERY_CQ on the
	 * holder's dup'd cdev fd, fills comp_vector/flags in @attrs, and
	 * mallocs its ring-vm_pgoff schema into @plugin_blob. We attach
	 * those bytes onto the entry and free them after the write.
	 */
	rc = rdma_dispatch_dump_uobj_cq(uf->criu_driver, uf->ibdev, uf->kernel_driver_id, uf->holder_uctx_fd,
					e->ufile_handle, uf->pid, &attrs, &plugin_blob);
	if (rc) {
		pr_err("uobj DAG: per-CQ dispatch failed for cqn=%u on ibdev=%s handle=%u: %d (%s)\n", e->restrack_id,
		       w->ib->ibdev, e->ufile_handle, rc, strerror(rc < 0 ? -rc : rc));
		free(plugin_blob.data);
		return (w->err = -1);
	}

	if (plugin_blob.data && plugin_blob.len > 0) {
		pe.has_plugin_blob = true;
		pe.plugin_blob = plugin_blob;
	}

	if (uobj_emit(w, uf, &pe) < 0) {
		pr_err("uobj DAG: capture(pack) failed for CQ cqn=%u\n",
		       e->restrack_id);
		free(plugin_blob.data);
		return (w->err = -1);
	}

	free(plugin_blob.data);
	w->n_emitted++;
	return 0;
}

/*
 * SRQ callback: join to the owning ufile through the parent pdn (the
 * entry has no ctxn), read the sizes and the armed limit with the
 * standard QUERY_SRQ, and hand off to the owning plugin for the queue
 * state. Emits one R3UT_SRQ entry with a R3XR_PARENT_PD xref, and
 * records the SRQ for the QP walk to bind QPs to.
 *
 * Only basic SRQs restore: an XRC SRQ needs an XRC domain and a tag
 * matching SRQ needs its tag state, neither of which can be restored.
 */
static int uobj_srq_cb(const struct rdma_nl_res_entry *e, void *arg)
{
	struct uobj_walk_ctx *w = arg;
	struct rdma_dumped_ufile *uf;
	struct ib_uverbs_query_srq_resp resp;
	ProtobufCBinaryData plugin_blob = {};
	struct rdma_uobj_events ev;
	RdmaUobjEntry pe;
	RdmaSrqAttrs attrs;
	RdmaUobjXref xref;
	RdmaUobjXref *xrefs[1];
	int rc;

	if (!e->has_restrack_id || !e->srq.has_pdn) {
		w->n_dropped++;
		return 0;
	}
	uf = uobj_ibdev_ufile_by_pdn(w->ib, e->srq.pdn);
	if (!uf) {
		w->n_dropped++;
		return 0;
	}

	if (e->srq.srq_type != 0 /* IB_SRQT_BASIC */) {
		pr_err("uobj DAG: SRQ srqn=%u on ibdev=%s is of type %u; only basic SRQs can be restored\n",
		       e->restrack_id, w->ib->ibdev, e->srq.srq_type);
		return (w->err = -1);
	}
	if (!e->has_ufile_handle) {
		pr_err("uobj DAG: SRQ srqn=%u on ibdev=%s (pdn=%u) has no RES_HANDLE; cannot restore\n",
		       e->restrack_id, w->ib->ibdev, e->srq.pdn);
		return (w->err = -1);
	}
	if (uf->holder_uctx_fd < 0) {
		pr_err("uobj DAG: SRQ srqn=%u on ibdev=%s has no holder cdev fd (dup failed at dump); "
		       "cannot QUERY_SRQ\n",
		       e->restrack_id, w->ib->ibdev);
		return (w->err = -1);
	}

	rc = rdma_send_query_srq(uf->holder_uctx_fd, e->ufile_handle, &resp);
	if (rc) {
		pr_err("uobj DAG: QUERY_SRQ(handle=%u) on ibdev=%s failed: %d (%s)\n", e->ufile_handle,
		       w->ib->ibdev, rc, strerror(-rc));
		return (w->err = -1);
	}

	rdma_uobj_entry__init(&pe);
	pe.hw_driver_id = uf->criu_driver;
	pe.type = R3_UOBJ_TYPE__R3UT_SRQ;
	pe.has_restrack_id = true;
	pe.restrack_id = e->restrack_id;
	pe.has_ufile_handle = true;
	pe.ufile_handle = e->ufile_handle;

	rdma_srq_attrs__init(&attrs);
	attrs.has_srq_type = true;
	attrs.srq_type = e->srq.srq_type;
	attrs.has_max_wr = true;
	attrs.max_wr = resp.max_wr;
	attrs.has_max_sge = true;
	attrs.max_sge = resp.max_sge;
	attrs.has_limit = true;
	attrs.limit = resp.srq_limit;
	pe.srq = &attrs;

	/* Rewritten at emit from the state read after the suspend. */
	if (uobj_capture_events(uf, R3_UOBJ_TYPE__R3UT_SRQ, e->ufile_handle, &ev))
		return (w->err = -1);
	uobj_srq_set_events(&attrs, &ev);

	rc = rdma_dispatch_dump_uobj_srq(uf->criu_driver, uf->ibdev, uf->kernel_driver_id, uf->holder_uctx_fd,
					 e->ufile_handle, uf->pid, &attrs, &plugin_blob);
	if (rc) {
		pr_err("uobj DAG: per-SRQ dispatch failed for srqn=%u on ibdev=%s handle=%u: %d (%s)\n",
		       e->restrack_id, w->ib->ibdev, e->ufile_handle, rc, strerror(rc < 0 ? -rc : rc));
		free(plugin_blob.data);
		return (w->err = -1);
	}
	if (plugin_blob.data && plugin_blob.len > 0) {
		pe.has_plugin_blob = true;
		pe.plugin_blob = plugin_blob;
	}

	rdma_uobj_xref__init(&xref);
	xref.role = R3_XREF_ROLE__R3XR_PARENT_PD;
	xref.target_type = R3_UOBJ_TYPE__R3UT_PD;
	xref.target_restrack_id = e->srq.pdn;
	xrefs[0] = &xref;
	pe.n_xref = 1;
	pe.xref = xrefs;

	rc = uobj_emit(w, uf, &pe);
	free(plugin_blob.data);
	if (rc < 0) {
		pr_err("uobj DAG: capture(pack) failed for SRQ srqn=%u\n", e->restrack_id);
		return -1;
	}

	if (uobj_ibdev_srq_map_add(w->ib, e->restrack_id, uf, e->srq.has_qps) < 0)
		return (w->err = -1);

	w->n_emitted++;
	return 0;
}

/*
 * QP callback: join to the owning ufile through the parent pdn (QPs,
 * like MRs, carry no ctxn in NLDEV), and emit one R3UT_QP entry from
 * the hw-agnostic identity NLDEV surfaces (type/state/qpn/psns/port),
 * the create-time cap (from the plugin, or else the standard QUERY_QP
 * verb's init_attr->cap), plus three typed xrefs: R3XR_PARENT_PD (RES_PDN),
 * R3XR_SEND_CQ (RES_SEND_CQN) and R3XR_RECV_CQ (RES_RECV_CQN). The
 * owning plugin then supplies the driver-private per-QP wire state NLDEV
 * can't express (rxe: AV, PSN bases, live cursors, ssn, transport knobs
 * and the SQ/RQ ring mmap offsets) plus the async-event user_handle, via
 * QUERY_QP, packed into the entry's opaque plugin_blob.
 *
 * A QP with a parent PD not in-tree is dropped (kernel/other-ucontext
 * QP). A QP whose owning ufile is in-tree but which is missing a
 * restore prerequisite -- the ufile handle, either CQ-binding restrack
 * id (needs the kernel patch that emits RES_SEND_CQN / RES_RECV_CQN),
 * or the holder cdev fd QUERY_QP needs -- fails the dump, surfacing the
 * requirement here rather than as a mid-restore -ENOENT.
 */
static int uobj_qp_cb(const struct rdma_nl_res_entry *e, void *arg)
{
	struct uobj_walk_ctx *w = arg;
	struct rdma_dumped_ufile *uf;
	struct ib_uverbs_query_qp_resp qp_resp;
	ProtobufCBinaryData plugin_blob = {};
	struct rdma_uobj_events ev;
	struct uobj_srq_ref *srq = NULL;
	RdmaUobjEntry pe;
	RdmaQpAttrs attrs;
	RdmaQpCap cap;
	RdmaUobjXref xr_pd, xr_scq, xr_rcq, xr_srq;
	RdmaUobjXref *xrefs[4];
	int rc;

	if (!e->qp.has_pdn) {
		w->n_dropped++;
		return 0;
	}
	uf = uobj_ibdev_ufile_by_pdn(w->ib, e->qp.pdn);
	if (!uf) {
		/* Parent PD not in-tree (kernel/other-ucontext QP): drop. */
		w->n_dropped++;
		return 0;
	}

	if (e->qp.has_srqn) {
		srq = uobj_ibdev_srq_by_srqn(w->ib, e->qp.srqn);
		if (!srq || srq->uf != uf) {
			pr_err("uobj DAG: QP lqpn=%u on ibdev=%s receives on SRQ srqn=%u, which is not an SRQ "
			       "of its context\n",
			       e->qp.lqpn, w->ib->ibdev, e->qp.srqn);
			return (w->err = -1);
		}
		srq->named = true;
	}

	if (!e->has_ufile_handle) {
		pr_err("uobj DAG: QP lqpn=%u on ibdev=%s (pdn=%u) has no RES_HANDLE "
		       "(kernel pre-K8a); cannot restore\n",
		       e->qp.lqpn, w->ib->ibdev, e->qp.pdn);
		return (w->err = -1);
	}
	if (!e->qp.has_send_cqn || !e->qp.has_recv_cqn) {
		pr_err("uobj DAG: QP lqpn=%u on ibdev=%s (pdn=%u) missing RES_%s_CQN "
		       "(kernel lacks the QP CQ-binding NLDEV attrs); cannot resolve "
		       "the SEND_CQ/RECV_CQ handles RESTORE_QP requires\n",
		       e->qp.lqpn, w->ib->ibdev, e->qp.pdn, e->qp.has_send_cqn ? "RECV" : "SEND");
		return (w->err = -1);
	}
	if (uf->holder_uctx_fd < 0) {
		pr_err("uobj DAG: QP lqpn=%u on ibdev=%s has no holder cdev fd (dup failed at dump); "
		       "cannot QUERY_QP\n",
		       e->qp.lqpn, w->ib->ibdev);
		return (w->err = -1);
	}

	if (uobj_capture_events(uf, R3_UOBJ_TYPE__R3UT_QP, e->ufile_handle, &ev))
		return (w->err = -1);

	rdma_uobj_entry__init(&pe);
	pe.hw_driver_id = uf->criu_driver;
	pe.type = R3_UOBJ_TYPE__R3UT_QP;
	pe.has_ufile_handle = true;
	pe.ufile_handle = e->ufile_handle;
	/* QP has no NLDEV restrack id of its own: an xref source, never a target. */

	rdma_qp_attrs__init(&attrs);
	attrs.has_qp_type = true;
	attrs.qp_type = e->qp.qp_type;
	attrs.has_state = true;
	attrs.state = e->qp.qp_state;
	attrs.has_qp_num = true;
	attrs.qp_num = e->qp.lqpn;
	if (e->qp.has_rqpn) {
		attrs.has_dest_qp_num = true;
		attrs.dest_qp_num = e->qp.rqpn;
	}
	if (e->qp.has_sq_psn) {
		attrs.has_sq_psn = true;
		attrs.sq_psn = e->qp.sq_psn;
	}
	if (e->qp.has_rq_psn) {
		attrs.has_rq_psn = true;
		attrs.rq_psn = e->qp.rq_psn;
	}
	if (e->qp.has_port) {
		attrs.has_port_num = true;
		attrs.port_num = e->qp.port;
	}
	uobj_qp_set_events(&attrs, &ev);
	pe.qp = &attrs;

	rdma_qp_cap__init(&cap);
	attrs.cap = &cap;

	/*
	 * Per-driver QP payload: the plugin issues its QUERY_QP on the
	 * holder's dup'd cdev fd, fills the hw-agnostic user_handle in
	 * @attrs, and mallocs its wire-state schema into @plugin_blob. We
	 * attach those bytes onto the entry and free them after the write.
	 * A plugin whose query already sizes the rings fills all of @cap.
	 */
	rc = rdma_dispatch_dump_uobj_qp(uf->criu_driver, uf->ibdev, uf->kernel_driver_id, uf->holder_uctx_fd,
					e->ufile_handle, uf->pid, &attrs, &plugin_blob);
	if (rc) {
		pr_err("uobj DAG: per-QP dispatch failed for lqpn=%u on ibdev=%s handle=%u: %d (%s)\n", e->qp.lqpn,
		       w->ib->ibdev, e->ufile_handle, rc, strerror(rc < 0 ? -rc : rc));
		free(plugin_blob.data);
		return (w->err = -1);
	}

	/*
	 * Otherwise the create-time cap RESTORE_QP needs to size the
	 * recreated QP's rings comes from the standard QUERY_QP verb on the
	 * holder's dup'd cdev (init_attr->cap); NLDEV does not surface it.
	 */
	if (!cap.has_max_send_wr && !cap.has_max_recv_wr && !cap.has_max_send_sge && !cap.has_max_recv_sge &&
	    !cap.has_max_inline_data) {
		rc = rdma_send_query_qp(uf->holder_uctx_fd, e->ufile_handle, &qp_resp);
		if (rc) {
			pr_err("uobj DAG: QUERY_QP(handle=%u) on ibdev=%s failed: %d (%s)\n", e->ufile_handle,
			       w->ib->ibdev, rc, strerror(rc < 0 ? -rc : rc));
			free(plugin_blob.data);
			return (w->err = -1);
		}
		cap.has_max_send_wr = true;
		cap.max_send_wr = qp_resp.max_send_wr;
		cap.has_max_recv_wr = true;
		cap.max_recv_wr = qp_resp.max_recv_wr;
		cap.has_max_send_sge = true;
		cap.max_send_sge = qp_resp.max_send_sge;
		cap.has_max_recv_sge = true;
		cap.max_recv_sge = qp_resp.max_recv_sge;
		cap.has_max_inline_data = true;
		cap.max_inline_data = qp_resp.max_inline_data;
	} else if (!cap.has_max_send_wr || !cap.has_max_recv_wr || !cap.has_max_send_sge || !cap.has_max_recv_sge ||
		   !cap.has_max_inline_data) {
		pr_err("uobj DAG: plugin filled only part of the cap for QP lqpn=%u on ibdev=%s handle=%u\n",
		       e->qp.lqpn, w->ib->ibdev, e->ufile_handle);
		free(plugin_blob.data);
		return (w->err = -1);
	}

	if (plugin_blob.data && plugin_blob.len > 0) {
		pe.has_plugin_blob = true;
		pe.plugin_blob = plugin_blob;
	}

	rdma_uobj_xref__init(&xr_pd);
	xr_pd.role = R3_XREF_ROLE__R3XR_PARENT_PD;
	xr_pd.target_type = R3_UOBJ_TYPE__R3UT_PD;
	xr_pd.target_restrack_id = e->qp.pdn;

	rdma_uobj_xref__init(&xr_scq);
	xr_scq.role = R3_XREF_ROLE__R3XR_SEND_CQ;
	xr_scq.target_type = R3_UOBJ_TYPE__R3UT_CQ;
	xr_scq.target_restrack_id = e->qp.send_cqn;

	rdma_uobj_xref__init(&xr_rcq);
	xr_rcq.role = R3_XREF_ROLE__R3XR_RECV_CQ;
	xr_rcq.target_type = R3_UOBJ_TYPE__R3UT_CQ;
	xr_rcq.target_restrack_id = e->qp.recv_cqn;

	xrefs[0] = &xr_pd;
	xrefs[1] = &xr_scq;
	xrefs[2] = &xr_rcq;
	pe.n_xref = 3;
	if (srq) {
		rdma_uobj_xref__init(&xr_srq);
		xr_srq.role = R3_XREF_ROLE__R3XR_SRQ;
		xr_srq.target_type = R3_UOBJ_TYPE__R3UT_SRQ;
		xr_srq.target_restrack_id = srq->srqn;
		xrefs[pe.n_xref++] = &xr_srq;
	}
	pe.xref = xrefs;

	if (uobj_emit(w, uf, &pe) < 0) {
		pr_err("uobj DAG: capture(pack) failed for QP lqpn=%u\n",
		       e->qp.lqpn);
		free(plugin_blob.data);
		return (w->err = -1);
	}

	free(plugin_blob.data);
	w->n_emitted++;
	return 0;
}

struct devidx_resolver {
	struct list_head *ibdevs;
};

static int devidx_resolver_cb(uint32_t dev_index, const char *ibdev, void *arg)
{
	struct devidx_resolver *r = arg;
	struct uobj_ibdev *ib = uobj_ibdev_find(r->ibdevs, ibdev);

	if (ib) {
		ib->dev_index = dev_index;
		ib->has_dev_index = true;
	}
	return 0;
}

int rdma_capture_uobj_dag(void)
{
	struct rdma_dumped_ufile *uf;
	struct uobj_ibdev *ib, *ib_next;
	struct rdma_held_ibdev *held;
	LIST_HEAD(ibdevs);
	int ret = -1;

	if (list_empty(&rdma_dumped_ufiles)) {
		pr_debug("uobj DAG: no in-tree uverbs contexts, skipping per-uobject discovery\n");
		return 0;
	}

	/*
	 * 1. Group dumped ufiles by ibdev. Each per-ibdev bucket carries
	 * the in-tree ufile list the PD walk joins against by ctxn.
	 */
	list_for_each_entry(uf, &rdma_dumped_ufiles, link) {
		void *p;

		ib = uobj_ibdev_get_or_add(&ibdevs, uf->ibdev);
		if (!ib)
			goto out;
		p = xrealloc(ib->ufiles, (ib->n_ufiles + 1) * sizeof(*ib->ufiles));
		if (!p)
			goto out;
		ib->ufiles = p;
		ib->ufiles[ib->n_ufiles++] = uf;
	}

	/* 2. Resolve dev_index per ibdev (NLDEV walks need the index). */
	{
		struct devidx_resolver r = { .ibdevs = &ibdevs };

		if (rdma_nl_for_each_ibdev(devidx_resolver_cb, &r) < 0) {
			pr_err("uobj DAG: ibdev enumeration failed\n");
			goto out;
		}
	}

	/*
	 * 3. Per-ibdev walk: PDs first (their pdn -> ufile map is the join
	 * key the SRQ, QP and MR walks resolve parents against), then CQs,
	 * SRQs, QPs, the fence, and MRs last. The walk
	 * runs before the datapath freeze, so the QP NLDEV fill's firmware
	 * QUERY_QP and CRIU's per-QP cap query hit a live command ring; the
	 * built entries are packed into the capture list (ufile_id deferred)
	 * and serialized later by rdma_emit_uobj_dag().
	 */
	list_for_each_entry(ib, &ibdevs, link) {
		struct uobj_walk_ctx w = { .ib = ib };
		int pd_emitted, pd_dropped;
		int cq_emitted, cq_dropped;
		int srq_emitted, srq_dropped;
		int qp_emitted, qp_dropped;
		int r;

		if (!ib->has_dev_index) {
			pr_err("uobj DAG: ibdev '%s' had no dev_index (disappeared between dump and uobj walk?); "
			       "aborting\n",
			       ib->ibdev);
			goto out;
		}

		r = rdma_nl_for_each_resource(ib->dev_index, ib->ibdev, RDMA_NL_RES_PD, uobj_pd_cb, &w);
		if (r < 0 || w.err) {
			pr_err("uobj DAG: pd walk failed on ibdev '%s' (idx=%u): r=%d err=%d\n", ib->ibdev,
			       ib->dev_index, r, w.err);
			goto out;
		}
		pd_emitted = w.n_emitted;
		pd_dropped = w.n_dropped;
		w.n_emitted = w.n_dropped = 0;

		/* CQs join by ctxn like PDs, with no pdn dependency. */
		r = rdma_nl_for_each_resource(ib->dev_index, ib->ibdev, RDMA_NL_RES_CQ, uobj_cq_cb, &w);
		if (r < 0 || w.err) {
			pr_err("uobj DAG: cq walk failed on ibdev '%s' (idx=%u): r=%d err=%d\n", ib->ibdev,
			       ib->dev_index, r, w.err);
			goto out;
		}
		cq_emitted = w.n_emitted;
		cq_dropped = w.n_dropped;
		w.n_emitted = w.n_dropped = 0;

		/* SRQs join by pdn, and the QP walk binds QPs to them. */
		r = rdma_nl_for_each_resource(ib->dev_index, ib->ibdev, RDMA_NL_RES_SRQ, uobj_srq_cb, &w);
		if (r < 0 || w.err) {
			pr_err("uobj DAG: srq walk failed on ibdev '%s' (idx=%u): r=%d err=%d\n", ib->ibdev,
			       ib->dev_index, r, w.err);
			goto out;
		}
		srq_emitted = w.n_emitted;
		srq_dropped = w.n_dropped;
		w.n_emitted = w.n_dropped = 0;

		/*
		 * QPs join by pdn, so the PD walk must precede them; their
		 * SEND_CQ/RECV_CQ xref targets are CQ entries, but image order
		 * is immaterial (restore topo-sorts via the xref graph). They
		 * come before the MRs because the per-QP dispatch is where a
		 * plugin waits for each QP to finish what it has sent: nothing
		 * may still be reading an MR when the MR walk unbinds it.
		 */
		r = rdma_nl_for_each_resource(ib->dev_index, ib->ibdev, RDMA_NL_RES_QP, uobj_qp_cb, &w);
		if (r < 0 || w.err) {
			pr_err("uobj DAG: qp walk failed on ibdev '%s' (idx=%u): r=%d err=%d\n", ib->ibdev,
			       ib->dev_index, r, w.err);
			goto out;
		}
		qp_emitted = w.n_emitted;
		qp_dropped = w.n_dropped;
		w.n_emitted = w.n_dropped = 0;

		for (size_t i = 0; i < ib->n_srq_map; i++) {
			if (!ib->srq_map[i].has_qps || ib->srq_map[i].named)
				continue;
			pr_err("uobj DAG: SRQ srqn=%u on ibdev=%s has QPs, but no QP entry names it (the kernel "
			       "does not report RES_SRQN on QPs); cannot bind its QPs on restore\n",
			       ib->srq_map[i].srqn, ib->ibdev);
			goto out;
		}

		/*
		 * Hold peers' traffic off this ibdev before the MR walk unbinds
		 * DMA-BUF MRs their writes would otherwise land on. Not earlier:
		 * the QPs above had to see their own traffic acknowledged, and
		 * a fence drops the ACKs too.
		 */
		held = rdma_hold_ibdev(ib->ufiles[0]->criu_driver, ib->ibdev);
		if (!held) {
			pr_err("uobj DAG: out of memory recording ibdev '%s' for rollback\n", ib->ibdev);
			goto out;
		}
		r = rdma_dispatch_fence_ibdev(ib->ufiles[0]->criu_driver, ib->ibdev, false);
		if (r < 0 && r != -ENOTSUP) {
			pr_err("uobj DAG: fence of ibdev '%s' failed: %d\n", ib->ibdev, r);
			goto out;
		}
		if (r == 0)
			held->fenced = true;

		r = rdma_nl_for_each_resource(ib->dev_index, ib->ibdev, RDMA_NL_RES_MR, uobj_mr_cb, &w);
		if (r < 0 || w.err) {
			pr_err("uobj DAG: mr walk failed on ibdev '%s' (idx=%u): r=%d err=%d\n", ib->ibdev,
			       ib->dev_index, r, w.err);
			goto out;
		}

		pr_info("uobj DAG: ibdev=%s pd(emitted=%d dropped=%d) mr(emitted=%d dropped=%d) "
			"cq(emitted=%d dropped=%d) srq(emitted=%d dropped=%d) qp(emitted=%d dropped=%d) "
			"(in-tree-ufiles=%zu)\n",
			ib->ibdev, pd_emitted, pd_dropped, w.n_emitted, w.n_dropped, cq_emitted, cq_dropped,
			srq_emitted, srq_dropped, qp_emitted, qp_dropped, ib->n_ufiles);
	}

	ret = 0;
out:
	list_for_each_entry_safe(ib, ib_next, &ibdevs, link) {
		list_del(&ib->link);
		xfree(ib->ufiles);
		xfree(ib->pd_map);
		xfree(ib->srq_map);
		xfree(ib);
	}
	/*
	 * Keep the ufile records and their holder cdev dups: emit reads each
	 * one's uvfe_id, back-filled by dump_uverbsfile() after this returns,
	 * and dump_async_eventfile() peeks each context's queued async events
	 * through its dup. Emit drops both.
	 */
	if (ret) {
		rdma_drop_captured_uobjs();
		rdma_drop_dumped_ufiles();
	}
	return ret;
}

int rdma_capture_event_state(void)
{
	struct rdma_dumped_ufile *uf;
	struct rdma_captured_uobj *c;
	int rc;

	list_for_each_entry(uf, &rdma_dumped_ufiles, link) {
		rc = rdma_query_default_async(uf, &uf->default_async_file_id);
		if (rc) {
			pr_err("uobj DAG: CHECKPOINT_QUERY_DEFAULT_ASYNC on ibdev=%s ctxn=%u failed: %s\n", uf->ibdev,
			       uf->ctxn, strerror(-rc));
			return -1;
		}
	}

	list_for_each_entry(c, &rdma_captured_uobjs, link) {
		const char *what = uobj_event_obj_name(c->type);

		if (!what)
			continue;
		if (uobj_capture_events(c->uf, c->type, c->handle, &c->ev))
			return -1;
		c->has_ev = true;
		pr_info("uobj DAG: %s handle=%u ibdev=%s ctxn=%u events: async_file_id=%u comp_channel_id=%u "
			"async_reported=%u comp_reported=%u async_queued=%u comp_queued=%u\n",
			what, c->handle, c->uf->ibdev, c->uf->ctxn, c->ev.async_file_id, c->ev.comp_channel_id,
			c->ev.async_events_reported, c->ev.comp_events_reported, c->ev.async_events_queued,
			c->ev.comp_events_queued);
	}
	return 0;
}

static bool uobj_has_event_file(const struct rdma_dumped_ufile *uf, uint32_t event_file_id, bool comp_channel)
{
	for (size_t i = 0; i < uf->n_event_files; i++)
		if (uf->event_files[i].event_file_id == event_file_id &&
		    uf->event_files[i].comp_channel == comp_channel)
			return true;
	return false;
}

/*
 * Every event file a context or its objects name must be in the image.
 * One no fd carries was closed while the kernel still delivers to it:
 * its events pile up unread, and restore would have nothing to bind the
 * objects to. Reports every one, then fails.
 */
static int uobj_check_event_files(void)
{
	struct rdma_dumped_ufile *uf;
	struct rdma_captured_uobj *c;
	int ret = 0;

	list_for_each_entry(uf, &rdma_dumped_ufiles, link) {
		if (!uf->has_uvfe_id || !uf->default_async_file_id ||
		    uobj_has_event_file(uf, uf->default_async_file_id, false))
			continue;
		pr_err("uobj DAG: ibdev=%s ctxn=%u: the default async event file, event_file_id %u, has no fd in the "
		       "dumped tree; refusing to dump a context whose events go to a file nothing can read\n",
		       uf->ibdev, uf->ctxn, uf->default_async_file_id);
		ret = -1;
	}

	list_for_each_entry(c, &rdma_captured_uobjs, link) {
		const char *what = uobj_event_obj_name(c->type);

		if (!c->has_ev)
			continue;
		if (!uobj_has_event_file(c->uf, c->ev.async_file_id, false)) {
			pr_err("uobj DAG: %s handle=%u on ibdev=%s ctxn=%u reports to async event file event_file_id "
			       "%u, which has no fd in the dumped tree; refusing to dump\n",
			       what, c->handle, c->uf->ibdev, c->uf->ctxn, c->ev.async_file_id);
			ret = -1;
		}
		if (c->ev.comp_channel_id && !uobj_has_event_file(c->uf, c->ev.comp_channel_id, true)) {
			pr_err("uobj DAG: CQ handle=%u on ibdev=%s ctxn=%u is on completion channel event_file_id %u, "
			       "which has no fd in the dumped tree; refusing to dump\n",
			       c->handle, c->uf->ibdev, c->uf->ctxn, c->ev.comp_channel_id);
			ret = -1;
		}
	}
	return ret;
}

/*
 * Emit phase: serialize the captured uobjects to rdma_uobj.img, binding
 * each entry's ufile_id from its ufile's now-assigned uvfe_id (back-
 * filled by dump_uverbsfile() during file collection), and each CQ's,
 * QP's and SRQ's event state from rdma_capture_event_state(). Order-
 * insensitive, runs after the memory snapshot and before SAVE. Drains
 * the capture + ufile lists.
 */
int rdma_emit_uobj_dag(void)
{
	struct rdma_captured_uobj *c;
	struct cr_img *img = NULL;
	int ret = -1;

	if (uobj_check_event_files())
		goto out;

	if (list_empty(&rdma_captured_uobjs)) {
		pr_debug("uobj DAG: nothing captured, no rdma_uobj.img\n");
		ret = 0;
		goto out;
	}

	img = open_image(CR_FD_RDMA_UOBJ, O_DUMP);
	if (!img) {
		pr_err("uobj DAG: open_image(rdma-uobj, O_DUMP) failed\n");
		goto out;
	}

	list_for_each_entry(c, &rdma_captured_uobjs, link) {
		RdmaUobjEntry *e;

		e = rdma_uobj_entry__unpack(NULL, c->packed_len, c->packed);
		if (!e) {
			pr_err("uobj DAG: failed to unpack captured entry (type=%d) for emission\n", c->type);
			goto out;
		}
		/* Late-bind the ufile id now that file collection has run. */
		e->ufile_id = c->uf->uvfe_id;
		if (c->has_ev && e->cq)
			uobj_cq_set_events(e->cq, &c->ev);
		if (c->has_ev && e->qp)
			uobj_qp_set_events(e->qp, &c->ev);
		if (c->has_ev && e->srq)
			uobj_srq_set_events(e->srq, &c->ev);

		if (pb_write_one(img, e, PB_RDMA_UOBJ) < 0) {
			pr_err("uobj DAG: pb_write_one(rdma_uobj.img) failed for ufile_id=%#x type=%u\n",
			       e->ufile_id, e->type);
			rdma_uobj_entry__free_unpacked(e, NULL);
			goto out;
		}
		rdma_uobj_entry__free_unpacked(e, NULL);
	}

	ret = 0;
out:
	if (img)
		close_image(img);
	rdma_drop_captured_uobjs();
	rdma_drop_dumped_ufiles();
	return ret;
}

/*
 * Quiesce every ibdev the capture ran against, once each, before the
 * memory snapshot.
 *
 * Walks the captured-ufile list rather than the process tree: many
 * contexts, and many processes, can share one ibdev, but the hardware
 * quiesce is a property of the device. De-duplicating here is what lets
 * the hook be dispatched by owner like every other RDMA hook -- see
 * CR_PLUGIN_HOOK__RDMA_SUSPEND_IBDEV for why CHECKPOINT_DEVICES is the
 * wrong home for it.
 *
 * A plugin that does not own a given ibdev answers -ENOTSUP and is
 * skipped; anything else non-zero aborts the dump, because a device left
 * running would be snapshotted mid-DMA.
 */
int rdma_suspend_captured_ibdevs(void)
{
	struct rdma_dumped_ufile *uf, *prev;
	struct rdma_held_ibdev *held;
	int suspended = 0, ret;

	list_for_each_entry(uf, &rdma_dumped_ufiles, link) {
		bool seen = false;

		/* One ibdev, many contexts: quiesce it once. */
		list_for_each_entry(prev, &rdma_dumped_ufiles, link) {
			if (prev == uf)
				break;
			if (prev->criu_driver == uf->criu_driver && !strcmp(prev->ibdev, uf->ibdev)) {
				seen = true;
				break;
			}
		}
		if (seen)
			continue;

		held = rdma_hold_ibdev(uf->criu_driver, uf->ibdev);
		if (!held) {
			pr_err("uobj DAG: out of memory recording ibdev=%s for rollback\n", uf->ibdev);
			return -1;
		}
		ret = rdma_dispatch_suspend_ibdev(uf->criu_driver, uf->ibdev, false);
		if (ret == -ENOTSUP)
			continue;
		if (ret < 0) {
			pr_err("uobj DAG: suspend of ibdev=%s (criu_driver=%u) failed: %d\n", uf->ibdev,
			       uf->criu_driver, ret);
			return -1;
		}
		held->suspended = true;
		suspended++;
	}

	if (suspended)
		pr_info("uobj DAG: quiesced %d ibdev datapath(s) before the memory dump\n", suspended);
	return 0;
}

/*
 * Drop the exported fds once the device plugins have checkpointed the
 * buffers behind them.
 *
 * Holding an exported fd keeps the exporter's buffer alive, which is the
 * memory a GPU checkpoint exists to release. The records stay: an abort
 * after this point still rebinds, to whatever a device plugin's rollback
 * recreates (see struct rdma_unbound_mr).
 */
void rdma_release_exported_dmabufs(void)
{
	struct rdma_unbound_mr *u;
	int closed = 0;

	for (u = rdma_unbound_mrs; u; u = u->next) {
		if (u->dmabuf_fd < 0)
			continue;
		if (close(u->dmabuf_fd) == 0)
			closed++;
		u->dmabuf_fd = -1;
	}

	if (closed)
		pr_info("uobj DAG: released %d exported DMA-BUF fd(s)\n", closed);
}

/*
 * Save the device state of every ibdev the dump fenced or suspended,
 * once each. A plugin that does not own a given ibdev, or has nothing to
 * save for it, answers -ENOTSUP and is skipped; any other failure aborts
 * the dump, since an image without a device's state cannot be restored.
 */
int rdma_save_held_ibdevs(void)
{
	struct rdma_held_ibdev *h;
	int saved = 0, ret;

	for (h = rdma_held_ibdevs; h; h = h->next) {
		ret = rdma_dispatch_save_ibdev(h->criu_driver, h->ibdev);
		if (ret == -ENOTSUP)
			continue;
		if (ret < 0) {
			pr_err("uobj DAG: saving the state of ibdev=%s (criu_driver=%u) failed: %d\n", h->ibdev,
			       h->criu_driver, ret);
			return -1;
		}
		saved++;
	}

	if (saved)
		pr_info("uobj DAG: saved the device state of %d ibdev(s)\n", saved);
	return 0;
}

/*
 * The fd on line @index of dmabuf_fds, or -1. A device plugin that
 * recreated the buffers during its rollback has rewritten the lines with
 * the fds they came back as, in this process's table.
 */
static int dmabuf_fds_line(uint32_t index)
{
	char line[32];
	uint32_t i = 0;
	int img_fd, fd = -1;
	FILE *f;

	img_fd = openat(get_service_fd(IMG_FD_OFF), DMABUF_FDS_IMG, O_RDONLY | O_CLOEXEC);
	if (img_fd < 0)
		return -1;
	f = fdopen(img_fd, "r");
	if (!f) {
		close(img_fd);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		if (i++ == index) {
			fd = atoi(line);
			break;
		}
	}
	fclose(f);
	return fd;
}

/*
 * Rebind every MR this dump unbound, for a process that is about to run
 * again: the dump failed, or the tasks were asked to keep running.
 *
 * To the buffer a device plugin recreated, if its line of dmabuf_fds now
 * names a different fd than the one exported -- the plugin had
 * checkpointed the buffer and has restored it. Otherwise to the exported
 * fd, if it is still open: nothing was checkpointed and it still names the
 * process's memory. With neither, the MR stays unbacked and its ibdev keeps
 * its fence.
 *
 * A rebind failure is reported and the walk continues: abandoning the
 * remaining MRs would leave the running process worse off.
 */
static void rdma_rebind_unbound_mrs(void)
{
	int rebound = 0, recreated = 0, failed = 0;
	struct rdma_unbound_mr *u;

	for (u = rdma_unbound_mrs; u; u = u->next) {
		int line_fd = dmabuf_fds_line(u->index);
		int fd = u->dmabuf_fd;
		int ret;

		if (line_fd >= 0 && line_fd != u->dmabuf_fd) {
			fd = line_fd;
			recreated++;
		}
		if (fd < 0) {
			pr_err("uobj DAG: rollback: MR handle=%u on ibdev=%s has no buffer to rebind to; "
			       "it stays unbacked\n",
			       u->handle, u->ibdev);
			ret = -ENOENT;
		} else {
			ret = rdma_send_bind_dmabuf_mr(u->uctx_fd, u->driver_id, u->handle, fd);
			if (ret)
				pr_err("uobj DAG: rollback: MR handle=%u on ibdev=%s could not be rebound to fd %d: "
				       "%d (%s); it stays unbacked\n",
				       u->handle, u->ibdev, fd, ret, strerror(-ret));
		}
		if (ret) {
			struct rdma_held_ibdev *h = rdma_find_held_ibdev(u->ibdev);

			if (h)
				h->unbacked = true;
			failed++;
		} else {
			rebound++;
		}
	}

	if (rebound || failed)
		pr_warn("uobj DAG: tasks resume: rebound %d MR(s), %d left unbacked (%d to a recreated buffer)\n",
			rebound, failed, recreated);
}

/*
 * Drop the unbound-MR records and whatever fds they still hold. The fds a
 * device plugin imported into dmabuf_fds are not ours to close: the plugin
 * put them there, and a bound MR holds its own reference anyway.
 */
static void rdma_forget_unbound_mrs(void)
{
	struct rdma_unbound_mr *u, *n;

	for (u = rdma_unbound_mrs; u; u = n) {
		n = u->next;
		if (u->dmabuf_fd >= 0)
			close(u->dmabuf_fd);
		close(u->uctx_fd);
		xfree(u);
	}
	rdma_unbound_mrs = NULL;
}

/*
 * Finish the dump's RDMA side, from cr_plugin_fini(): after the device
 * plugins' exit hooks, before the RDMA plugins'.
 *
 * When the tasks keep running -- a failed dump, a post-dump script that
 * asked for it, or --leave-running -- put the ibdevs back as the process
 * left them:
 * resume, rebind, lift -- each step needs the one before it. A rebind
 * issues device commands a parked device cannot complete, and a fence
 * lifted before the rebind lets peers' writes land on MRs that are still
 * unbound. The rebind must also follow the device plugins' rollback, which
 * is what recreates a checkpointed buffer; and the resume and lift need
 * the RDMA plugins, which is why they are torn down last.
 */
void rdma_finish_dump(bool tasks_resume)
{
	struct rdma_held_ibdev *h, *n;
	int r;

	if (tasks_resume) {
		for (h = rdma_held_ibdevs; h; h = h->next) {
			if (!h->suspended)
				continue;
			r = rdma_dispatch_suspend_ibdev(h->criu_driver, h->ibdev, true);
			if (r < 0)
				pr_err("uobj DAG: tasks resume: resume of ibdev=%s failed: %d\n", h->ibdev, r);
		}

		rdma_rebind_unbound_mrs();

		for (h = rdma_held_ibdevs; h; h = h->next) {
			if (!h->fenced)
				continue;
			if (h->unbacked) {
				pr_err("uobj DAG: tasks resume: ibdev=%s has an unbacked MR; leaving it fenced\n",
				       h->ibdev);
				continue;
			}
			r = rdma_dispatch_fence_ibdev(h->criu_driver, h->ibdev, true);
			if (r < 0)
				pr_err("uobj DAG: tasks resume: lifting the fence on ibdev=%s failed: %d\n", h->ibdev,
				       r);
		}
	}

	rdma_forget_unbound_mrs();

	for (h = rdma_held_ibdevs; h; h = n) {
		n = h->next;
		xfree(h);
	}
	rdma_held_ibdevs = NULL;
}
