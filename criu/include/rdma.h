#ifndef __CR_RDMA_H__
#define __CR_RDMA_H__

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

struct pstree_item;

extern const struct fdtype_ops uverbs_dump_ops;
extern const struct fdtype_ops uverbs_async_eventfd_dump_ops;

extern struct collect_image_info uverbsfd_cinfo;
extern struct collect_image_info uverbsasyncevfd_cinfo;

bool is_async_eventfd(char *link);

/*
 * Pre-suspend RDMA dump-coverage check (criu/rdma/precheck.c).
 *
 * For every live RDMA context held by a snapshot-tree pid, confirms
 * exactly one loaded plugin claims the underlying device, so a tree
 * holding a context no plugin can restore is rejected up front (with
 * the whole pstree in view) instead of mid-dump, fd by fd. Runs right
 * after collect_pstree(), before the freeze deepens. Fails closed on
 * netlink errors. Returns 0 if every tree context is covered, -1
 * otherwise.
 */
int rdma_check_dump_coverage(struct pstree_item *root);

/*
 * Cross-tree RDMA exclusivity check (criu/rdma/precheck.c).
 *
 * Companion to rdma_check_dump_coverage(). Where coverage asks "is
 * every snapshot-tree context handled by some plugin?", this asks
 * "for every snapshot-tree context, is there a non-snapshot-tree pid
 * sharing the same ibdev, and does the claiming plugin mark that
 * device EXCLUSIVE?" -- rejecting the dump if so, because snapshot +
 * restore would destroy the non-snapshot peer's context. The default
 * for plugins that don't declare a policy is EXCLUSIVE (fail-closed).
 * Runs after coverage, so every snapshot-tree context already has
 * exactly one claiming plugin to ask. Returns 0 if safe, -1 otherwise.
 */
int rdma_check_cross_tree_exclusivity(struct pstree_item *root);

/*
 * Per-uobject DAG dump, capture half (criu/rdma/uverbsfd.c +
 * uobj_dump.c). Runs from cr_dump_tasks() after the RDMA coverage /
 * exclusivity checks and *before* checkpoint_devices() freezes the
 * datapath: discovers the tree's uverbs contexts (pidfd_getfd dup of
 * each holder cdev), then walks each in-tree ibdev's uobjects over NLDEV
 * + per-driver plugin queries on the live command ring, packing each
 * built entry into an in-memory capture list with its ufile_id deferred.
 *
 * Running before the freeze is what lets the QP enumeration's firmware
 * QUERY_QP (and CRIU's per-QP cap query) succeed -- on a suspended
 * migration VF they would time out. No-op for trees with no RDMA
 * contexts. Returns 0 on success/skip, -1 on any failure (fails the dump
 * closed, consistent with the pre-suspend coverage gate).
 */
int rdma_capture_uverbs_contexts(struct pstree_item *root);

/*
 * Per-uobject DAG dump, emit half (criu/rdma/uobj_dump.c). Runs once
 * at end-of-dump, after every pstree task has been dumped (so
 * dump_uverbsfile() has back-filled each captured context's image id).
 * Serializes the capture list to rdma_uobj.img, late-binding each
 * entry's ufile_id from its context's now-assigned uvfe_id. No-op (and
 * writes no image) when nothing was captured.
 */
int rdma_emit_uobj_dag(void);

/*
 * R3 restore-side read+collect pass on rdma_uobj.img
 * (criu/rdma/uobj_restore.c). Called once early in restore: reads
 * every rdma_uobj_entry, groups them by ufile_id, and verifies basic
 * internal consistency (one hw_driver_id per ufile). No restore action
 * -- the per-uobject verbs are issued later, per cdev fd, by
 * rdma_restore_uobj_dag_for_ufile().
 *
 * No-op (returns 0) when the image is absent (no in-tree RDMA at dump
 * time). Returns -1 on a read or internal-consistency error.
 */
int rdma_collect_uobj_dag(void);

/*
 * R3 restore-side per-ufile RESTORE_<TYPE> dispatcher
 * (criu/rdma/uobj_restore.c). Called by uverbsfd_open() after the
 * loaded RDMA plugin hands back an open uverbs cdev fd carrying a
 * restore-mode kernel ucontext. Walks the per-@ufile_id DAG group
 * collected earlier and installs each uobject at the ufile_handle the
 * dump captured.
 *
 * v0 scope (rxe PD): the actual UVERBS_METHOD_RESTORE_PD verb lands in
 * the next commit; here the dispatcher builds the per-ufile handle map
 * and walks the PD entries as a no-op replay so the bare-context
 * round-trip is unaffected.
 *
 * @kernel_driver_id is the kernel's RDMA_DRIVER_* enum (what the
 * UVERBS_OBJECT_RESTORE ioctl header matches). No-op (returns 0) when
 * @ufile_id has no DAG group. Returns -1 on the first restore failure.
 */
int rdma_restore_uobj_dag_for_ufile(int cmd_fd, uint32_t ufile_id, uint32_t kernel_driver_id);
/*
 * Callback for rdma_uobj_foreach_dmabuf_mr(): one DMA-BUF-backed MR, by
 * the ufile handle it was restored at, its wire lkey, and its line in the
 * dmabuf_fds image file. Returning non-zero stops the walk.
 */
typedef int (*rdma_dmabuf_mr_fn)(uint32_t ufile_handle, uint32_t lkey,
				 uint32_t dmabuf_index, void *arg);
int rdma_uobj_foreach_dmabuf_mr(uint32_t ufile_id, rdma_dmabuf_mr_fn cb, void *arg);

struct task_restore_args;

/*
 * R3 restore-side pie handoff (criu/rdma/uobj_restore.c). Called once
 * from the sigreturn-args prep in cr-restore.c, after every ufile's DAG
 * has been dispatched (PDs restored, MRs queued). Bursts the queued MRs
 * into the RM_PRIVATE restorer-args pool as ta->rdma_mrs[], each owning
 * a high-fd dup of its ucontext cdev; the pie blob issues RESTORE_MR
 * for them after the user VMAs are laid out at their original VAs (the
 * user_addr pages must be present for the kernel's pin_user_pages_fast).
 *
 * Always anchors ta->rdma_mrs at the current RM_PRIVATE cursor (even
 * with nothing queued) so the pool stays consistent across the
 * prepare_* sequence. Returns 0 on success (including the no-MR fast
 * path), -1 on a missing-field / unresolved-parent / dup / alloc error.
 */
int rdma_prepare_rdma_mrs(struct task_restore_args *ta);

/*
 * Point every restored DMA-BUF-backed MR back at its buffer, after the
 * late device-resume hooks have recreated them and rewritten dmabuf_fds
 * with the fds they came back as. No-op when the image has no dmabuf_fds.
 * Returns 0 on success, -1 on failure.
 */
int rdma_bind_dmabuf_mrs_late(void);

/*
 * Quiesce the hardware datapath of every device the dump captured a
 * uverbs context on, once per device, before the memory snapshot. No-op
 * for trees with no RDMA. See CR_PLUGIN_HOOK__RDMA_SUSPEND_IBDEV.
 */
int rdma_suspend_captured_ibdevs(void);

/*
 * Read the event state of every captured CQ and QP, and each context's
 * default async event file, once the devices are suspended: the tasks
 * are frozen, so the counters hold still, but events can be queued
 * until the device stops raising them. Software-only queries, so they
 * work on a suspended VF. rdma_emit_uobj_dag() writes what this reads.
 * Returns 0, or -1.
 */
int rdma_capture_event_state(void);

/*
 * Drop the dma-buf fds the uobject walk exported, once the device plugins
 * have checkpointed the buffers behind them. The records of the unbound
 * MRs stay, for an abort to rebind them.
 */
void rdma_release_exported_dmabufs(void);

/*
 * Have each fenced or suspended ibdev's plugin write the device's state
 * into the image, once per device, at the end of the dump proper. No-op
 * for trees with no RDMA. See CR_PLUGIN_HOOK__RDMA_SAVE_IBDEV.
 */
int rdma_save_held_ibdevs(void);

/*
 * End of dump, called by cr_plugin_fini() between the device plugins' exit
 * hooks and the RDMA plugins'. When the tasks keep running (@tasks_resume),
 * undo what the dump did to its ibdevs in the one order that is safe: resume the parked ones,
 * rebind the unbound MRs -- to the buffers the device plugins' rollback
 * recreated, where it did -- then lift the fences, except on an ibdev left
 * with an unbacked MR.
 */
void rdma_finish_dump(bool tasks_resume);

/*
 * Bring those ibdevs back online after rdma_bind_dmabuf_mrs_late() has
 * bound the restored MRs. See CR_PLUGIN_HOOK__RDMA_RESUME_IBDEV; the
 * per-device dispatchers live below, after the pb-c include they need.
 */
int rdma_resume_collected_ibdevs(void);

/*
 * RDMA plugin queries (criu/rdma/plugin_api.c):
 *
 *   rdma_arbitrate_plugin_claim()
 *       Iterates every plugin registered for
 *       CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT and returns the
 *       single claiming plugin's RdmaCriuDriver value, 0 (=
 *       RCD_UNKNOWN) on no claim, or a negative errno on conflict /
 *       probe failure. *claimer_name receives the plugin name on a
 *       successful claim (may be NULL if the caller doesn't care).
 *
 *   rdma_plugin_sharing_policy_by_name()
 *       Returns the named plugin's CR_RDMA_SHARING_* policy, read via
 *       dlsym of its exported cr_rdma_sharing_policy symbol. Fails
 *       closed to CR_RDMA_SHARING_EXCLUSIVE for any unknown/undeclared
 *       plugin. Consumed by the cross-tree exclusivity check.
 */
int rdma_arbitrate_plugin_claim(const char *ibdev, uint32_t kernel_driver_id, const char **claimer_name);
int rdma_plugin_sharing_policy_by_name(const char *plugin_name);

/*
 * Restore-side uverbs-cdev open dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_open_uverbs_cdev()
 *       Invokes CR_PLUGIN_HOOK__RDMA_OPEN_UVERBS_CDEV on the single
 *       loaded plugin whose exported cr_rdma_provided_driver matches
 *       the image's UverbsFileEntry.criu_driver, returning the fd
 *       (>= 0, already carrying a kernel ucontext) the plugin opens,
 *       or -1 on no/ambiguous match or hook failure.
 *
 * The pb-c header is pulled in directly rather than forward-declared
 * because the generated struct tag (struct UverbsFileEntry vs
 * struct _UverbsFileEntry) is not stable across protobuf-c versions;
 * only the typedef name is.
 */
#include "images/uverbsfd.pb-c.h"
int rdma_dispatch_open_uverbs_cdev(const UverbsFileEntry *uvfe);

/*
 * Per-ibdev quiesce/resume, routed to the plugin that claimed the device
 * by CR_PLUGIN_RDMA_PROVIDED_DRIVER. Driven by
 * rdma_suspend_captured_ibdevs() at dump and
 * rdma_resume_collected_ibdevs() at restore, once per distinct ibdev.
 *
 * The resume side takes the whole entry, like the cdev open above and
 * unlike its dump-side twin, because uvfe->ib_dev names the *source*
 * host's device: on a migration the destination ibdev is called
 * something else, and only the owning plugin can map between them.
 */
int rdma_dispatch_suspend_ibdev(uint32_t criu_driver, const char *ibdev, bool resume);
int rdma_dispatch_fence_ibdev(uint32_t criu_driver, const char *ibdev, bool lift);
int rdma_dispatch_save_ibdev(uint32_t criu_driver, const char *ibdev);
int rdma_dispatch_resume_ibdev(const UverbsFileEntry *uvfe);

/*
 * Dump-side per-ucontext dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_dump_uverbs_context()
 *       Invokes CR_PLUGIN_HOOK__RDMA_DUMP_UVERBS_CONTEXT on the single
 *       loaded plugin whose exported cr_rdma_provided_driver matches
 *       @criu_driver (the context's claimed driver) -- the same
 *       by-driver keying as the open / per-uobject dispatchers. The
 *       plugin captures per-ucontext driver-private state on @lfd
 *       (criu's dup of the dumpee's uverbs cdev fd, sharing the
 *       ucontext IDR) keyed by @ibdev / @ctxn. The hook is OPTIONAL:
 *       returns 0 when no loaded plugin registers it for @criu_driver
 *       (nothing to capture beyond the generic UverbsFileEntry), and
 *       negative on a duplicate provided-driver declaration or hook
 *       failure.
 */
int rdma_dispatch_dump_uverbs_context(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id,
				      uint32_t ctxn, int lfd, pid_t pid);

/*
 * Dump-side per-CQ dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_dump_uobj_cq()
 *       Invokes CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_CQ on the single loaded
 *       plugin whose exported cr_rdma_provided_driver matches
 *       @criu_driver (the owning ucontext's, from the dump-side ufile
 *       record) -- the same by-driver keying as the open dispatcher,
 *       since the hook chain alone can't tell an rxe CQ from an mlx5
 *       one. The plugin QUERY_CQ's @lfd (criu's dup of the dumpee's
 *       uverbs cdev fd) for @ufile_handle, fills the fields it owns in
 *       @cq_attrs, and mallocs its per-CQ byte schema into
 *       @plugin_blob (caller frees). Returns 0 on success, negative on
 *       no/ambiguous match or hook failure.
 *
 * The rdma_uobj pb-c header is pulled in directly (not forward-
 * declared) for the same protobuf-c tag-stability reason as above.
 */
#include "images/rdma_uobj.pb-c.h"
int rdma_dispatch_dump_uobj_cq(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			       uint32_t ufile_handle, pid_t pid, RdmaCqAttrs *cq_attrs, ProtobufCBinaryData *plugin_blob);

/*
 * Dump-side per-QP dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_dump_uobj_qp()
 *       The QP twin of rdma_dispatch_dump_uobj_cq(): invokes
 *       CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_QP on the single loaded plugin
 *       whose exported cr_rdma_provided_driver matches @criu_driver.
 *       The plugin reads the QP's driver-private wire state on @lfd
 *       (criu's dup of the dumpee's cdev, holder of the QP IDR that
 *       resolves @ufile_handle), fills the one hw-agnostic field it
 *       owns (@qp_attrs->user_handle), and mallocs its per-QP byte
 *       schema into @plugin_blob (caller frees). Returns 0 on success,
 *       negative on no/ambiguous match or hook failure.
 */
int rdma_dispatch_dump_uobj_qp(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			       uint32_t ufile_handle, pid_t pid, RdmaQpAttrs *qp_attrs, ProtobufCBinaryData *plugin_blob);

/*
 * Restore-side per-CQ UHW-pack dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_restore_cq_uhw_pack()
 *       Invokes CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_UHW_PACK on the
 *       single loaded plugin whose exported cr_rdma_provided_driver
 *       matches @criu_driver (the R3UT_CQ entry's, same by-driver
 *       keying as the dump-side dispatch). The plugin reshapes the
 *       entry's opaque plugin_blob into @uhw (UHW_IN payload + required
 *       UHW_OUT size + optional verify template); core's
 *       rdma_send_restore_cq() then issues UVERBS_METHOD_RESTORE_CQ and
 *       frees @uhw's buffers. Returns 0 on success (including the no-op
 *       case where the plugin exposes no hook), negative errno on
 *       no/ambiguous match or hook failure.
 *
 * struct rdma_uhw_spec is defined in criu-plugin.h (the plugin ABI);
 * a bare forward declaration suffices for this pointer parameter.
 */
struct rdma_uhw_spec;
int rdma_dispatch_restore_cq_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Restore-side per-QP UHW-pack dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_restore_qp_uhw_pack()
 *       The QP twin of rdma_dispatch_restore_cq_uhw_pack(): invokes
 *       CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_UHW_PACK on the single
 *       loaded plugin whose exported cr_rdma_provided_driver matches
 *       @criu_driver (the R3UT_QP entry's). The plugin reshapes the
 *       entry's opaque plugin_blob into @uhw (UHW_IN payload + required
 *       UHW_OUT size + optional verify template); core's
 *       rdma_send_restore_qp() then issues UVERBS_METHOD_RESTORE_QP and
 *       frees @uhw's buffers. Returns 0 on success (including the no-op
 *       case where the plugin exposes no hook), negative errno on
 *       no/ambiguous match or hook failure.
 */
int rdma_dispatch_restore_qp_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Dump-side per-PD dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_dump_uobj_pd()
 *       Invokes CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_PD on the single loaded
 *       plugin whose exported cr_rdma_provided_driver matches
 *       @criu_driver. Unlike the CQ/QP dump dispatch, a matched plugin
 *       that does not register the hook is not an error: a PD may carry
 *       no driver-private state (rxe), so the dispatcher yields an empty
 *       @plugin_blob (rc 0) and the PD restores handle-only -- it keys
 *       on provided-driver alone and checks the hook after, like the
 *       RESTORE_*_UHW_PACK dispatchers. Hard failures: two plugins
 *       declare the same provided-driver (-EEXIST); no plugin matches
 *       (-ENOENT).
 */
int rdma_dispatch_dump_uobj_pd(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			       uint32_t ufile_handle, pid_t pid, ProtobufCBinaryData *plugin_blob);

/*
 * Restore-side per-PD UHW-pack dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_restore_pd_uhw_pack()
 *       The PD twin of rdma_dispatch_restore_cq_uhw_pack(): invokes
 *       CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_PD_UHW_PACK on the single
 *       loaded plugin whose exported cr_rdma_provided_driver matches
 *       @criu_driver (the R3UT_PD entry's). The plugin reshapes the
 *       entry's opaque plugin_blob into @uhw (mlx5: the source FW pdn as
 *       UHW_IN); core's rdma_send_restore_pd() then issues
 *       UVERBS_METHOD_RESTORE_PD and frees @uhw's buffers. Returns 0 on
 *       success (including the no-op case where the plugin exposes no
 *       hook -- rxe restores handle-only), negative errno on
 *       no/ambiguous match or hook failure.
 */
int rdma_dispatch_restore_pd_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Restore-side per-MR UHW-pack dispatch (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_restore_mr_uhw_pack()
 *       The MR twin of rdma_dispatch_restore_pd_uhw_pack(): invokes
 *       CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_MR_UHW_PACK on the single
 *       loaded plugin whose exported cr_rdma_provided_driver matches
 *       @criu_driver (the R3UT_MR entry's). Unlike PD there is no
 *       dump-side blob: the plugin derives its UHW from the entry's core
 *       rdma_mr_attrs (mlx5: mkey_index == lkey >> 8) into @uhw->in_buf.
 *       Core carries the packed bytes into the pie restorer, which issues
 *       UVERBS_METHOD_RESTORE_MR after the VMA pass. Returns 0 on success
 *       (including the no-op case where the plugin exposes no hook -- rxe
 *       needs no driver UHW), negative errno on no/ambiguous match or
 *       hook failure.
 */
int rdma_dispatch_restore_mr_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Per-SRQ dump dispatch (criu/rdma/plugin_api.c), keyed by @criu_driver
 * like the CQ and QP ones: CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_SRQ, which
 * mallocs the SRQ's driver queue state into @plugin_blob (caller frees).
 * A matched plugin without the hook fails with -EOPNOTSUPP. Returns 0 on
 * success, negative errno on no/ambiguous match or hook failure.
 */
int rdma_dispatch_dump_uobj_srq(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id, int lfd,
				uint32_t ufile_handle, pid_t pid, const RdmaSrqAttrs *srq_attrs,
				ProtobufCBinaryData *plugin_blob);

/*
 * Restore-side per-SRQ UHW-pack dispatch, CR_PLUGIN_HOOK__RDMA_RESTORE_
 * UOBJ_SRQ_UHW_PACK: the plugin reshapes the entry's plugin_blob into
 * @uhw. A matched plugin without the hook yields an empty @uhw. Returns
 * 0 on success, negative errno on no/ambiguous match or hook failure.
 */
int rdma_dispatch_restore_srq_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Restore-side per-CQ timing selector (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_restore_cq_needs_pie()
 *       Asks the plugin whose cr_rdma_provided_driver matches
 *       @criu_driver whether its CQs restore master-side (rxe: the CQE
 *       ring is a kernel-page mmap the pie's VMA pass then maps) or must
 *       defer to the pie (mlx5: RESTORE_CQ pins the source ring /
 *       doorbell pages from current->mm, so the verb must run after the
 *       VMAs are laid out). Returns > 0 to defer to the pie, 0 for
 *       master-side (including the no-op case where the plugin exposes no
 *       hook), negative errno on no/ambiguous driver match.
 */
int rdma_dispatch_restore_cq_needs_pie(uint32_t criu_driver);

/*
 * Restore-side per-QP timing selector (criu/rdma/plugin_api.c):
 *
 *   rdma_dispatch_restore_qp_needs_pie()
 *       The QP twin of rdma_dispatch_restore_cq_needs_pie(): asks the
 *       plugin whose cr_rdma_provided_driver matches @criu_driver whether
 *       its QPs restore master-side (rxe: the SQ/RQ ring is a kernel-page
 *       mmap the pie's VMA pass then maps) or must defer to the pie (mlx5:
 *       RESTORE_QP pins the source WQ-ring / doorbell pages from
 *       current->mm, so the verb must run after the VMAs are laid out and
 *       after the QP's send/recv CQs are restored). Returns > 0 to defer
 *       to the pie, 0 for master-side (including the no-op case where the
 *       plugin exposes no hook), negative errno on no/ambiguous driver
 *       match.
 */
int rdma_dispatch_restore_qp_needs_pie(uint32_t criu_driver);

/*
 * R3 restore-side pie handoff for CQs (criu/rdma/uobj_restore.c), the CQ
 * twin of rdma_prepare_rdma_mrs(). Called once from the sigreturn-args
 * prep in cr-restore.c: bursts the CQs queued by uobj_prepare_cq() (the
 * pie-deferred camp, mlx5) into ta->rdma_cqs[], each owning a high-fd dup
 * of its ucontext cdev; the pie blob issues RESTORE_CQ for them after the
 * user VMAs are laid out (the source ring / doorbell pages must be
 * present for the kernel's pin_user_pages_fast). Always anchors
 * ta->rdma_cqs at the current RM_PRIVATE cursor. Returns 0 on success
 * (including the no-CQ fast path), -1 on a dup / alloc error.
 */
int rdma_prepare_rdma_cqs(struct task_restore_args *ta);

/*
 * R3 restore-side pie handoff for QPs (criu/rdma/uobj_restore.c), the QP
 * twin of rdma_prepare_rdma_cqs(). Called once from the sigreturn-args
 * prep in cr-restore.c: bursts the QPs queued by uobj_prepare_qp() (the
 * pie-deferred camp, mlx5) into ta->rdma_qps[], each owning a high-fd dup
 * of its ucontext cdev and the destination PD / send-CQ / recv-CQ handles
 * it binds; the pie blob issues RESTORE_QP for them after the user VMAs
 * are laid out and after the CQ pie loop has restored its send/recv CQs.
 * Always anchors ta->rdma_qps at the current RM_PRIVATE cursor. Returns 0
 * on success (including the no-QP fast path), -1 on a dup / alloc error.
 */
int rdma_prepare_rdma_qps(struct task_restore_args *ta);

/*
 * R3 restore-side pie handoff for SRQs (criu/rdma/uobj_restore.c): bursts
 * the SRQs queued by uobj_prepare_srq() into ta->rdma_srqs[]. Called
 * between rdma_prepare_rdma_cqs() and rdma_prepare_rdma_qps(). Returns 0,
 * or -1 on an alloc error.
 */
int rdma_prepare_rdma_srqs(struct task_restore_args *ta);

/*
 * Queue the async events @queued (@n of them, oldest first) that the
 * image holds for the async event file @async_fd of the context on
 * @cmd_fd, for the pie to put back once the context's CQs and QPs are
 * restored. Dups both fds for the pie. Returns 0, or -1.
 */
int rdma_queue_restore_events(int cmd_fd, int async_fd, uint32_t ufile_id, uint32_t kernel_driver_id,
			      UverbsQueuedEvent **queued, size_t n);

/*
 * The fd criu holds for the event file the context with image id
 * @ufile_id had as @event_file_id, a completion channel if
 * @comp_channel, else an async event file. Valid while the context's
 * uverbsfd_open() restores its objects. Returns the fd, or -1.
 */
int rdma_restored_event_file_fd(uint32_t ufile_id, uint32_t event_file_id, bool comp_channel);

/*
 * Burst the event files queued by rdma_queue_restore_events() into
 * ta->rdma_event_files[] and their events into ta->rdma_events[]. Called
 * once from the sigreturn-args prep in cr-restore.c, after
 * rdma_prepare_rdma_mrs(). Always anchors both arrays at the current
 * RM_PRIVATE cursor. Returns 0, or -1.
 */
int rdma_prepare_rdma_events(struct task_restore_args *ta);

/*
 * RDMA driver-name resolution (criu/rdma/driver.c):
 *
 *   rdma_driver_name_from_ibdev()
 *       Resolves an ibdev name (e.g. "rxe0") to its kernel
 *       driver name (e.g. "rxe", "mlx5_core"). PCI symlink
 *       first, then a hard-coded software-provider fallback.
 *
 *   rdma_driver_name_to_id()
 *       Driver-name -> RDMA_DRIVER_* enum value lookup. Returns
 *       RDMA_DRIVER_UNKNOWN if not in the static table.
 */
int rdma_driver_name_from_ibdev(const char *ibdev, char *out, size_t outsz);
uint32_t rdma_driver_name_to_id(const char *driver);

#endif /* __CR_RDMA_H__ */
