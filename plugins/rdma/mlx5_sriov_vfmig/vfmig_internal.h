#ifndef __CR_VFMIG_INTERNAL_H__
#define __CR_VFMIG_INTERNAL_H__

/*
 * Cross-file declarations shared between the rdma_mlx5_vfmig plugin
 * sources. Strictly NOT a public surface -- this header lives next to
 * the .c files that use it, never installed. It grows one section at a
 * time as each milestone adds a source module.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "criu-plugin.h"
#include "images/mlx5_vfmig.pb-c.h"
#include "images/uverbsfd.pb-c.h"
#include "mlx5_uapi.h"

/*
 * vfmig_pci.c -- PCI / sysfs / per-PF cdev probe + resolution helpers.
 * Pure name resolution, no plugin state.
 *
 *   probe_pf_cdev()               open a /dev/mlx5_vfmig/<pf> cdev and
 *                                 count its tracked VFs via QUERY_VF.
 *   resolve_pci_bdf_via_symlink() readlink a sysfs symlink to its BDF
 *                                 basename.
 *   find_vf_id_under_pf()         map a VF BDF to its virtfnN index
 *                                 under the owning PF.
 *   vfmig_uverbs_rdev_to_ibdev()  map a uverbs cdev device number back
 *                                 to its ibdev (reverse cdev lookup).
 */
int probe_pf_cdev(const char *path);
int resolve_pci_bdf_via_symlink(const char *sysfs_link_path, char *out, size_t outsz);
int find_vf_id_under_pf(const char *pf_bdf, const char *vf_bdf);
int find_uverbs_cdev_for_ibdev(const char *ibdev, char *out, size_t outsz);
int vfmig_uverbs_rdev_to_ibdev(dev_t rdev, char *out, size_t outsz);

/*
 * Process-global activation flag. Set true by init() iff at least one
 * tracked VF was found across the host's PF cdevs; read by the hooks
 * added in later commits to short-circuit cheaply on a host that has
 * no mlx5_vfmig cdevs at all.
 */
extern bool vfmig_active;

/*
 * Per-PF char-device directory. init() walks this directory and opens
 * every entry as a candidate cdev; the claim path constructs per-PF
 * cdev paths under it. Defined here so all .c files agree.
 */
#define MLX5_VFMIG_DEV_DIR "/dev/mlx5_vfmig"

/*
 * vfmig_dump.c -- dump-side plugin state.
 *
 * The claimed-VF cache. The claim hook (which core RDMA dump-time
 * arbitration runs over every snapshot-tree context) already resolves
 * each context's (pf_bdf, vf_id) and confirms QUERY_VF.tracked=1;
 * vfmig_claimed_add() records each VF we win the claim for so the
 * dump-side hooks added in later commits (CHECKPOINT_DEVICES suspend,
 * RDMA_SAVE_IBDEV SAVE) can act on exactly that set without re-walking
 * /proc/<pid>/fd or re-querying sysfs. Deduplicated by (pf_bdf, vf_id)
 * since a VF can back several contexts. Reset by init()/fini() via
 * vfmig_claimed_clear().
 */
void vfmig_claimed_add(const char *ibdev, const char *pf_bdf, uint32_t vf_id);
void vfmig_claimed_clear(void);

/*
 * Per-ucontext dump capture. rdma_mlx5_vfmig_plugin_dump_uverbs_context()
 * is the RDMA_DUMP_UVERBS_CONTEXT hook: core RDMA dump hands it a
 * drained cdev fd sharing the source ucontext's IDR, and it snapshots
 * that ucontext (QUERY_UCONTEXT, falling back to QUERY_DYN_UARS) onto
 * the matching claimed-VF entry so the RDMA_SAVE_IBDEV hook can write
 * it into mlx5_vfmig.img. See the claimed-set note above for why the
 * snapshot rides on the claimed entry rather than a separate queue.
 */
int rdma_mlx5_vfmig_plugin_dump_uverbs_context(const char *ibdev, uint32_t kernel_driver_id, uint32_t ctxn, int lfd,
					       pid_t pid);

/*
 * Per-PD dump capture. rdma_mlx5_vfmig_plugin_dump_uobj_pd() is the
 * RDMA_DUMP_UOBJ_PD hook: core's PD walker dispatches it per mlx5 PD
 * with a shared-IDR cdev fd and the PD's ufile handle, and it QUERY_PDs
 * the source FW pdn into @plugin_blob (a struct
 * mlx5_ib_restore_pd_req_local) for the restore side. The source PD's
 * owning uid (QUERY_PD RESP_UID) is dump-side diagnostic only -- it is
 * commonly non-zero (default libmlx5 auto-DEVX) and never enforced;
 * RESTORE_PD adopts the pdn under the destination ucontext's uid.
 */
int rdma_mlx5_vfmig_plugin_dump_uobj_pd(const char *ibdev, uint32_t kernel_driver_id, int lfd, uint32_t ufile_handle,
					pid_t pid, ProtobufCBinaryData *plugin_blob);

/*
 * Per-CQ dump capture. rdma_mlx5_vfmig_plugin_dump_uobj_cq() is the
 * RDMA_DUMP_UOBJ_CQ hook: core's CQ walker dispatches it per mlx5 CQ
 * with a shared-IDR cdev fd and the CQ's ufile handle, and it QUERY_CQs
 * the restore payload (cqn/cqe_size/buf_addr/db_addr into @plugin_blob)
 * plus the hw-agnostic comp_vector/flags into @cq_attrs.
 */
int rdma_mlx5_vfmig_plugin_dump_uobj_cq(const char *ibdev, uint32_t kernel_driver_id, int lfd, uint32_t ufile_handle,
					pid_t pid, RdmaCqAttrs *cq_attrs, ProtobufCBinaryData *plugin_blob);

/*
 * Per-QP dump capture. rdma_mlx5_vfmig_plugin_dump_uobj_qp() is the
 * RDMA_DUMP_UOBJ_QP hook: core's QP walker dispatches it per mlx5 QP with
 * a shared-IDR cdev fd and the QP's ufile handle, and it QUERY_QPs the
 * restore payload (WQ-ring / doorbell source VAs, FW qpn, WQ sizing into
 * @plugin_blob) plus the hw-agnostic create user_handle into @qp_attrs.
 */
int rdma_mlx5_vfmig_plugin_dump_uobj_qp(const char *ibdev, uint32_t kernel_driver_id, int lfd, uint32_t ufile_handle,
					pid_t pid, RdmaQpAttrs *qp_attrs, ProtobufCBinaryData *plugin_blob);

/*
 * Per-SRQ dump capture, the RDMA_DUMP_UOBJ_SRQ hook: QUERY_SRQs the
 * restore payload (WQE buffer / doorbell source VAs, FW srqn, ring
 * geometry) into @plugin_blob.
 */
int rdma_mlx5_vfmig_plugin_dump_uobj_srq(const char *ibdev, uint32_t kernel_driver_id, int lfd,
					 uint32_t ufile_handle, pid_t pid, const RdmaSrqAttrs *srq_attrs,
					 ProtobufCBinaryData *plugin_blob);

/*
 * vfmig_uverbs.c -- mlx5 ucontext uverbs-ioctl QUERY wrappers. Pure
 * marshaling over MLX5_IB_OBJECT_VFMIG; no plugin state.
 *
 *   vfmig_snapshot_uctx()      two-pass QUERY_UCONTEXT: fills @meta and
 *                              allocates the UAR-index / bfreg-count
 *                              arrays (static-UAR mode). Returns
 *                              -EOPNOTSUPP for a dyn-UAR ucontext.
 *   vfmig_snapshot_dyn_uars()  two-pass QUERY_DYN_UARS: allocates the
 *                              dyn-UAR record array (dyn-UAR mode) and,
 *                              if @meta_out is set, fills it from the
 *                              optional META (all zero, F_TDN clear, on
 *                              kernels without it).
 *   vfmig_query_pd()           QUERY_PD: fills @blob_out (source FW pdn,
 *                              the verbatim RESTORE_PD UHW) and @uid_out
 *                              (source PD's mpd->uid) for the PD the
 *                              caller resolves by ufile handle.
 *
 * Exactly one of the two applies to any given ucontext; the dump hook
 * tries the static path first and falls back on -EOPNOTSUPP. Arrays
 * are caller-owned (free()).
 */
int vfmig_snapshot_uctx(int fd, struct mlx5_ib_vfmig_ucontext_meta_local *meta_out, uint32_t **uar_out,
			size_t *uar_n_out, uint32_t **cnt_out, size_t *cnt_n_out);
int vfmig_snapshot_dyn_uars(int fd, struct mlx5_ib_vfmig_dyn_uar_record_local **records_out, size_t *n_out,
			    struct mlx5_ib_vfmig_ucontext_meta_local *meta_out);
int vfmig_query_pd(int fd, uint32_t pd_handle, struct mlx5_ib_restore_pd_req_local *blob_out, uint32_t *uid_out);
int vfmig_query_cq(int fd, uint32_t cq_handle, struct mlx5_ib_restore_cq_req_local *blob_out, uint32_t *cqe_out,
		   uint32_t *comp_vector_out, uint32_t *flags_out);
int vfmig_query_qp(int fd, uint32_t qp_handle, struct mlx5_ib_restore_qp_req_local *blob_out,
		   uint64_t *user_handle_out, uint32_t *create_flags_out);
int vfmig_query_qp_sq(int fd, uint32_t qp_handle, struct mlx5_ib_vfmig_qp_sq_psn_local *psn_out,
		      struct mlx5_ib_vfmig_qp_sq_state_local *state_out);
int vfmig_query_srq(int fd, uint32_t srq_handle, struct mlx5_ib_restore_srq_req_local *blob_out,
		    uint64_t *user_handle_out);

/*
 * Restore-side ucontext replay (static-UAR mode). Mirror of the QUERY
 * surface above, consumed by the restore-side cdev-open path:
 *
 *   vfmig_send_get_context_v2()  UVERBS_METHOD_GET_CONTEXT alloc with
 *                                the mlx5 driver payload and no async
 *                                event file;
 *                                @flags carries VFMIG_RESTORE so the
 *                                kernel arms the restore-pending gate;
 *                                a non-NULL @adopt_td adds
 *                                VFMIG_ADOPT_TD with its tdn / td_uid.
 *   vfmig_restore_uctx()         MLX5_IB_METHOD_VFMIG_RESTORE_UCONTEXT:
 *                                replays the captured uar_table +
 *                                bfreg_count + meta into the ucontext.
 *   vfmig_restore_dyn_uars()     MLX5_IB_METHOD_VFMIG_RESTORE_DYN_UARS:
 *                                replays the captured dyn-UAR record
 *                                array into the ucontext.
 *
 * All are pure marshaling; the caller owns the fd and the arrays.
 */
int vfmig_send_get_context_v2(int fd, uint32_t flags, uint64_t lib_caps, uint32_t total_bfregs, uint32_t ll_bfregs,
			      uint8_t max_cqe_version, const struct mlx5_ib_vfmig_ucontext_meta_local *adopt_td);
int vfmig_restore_uctx(int fd, const uint32_t *uar_table, size_t uar_n, const uint32_t *bfreg_count, size_t bfreg_n,
		       const struct mlx5_ib_vfmig_ucontext_meta_local *meta);
int vfmig_restore_dyn_uars(int fd, const struct mlx5_ib_vfmig_dyn_uar_record_local *records, size_t n_records);

/*
 * vfmig_dpstate.c -- shared SUSPEND/RESUME_VHCA ioctl helpers. Each
 * opens /dev/mlx5_vfmig/<pf_bdf> for the one ioctl and passes @dir_flags
 * straight through: 0 drives the fused RUNNING<->STOP pair, a subset of
 * MLX5_VFMIG_DIR_FLAG_* (INITIATOR: RUNNING<->RUNNING_P2P, RESPONDER:
 * RUNNING_P2P<->STOP) drives a single ladder edge. Both idempotent;
 * return 0 on success (kernel no-op included) or -1 on open/ioctl error.
 */
int vfmig_dp_suspend(const char *pf_bdf, uint32_t vf_id, uint32_t dir_flags);
int vfmig_dp_resume(const char *pf_bdf, uint32_t vf_id, uint32_t dir_flags);

/* A RoCE RX fence's firmware handles, from MLX5_VFMIG_IOC_RX_FENCE. */
struct vfmig_rx_fence_handles {
	uint32_t table_id;
	uint32_t group_id;
};

/*
 * MLX5_VFMIG_IOC_RX_FENCE: @op RAISE fills @h, LIFT takes it, or ignores it
 * with MLX5_VFMIG_RX_FENCE_F_NO_TABLE in @flags. RAISE writes back the
 * flags the kernel acted on: F_ETH_SUSPEND is cleared when mlx5e was not
 * bound, F_IB_RELEASE when mlx5_ib released nothing. Returns 0, -1 if the
 * cdev would not open, or -errno, logged except for the EINVAL of a RAISE
 * with F_ETH_SUSPEND or F_IB_RELEASE, which the kernel may not know.
 */
int vfmig_dp_rx_fence(const char *pf_bdf, uint32_t vf_id, uint32_t op, uint32_t *flags,
		      struct vfmig_rx_fence_handles *h);

/*
 * vfmig_barrier.c -- per-VHCA cross-host rendezvous descriptor. The
 * descriptor is a host-local key=value file, a property of the
 * provisioned VHCA, written by the pre-restore binary / orchestrator; it
 * names this VHCA's control endpoint and its migration peers. Its
 * absence means legacy (no barrier); its presence selects barrier mode.
 */
#define VFMIG_RZ_MAX_PEERS 15
#define VFMIG_RZ_DIR	   "/run/criu-vfmig/rendezvous"

struct vfmig_rz_endpoint {
	char	 ip[64];	/* IPv4/IPv6 literal or hostname */
	uint16_t port;
};

struct vfmig_rendezvous {
	char			 session[64];	/* per-migration id */
	uint8_t			 vf_uuid[16];	/* this VHCA's identity */
	struct vfmig_rz_endpoint listen;	/* our control endpoint */
	struct vfmig_rz_endpoint peers[VFMIG_RZ_MAX_PEERS];
	size_t			 n_peers;
	int			 timeout_ms;	/* whole-barrier deadline */
	int			 retry_ms;	/* connect backoff */
};

/*
 * Load the rendezvous descriptor for @vf_uuid from
 * VFMIG_RZ_DIR/<uuid-hex>.desc. Returns 0 loaded (barrier mode, *out
 * populated), 1 absent (legacy mode, *out untouched), -1 malformed or
 * unreadable (fail closed).
 */
int vfmig_rendezvous_load(const uint8_t vf_uuid[16], struct vfmig_rendezvous *out);

/* Barrier phase labels (on the wire and in logs). */
#define VFMIG_BARRIER_PHASE_DUMP    "D1"
#define VFMIG_BARRIER_PHASE_RESTORE "R1"

/*
 * Run the cross-host barrier described by @rz at @phase: block until a
 * matching READY has been exchanged with every peer (each edge
 * tie-broken by endpoint string so exactly one side connects; both sides
 * validate the peer's {magic, version, phase, session}), or the
 * descriptor timeout elapses. The sockets are CRIU's own, opened and
 * closed within the call (never captured/restored). Returns 0 on
 * success, -1 on timeout/error.
 */
int vfmig_barrier_run(const struct vfmig_rendezvous *rz, const char *phase);

/*
 * Snapshot-ordering datapath suspend. rdma_mlx5_vfmig_plugin_suspend_ibdev()
 * is the RDMA_SUSPEND_IBDEV hook: core dispatches it once per captured
 * ibdev, and it parks that VF to STOP (SUSPEND_VHCA) before task memory is
 * copied.
 * vfmig_resume_suspended_vfs() resumes that set (RESUME_VHCA) from
 * fini(DUMP); vfmig_suspended_clear() drops it at init()/fini() reset.
 */
int rdma_mlx5_vfmig_plugin_suspend_ibdev(const char *ibdev, bool resume);
void vfmig_resume_suspended_vfs(void);

/*
 * RDMA_FENCE_IBDEV: fence the VF behind @ibdev before the uobject walk,
 * keeping the handles in its claimed-VF entry; with @lift, lift it again
 * after a failed dump.
 */
int rdma_mlx5_vfmig_plugin_fence_ibdev(const char *ibdev, bool lift);
void vfmig_suspended_clear(void);

/*
 * RDMA_SAVE_IBDEV: run SAVE_VHCA_STATE for the claimed VF behind
 * @ibdev, drain the blob to the image dir, and append its
 * Mlx5VfmigStateEntry to mlx5_vfmig.img. Core calls it per held ibdev
 * after the rest of the image is written and before the dump finishes,
 * so a failed SAVE fails the dump. vfmig_report_saves(), from
 * fini(DUMP) on a good dump, logs the totals and names any claimed VF
 * SAVE never ran for.
 */
int rdma_mlx5_vfmig_plugin_save_ibdev(const char *ibdev);
void vfmig_report_saves(void);

/*
 * vf_image.c -- on-disk image format helpers. Take primitives + raw
 * buffers, no dependency on dump/restore aggregate types, so this file
 * is the canonical description of the on-disk shape.
 *
 *   vfmig_drain_save_fd_to_blob() streams the SAVE_VHCA_STATE fd into a
 *   per-VF blob file under the image dir.
 *
 *   vfmig_append_state_entry() appends one length-prefixed
 *   Mlx5VfmigStateEntry record to mlx5_vfmig.img.
 *
 *   vfmig_read_image() walks mlx5_vfmig.img and returns an in-memory
 *   array of unpacked entries (caller frees each via
 *   mlx5_vfmig_state_entry__free_unpacked + free() the array).
 *
 * The optional ucontext-snapshot buffers (uctx_*) are opaque to this
 * file: it copies the raw bytes into the matching optional proto
 * fields when the pointer is non-NULL and the length is non-zero, and
 * leaves the field unset otherwise. A firmware-only record (no seed
 * context) passes NULL for all of them. Exactly one of the static
 * pair {uctx_meta, uctx_uar_table [+ uctx_bfreg_count]} or the dyn
 * buffer uctx_dyn_uar_records is populated for a context-bearing VF;
 * the shaping/validation is the dump hook's job, not this writer's.
 * @mmaps and @owner_pid go into the record's mmaps and owner_pid.
 */
struct vfmig_mmap {
	uint64_t start;
	uint64_t end;
	uint64_t offset;
};

struct vfmig_uctx_image_blob {
	const void *meta;
	size_t meta_len;
	const void *uar_table;
	size_t uar_table_len;
	const void *bfreg_count;
	size_t bfreg_count_len;
	const void *dyn_uar_records;
	size_t dyn_uar_records_len;
	uint32_t source_devx_uid;
	bool has_source_devx_uid;
	const struct vfmig_mmap *mmaps;
	size_t n_mmaps;
	uint32_t owner_pid;
};

int vfmig_drain_save_fd_to_blob(int save_fd, const char *blob_path, uint64_t *out_size);
int vfmig_append_state_entry(uint32_t ctxn, const char *ibdev, const char *source_cdev_path, const char *pf_bdf,
			     uint32_t vf_id, uint32_t vhca_id, const uint8_t vf_uuid[16], const char *blob_path,
			     uint64_t blob_size, uint32_t iova_bits, const struct vfmig_uctx_image_blob *uctx,
			     const struct vfmig_rx_fence_handles *fence);
int vfmig_read_image(Mlx5VfmigStateEntry ***out_arr, size_t *out_n);

/*
 * Image-directory fd indirection. vfmig_get_image_dir() returns the
 * override fd if one is set (vfmig_set_image_dir_override()), else
 * criu_get_image_dir(). The override lets the standalone restore binary
 * drive the plugin's read/LOAD path against a plain directory fd,
 * outside criu; unset (fd = -1) it falls back to criu's service fd.
 */
int vfmig_get_image_dir(void);
void vfmig_set_image_dir_override(int fd);
void vfmig_clear_image_dir_override(void);

/*
 * vfmig_restore.c -- restore-side VF firmware-state path.
 *
 * mlx5_vfmig_plugin_restore_vf_only() is the exported entry point the
 * standalone mlx5_vfmig_restore_vf tool dlopen()s: given an image-dir
 * fd it reads mlx5_vfmig.img and drives the destination VF restore. It
 * handles only the VF firmware layer -- uverbs contexts and RDMA
 * objects are a separate layer, not restored here.
 *
 * vfmig_restore_fini_close_all() frees the process-global restored-VF
 * cache; safe to call regardless of restore success/failure.
 *
 * vfmig_restore_init_all_vfs() is the criu-restore-side entry point,
 * driven from the plugin's init(RESTORE). It runs the same VF firmware
 * discovery as the standalone tool (Phase A -- resolve dest VF by
 * vf_uuid, LOAD-unless-already-bound, resolve dest ibdev/cdev) and then
 * builds the per-context restore cache from the image's uctx snapshots
 * (Phase B) that the restore-side uverbs-cdev open path consumes.
 *
 * rdma_mlx5_vfmig_plugin_open_uverbs_cdev() is the RDMA_OPEN_UVERBS_CDEV
 * hook: given a source uverbs-file image entry it looks up the cached
 * destination context by source ctxn, lazily opens the destination cdev
 * + replays the ucontext snapshot on first use, and returns a dup'd fd
 * for core RDMA restore to install as the workload's uverbs fd.
 *
 * rdma_mlx5_vfmig_plugin_update_vma_map() is the UPDATE_VMA_MAP hook:
 * for a device VMA whose backing file is one of our source cdev paths,
 * it finds the context the VMA belongs to, ensures that destination
 * context is open + replayed and hands core a dup'd cdev fd (and
 * unchanged page offset) to mmap the UAR from.
 */
int mlx5_vfmig_plugin_restore_vf_only(int image_dir_fd);
void vfmig_restore_fini_close_all(void);
int vfmig_restore_init_all_vfs(void);
int rdma_mlx5_vfmig_plugin_open_uverbs_cdev(const UverbsFileEntry *uvfe);
int rdma_mlx5_vfmig_plugin_update_vma_map(const char *path, const uint64_t addr, const uint64_t old_pgoff,
					  uint64_t *new_pgoff, int *plugin_fd);

/*
 * Restore-side cross-host rendezvous. rdma_mlx5_vfmig_plugin_resume_ibdev()
 * is the RDMA_RESUME_IBDEV hook: core dispatches it once per restored
 * ibdev, after the DMA-BUF bind pass, and it runs that VF's R1 rendezvous
 * so no host releases its datapath until that VF's peers have finished
 * restoring. Legacy VFs (no descriptor) decline. The rendezvous transport
 * it drives is added on top.
 */
int rdma_mlx5_vfmig_plugin_resume_ibdev(const UverbsFileEntry *uvfe);

/*
 * Per-PD restore UHW pack. rdma_mlx5_vfmig_plugin_restore_uobj_pd_uhw_pack()
 * is the RDMA_RESTORE_UOBJ_PD_UHW_PACK hook: it reshapes the per-PD
 * plugin_blob the dump hook emitted (a struct mlx5_ib_restore_pd_req_local)
 * into the UHW_IN of core's UVERBS_METHOD_RESTORE_PD, so the kernel
 * adopts the source FW pdn without ALLOC_PD.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_pd_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Per-MR restore UHW pack. rdma_mlx5_vfmig_plugin_restore_uobj_mr_uhw_pack()
 * is the RDMA_RESTORE_UOBJ_MR_UHW_PACK hook: unlike the PD hook it reads
 * no plugin_blob (an MR carries none) and instead derives the FW
 * mkey_index from the entry's wire-visible lkey (mlx5 invariant
 * lkey == rkey == (mkey_index << 8) | variant), packing a struct
 * mlx5_ib_restore_mr_req_local into the UHW_IN of core's
 * UVERBS_METHOD_RESTORE_MR so the kernel adopts the source FW mkey
 * (preserved across LOAD_VHCA_STATE) without CREATE_MKEY.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_mr_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Per-CQ restore UHW pack. rdma_mlx5_vfmig_plugin_restore_uobj_cq_uhw_pack()
 * is the RDMA_RESTORE_UOBJ_CQ_UHW_PACK hook: it reshapes the 32-byte
 * blob captured at dump into the struct mlx5_ib_restore_cq_req the
 * kernel's UVERBS_METHOD_RESTORE_CQ expects in UHW_IN (cqn, cqe_size,
 * source buf_addr / db_addr), validating the blob before it does.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_cq_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Per-QP restore UHW pack. rdma_mlx5_vfmig_plugin_restore_uobj_qp_uhw_pack()
 * is the RDMA_RESTORE_UOBJ_QP_UHW_PACK hook: it reshapes the 64-byte blob
 * captured at dump into the struct mlx5_ib_restore_qp_req the kernel's
 * UVERBS_METHOD_RESTORE_QP expects in UHW_IN (WQ-ring / doorbell source
 * VAs, FW qpn, WQ sizing), validating the blob before it does.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_qp_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Per-SRQ restore UHW pack, the RDMA_RESTORE_UOBJ_SRQ_UHW_PACK hook: the
 * 40-byte blob captured at dump is the struct mlx5_ib_restore_srq_req
 * RESTORE_SRQ expects in UHW_IN; it is validated against the entry's core
 * sizes first.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_srq_uhw_pack(const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw);

/*
 * Per-CQ restore timing. rdma_mlx5_vfmig_plugin_restore_uobj_cq_needs_pie()
 * is the RDMA_RESTORE_UOBJ_CQ_NEEDS_PIE hook: it returns 1 because mlx5's
 * RESTORE_CQ pins the source CQE-ring / doorbell pages from current->mm,
 * so the verb must run in the pie after the user VMAs are laid out.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_cq_needs_pie(void);

/*
 * Per-QP restore timing. rdma_mlx5_vfmig_plugin_restore_uobj_qp_needs_pie()
 * is the RDMA_RESTORE_UOBJ_QP_NEEDS_PIE hook: it returns 1 because mlx5's
 * RESTORE_QP pins the source WQ-ring / doorbell pages from current->mm,
 * so the verb must run in the pie after the user VMAs are laid out.
 */
int rdma_mlx5_vfmig_plugin_restore_uobj_qp_needs_pie(void);

#endif /* __CR_VFMIG_INTERNAL_H__ */
