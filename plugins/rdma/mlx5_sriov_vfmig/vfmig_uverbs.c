/*
 * vfmig_uverbs.c
 *
 * mlx5 ucontext uverbs-ioctl wrappers for the SR-IOV VFMIG plugin.
 *
 * Dump-side QUERY surface on the MLX5_IB_OBJECT_VFMIG object:
 *   vfmig_query_uctx / vfmig_snapshot_uctx       (static-UAR mode)
 *   vfmig_query_dyn_uars / vfmig_snapshot_dyn_uars (dyn-UAR mode)
 *
 * Restore-side surface:
 *   vfmig_send_get_context_v2  (ioctl GET_CONTEXT alloc, VFMIG_RESTORE)
 *   vfmig_restore_uctx         (RESTORE_UCONTEXT, static-UAR replay)
 *   vfmig_restore_dyn_uars     (RESTORE_DYN_UARS, dyn-UAR replay)
 *
 * The snapshot helpers wrap the raw QUERY verbs in the two-pass
 * (size, then fetch) idiom the kernel UAPI uses for variable-length
 * arrays. All routines are pure marshaling -- no plugin state, no
 * /sys walks, no logging. Callers own the orchestration.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <rdma/ib_user_verbs.h>
#include <rdma/ib_user_ioctl_cmds.h>
#include <rdma/ib_user_ioctl_verbs.h>
#include <rdma/rdma_user_ioctl_cmds.h>

#include "mlx5_uapi.h"
#include "vfmig_internal.h"

/*
 * The QUERY/RESTORE handlers exchange these structs verbatim, so a
 * wire-layout drift between this build and the kernel would corrupt
 * the snapshot silently. Lock the sizes at compile time.
 */
_Static_assert(sizeof(struct mlx5_ib_vfmig_ucontext_meta_local) == 40,
	       "mlx5_ib_vfmig_ucontext_meta_local must be 40 bytes (kernel UAPI)");
_Static_assert(sizeof(struct mlx5_ib_vfmig_dyn_uar_record_local) == 24,
	       "mlx5_ib_vfmig_dyn_uar_record_local must be 24 bytes (kernel UAPI)");
_Static_assert(sizeof(struct mlx5_ib_vfmig_qp_sq_state_local) == 16,
	       "mlx5_ib_vfmig_qp_sq_state_local must be 16 bytes (kernel UAPI)");
_Static_assert(sizeof(struct mlx5_ib_restore_pd_req_local) == 16,
	       "mlx5_ib_restore_pd_req_local must be 16 bytes (kernel UAPI)");

/*
 * Issue MLX5_IB_METHOD_VFMIG_QUERY_UCONTEXT via RDMA_VERBS_IOCTL.
 * Two-pass aware: pass uar_table=NULL/uar_n=0 (and the same for
 * bfreg) to learn the array sizes from @meta only.
 *
 * Returns 0 on success, -errno on failure. -EOPNOTSUPP indicates a
 * dyn-mode (lib_uar_dyn=true) ucontext -- the caller should retry via
 * vfmig_query_dyn_uars() rather than treat it as a hard error.
 */
static int vfmig_query_uctx(int fd, uint32_t *uar_table, size_t uar_n, uint32_t *bfreg_count, size_t bfreg_n,
			    struct mlx5_ib_vfmig_ucontext_meta_local *meta)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[3];
	} cmd = {};
	unsigned int n = 0;

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_QUERY_UCONTEXT_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	if (uar_table) {
		cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_UCONTEXT_UAR_TABLE_LOCAL;
		cmd.attrs[n].len = (uint16_t)(uar_n * sizeof(*uar_table));
		cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
		cmd.attrs[n].data = (uintptr_t)uar_table;
		n++;
	}
	if (bfreg_count) {
		cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_UCONTEXT_BFREG_COUNT_LOCAL;
		cmd.attrs[n].len = (uint16_t)(bfreg_n * sizeof(*bfreg_count));
		cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
		cmd.attrs[n].data = (uintptr_t)bfreg_count;
		n++;
	}
	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_UCONTEXT_META_LOCAL;
	cmd.attrs[n].len = sizeof(*meta);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)meta;
	n++;

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * Snapshot a static-UAR source ucontext via the two-pass QUERY idiom.
 * On success @meta_out is filled and @uar_out / @cnt_out point to
 * caller-owned arrays of size meta.num_sys_pages and
 * meta.total_num_bfregs respectively (free with free()).
 *
 * Returns 0 on success, -errno on failure (all out-pointers left
 * NULL). -EOPNOTSUPP propagates from vfmig_query_uctx() for a dyn-mode
 * ucontext so the caller can fall back to vfmig_snapshot_dyn_uars().
 */
int vfmig_snapshot_uctx(int fd, struct mlx5_ib_vfmig_ucontext_meta_local *meta_out, uint32_t **uar_out,
			size_t *uar_n_out, uint32_t **cnt_out, size_t *cnt_n_out)
{
	struct mlx5_ib_vfmig_ucontext_meta_local meta = {};
	uint32_t *uar = NULL, *cnt = NULL;
	int rc;

	*uar_out = NULL;
	*cnt_out = NULL;
	*uar_n_out = 0;
	*cnt_n_out = 0;

	rc = vfmig_query_uctx(fd, NULL, 0, NULL, 0, &meta);
	if (rc)
		return rc;

	if (meta.num_sys_pages == 0 || meta.total_num_bfregs == 0)
		return -EINVAL;

	uar = calloc(meta.num_sys_pages, sizeof(*uar));
	cnt = calloc(meta.total_num_bfregs, sizeof(*cnt));
	if (!uar || !cnt) {
		free(uar);
		free(cnt);
		return -ENOMEM;
	}

	rc = vfmig_query_uctx(fd, uar, meta.num_sys_pages, cnt, meta.total_num_bfregs, &meta);
	if (rc) {
		free(uar);
		free(cnt);
		return rc;
	}

	*meta_out = meta;
	*uar_out = uar;
	*uar_n_out = meta.num_sys_pages;
	*cnt_out = cnt;
	*cnt_n_out = meta.total_num_bfregs;
	return 0;
}

/*
 * Issue MLX5_IB_METHOD_VFMIG_QUERY_DYN_UARS via RDMA_VERBS_IOCTL.
 * Two-pass aware: records=NULL/n_records=0 fills @count_out only.
 * The kernel rejects this verb with -EINVAL on a static-mode ucontext.
 *
 * Returns 0 on success, -errno on failure.
 */
static int vfmig_query_dyn_uars(int fd, struct mlx5_ib_vfmig_dyn_uar_record_local *records, size_t n_records,
				uint32_t *count_out, struct mlx5_ib_vfmig_ucontext_meta_local *meta)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[3];
	} cmd = {};
	unsigned int n = 0;

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_QUERY_DYN_UARS_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	if (records) {
		cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_DYN_UARS_RECORDS_LOCAL;
		cmd.attrs[n].len = (uint16_t)(n_records * sizeof(*records));
		cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
		cmd.attrs[n].data = (uintptr_t)records;
		n++;
	}
	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_DYN_UARS_COUNT_LOCAL;
	cmd.attrs[n].len = sizeof(*count_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)count_out;
	n++;
	if (meta) {
		cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_DYN_UARS_META_LOCAL;
		cmd.attrs[n].len = sizeof(*meta);
		cmd.attrs[n].data = (uintptr_t)meta;
		n++;
	}

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * Two-pass dyn-UAR snapshot for a source ucontext. On success
 * *@records_out / *@n_out point at a caller-owned array (free()).
 *
 * A dyn-UAR ucontext with no live UARs (sizing pass returns count==0)
 * is preserved as records=NULL, n=0 and reported as success: the
 * proto entry carries a zero-length uctx_dyn_uar_records and
 * RESTORE_DYN_UARS is effectively a no-op on the destination.
 *
 * Returns 0 on success, -errno on failure.
 */
int vfmig_snapshot_dyn_uars(int fd, struct mlx5_ib_vfmig_dyn_uar_record_local **records_out, size_t *n_out,
			    struct mlx5_ib_vfmig_ucontext_meta_local *meta_out)
{
	struct mlx5_ib_vfmig_dyn_uar_record_local *recs = NULL;
	uint32_t count = 0, count2 = 0;
	int rc;

	*records_out = NULL;
	*n_out = 0;
	if (meta_out)
		memset(meta_out, 0, sizeof(*meta_out));

	rc = vfmig_query_dyn_uars(fd, NULL, 0, &count, meta_out);
	if (rc)
		return rc;

	if (count == 0)
		return 0;

	recs = calloc(count, sizeof(*recs));
	if (!recs)
		return -ENOMEM;

	rc = vfmig_query_dyn_uars(fd, recs, count, &count2, NULL);
	if (rc) {
		free(recs);
		return rc;
	}
	if (count2 != count) {
		/*
		 * A concurrent UAR alloc/destroy between the two passes.
		 * The workload is CRIU-suspended here, so this is a
		 * structural surprise rather than a benign race; surface
		 * it rather than snapshot a torn array.
		 */
		free(recs);
		return -EAGAIN;
	}

	*records_out = recs;
	*n_out = count;
	return 0;
}

/*
 * Issue MLX5_IB_METHOD_VFMIG_QUERY_PD via RDMA_VERBS_IOCTL for the PD
 * uobject @pd_handle owns in @fd's ufile-idr. On success @blob_out
 * carries the source FW pdn (the verbatim RESTORE_PD UHW payload) and
 * @uid_out the source PD's mpd->uid.
 *
 * @fd must be a uverbs cdev fd whose ucontext idr owns @pd_handle
 * (CRIU's dup of the dumpee's fd): the kernel resolves the handle via
 * UVERBS_OBJECT_PD / ACCESS_READ, so a wrong fd or handle fails the
 * verb rather than reading a foreign PD. The HANDLE is an IDR ref --
 * object id in data, len 0.
 *
 * Returns 0 on success, -errno on failure.
 */
int vfmig_query_pd(int fd, uint32_t pd_handle, struct mlx5_ib_restore_pd_req_local *blob_out, uint32_t *uid_out)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[3];
	} cmd = {};
	unsigned int n = 0;

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_QUERY_PD_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_PD_HANDLE_LOCAL;
	cmd.attrs[n].len = 0;
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = pd_handle;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_PD_RESP_BLOB_LOCAL;
	cmd.attrs[n].len = sizeof(*blob_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)blob_out;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_PD_RESP_UID_LOCAL;
	cmd.attrs[n].len = sizeof(*uid_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)uid_out;
	n++;

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * QUERY_CQ: for the user CQ at @cq_handle on @fd's ufile, fill @blob_out
 * (the verbatim RESTORE_CQ UHW: cqn, cqe_size, buf_addr, db_addr) and
 * the three restore core attrs @cqe_out / @comp_vector_out / @flags_out.
 * All four RESP attrs are MANDATORY in the kernel handler, so all four
 * pointers are always supplied. Returns 0 on success, -errno on failure
 * (the kernel returns -ENXIO for a kernel-mode CQ with no source VAs).
 */
int vfmig_query_cq(int fd, uint32_t cq_handle, struct mlx5_ib_restore_cq_req_local *blob_out, uint32_t *cqe_out,
		   uint32_t *comp_vector_out, uint32_t *flags_out)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[5];
	} cmd = {};
	unsigned int n = 0;

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_QUERY_CQ_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_CQ_HANDLE_LOCAL;
	cmd.attrs[n].len = 0;
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = cq_handle;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_CQ_RESP_BLOB_LOCAL;
	cmd.attrs[n].len = sizeof(*blob_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)blob_out;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_CQ_RESP_CQE_LOCAL;
	cmd.attrs[n].len = sizeof(*cqe_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)cqe_out;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_CQ_RESP_COMP_VECTOR_LOCAL;
	cmd.attrs[n].len = sizeof(*comp_vector_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)comp_vector_out;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_CQ_RESP_FLAGS_LOCAL;
	cmd.attrs[n].len = sizeof(*flags_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)flags_out;
	n++;

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * QUERY_SRQ: for the basic user SRQ at @srq_handle on @fd's ufile, fill
 * @blob_out (the verbatim RESTORE_SRQ UHW) and @user_handle_out. Returns
 * 0, or -errno (-EOPNOTSUPP for a non-basic SRQ, -ENXIO for a
 * kernel-mode one).
 */
int vfmig_query_srq(int fd, uint32_t srq_handle, struct mlx5_ib_restore_srq_req_local *blob_out,
		    uint64_t *user_handle_out)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[3];
	} cmd = {};
	unsigned int n = 0;

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_QUERY_SRQ_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_SRQ_HANDLE_LOCAL;
	cmd.attrs[n].len = 0;
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = srq_handle;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_SRQ_RESP_BLOB_LOCAL;
	cmd.attrs[n].len = sizeof(*blob_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)blob_out;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_SRQ_RESP_USER_HANDLE_LOCAL;
	cmd.attrs[n].len = sizeof(*user_handle_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)user_handle_out;
	n++;

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * QUERY_QP wrapper: for the user QP resolved through UVERBS_OBJECT_QP on
 * @fd's ufile at @qp_handle, read the restore payload the destination
 * cannot re-derive. Fills @blob_out (the verbatim RESTORE_QP UHW: WQ-ring
 * / doorbell source VAs, FW qpn, WQ sizing) and the create @user_handle_out
 * / @create_flags_out. All three RESP attrs are MANDATORY in the kernel
 * handler, so all three pointers are always supplied. Returns 0 on
 * success, -errno on failure (the kernel returns -EOPNOTSUPP for a
 * non-RC/UC/UD QP and -ENXIO for a kernel-mode QP with no source VAs).
 */
int vfmig_query_qp(int fd, uint32_t qp_handle, struct mlx5_ib_restore_qp_req_local *blob_out,
		   uint64_t *user_handle_out, uint32_t *create_flags_out)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[4];
	} cmd = {};
	unsigned int n = 0;

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_QUERY_QP_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_QP_HANDLE_LOCAL;
	cmd.attrs[n].len = 0;
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = qp_handle;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_QP_RESP_BLOB_LOCAL;
	cmd.attrs[n].len = sizeof(*blob_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)blob_out;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_QP_RESP_USER_HANDLE_LOCAL;
	cmd.attrs[n].len = sizeof(*user_handle_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)user_handle_out;
	n++;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_QP_RESP_CREATE_FLAGS_LOCAL;
	cmd.attrs[n].len = sizeof(*create_flags_out);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)create_flags_out;
	n++;

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * VFMIG_QUERY_QP for RESP_SQ_PSN and RESP_SQ_STATE, which the kernel fills
 * from one firmware QUERY_QP. The method's other outputs are mandatory, so
 * they are requested into scratch space. Both are sent as mandatory too: a
 * kernel without them then fails the call with -EPROTONOSUPPORT instead of
 * ignoring the attributes and leaving the outputs zeroed.
 */
int vfmig_query_qp_sq(int fd, uint32_t qp_handle, struct mlx5_ib_vfmig_qp_sq_psn_local *psn_out,
		      struct mlx5_ib_vfmig_qp_sq_state_local *state_out)
{
	struct mlx5_ib_restore_qp_req_local blob;
	uint32_t create_flags;
	uint64_t user_handle;
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[6];
	} cmd = {};
	struct {
		uint16_t id;
		uint16_t len;
		void *data;
	} outs[] = {
		{ MLX5_IB_ATTR_VFMIG_QUERY_QP_RESP_BLOB_LOCAL, sizeof(blob), &blob },
		{ MLX5_IB_ATTR_VFMIG_QUERY_QP_RESP_USER_HANDLE_LOCAL, sizeof(user_handle), &user_handle },
		{ MLX5_IB_ATTR_VFMIG_QUERY_QP_RESP_CREATE_FLAGS_LOCAL, sizeof(create_flags), &create_flags },
		{ MLX5_IB_ATTR_VFMIG_QUERY_QP_RESP_SQ_PSN_LOCAL, sizeof(*psn_out), psn_out },
		{ MLX5_IB_ATTR_VFMIG_QUERY_QP_RESP_SQ_STATE_LOCAL, sizeof(*state_out), state_out },
	};
	unsigned int n = 0;

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_QUERY_QP_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_QUERY_QP_HANDLE_LOCAL;
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = qp_handle;
	n++;
	for (unsigned int i = 0; i < sizeof(outs) / sizeof(outs[0]); i++, n++) {
		cmd.attrs[n].attr_id = outs[i].id;
		cmd.attrs[n].len = outs[i].len;
		cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
		cmd.attrs[n].data = (uintptr_t)outs[i].data;
	}

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * Allocate a fresh ucontext on @fd via UVERBS_METHOD_GET_CONTEXT, with
 * the mlx5 driver payload in UHW_IN / UHW_OUT. Unlike the write()
 * command, the ioctl creates no async event file: core restore
 * allocates the context's default one itself, from the image, so it
 * must be the first. @flags carries the MLX5_IB_ALLOC_UCTX_* bits (the restore
 * path sets MLX5_IB_ALLOC_UCTX_VFMIG_RESTORE so the kernel leaves the
 * UAR table empty and arms vfmig_restore_pending for the follow-up
 * RESTORE_UCONTEXT verb).
 *
 * The static path passes the source ucontext's resolved (lib_caps,
 * total_bfregs, ll_bfregs, max_cqe_version) verbatim so the
 * destination's alloc_ucontext computes a meta that bitwise-matches
 * the source; RESTORE_UCONTEXT enforces that equality on the
 * UAR-shape fields (devx_uid is excluded -- a mismatch there is
 * tolerated, log-and-continue).
 *
 * The destination ucontext is opened without DEVX and the source
 * devx_uid is not adopted (diagnostic only).
 *
 * A non-NULL @adopt_td is the source meta carrying F_TDN: the request
 * adds VFMIG_ADOPT_TD and its tdn / td_uid, so the ucontext takes over
 * the TD that LOAD_VHCA_STATE brought back. A kernel without the flag
 * returns -EOPNOTSUPP.
 *
 * Returns 0 on success, -errno on failure.
 */
int vfmig_send_get_context_v2(int fd, uint32_t flags, uint64_t lib_caps, uint32_t total_bfregs, uint32_t ll_bfregs,
			      uint8_t max_cqe_version, const struct mlx5_ib_vfmig_ucontext_meta_local *adopt_td)
{
	struct mlx5_ib_alloc_ucontext_req_v2_local req = {};
	struct mlx5_ib_alloc_ucontext_resp_local resp = {};
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[2];
	} cmd = {};

	req.total_num_bfregs = total_bfregs;
	req.num_low_latency_bfregs = ll_bfregs;
	req.flags = flags;
	req.max_cqe_version = max_cqe_version;
	req.lib_caps = lib_caps;
	if (adopt_td) {
		req.flags |= MLX5_IB_ALLOC_UCTX_VFMIG_ADOPT_TD;
		req.vfmig_tdn = adopt_td->tdn;
		req.vfmig_td_uid = adopt_td->td_uid;
	}

	cmd.hdr.object_id = UVERBS_OBJECT_DEVICE;
	cmd.hdr.method_id = UVERBS_METHOD_GET_CONTEXT;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;
	cmd.attrs[0].attr_id = UVERBS_ATTR_UHW_IN;
	cmd.attrs[0].len = sizeof(req);
	cmd.attrs[0].data = (uintptr_t)&req;
	cmd.attrs[1].attr_id = UVERBS_ATTR_UHW_OUT;
	cmd.attrs[1].len = sizeof(resp);
	cmd.attrs[1].data = (uintptr_t)&resp;
	cmd.hdr.num_attrs = 2;
	cmd.hdr.length = sizeof(cmd.hdr) + 2 * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * Replay a static-UAR ucontext snapshot into a VFMIG_RESTORE ucontext
 * via MLX5_IB_METHOD_VFMIG_RESTORE_UCONTEXT. @uar_table / @bfreg_count
 * are the arrays captured by vfmig_snapshot_uctx(); @meta is the
 * matching meta struct. @bfreg_count may be NULL (attr omitted).
 *
 * The kernel enforces bitwise equality between @meta and the meta it
 * computed at GET_CONTEXT time, so a mismatch surfaces here as -EINVAL
 * rather than silently corrupting the restored context.
 *
 * Returns 0 on success, -errno on failure.
 */
int vfmig_restore_uctx(int fd, const uint32_t *uar_table, size_t uar_n, const uint32_t *bfreg_count, size_t bfreg_n,
		       const struct mlx5_ib_vfmig_ucontext_meta_local *meta)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[3];
	} cmd = {};
	unsigned int n = 0;

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_RESTORE_UCONTEXT_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_RESTORE_UCONTEXT_UAR_TABLE_LOCAL;
	cmd.attrs[n].len = (uint16_t)(uar_n * sizeof(*uar_table));
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)uar_table;
	n++;

	if (bfreg_count) {
		cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_RESTORE_UCONTEXT_BFREG_COUNT_LOCAL;
		cmd.attrs[n].len = (uint16_t)(bfreg_n * sizeof(*bfreg_count));
		cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
		cmd.attrs[n].data = (uintptr_t)bfreg_count;
		n++;
	}

	cmd.attrs[n].attr_id = MLX5_IB_ATTR_VFMIG_RESTORE_UCONTEXT_META_LOCAL;
	cmd.attrs[n].len = sizeof(*meta);
	cmd.attrs[n].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[n].data = (uintptr_t)meta;
	n++;

	cmd.hdr.num_attrs = n;
	cmd.hdr.length = sizeof(cmd.hdr) + n * sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}

/*
 * Replay a dyn-UAR ucontext snapshot into a VFMIG_RESTORE ucontext via
 * MLX5_IB_METHOD_VFMIG_RESTORE_DYN_UARS. @records is the array captured
 * by vfmig_snapshot_dyn_uars(); the kernel infers the count from the
 * attr length, so a zero-length array clears vfmig_restore_pending with
 * no UARs seeded.
 *
 * Returns 0 on success, -errno on failure.
 */
int vfmig_restore_dyn_uars(int fd, const struct mlx5_ib_vfmig_dyn_uar_record_local *records, size_t n_records)
{
	struct {
		struct ib_uverbs_ioctl_hdr hdr;
		struct ib_uverbs_attr attrs[1];
	} cmd = {};

	cmd.hdr.object_id = MLX5_IB_OBJECT_VFMIG_LOCAL;
	cmd.hdr.method_id = MLX5_IB_METHOD_VFMIG_RESTORE_DYN_UARS_LOCAL;
	cmd.hdr.driver_id = RDMA_DRIVER_MLX5;

	cmd.attrs[0].attr_id = MLX5_IB_ATTR_VFMIG_RESTORE_DYN_UARS_RECORDS_LOCAL;
	cmd.attrs[0].len = (uint16_t)(n_records * sizeof(*records));
	cmd.attrs[0].flags = UVERBS_ATTR_F_MANDATORY;
	cmd.attrs[0].data = (uintptr_t)records;

	cmd.hdr.num_attrs = 1;
	cmd.hdr.length = sizeof(cmd.hdr) + sizeof(cmd.attrs[0]);

	if (ioctl(fd, RDMA_VERBS_IOCTL, &cmd) < 0)
		return -errno;
	return 0;
}
