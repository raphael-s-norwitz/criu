/*
 *  This file defines types and macros for CRIU plugins.
 *  Copyright (C) 2013-2014 Parallels, Inc
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

#ifndef __CRIU_PLUGIN_H__
#define __CRIU_PLUGIN_H__

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#define CRIU_PLUGIN_GEN_VERSION(a, b, c) (((a) << 16) + ((b) << 8) + (c))
#define CRIU_PLUGIN_VERSION_MAJOR	 0
#define CRIU_PLUGIN_VERSION_MINOR	 2
#define CRIU_PLUGIN_VERSION_SUBLEVEL	 0

#define CRIU_PLUGIN_VERSION_OLD CRIU_PLUGIN_GEN_VERSION(0, 1, 0)

#define CRIU_PLUGIN_VERSION \
	CRIU_PLUGIN_GEN_VERSION(CRIU_PLUGIN_VERSION_MAJOR, CRIU_PLUGIN_VERSION_MINOR, CRIU_PLUGIN_VERSION_SUBLEVEL)

/*
 * Plugin hook points and their arguments in hooks.
 */
enum {
	CR_PLUGIN_HOOK__DUMP_UNIX_SK = 0,
	CR_PLUGIN_HOOK__RESTORE_UNIX_SK = 1,

	CR_PLUGIN_HOOK__DUMP_EXT_FILE = 2,
	CR_PLUGIN_HOOK__RESTORE_EXT_FILE = 3,

	CR_PLUGIN_HOOK__DUMP_EXT_MOUNT = 4,
	CR_PLUGIN_HOOK__RESTORE_EXT_MOUNT = 5,

	CR_PLUGIN_HOOK__DUMP_EXT_LINK = 6,

	CR_PLUGIN_HOOK__HANDLE_DEVICE_VMA = 7,

	CR_PLUGIN_HOOK__UPDATE_VMA_MAP = 8,

	CR_PLUGIN_HOOK__RESUME_DEVICES_LATE = 9,

	CR_PLUGIN_HOOK__PAUSE_DEVICES = 10,

	CR_PLUGIN_HOOK__CHECKPOINT_DEVICES = 11,

	CR_PLUGIN_HOOK__POST_FORKING = 12,

	CR_PLUGIN_HOOK__RESTORE_INIT = 13,

	CR_PLUGIN_HOOK__DUMP_DEVICES_LATE = 14,

	CR_PLUGIN_HOOK__UPDATE_INETSK = 15,

	/*
	 * RDMA per-context plugin claim. Invoked at dump time for every
	 * uverbs cdev about to be checkpointed, once per loaded RDMA-class
	 * plugin. The plugin returns the RdmaCriuDriver value identifying
	 * itself if (and only if) it intends to own dump+restore for this
	 * context, or the sentinel value RCD_UNKNOWN (0) if it doesn't
	 * claim it. The arbitration helper in criu/rdma/plugin_api.c
	 * (rdma_arbitrate_plugin_claim) enforces "exactly one plugin
	 * claims"; zero or multiple claims is a hard dump failure.
	 *
	 * Distinct from the existing per-fd hooks (DUMP_EXT_FILE etc.)
	 * because it runs *per uverbs context*, doesn't have an fd id
	 * yet at call time, and is read-only / side-effect-free --
	 * plugins may issue cheap probe ioctls (e.g. MLX5_VFMIG_IOC_
	 * QUERY_VF) but must not mutate state.
	 *
	 * Args:  ibdev (e.g. "rxe0", "mlx5_2"), kernel_driver_id
	 *        (RDMA_DRIVER_* enum value as resolved from sysfs).
	 * Return: RdmaCriuDriver value > 0 to claim, RCD_UNKNOWN to
	 *         decline. Returning a negative errno indicates the
	 *         plugin would normally claim but failed to probe, and
	 *         is treated as a dump error (different from "decline").
	 */
	CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT = 16,

	/*
	 * RDMA restore-side uverbs cdev open. Invoked once per uverbs
	 * cdev being restored, on the single plugin whose exported
	 * cr_rdma_provided_driver constant matches the image's recorded
	 * UverbsFileEntry.criu_driver (see CR_PLUGIN_DECLARE_RDMA_
	 * PROVIDED_DRIVER below). Loser plugins are not called.
	 *
	 * The plugin resolves the destination cdev for the recorded
	 * ibdev (the source minor may not survive a cross-host / reboot
	 * / rdma-link-churn move, so it maps ibdev name -> current cdev
	 * via sysfs) and hands back an fd that ALREADY has a kernel
	 * ucontext established on it -- the uniform contract that lets
	 * uverbsfd_open() avoid issuing a second GET_CONTEXT (the kernel
	 * rejects two GET_CONTEXTs on one struct file). For providers
	 * that support CRIU restore-mode ucontexts (rxe today), the
	 * plugin opens in restore mode so the per-uobject RESTORE_<TYPE>
	 * verbs are unblocked.
	 *
	 * Args:  uvfe -- the dumped UverbsFileEntry, full image record
	 *        including ib_dev, driver_name, driver_id, criu_driver.
	 * Return: an open fd (>= 0) with a ucontext on it, or -1. CRIU
	 *         owns the returned fd; the plugin must not hold its own
	 *         reference after returning.
	 */
	CR_PLUGIN_HOOK__RDMA_OPEN_UVERBS_CDEV = 17,

	/*
	 * RDMA per-CQ dump-side capture. Dispatched by the R3 uobject
	 * walker (criu/rdma/uobj_dump.c::uobj_cq_cb) once per NLDEV-
	 * enumerated CQ, to the single plugin whose exported
	 * cr_rdma_provided_driver matches the owning ucontext's
	 * criu_driver (same keying as RDMA_OPEN_UVERBS_CDEV).
	 *
	 * Distinct from the per-context claim/open hooks because it runs
	 * per-uobject: the CQ's driver-private state (rxe: the source ring
	 * mmap vm_pgoff, read via RXE_IB_METHOD_QUERY_CQ) is not something
	 * NLDEV exposes, so the plugin queries it on @lfd -- criu's dup of
	 * the dumpee's uverbs cdev fd, which shares the ucontext IDR that
	 * resolves @ufile_handle.
	 *
	 * The plugin fills the hw-agnostic per-class fields it owns
	 * (comp_vector, flags) into @cq_attrs -- the caller has already
	 * stamped cqe_count from NLDEV RES_CQE and the plugin must not
	 * touch it -- and mallocs its driver-private byte schema into
	 * @plugin_blob. The caller attaches those bytes onto
	 * RdmaUobjEntry.plugin_blob, pb_write_one's them into the image,
	 * then frees them; a plugin with no per-CQ state leaves
	 * @plugin_blob as {NULL, 0}.
	 *
	 * Return: 0 on success, negative errno on failure (aborts the
	 * dump -- a partially captured ufile would not restore).
	 */
	CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_CQ = 18,

	/*
	 * RDMA per-CQ restore-side UHW shaping. Dispatched by core's
	 * rdma_send_restore_cq() (criu/rdma/uobj_restore.c), once per
	 * R3UT_CQ image entry, to the plugin whose cr_rdma_provided_driver
	 * matches the entry's criu_driver (same by-driver keying as
	 * RDMA_DUMP_UOBJ_CQ / RDMA_OPEN_UVERBS_CDEV).
	 *
	 * The UVERBS_METHOD_RESTORE_CQ verb's driver-agnostic half (target
	 * handle, cqe, comp_vector, flags, resp_cqe) is built by core; this
	 * hook translates the plugin-private RdmaUobjEntry.plugin_blob it
	 * emitted at dump time into the driver's UHW_IN (rxe: the 24-byte
	 * rxe_restore_cq_req header + the unreaped-CQE image tail) and
	 * declares the UHW_OUT size the kernel's udata->outbuf requires
	 * (rxe: sizeof(rxe_create_cq_resp)). The plugin owns @uhw's
	 * malloc'd in_buf/out_buf; core frees both after the ioctl. A
	 * plugin may also pre-fill out_buf with an expected byte template
	 * and set verify_len > 0 to have core memcmp the kernel's UHW_OUT
	 * echo against it post-ioctl.
	 *
	 * Return: 0 on success, negative errno on failure (aborts the
	 * restore of this ufile).
	 */
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_UHW_PACK = 19,

	/*
	 * RDMA per-QP dump-side capture. The QP twin of
	 * RDMA_DUMP_UOBJ_CQ: dispatched by the R3 uobject walker
	 * (criu/rdma/uobj_dump.c::uobj_qp_cb) once per NLDEV-enumerated
	 * QP, to the single plugin whose exported cr_rdma_provided_driver
	 * matches the owning ucontext's criu_driver.
	 *
	 * The QP's driver-private wire state the destination cannot
	 * re-derive from NLDEV or the standard QUERY_QP verb (rxe: the AV,
	 * PSN bases, live req/comp/resp cursors, ssn, transport knobs and
	 * the SQ/RQ ring mmap offsets -- read via RXE_IB_METHOD_QUERY_QP)
	 * is packed into @plugin_blob (malloc'd; caller attaches it to the
	 * entry, writes it, then frees). The plugin also fills the one
	 * hw-agnostic field whose provenance is that same query rather
	 * than NLDEV: @qp_attrs->user_handle (the async-event cookie). The
	 * caller has already stamped the NLDEV-derived qp_attrs
	 * (type/state/qpn/psns/port) and the plugin must not touch them.
	 *
	 * @qp_attrs->cap points at an empty RdmaQpCap. A plugin whose query
	 * already gives the create-time ring sizes fills all five fields;
	 * one that leaves them all unset gets the caller's standard
	 * QUERY_QP instead. Filling only some fails the dump.
	 *
	 * Return: 0 on success, negative errno on failure (aborts the
	 * dump -- a partially captured ufile would not restore).
	 */
	CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_QP = 20,

	/*
	 * RDMA per-QP restore-side UHW shaping. The QP twin of
	 * RDMA_RESTORE_UOBJ_CQ_UHW_PACK: dispatched by core's
	 * rdma_send_restore_qp() (criu/rdma/uobj_restore.c), once per
	 * R3UT_QP image entry, to the plugin whose cr_rdma_provided_driver
	 * matches the entry's criu_driver (same by-driver keying as the
	 * dump-side hooks).
	 *
	 * The UVERBS_METHOD_RESTORE_QP verb's driver-agnostic half (target
	 * handle, parent-PD / send-CQ / recv-CQ IDR refs, type, state,
	 * user_handle, cap, resp_qpn) is built by core; this hook
	 * translates the plugin-private RdmaUobjEntry.plugin_blob it
	 * emitted at dump time into the driver's UHW_IN (rxe: the
	 * rxe_restore_qp_req wire state -- AV, PSNs, cursors, transport
	 * knobs, SQ/RQ ring mmap offsets) and declares the UHW_OUT size the
	 * kernel's udata->outbuf requires (rxe: sizeof(rxe_create_qp_resp)).
	 * The plugin owns @uhw's malloc'd in_buf/out_buf; core frees both
	 * after the ioctl. A plugin may also pre-fill out_buf with an
	 * expected byte template and set verify_len > 0 to have core memcmp
	 * the kernel's UHW_OUT echo against it post-ioctl.
	 *
	 * Return: 0 on success, negative errno on failure (aborts the
	 * restore of this ufile).
	 */
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_UHW_PACK = 21,

	/*
	 * RDMA per-ucontext dump-side capture. Dispatched by core's
	 * dump_uverbsfile() (criu/rdma/uverbsfd.c) once per uverbs cdev
	 * being checkpointed, to the single plugin whose exported
	 * cr_rdma_provided_driver matches the context's claimed
	 * criu_driver (same by-driver keying as RDMA_OPEN_UVERBS_CDEV /
	 * RDMA_DUMP_UOBJ_CQ).
	 *
	 * Distinct from the per-uobject dump hooks: this captures
	 * per-ucontext aggregate driver state that NLDEV does not expose
	 * and the destination cannot re-derive (mlx5: the UAR / bfreg
	 * snapshot the destination's restore-mode GET_CONTEXT needs to
	 * reproduce the source ucontext's sys_pages[] layout). The plugin
	 * queries it on @lfd -- criu's dup of the dumpee's uverbs cdev fd,
	 * which shares the ucontext IDR -- and stashes it keyed by @ibdev
	 * / @ctxn for its own image writer to persist at fini(DUMP).
	 *
	 * Optional: a no-op for plugins (e.g. rxe) with no per-ucontext
	 * driver state beyond the generic UverbsFileEntry. The core
	 * dispatcher returns 0 when no loaded plugin registers the hook.
	 *
	 * Return: 0 on success, negative errno on failure (aborts the
	 * dump -- a partially captured context would not restore).
	 */
	CR_PLUGIN_HOOK__RDMA_DUMP_UVERBS_CONTEXT = 22,

	/*
	 * RDMA per-PD dump-side capture. Dispatched by the R3 uobject
	 * walker (criu/rdma/uobj_dump.c::uobj_pd_cb) once per NLDEV-
	 * enumerated PD, to the single plugin whose exported
	 * cr_rdma_provided_driver matches the owning ucontext's
	 * criu_driver (same keying as RDMA_DUMP_UOBJ_CQ).
	 *
	 * A PD has no NLDEV-omitted hw-agnostic per-class attrs, so this
	 * hook only mallocs the driver-private byte schema into
	 * @plugin_blob (mlx5: the source FW pdn as a struct
	 * mlx5_ib_restore_pd_req, read via QUERY_PD on @lfd -- criu's dup
	 * of the dumpee's uverbs cdev fd, which shares the ucontext IDR
	 * that resolves @ufile_handle). The caller attaches those bytes
	 * onto RdmaUobjEntry.plugin_blob, writes them, then frees them.
	 *
	 * Optional: a PD carries no FW state on some providers (rxe), so
	 * a matched plugin that does not register this hook is a valid
	 * "no per-PD state" case -- the dispatcher returns an empty blob
	 * (rc 0) and the PD restores handle-only. This is the one dump
	 * hook that tolerates absence, mirroring the RESTORE_*_UHW_PACK
	 * dispatchers rather than the CQ/QP dump hooks.
	 *
	 * Return: 0 on success, negative errno on failure (aborts the
	 * dump -- a partially captured ufile would not restore).
	 */
	CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_PD = 23,

	/*
	 * RDMA per-PD restore-side UHW pack. The restore-time twin of
	 * RDMA_DUMP_UOBJ_PD: core builds the driver-agnostic half of
	 * UVERBS_METHOD_RESTORE_PD (just the target ufile handle) and
	 * delegates the driver-private UHW back to the owning plugin,
	 * keyed by @criu_driver against each plugin's
	 * cr_rdma_provided_driver (same keying as the CQ/QP UHW pack).
	 *
	 * The plugin reshapes the R3UT_PD entry's opaque plugin_blob into
	 * @uhw (mlx5: the source FW pdn as UHW_IN, so the kernel adopts it
	 * into a fresh mlx5_ib_pd without ALLOC_PD); core's
	 * rdma_send_restore_pd() issues the verb and frees @uhw's buffers.
	 *
	 * Optional, like the CQ/QP UHW pack: a matched plugin that does
	 * not register this hook yields an empty @uhw (rc 0) and core
	 * issues a UHW-less RESTORE_PD -- the rxe path, where a PD carries
	 * no FW state.
	 *
	 * Return: 0 on success, negative errno on failure.
	 */
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_PD_UHW_PACK = 24,

	/*
	 * RDMA per-MR restore-side UHW pack. The MR twin of the CQ/QP/PD
	 * UHW-pack hooks, applied to UVERBS_METHOD_RESTORE_MR: core builds
	 * the driver-agnostic ioctl skeleton (target handle, parent PD
	 * handle, addr/length/iova, access_flags, lkey/rkey hints, the
	 * RESP_LKEY/RKEY sinks) from the R3UT_MR entry's rdma_mr_attrs and
	 * the ufile handle map; the owning plugin shapes the driver-private
	 * UHW_IN around it, keyed by @criu_driver.
	 *
	 * Unlike PD/CQ/QP there is no matching RDMA_DUMP_UOBJ_MR hook: an
	 * MR carries no dump-time plugin_blob because its FW identity is
	 * fully recoverable from the wire-visible lkey (mlx5: the kernel
	 * adopts the mkey_index == lkey >> 8 preserved across
	 * LOAD_VHCA_STATE). The pack hook therefore derives its UHW from
	 * the entry's core rdma_mr_attrs, not from a plugin_blob.
	 *
	 * Because RESTORE_MR pins the MR's user pages against the restored
	 * address space, core issues the verb from the pie restorer (after
	 * the VMA pass), not master-side: this hook runs master-side at
	 * prepare time and its packed UHW_IN bytes are carried into the pie
	 * args, so the plugin is invoked while it is still loaded.
	 *
	 * Optional, like the other UHW packs: a matched plugin that does
	 * not register this hook yields an empty @uhw (rc 0) and core
	 * issues a UHW-less RESTORE_MR -- the rxe path, where the kernel
	 * mints its own key and no driver UHW is required.
	 *
	 * Return: 0 on success, negative errno on failure.
	 */
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_MR_UHW_PACK = 25,

	/*
	 * RDMA per-CQ restore-timing selector. Dispatched by core's
	 * rdma_restore_uobj_dag_for_ufile() (criu/rdma/uobj_restore.c) once
	 * per R3UT_CQ image entry -- before it decides where to issue the
	 * RESTORE_CQ verb -- to the plugin whose cr_rdma_provided_driver
	 * matches the entry's criu_driver (same by-driver keying as the
	 * RESTORE_UOBJ_CQ_UHW_PACK hook).
	 *
	 * CQ restore has two camps. The rxe camp exposes its CQE ring to
	 * userspace through a kernel-page mmap at a vm_pgoff, so RESTORE_CQ
	 * must run master-side, before the pie's VMA pass mmaps the cdev at
	 * that offset (mapping it before the verb registers the slot
	 * -EINVALs); rxe pins no user pages, so master's mm suffices. The
	 * mlx5 camp pins the source CQE-ring and doorbell pages from
	 * current->mm (like RESTORE_MR), so its verb must run in the pie,
	 * after the VMAs are laid out at their original VAs -- issuing it
	 * master-side returns -EFAULT.
	 *
	 * A plugin returns non-zero to opt its CQs into the pie-deferred
	 * path (mlx5), zero to keep them master-side (the rxe default). The
	 * hook is OPTIONAL: a matched plugin that does not register it keeps
	 * the master-side path (the dispatcher returns 0).
	 *
	 * Return: > 0 to defer to the pie, 0 for master-side, < 0 errno on
	 * an ambiguous / missing driver match (aborts the restore).
	 */
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_NEEDS_PIE = 26,

	/*
	 * RDMA per-QP restore-timing selector. The QP twin of
	 * RDMA_RESTORE_UOBJ_CQ_NEEDS_PIE: dispatched by core's
	 * rdma_restore_uobj_dag_for_ufile() (criu/rdma/uobj_restore.c) once
	 * per R3UT_QP image entry -- before it decides where to issue the
	 * RESTORE_QP verb -- to the plugin whose cr_rdma_provided_driver
	 * matches the entry's criu_driver (same by-driver keying as the
	 * RESTORE_UOBJ_QP_UHW_PACK hook).
	 *
	 * QP restore splits by driver like CQ restore. The rxe camp maps the
	 * SQ/RQ ring as kernel pages at fixed vm_pgoffs, so RESTORE_QP must
	 * run master-side, before the pie's VMA pass mmaps the cdev at those
	 * offsets. The mlx5 camp pins the source WQ-ring and doorbell pages
	 * from current->mm (like RESTORE_CQ / RESTORE_MR), so its verb must
	 * run in the pie, after the VMAs are laid out at their original VAs
	 * -- and after the QP's send/recv CQs have themselves been restored
	 * (the CQ pie loop precedes the QP pie loop).
	 *
	 * A plugin returns non-zero to opt its QPs into the pie-deferred path
	 * (mlx5), zero to keep them master-side (the rxe default). The hook
	 * is OPTIONAL: a matched plugin that does not register it keeps the
	 * master-side path (the dispatcher returns 0).
	 *
	 * Return: > 0 to defer to the pie, 0 for master-side, < 0 errno on
	 * an ambiguous / missing driver match (aborts the restore).
	 */
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_NEEDS_PIE = 27,

	/*
	 * Quiesce one ibdev's hardware datapath before the memory snapshot,
	 * so the device state a plugin saves afterwards is coherent -- no
	 * DMA in flight, no completions landing.
	 *
	 * Dispatched once per distinct ibdev the dump captured a uverbs
	 * context on, and routed to the plugin that claimed it (by
	 * CR_PLUGIN_RDMA_PROVIDED_DRIVER), exactly like the other RDMA
	 * hooks. Deliberately NOT CHECKPOINT_DEVICES, for two reasons:
	 *
	 *   - CHECKPOINT_DEVICES is dispatched per pid, but quiescing is a
	 *     property of the ibdev, not of any one process using it: one
	 *     ibdev backs many uverbs contexts across many processes. A
	 *     plugin on that hook has to ignore its pid argument and
	 *     de-duplicate internally.
	 *   - run_plugins() stops at the first hook that does not return
	 *     -ENOTSUP, so an RDMA plugin sharing CHECKPOINT_DEVICES with a
	 *     GPU plugin silently starves it. The two mean different things
	 *     by "device" and should not contend for one hook. Hence the
	 *     name: this one is about an ibdev, not about the per-process
	 *     device state PAUSE_DEVICES and friends tear down.
	 *
	 * Only devices whose entire user population is inside the snapshot
	 * tree reach this hook: rdma_check_cross_tree_exclusivity() has
	 * already refused the dump otherwise, for a plugin declaring
	 * CR_RDMA_SHARING_EXCLUSIVE. So the hook never stalls the I/O of a
	 * process that is not being checkpointed.
	 *
	 * @ibdev is the core's name for the device; a plugin maps it to
	 * whatever its hardware actually quiesces (for mlx5 SR-IOV
	 * migration, the VF behind it). When the tasks do not keep running,
	 * resuming is the plugin's own business -- it already owns a
	 * fini(DUMP) pass that un-parks exactly what it parked.
	 *
	 * When they do -- the dump failed, a post-dump script asked for it,
	 * or --leave-running -- core calls the hook again with @resume set,
	 * before it rebinds the DMA-BUF MRs the walk unbound: the rebind
	 * issues device commands, which a parked device cannot complete. That
	 * happens inside cr_plugin_fini(DUMP), after the exit hooks of the
	 * plugins that are not RDMA-class and before this plugin's own.
	 *
	 * Return: 0 on success, -ENOTSUP if the plugin does not own @ibdev,
	 * < 0 errno on failure. A failure to suspend aborts the dump; a
	 * failure to resume is logged.
	 */
	CR_PLUGIN_HOOK__RDMA_SUSPEND_IBDEV = 28,

	/*
	 * The restore-side twin of RDMA_SUSPEND_IBDEV: whatever a plugin
	 * must do for an ibdev once it can actually serve traffic again.
	 * Dispatched once per distinct ibdev the restore collected a uverbs
	 * file for, routed by CR_PLUGIN_RDMA_PROVIDED_DRIVER.
	 *
	 * Takes the whole UverbsFileEntry, like RDMA_OPEN_UVERBS_CDEV and
	 * unlike its dump-side twin, because @uvfe->ib_dev is the *source*
	 * host's name for the device. On a migration the destination ibdev
	 * is called something else, so only the plugin -- which resolved
	 * source to destination when it loaded the VF -- can say which
	 * local device this entry means. A bare name would work solely when
	 * dumping and restoring on one host.
	 *
	 * Runs after rdma_bind_dmabuf_mrs_late(), which is the point of
	 * having it rather than reusing RESUME_DEVICES_LATE. An MR restored
	 * over a dma-buf is an unbacked shell until that pass points it at
	 * the buffer a GPU plugin recreated; anything that lets peers start
	 * writing to this host's rkeys has to come after it, or the first
	 * thing a peer touches is a key with no memory behind it.
	 * RESUME_DEVICES_LATE runs before the bind pass and so cannot serve.
	 *
	 * Note the dependency is really per ibdev, not global: a plugin
	 * coordinating with remote peers does so per device, and it is that
	 * device's own MRs that must be bound first. A single bind pass
	 * over every MR makes "after the pass" sufficient today.
	 *
	 * Return: 0 on success, -ENOTSUP if the plugin does not own @ibdev,
	 * < 0 errno on failure. Like RESUME_DEVICES_LATE a failure is
	 * logged and does not abort the restore -- by this point the
	 * process is restored, and tearing it down over a late coordination
	 * failure would be worse than surfacing it.
	 */
	CR_PLUGIN_HOOK__RDMA_RESUME_IBDEV = 29,

	/*
	 * Stop peers' traffic from reaching an ibdev's QPs, before the uobject
	 * walk unbinds anything on it. The dumpee is frozen by now but the
	 * device is not: until RDMA_SUSPEND_IBDEV parks it, peers keep writing,
	 * and the walk unbinds DMA-BUF MRs those writes may land on. A plugin
	 * that can hold that traffic off -- for mlx5 SR-IOV migration, a fence
	 * dropping every RoCE packet to the VF -- does so here.
	 *
	 * Dispatched once per captured ibdev, after its QPs are walked and
	 * before its MRs, routed by CR_PLUGIN_RDMA_PROVIDED_DRIVER like
	 * RDMA_SUSPEND_IBDEV. After the QPs because a fence drops the ACKs
	 * their outstanding sends still wait for. When the tasks do not keep
	 * running, undoing it is the plugin's business: on the source it must
	 * outlive the dumpee, and a device state that is saved with it carries
	 * it to the destination.
	 *
	 * When they do, core calls the hook again with @lift set, once
	 * it has rebound the ibdev's DMA-BUF MRs: lifted any earlier, the
	 * peers' writes land on MRs that are still unbound. An ibdev with an
	 * MR that could not be rebound is left fenced. Like the resume, this
	 * runs inside cr_plugin_fini(DUMP), before this plugin's exit hook.
	 *
	 * Return: 0 on success, -ENOTSUP if the plugin does not own @ibdev or
	 * has nothing to fence, < 0 errno on failure. A failure to fence
	 * aborts the dump; a failure to lift is logged.
	 */
	CR_PLUGIN_HOOK__RDMA_FENCE_IBDEV = 30,

	/*
	 * Write an ibdev's device state into the image. Dispatched once per
	 * ibdev the dump fenced or suspended, routed by
	 * CR_PLUGIN_RDMA_PROVIDED_DRIVER, at the end of the dump proper:
	 * after every other image is written, before the inventory and
	 * before cr_dump_finish().
	 *
	 * Before cr_dump_finish() because what follows assumes a complete
	 * image: post-dump scripts may copy it away, and an aborted or
	 * --leave-running dump resumes the device, rebinds its MRs and lifts
	 * its fence there, after which the device no longer holds the
	 * state that went with the memory snapshot. As late as possible
	 * because the device stays suspended until then.
	 *
	 * Return: 0 on success, -ENOTSUP if the plugin does not own @ibdev
	 * or has nothing to save, < 0 errno on failure. A failure aborts
	 * the dump, which then undoes the suspend and fence as for any
	 * other failure.
	 */
	CR_PLUGIN_HOOK__RDMA_SAVE_IBDEV = 31,

	/*
	 * RDMA per-SRQ dump-side capture. The SRQ twin of RDMA_DUMP_UOBJ_CQ:
	 * dispatched by the R3 uobject walker (uobj_srq_cb) once per basic
	 * SRQ, to the plugin whose cr_rdma_provided_driver matches the
	 * owning ucontext's criu_driver.
	 *
	 * The plugin packs the SRQ's driver queue state into @plugin_blob
	 * (malloc'd; mlx5: struct mlx5_ib_restore_srq_req from
	 * VFMIG_QUERY_SRQ on @lfd). Core has already filled @srq_attrs and
	 * the plugin must not change it.
	 *
	 * Unlike the CQ and QP dump hooks, a matched plugin that does not
	 * register this one fails the dump with -EOPNOTSUPP: that driver
	 * cannot restore SRQs.
	 *
	 * Return: 0 on success, negative errno on failure (aborts the
	 * dump).
	 */
	CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_SRQ = 32,

	/*
	 * RDMA per-SRQ restore-side UHW shaping, the SRQ twin of
	 * RDMA_RESTORE_UOBJ_CQ_UHW_PACK for UVERBS_METHOD_RESTORE_SRQ. Core
	 * issues RESTORE_SRQ from the pie restorer, after the VMAs are laid
	 * out, so this runs master-side at prepare time and core carries
	 * the UHW_IN bytes into the pie. UHW_OUT is not supported there.
	 *
	 * Return: 0 on success, negative errno on failure (aborts the
	 * restore of this ufile).
	 */
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_SRQ_UHW_PACK = 33,

	CR_PLUGIN_HOOK__MAX
};

/*
 * Driver-private UHW (udata) staging for a restore verb, filled by a
 * plugin's RDMA_RESTORE_UOBJ_*_UHW_PACK hook and consumed by the core
 * rdma_send_restore_* that dispatched it:
 *
 *   in_buf/in_len    UHW_IN payload (the driver's create-verb udata
 *                    input, reconstructed from the per-uobj plugin_blob).
 *                    NULL/0 -> no UHW_IN attr emitted.
 *   out_buf/out_len  UHW_OUT receive area size the kernel requires. When
 *                    out_len > 0 core allocates a separate writeable
 *                    buffer for the kernel to stamp; out_buf itself may
 *                    hold an expected byte template for verification.
 *   verify_len       If > 0 (and <= out_len) core memcmp's the first
 *                    verify_len bytes of the kernel's UHW_OUT echo
 *                    against out_buf and fails -EPROTO on mismatch.
 *
 * The plugin owns any in_buf/out_buf allocations; core frees both
 * (and its own receive buffer) after the ioctl completes.
 */
struct rdma_uhw_spec {
	void *in_buf;
	size_t in_len;
	void *out_buf;
	size_t out_len;
	size_t verify_len;
};

#define DECLARE_PLUGIN_HOOK_ARGS(__hook, ...) typedef int(__hook##_t)(__VA_ARGS__)

DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__DUMP_UNIX_SK, int fd, int id);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RESTORE_UNIX_SK, int id);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__DUMP_EXT_FILE, int fd, int id);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RESTORE_EXT_FILE, int id, bool *retry_needed);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__DUMP_EXT_MOUNT, char *mountpoint, int id);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RESTORE_EXT_MOUNT, int id, char *mountpoint, char *old_root, int *is_file);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__DUMP_EXT_LINK, int index, int type, char *kind);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__HANDLE_DEVICE_VMA, int fd, const struct stat *stat);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__UPDATE_VMA_MAP, const char *path, const uint64_t addr,
			 const uint64_t old_pgoff, uint64_t *new_pgoff, int *plugin_fd);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RESUME_DEVICES_LATE, int pid);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__PAUSE_DEVICES, int pid);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__CHECKPOINT_DEVICES, int pid);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__POST_FORKING, void);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RESTORE_INIT, void);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__DUMP_DEVICES_LATE, int id);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__UPDATE_INETSK, uint32_t family, uint32_t state, uint32_t *src_ip, uint32_t *dst_ip);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT, const char *ibdev, uint32_t kernel_driver_id);
/*
 * Pull in the protobuf-c definition of UverbsFileEntry directly. A
 * forward-declared struct tag would be cheaper but isn't portable:
 * protoc-c versions disagree on whether the generated struct is named
 * `struct UverbsFileEntry` or `struct _UverbsFileEntry`. Only the
 * typedef name is stable across generator versions, so the trampoline
 * decl below stays consistent with both the core dispatcher and the
 * plugin OPEN_UVERBS_CDEV implementations regardless of which protoc-c
 * built images/uverbsfd.pb-c.h.
 */
#include "images/uverbsfd.pb-c.h"
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_OPEN_UVERBS_CDEV, const UverbsFileEntry *uvfe);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_DUMP_UVERBS_CONTEXT, const char *ibdev, uint32_t kernel_driver_id,
			 uint32_t ctxn, int lfd, pid_t pid);
/*
 * The RdmaCqAttrs typedef and the ProtobufCBinaryData plugin-blob
 * byteslice resolve through images/rdma_uobj.pb-c.h -- same forward-
 * include style (and the same protoc-c naming-stability concern: only
 * the typedef name is portable across generator versions) as the
 * UverbsFileEntry include above.
 */
#include "images/rdma_uobj.pb-c.h"
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_CQ, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			 uint32_t ufile_handle, pid_t pid, RdmaCqAttrs *cq_attrs, ProtobufCBinaryData *plugin_blob);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_UHW_PACK, const RdmaUobjEntry *e,
			 struct rdma_uhw_spec *uhw);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_QP, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			 uint32_t ufile_handle, pid_t pid, RdmaQpAttrs *qp_attrs, ProtobufCBinaryData *plugin_blob);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_UHW_PACK, const RdmaUobjEntry *e,
			 struct rdma_uhw_spec *uhw);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_PD, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			 uint32_t ufile_handle, pid_t pid, ProtobufCBinaryData *plugin_blob);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_PD_UHW_PACK, const RdmaUobjEntry *e,
			 struct rdma_uhw_spec *uhw);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_MR_UHW_PACK, const RdmaUobjEntry *e,
			 struct rdma_uhw_spec *uhw);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_NEEDS_PIE, void);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_NEEDS_PIE, void);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_SUSPEND_IBDEV, const char *ibdev, bool resume);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_RESUME_IBDEV, const UverbsFileEntry *uvfe);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_FENCE_IBDEV, const char *ibdev, bool lift);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_SAVE_IBDEV, const char *ibdev);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_SRQ, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			 uint32_t ufile_handle, pid_t pid, const RdmaSrqAttrs *srq_attrs,
			 ProtobufCBinaryData *plugin_blob);
DECLARE_PLUGIN_HOOK_ARGS(CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_SRQ_UHW_PACK, const RdmaUobjEntry *e,
			 struct rdma_uhw_spec *uhw);

/*
 * RDMA sharing policy.
 *
 * RDMA-class plugins SHOULD export a const int symbol named
 *   "cr_rdma_sharing_policy"
 * with one of the values below, telling criu whether snapshotting
 * (and later restoring) one process's contexts on a device this
 * plugin owns is safe in the presence of other, non-snapshot-tree
 * processes that also hold contexts on the same device.
 *
 *   CR_RDMA_SHARING_SHAREABLE  (= 0)
 *       Per-context state is fully isolated. Snapshotting one
 *       owner's context on device D and restoring it elsewhere
 *       does not perturb other live owners of device D on this
 *       host. Soft-RoCE (rxe) is the canonical example: rxe is
 *       a software provider whose per-uverbs-context state lives
 *       in the kernel module's per-fd objects, not in shared
 *       device-wide registers.
 *
 *   CR_RDMA_SHARING_EXCLUSIVE  (= 1)
 *       Snapshot+restore of any context on device D implies
 *       reconfiguring shared device-wide state. Other live owners
 *       of D would lose access. mlx5 SR-IOV VF migration is the
 *       canonical example: vfmig snapshots and restores the
 *       entire VF as one unit, and any non-snapshot context on
 *       that VF is destroyed by the restore.
 *
 * If a plugin does not export this symbol, criu treats it as
 * EXCLUSIVE -- safe default. The cross-tree exclusivity check
 * (added with the pre-suspend netlink pass) hard-fails the dump if
 * it finds a non-snapshot-tree pid holding a context on a device
 * that any snapshot-tree pid also uses, when the claiming plugin's
 * policy is EXCLUSIVE.
 */
enum {
	CR_RDMA_SHARING_SHAREABLE = 0,
	CR_RDMA_SHARING_EXCLUSIVE = 1,
};

#define CR_PLUGIN_RDMA_SHARING_POLICY_SYM "cr_rdma_sharing_policy"

#define CR_PLUGIN_DECLARE_RDMA_SHARING(__value) \
	const int cr_rdma_sharing_policy = (__value)

/*
 * RDMA provided driver -- the RdmaCriuDriver enum value (RCD_RXE,
 * RCD_MLX5_SRIOV_VFMIG, ...) that this plugin claims and serves.
 *
 * RDMA-class plugins export a const int symbol named
 *   "cr_rdma_provided_driver"
 * carrying the same RdmaCriuDriver value the plugin returns from its
 * CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT implementation. It is the
 * static twin of the CLAIM return value: CLAIM answers "do I own this
 * live context?" at dump time, this symbol answers "am I the plugin
 * that owns images tagged with driver X?" at restore time. The
 * restore-side cdev-open dispatcher (added later) uses it to pick the
 * one plugin whose provided-driver matches an image's recorded
 * criu_driver -- walking the hook chain alone is not enough, since
 * every RDMA plugin registers the same hook ids.
 *
 * A plugin that does not export this symbol is treated as "claims
 * nothing" (RCD_UNKNOWN) by the open dispatcher and is skipped: a
 * plugin without a provided-driver declaration cannot be safely
 * matched to an image record.
 */
#define CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM "cr_rdma_provided_driver"

#define CR_PLUGIN_DECLARE_RDMA_PROVIDED_DRIVER(__value) \
	const int cr_rdma_provided_driver = (__value)

enum {
	CR_PLUGIN_STAGE__DUMP,
	CR_PLUGIN_STAGE__PRE_DUMP,
	CR_PLUGIN_STAGE__RESTORE,

	CR_PLUGIN_STAGE_MAX
};

/*
 * Plugin descriptor.
 */
typedef struct {
	const char *name;
	int (*init)(int stage);
	void (*exit)(int stage, int ret);
	unsigned int version;
	unsigned int max_hooks;
	void *hooks[CR_PLUGIN_HOOK__MAX];
} cr_plugin_desc_t;

extern cr_plugin_desc_t CR_PLUGIN_DESC;

#define CR_PLUGIN_REGISTER(___name, ___init, ___exit) \
	cr_plugin_desc_t CR_PLUGIN_DESC = {           \
		.name = ___name,                      \
		.init = ___init,                      \
		.exit = ___exit,                      \
		.version = CRIU_PLUGIN_VERSION,       \
		.max_hooks = CR_PLUGIN_HOOK__MAX,     \
	};

static inline int cr_plugin_dummy_init(int stage)
{
	return 0;
}
static inline void cr_plugin_dummy_exit(int stage, int ret)
{
}

#define CR_PLUGIN_REGISTER_DUMMY(___name)         \
	cr_plugin_desc_t CR_PLUGIN_DESC = {       \
		.name = ___name,                  \
		.init = cr_plugin_dummy_init,     \
		.exit = cr_plugin_dummy_exit,     \
		.version = CRIU_PLUGIN_VERSION,   \
		.max_hooks = CR_PLUGIN_HOOK__MAX, \
	};

#define CR_PLUGIN_REGISTER_HOOK(__hook, __func)                                         \
	static void __attribute__((constructor)) cr_plugin_register_hook_##__func(void) \
	{                                                                               \
		CR_PLUGIN_DESC.hooks[__hook] = (void *)__func;                          \
	}

/* Public API */
extern int criu_get_image_dir(void);

/*
 * Deprecated, will be removed in next version.
 */
typedef int(cr_plugin_init_t)(void);
typedef void(cr_plugin_fini_t)(void);
typedef int(cr_plugin_dump_unix_sk_t)(int fd, int id);
typedef int(cr_plugin_restore_unix_sk_t)(int id);
typedef int(cr_plugin_dump_file_t)(int fd, int id);
typedef int(cr_plugin_restore_file_t)(int id);
typedef int(cr_plugin_dump_ext_mount_t)(char *mountpoint, int id);
typedef int(cr_plugin_restore_ext_mount_t)(int id, char *mountpoint, char *old_root, int *is_file);
typedef int(cr_plugin_dump_ext_link_t)(int index, int type, char *kind);
typedef int(cr_plugin_handle_device_vma_t)(int fd, const struct stat *stat);
typedef int(cr_plugin_update_vma_map_t)(const char *path, const uint64_t addr, const uint64_t old_pgoff,
					uint64_t *new_pgoff, int *plugin_fd);
typedef int(cr_plugin_resume_devices_late_t)(int pid);
typedef int(cr_plugin_post_forking_t)(void);
typedef int(cr_plugin_update_inetsk_t)(uint32_t family, uint32_t state, uint32_t *src_ip, uint32_t *dst_ip);

#endif /* __CRIU_PLUGIN_H__ */
