/*
 * RDMA plugin-arbitration glue.
 *
 * The seam between criu core and the per-provider RDMA plugins
 * (plugins/rdma/rxe, plugins/rdma/mlx5_sriov_vfmig, ...). Core never
 * hard-codes which plugin owns a given ibdev; instead it asks every
 * loaded RDMA-class plugin, via CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_
 * CONTEXT, and enforces an exactly-one-claim policy here.
 *
 * Public surface (declared in criu/include/rdma.h):
 *   rdma_arbitrate_plugin_claim()          -- "which plugin owns this?"
 *   rdma_plugin_sharing_policy_by_name()   -- "is that plugin's device
 *                                             safe to share?"
 *
 * No shared static state: both are pure functions of their inputs and
 * the set of loaded plugins.
 */

#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

#include "common/list.h"
#include "criu-plugin.h"
#include "log.h"
#include "plugin.h"
#include "rdma.h"

#include "images/rdma_criu.pb-c.h"

#undef LOG_PREFIX
#define LOG_PREFIX "rdma: "

/*
 * Walk every plugin that registered the RDMA_CLAIM_UVERBS_CONTEXT
 * hook and ask each one whether it claims the given uverbs context.
 *
 * Arbitration policy is exactly-one-claim:
 *   - 0 plugins claim   -> RCD_UNKNOWN return, treated by caller as
 *                          "no CRIU support for this device, fail
 *                          dump (or fail restore -- same iterator
 *                          runs in both directions)".
 *   - 1 plugin claims   -> return that plugin's RdmaCriuDriver value;
 *                          *claimer_name (if non-NULL) is set to the
 *                          plugin's name for diagnostics.
 *   - 2+ plugins claim  -> -EEXIST. The operator's plugin set is
 *                          inconsistent (e.g. two plugins both think
 *                          they own mlx5_core SAVE/LOAD) and we'd
 *                          rather fail loudly than pick arbitrarily.
 *   - any plugin fn returns < 0 -> propagated as a hard error
 *                          (probe failure is distinct from "decline").
 *
 * Iterates the plugin list in registration order; that order is not
 * stable across runs, hence no implicit "first wins" semantics.
 */
int rdma_arbitrate_plugin_claim(const char *ibdev, uint32_t kernel_driver_id,
				const char **claimer_name)
{
	plugin_desc_t *this;
	int winner = RDMA_CRIU_DRIVER__RCD_UNKNOWN;
	const char *winner_name = NULL;

	list_for_each_entry(this, &cr_plugin_ctl.hook_chain[CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT],
			    link[CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT]) {
		CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT_t *fn =
			this->d->hooks[CR_PLUGIN_HOOK__RDMA_CLAIM_UVERBS_CONTEXT];
		int r = fn(ibdev, kernel_driver_id);

		if (r < 0) {
			pr_err("plugin '%s' claim() probe failed for ibdev=%s kdrv=%u: %d\n", this->d->name, ibdev,
			       kernel_driver_id, r);
			return r;
		}
		if (r == RDMA_CRIU_DRIVER__RCD_UNKNOWN)
			continue;
		if (winner != RDMA_CRIU_DRIVER__RCD_UNKNOWN) {
			pr_err("RDMA plugin claim conflict on ibdev=%s: '%s' (rcd=%d) and '%s' (rcd=%d) both claim. "
			       "Operator's plugin set is inconsistent.\n",
			       ibdev, winner_name, winner, this->d->name, r);
			return -EEXIST;
		}
		winner = r;
		winner_name = this->d->name;
	}

	if (claimer_name)
		*claimer_name = winner_name;
	return winner;
}

/*
 * Look up a plugin's RDMA sharing policy by name.
 *
 * The companion to rdma_arbitrate_plugin_claim(): arbitration answers
 * "which plugin owns ibdev D?" via the hook chain, this answers "does
 * that plugin consider D safe to share with non-snapshot pids?" via a
 * dlsym of CR_PLUGIN_RDMA_SHARING_POLICY_SYM ("cr_rdma_sharing_policy",
 * a const int) on the plugin's dlhandle. We match by name because the
 * arbitration helper already hands the caller the claimer's name, and
 * that's the most stable identity we share across the hook chain and
 * the dlhandle list.
 *
 * Returns CR_RDMA_SHARING_EXCLUSIVE if:
 *   - plugin_name is NULL
 *   - the plugin can't be located (shouldn't happen post-arbitration)
 *   - the plugin doesn't export the symbol
 *   - the symbol's value is not a recognised enum value
 *
 * That's deliberate: every "I don't know" path fails closed, so a
 * plugin that forgot to declare its policy is treated as EXCLUSIVE
 * rather than silently allowing a share that might corrupt a
 * non-snapshot peer.
 */
int rdma_plugin_sharing_policy_by_name(const char *plugin_name)
{
	plugin_desc_t *this;

	if (!plugin_name)
		return CR_RDMA_SHARING_EXCLUSIVE;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->d->name)
			continue;
		if (strcmp(this->d->name, plugin_name) != 0)
			continue;
		if (!this->dlhandle)
			return CR_RDMA_SHARING_EXCLUSIVE;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_SHARING_POLICY_SYM);
		if (!p) {
			pr_debug("plugin '%s' does not export %s; defaulting to EXCLUSIVE\n", plugin_name,
				 CR_PLUGIN_RDMA_SHARING_POLICY_SYM);
			return CR_RDMA_SHARING_EXCLUSIVE;
		}
		if (*p != CR_RDMA_SHARING_SHAREABLE && *p != CR_RDMA_SHARING_EXCLUSIVE) {
			pr_warn("plugin '%s' %s = %d is not a recognised enum value; defaulting to EXCLUSIVE\n",
				plugin_name, CR_PLUGIN_RDMA_SHARING_POLICY_SYM, *p);
			return CR_RDMA_SHARING_EXCLUSIVE;
		}
		return *p;
	}
	pr_debug("plugin '%s' not found in loaded list; defaulting to EXCLUSIVE\n", plugin_name);
	return CR_RDMA_SHARING_EXCLUSIVE;
}

/*
 * Restore-side uverbs-cdev open dispatch.
 *
 * Walk the loaded plugin list and dispatch the OPEN_UVERBS_CDEV hook to
 * the single plugin whose cr_rdma_provided_driver constant matches the
 * image's criu_driver. Keying by criu_driver -- not by hook-chain order
 * -- is the restore-side replay of the dump-time exactly-one-claim
 * guarantee: the hook chain holds every plugin that registered the hook
 * in unspecified order, so a blind "call the first one" would happily
 * hand an rxe cdev to an mlx5 plugin (or vice versa) when both .so are
 * loaded.
 *
 * Failure modes (all hard):
 *   - image has no criu_driver (too old): fail.
 *   - two plugins declare the same provided-driver: operator's plugin
 *     set is inconsistent; we cannot know which the image was dumped
 *     against.
 *   - no plugin matches: the destination is missing the source's
 *     plugin (uverbsfd_validate_claim should have caught this; defence
 *     in depth).
 * The matching plugin's hook owns its own pr_err on failure.
 */
int rdma_dispatch_open_uverbs_cdev(const UverbsFileEntry *uvfe)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_OPEN_UVERBS_CDEV_t *fn;

	if (!uvfe->has_criu_driver) {
		pr_err("uverbsfd id %#x: no criu_driver in image; cannot dispatch OPEN_UVERBS_CDEV. Image too old.\n",
		       uvfe->id);
		return -1;
	}

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		if (!this->d->hooks[CR_PLUGIN_HOOK__RDMA_OPEN_UVERBS_CDEV])
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != uvfe->criu_driver)
			continue;

		if (winner) {
			pr_err("uverbsfd id %#x: multiple plugins declare cr_rdma_provided_driver=%d ('%s' and '%s'); "
			       "operator's plugin set is inconsistent.\n",
			       uvfe->id, (int)uvfe->criu_driver, winner_name, this->d->name);
			return -1;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("uverbsfd id %#x: no loaded RDMA plugin exports cr_rdma_provided_driver=%d for ibdev=%s. "
		       "Restore cannot proceed without a plugin to open the destination cdev.\n",
		       uvfe->id, (int)uvfe->criu_driver, uvfe->ib_dev ?: "?");
		return -1;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_OPEN_UVERBS_CDEV];
	pr_debug("uverbsfd id %#x: dispatching OPEN_UVERBS_CDEV to plugin '%s' (criu_driver=%d ibdev=%s)\n", uvfe->id,
		 winner_name, (int)uvfe->criu_driver, uvfe->ib_dev ?: "?");
	return fn(uvfe);
}

/*
 * Dump-side per-ucontext dispatch.
 *
 * The per-context twin of rdma_dispatch_dump_uobj_cq(): dispatch
 * CR_PLUGIN_HOOK__RDMA_DUMP_UVERBS_CONTEXT to the single plugin whose
 * exported cr_rdma_provided_driver matches @criu_driver -- the value
 * the dump-time claim recorded on this ucontext. Same by-driver keying
 * as the open / per-uobject dispatchers, since the hook chain alone
 * can't tell an rxe context from an mlx5 one.
 *
 * Unlike the CQ/QP dispatchers this hook is OPTIONAL: a plugin with no
 * per-ucontext driver state (rxe) simply doesn't register it. When no
 * loaded plugin registers the hook for @criu_driver we return 0 (the
 * generic UverbsFileEntry already captured everything). A duplicate
 * provided-driver declaration is still a hard error (-EEXIST): the
 * operator's plugin set is inconsistent.
 */
int rdma_dispatch_dump_uverbs_context(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id,
				      uint32_t ctxn, int lfd, pid_t pid)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_DUMP_UVERBS_CONTEXT_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		if (!this->d->hooks[CR_PLUGIN_HOOK__RDMA_DUMP_UVERBS_CONTEXT])
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("uverbs context dump (ibdev=%s ctxn=%u): multiple plugins declare "
			       "cr_rdma_provided_driver=%u ('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       ibdev ?: "?", ctxn, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_debug("uverbs context dump (ibdev=%s ctxn=%u): no loaded RDMA plugin registers "
			 "RDMA_DUMP_UVERBS_CONTEXT for cr_rdma_provided_driver=%u; nothing to capture.\n",
			 ibdev ?: "?", ctxn, criu_driver);
		return 0;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_DUMP_UVERBS_CONTEXT];
	pr_debug("uverbs context dump: dispatching DUMP_UVERBS_CONTEXT to plugin '%s' (criu_driver=%u ibdev=%s "
		 "ctxn=%u)\n",
		 winner_name, criu_driver, ibdev ?: "?", ctxn);
	return fn(ibdev, kernel_driver_id, ctxn, lfd, pid);
}

/*
 * Dump-side per-CQ dispatch.
 *
 * The per-uobject twin of rdma_dispatch_open_uverbs_cdev(): the R3 CQ
 * walker resolves the CQ's driver-private state (rxe: the ring mmap
 * vm_pgoff, via RXE_IB_METHOD_QUERY_CQ) through the owning plugin, not
 * in core, since the query verb is driver-specific. We key by
 * @criu_driver -- the value the dump-time claim recorded on this
 * ucontext -- against each plugin's cr_rdma_provided_driver, for the
 * same reason the open dispatcher does: the DUMP_UOBJ_CQ hook chain
 * holds every RDMA plugin that registered it, so blind first-wins would
 * hand an rxe CQ to an mlx5 plugin when both .so are loaded.
 *
 * Failure modes (all hard, aborting the dump):
 *   - two plugins declare the same provided-driver: inconsistent
 *     operator plugin set (-EEXIST).
 *   - no plugin matches: -ENOENT (the coverage/claim gate should have
 *     caught this at pre-suspend; defence in depth).
 * The matching plugin's hook owns its own pr_err on QUERY_CQ failure.
 */
int rdma_dispatch_dump_uobj_cq(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			       uint32_t ufile_handle, pid_t pid, RdmaCqAttrs *cq_attrs, ProtobufCBinaryData *plugin_blob)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_CQ_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		if (!this->d->hooks[CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_CQ])
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("CQ dump (ibdev=%s handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       ibdev ?: "?", ufile_handle, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("CQ dump (ibdev=%s handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot capture per-CQ driver state.\n",
		       ibdev ?: "?", ufile_handle, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_CQ];
	pr_debug("CQ dump: dispatching DUMP_UOBJ_CQ to plugin '%s' (criu_driver=%u ibdev=%s handle=%u)\n", winner_name,
		 criu_driver, ibdev ?: "?", ufile_handle);
	return fn(ibdev, kernel_driver_id, lfd, ufile_handle, pid, cq_attrs, plugin_blob);
}

/*
 * Dump-side per-QP dispatch.
 *
 * The QP twin of rdma_dispatch_dump_uobj_cq(): the R3 QP walker
 * resolves the QP's driver-private wire state (rxe: AV / PSNs /
 * cursors / ring mmap offsets, via RXE_IB_METHOD_QUERY_QP) through the
 * owning plugin, keyed by @criu_driver against each plugin's
 * cr_rdma_provided_driver -- same reasoning as the CQ dump dispatch
 * (the hook chain alone can't tell an rxe QP from an mlx5 one).
 *
 * Failure modes (all hard, aborting the dump):
 *   - two plugins declare the same provided-driver (-EEXIST).
 *   - no plugin matches (-ENOENT; coverage/claim should have caught
 *     this at pre-suspend, defence in depth).
 * The matching plugin's hook owns its own pr_err on QUERY_QP failure.
 */
int rdma_dispatch_dump_uobj_qp(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			       uint32_t ufile_handle, pid_t pid, RdmaQpAttrs *qp_attrs, ProtobufCBinaryData *plugin_blob)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_QP_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		if (!this->d->hooks[CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_QP])
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("QP dump (ibdev=%s handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       ibdev ?: "?", ufile_handle, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("QP dump (ibdev=%s handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot capture per-QP driver state.\n",
		       ibdev ?: "?", ufile_handle, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_QP];
	pr_debug("QP dump: dispatching DUMP_UOBJ_QP to plugin '%s' (criu_driver=%u ibdev=%s handle=%u)\n", winner_name,
		 criu_driver, ibdev ?: "?", ufile_handle);
	return fn(ibdev, kernel_driver_id, lfd, ufile_handle, pid, qp_attrs, plugin_blob);
}

/*
 * Restore-side per-CQ UHW-pack dispatch.
 *
 * The restore-time twin of rdma_dispatch_dump_uobj_cq(): core builds the
 * driver-agnostic half of UVERBS_METHOD_RESTORE_CQ and delegates the
 * driver-private UHW (rxe: rxe_restore_cq_req + CQE image) back to the
 * owning plugin, keyed by @criu_driver against each plugin's
 * cr_rdma_provided_driver -- same reasoning as the dump dispatch (the
 * hook chain alone can't tell an rxe CQ from an mlx5 one).
 *
 * Unlike the dump dispatch we key on provided-driver alone, not on hook
 * presence: a matched plugin that exposes no UHW_PACK hook is a valid
 * "this driver has no per-CQ UHW" case and yields an empty @uhw (rc 0),
 * leaving core to issue a UHW-less RESTORE_CQ. Hard failures:
 *   - two plugins declare the same provided-driver (-EEXIST).
 *   - no plugin matches (-ENOENT).
 */
int rdma_dispatch_restore_cq_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_UHW_PACK_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("CQ restore (ufile_handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("CQ restore (ufile_handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot reshape per-CQ UHW.\n",
		       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_UHW_PACK];
	if (!fn) {
		pr_debug("CQ restore: plugin '%s' exposes no RESTORE_UOBJ_CQ_UHW_PACK; issuing UHW-less RESTORE_CQ "
			 "(criu_driver=%u)\n",
			 winner_name, criu_driver);
		return 0;
	}

	pr_debug("CQ restore: dispatching RESTORE_UOBJ_CQ_UHW_PACK to plugin '%s' (criu_driver=%u ufile_handle=%u)\n",
		 winner_name, criu_driver, e && e->has_ufile_handle ? e->ufile_handle : 0);
	return fn(e, uhw);
}

/*
 * Restore-side per-QP UHW-pack dispatch.
 *
 * The QP twin of rdma_dispatch_restore_cq_uhw_pack(): core builds the
 * driver-agnostic half of UVERBS_METHOD_RESTORE_QP and delegates the
 * driver-private UHW (rxe: the rxe_restore_qp_req wire state) back to the
 * owning plugin, keyed by @criu_driver against each plugin's
 * cr_rdma_provided_driver -- same reasoning as the CQ pack dispatch (the
 * hook chain alone can't tell an rxe QP from an mlx5 one).
 *
 * Like the CQ pack dispatch we key on provided-driver alone, not on hook
 * presence: a matched plugin that exposes no UHW_PACK hook is a valid
 * "this driver has no per-QP UHW" case and yields an empty @uhw (rc 0),
 * leaving core to issue a UHW-less RESTORE_QP. Hard failures:
 *   - two plugins declare the same provided-driver (-EEXIST).
 *   - no plugin matches (-ENOENT).
 */
int rdma_dispatch_restore_qp_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_UHW_PACK_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("QP restore (ufile_handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("QP restore (ufile_handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot reshape per-QP UHW.\n",
		       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_UHW_PACK];
	if (!fn) {
		pr_debug("QP restore: plugin '%s' exposes no RESTORE_UOBJ_QP_UHW_PACK; issuing UHW-less RESTORE_QP "
			 "(criu_driver=%u)\n",
			 winner_name, criu_driver);
		return 0;
	}

	pr_debug("QP restore: dispatching RESTORE_UOBJ_QP_UHW_PACK to plugin '%s' (criu_driver=%u ufile_handle=%u)\n",
		 winner_name, criu_driver, e && e->has_ufile_handle ? e->ufile_handle : 0);
	return fn(e, uhw);
}

/*
 * Dump-side per-PD dispatch.
 *
 * The PD analogue of rdma_dispatch_dump_uobj_cq(): the R3 PD walker
 * resolves a PD's driver-private capture (mlx5: the source FW pdn, via
 * MLX5_IB_METHOD_VFMIG_QUERY_PD) through the owning plugin, keyed by
 * @criu_driver against each plugin's cr_rdma_provided_driver.
 *
 * Unlike the CQ/QP dump dispatch we key on provided-driver alone, not
 * on hook presence: a PD carries no FW state on some providers (rxe),
 * so a matched plugin that exposes no DUMP_UOBJ_PD hook is a valid "no
 * per-PD state" case and yields an empty @plugin_blob (rc 0), leaving
 * the PD to restore handle-only -- mirroring the RESTORE_*_UHW_PACK
 * dispatchers. Hard failures:
 *   - two plugins declare the same provided-driver (-EEXIST).
 *   - no plugin matches (-ENOENT).
 */
int rdma_dispatch_dump_uobj_pd(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id, int lfd,
			       uint32_t ufile_handle, pid_t pid, ProtobufCBinaryData *plugin_blob)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_PD_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("PD dump (ibdev=%s handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       ibdev ?: "?", ufile_handle, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("PD dump (ibdev=%s handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot capture per-PD driver state.\n",
		       ibdev ?: "?", ufile_handle, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_PD];
	if (!fn) {
		pr_debug("PD dump: plugin '%s' exposes no DUMP_UOBJ_PD; PD restores handle-only "
			 "(criu_driver=%u ibdev=%s handle=%u)\n",
			 winner_name, criu_driver, ibdev ?: "?", ufile_handle);
		return 0;
	}

	pr_debug("PD dump: dispatching DUMP_UOBJ_PD to plugin '%s' (criu_driver=%u ibdev=%s handle=%u)\n", winner_name,
		 criu_driver, ibdev ?: "?", ufile_handle);
	return fn(ibdev, kernel_driver_id, lfd, ufile_handle, pid, plugin_blob);
}

/*
 * Restore-side per-PD UHW-pack dispatch.
 *
 * The PD twin of rdma_dispatch_restore_cq_uhw_pack(): core builds the
 * driver-agnostic half of UVERBS_METHOD_RESTORE_PD (the target handle)
 * and delegates the driver-private UHW (mlx5: the source FW pdn) back to
 * the owning plugin, keyed by @criu_driver against each plugin's
 * cr_rdma_provided_driver.
 *
 * Like the CQ/QP pack dispatch we key on provided-driver alone, not on
 * hook presence: a matched plugin that exposes no UHW_PACK hook is a
 * valid "this driver has no per-PD UHW" case and yields an empty @uhw
 * (rc 0), leaving core to issue a UHW-less RESTORE_PD (rxe). Hard
 * failures:
 *   - two plugins declare the same provided-driver (-EEXIST).
 *   - no plugin matches (-ENOENT).
 */
int rdma_dispatch_restore_pd_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_PD_UHW_PACK_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("PD restore (ufile_handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("PD restore (ufile_handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot reshape per-PD UHW.\n",
		       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_PD_UHW_PACK];
	if (!fn) {
		pr_debug("PD restore: plugin '%s' exposes no RESTORE_UOBJ_PD_UHW_PACK; issuing UHW-less RESTORE_PD "
			 "(criu_driver=%u)\n",
			 winner_name, criu_driver);
		return 0;
	}

	pr_debug("PD restore: dispatching RESTORE_UOBJ_PD_UHW_PACK to plugin '%s' (criu_driver=%u ufile_handle=%u)\n",
		 winner_name, criu_driver, e && e->has_ufile_handle ? e->ufile_handle : 0);
	return fn(e, uhw);
}

/*
 * Restore-side per-MR UHW-pack dispatch.
 *
 * The MR twin of rdma_dispatch_restore_pd_uhw_pack(): core builds the
 * driver-agnostic half of UVERBS_METHOD_RESTORE_MR (handle, parent PD,
 * addr/length/iova, access_flags, lkey/rkey hints) and delegates the
 * driver-private UHW back to the owning plugin, keyed by @criu_driver
 * against each plugin's cr_rdma_provided_driver.
 *
 * Like the PD/CQ/QP pack dispatch we key on provided-driver alone, not
 * on hook presence: a matched plugin that exposes no UHW_PACK hook is a
 * valid "this driver needs no per-MR UHW" case and yields an empty @uhw
 * (rc 0), leaving core to issue a UHW-less RESTORE_MR (rxe). Hard
 * failures:
 *   - two plugins declare the same provided-driver (-EEXIST).
 *   - no plugin matches (-ENOENT).
 */
int rdma_dispatch_restore_mr_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_MR_UHW_PACK_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("MR restore (ufile_handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("MR restore (ufile_handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot reshape per-MR UHW.\n",
		       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_MR_UHW_PACK];
	if (!fn) {
		pr_debug("MR restore: plugin '%s' exposes no RESTORE_UOBJ_MR_UHW_PACK; issuing UHW-less RESTORE_MR "
			 "(criu_driver=%u)\n",
			 winner_name, criu_driver);
		return 0;
	}

	pr_debug("MR restore: dispatching RESTORE_UOBJ_MR_UHW_PACK to plugin '%s' (criu_driver=%u ufile_handle=%u)\n",
		 winner_name, criu_driver, e && e->has_ufile_handle ? e->ufile_handle : 0);
	return fn(e, uhw);
}

/*
 * Restore-side per-CQ timing selector.
 *
 * Asks the owning plugin (keyed by @criu_driver against each plugin's
 * cr_rdma_provided_driver, same as the CQ UHW-pack dispatch) whether its
 * CQs restore master-side (rxe: the ring is a kernel-page mmap the pie's
 * VMA pass then maps) or must defer to the pie (mlx5: RESTORE_CQ pins the
 * source ring / doorbell pages from current->mm, so the verb must run
 * after the VMAs are laid out).
 *
 * Like the UHW-pack dispatch we key on provided-driver alone, not on hook
 * presence: a matched plugin that exposes no NEEDS_PIE hook is the valid
 * "master-side" default (rc 0). Return value: > 0 defer to pie, 0
 * master-side. Hard failures:
 *   - two plugins declare the same provided-driver (-EEXIST).
 *   - no plugin matches (-ENOENT).
 */
int rdma_dispatch_restore_cq_needs_pie(uint32_t criu_driver)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_NEEDS_PIE_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("CQ restore timing: multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("CQ restore timing: no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot decide restore timing.\n",
		       criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_CQ_NEEDS_PIE];
	if (!fn) {
		pr_debug("CQ restore timing: plugin '%s' exposes no RESTORE_UOBJ_CQ_NEEDS_PIE; restoring CQ "
			 "master-side (criu_driver=%u)\n",
			 winner_name, criu_driver);
		return 0;
	}

	return fn();
}

/*
 * Restore-side per-QP timing selector. The QP twin of
 * rdma_dispatch_restore_cq_needs_pie() -- same by-provided-driver keying
 * and same "no hook == master-side default" contract. Asks the owning
 * plugin whether its QPs restore master-side (rxe: the SQ/RQ ring is a
 * kernel-page mmap the pie's VMA pass then maps) or must defer to the pie
 * (mlx5: RESTORE_QP pins the source WQ-ring / doorbell pages from
 * current->mm, so the verb must run after the VMAs are laid out).
 *
 * Return value: > 0 defer to pie, 0 master-side. Hard failures:
 *   - two plugins declare the same provided-driver (-EEXIST).
 *   - no plugin matches (-ENOENT).
 */
int rdma_dispatch_restore_qp_needs_pie(uint32_t criu_driver)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_NEEDS_PIE_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("QP restore timing: multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("QP restore timing: no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot decide restore timing.\n",
		       criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_QP_NEEDS_PIE];
	if (!fn) {
		pr_debug("QP restore timing: plugin '%s' exposes no RESTORE_UOBJ_QP_NEEDS_PIE; restoring QP "
			 "master-side (criu_driver=%u)\n",
			 winner_name, criu_driver);
		return 0;
	}

	return fn();
}

/*
 * Route an ibdev quiesce to the plugin that claimed it, keyed by
 * CR_PLUGIN_RDMA_PROVIDED_DRIVER exactly like the dump/restore uobject
 * dispatchers above. A matched plugin that does not register the hook has
 * no hardware datapath to park -- rxe, for instance -- and is a no-op,
 * not an error.
 */
int rdma_dispatch_suspend_ibdev(uint32_t criu_driver, const char *ibdev, bool resume)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_SUSPEND_IBDEV_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("ibdev suspend: multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("ibdev suspend: no loaded RDMA plugin exports cr_rdma_provided_driver=%u for ibdev=%s\n",
		       criu_driver, ibdev);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_SUSPEND_IBDEV];
	if (!fn) {
		pr_debug("ibdev suspend: plugin '%s' exposes no RDMA_SUSPEND_IBDEV; nothing to quiesce on %s\n",
			 winner_name, ibdev);
		return -ENOTSUP;
	}

	return fn(ibdev, resume);
}

/*
 * Route an ibdev fence the same way. A matched plugin that does not
 * register the hook has nothing to fence.
 */
int rdma_dispatch_fence_ibdev(uint32_t criu_driver, const char *ibdev, bool lift)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_FENCE_IBDEV_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("ibdev fence: multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("ibdev fence: no loaded RDMA plugin exports cr_rdma_provided_driver=%u for ibdev=%s\n",
		       criu_driver, ibdev);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_FENCE_IBDEV];
	if (!fn) {
		pr_debug("ibdev fence: plugin '%s' exposes no RDMA_FENCE_IBDEV; nothing to fence on %s\n",
			 winner_name, ibdev);
		return -ENOTSUP;
	}

	return fn(ibdev, lift);
}

/*
 * Route an ibdev's device-state save the same way. A matched plugin that
 * does not register the hook has no device state of its own to save.
 */
int rdma_dispatch_save_ibdev(uint32_t criu_driver, const char *ibdev)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_SAVE_IBDEV_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("ibdev save: multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("ibdev save: no loaded RDMA plugin exports cr_rdma_provided_driver=%u for ibdev=%s\n",
		       criu_driver, ibdev);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_SAVE_IBDEV];
	if (!fn) {
		pr_debug("ibdev save: plugin '%s' exposes no RDMA_SAVE_IBDEV; nothing to save for %s\n",
			 winner_name, ibdev);
		return -ENOTSUP;
	}

	return fn(ibdev);
}

/*
 * Restore-side twin of rdma_dispatch_suspend_ibdev(). Same keying; a
 * matched plugin that does not register the hook has nothing to do once
 * its ibdev can serve traffic again.
 */
int rdma_dispatch_resume_ibdev(const UverbsFileEntry *uvfe)
{
	uint32_t criu_driver = uvfe->criu_driver;
	const char *ibdev = uvfe->ib_dev ?: "?";
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_RESUME_IBDEV_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("ibdev resume: multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("ibdev resume: no loaded RDMA plugin exports cr_rdma_provided_driver=%u for ibdev=%s\n",
		       criu_driver, ibdev);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_RESUME_IBDEV];
	if (!fn) {
		pr_debug("ibdev resume: plugin '%s' exposes no RDMA_RESUME_IBDEV; nothing to do for %s\n",
			 winner_name, ibdev);
		return -ENOTSUP;
	}

	return fn(uvfe);
}

/*
 * Dump-side per-SRQ dispatch. Keys on provided-driver alone, then checks
 * the hook: a matched plugin without it is a driver that cannot restore
 * SRQs, which must fail the dump by name rather than as "no plugin".
 */
int rdma_dispatch_dump_uobj_srq(uint32_t criu_driver, const char *ibdev, uint32_t kernel_driver_id, int lfd,
				uint32_t ufile_handle, pid_t pid, const RdmaSrqAttrs *srq_attrs,
				ProtobufCBinaryData *plugin_blob)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_SRQ_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("SRQ dump (ibdev=%s handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       ibdev ?: "?", ufile_handle, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("SRQ dump (ibdev=%s handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot capture per-SRQ driver state.\n",
		       ibdev ?: "?", ufile_handle, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_DUMP_UOBJ_SRQ];
	if (!fn) {
		pr_err("SRQ dump (ibdev=%s handle=%u): plugin '%s' cannot dump SRQs\n", ibdev ?: "?", ufile_handle,
		       winner_name);
		return -EOPNOTSUPP;
	}

	pr_debug("SRQ dump: dispatching DUMP_UOBJ_SRQ to plugin '%s' (criu_driver=%u ibdev=%s handle=%u)\n",
		 winner_name, criu_driver, ibdev ?: "?", ufile_handle);
	return fn(ibdev, kernel_driver_id, lfd, ufile_handle, pid, srq_attrs, plugin_blob);
}

/*
 * Restore-side per-SRQ UHW-pack dispatch, keyed like the CQ and QP ones.
 * A matched plugin without the hook yields an empty @uhw.
 */
int rdma_dispatch_restore_srq_uhw_pack(uint32_t criu_driver, const RdmaUobjEntry *e, struct rdma_uhw_spec *uhw)
{
	plugin_desc_t *this;
	plugin_desc_t *winner = NULL;
	const char *winner_name = NULL;
	CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_SRQ_UHW_PACK_t *fn;

	list_for_each_entry(this, &cr_plugin_ctl.head, list) {
		const int *p;

		if (!this->d || !this->dlhandle)
			continue;
		p = (const int *)dlsym(this->dlhandle, CR_PLUGIN_RDMA_PROVIDED_DRIVER_SYM);
		if (!p)
			continue;
		if ((uint32_t)*p != criu_driver)
			continue;

		if (winner) {
			pr_err("SRQ restore (ufile_handle=%u): multiple plugins declare cr_rdma_provided_driver=%u "
			       "('%s' and '%s'); operator's plugin set is inconsistent.\n",
			       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver, winner_name, this->d->name);
			return -EEXIST;
		}
		winner = this;
		winner_name = this->d->name;
	}

	if (!winner) {
		pr_err("SRQ restore (ufile_handle=%u): no loaded RDMA plugin exports cr_rdma_provided_driver=%u; "
		       "cannot reshape per-SRQ UHW.\n",
		       e && e->has_ufile_handle ? e->ufile_handle : 0, criu_driver);
		return -ENOENT;
	}

	fn = winner->d->hooks[CR_PLUGIN_HOOK__RDMA_RESTORE_UOBJ_SRQ_UHW_PACK];
	if (!fn) {
		pr_debug("SRQ restore: plugin '%s' exposes no RESTORE_UOBJ_SRQ_UHW_PACK; issuing UHW-less "
			 "RESTORE_SRQ (criu_driver=%u)\n",
			 winner_name, criu_driver);
		return 0;
	}

	pr_debug("SRQ restore: dispatching RESTORE_UOBJ_SRQ_UHW_PACK to plugin '%s' (criu_driver=%u "
		 "ufile_handle=%u)\n",
		 winner_name, criu_driver, e && e->has_ufile_handle ? e->ufile_handle : 0);
	return fn(e, uhw);
}
