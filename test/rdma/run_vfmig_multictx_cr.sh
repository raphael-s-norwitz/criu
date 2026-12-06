#!/usr/bin/env bash
#
# INTERNAL VALIDATION ONLY -- drop before upstream PR.
#
# Multi-context checkpoint/restore gate for the rdma_mlx5_vfmig plugin.
# A uverbs context's ctxn is a per-ibdev restrack id, so the first
# context on each of two VFs normally gets the same ctxn. Dump and
# restore must key contexts by (ibdev, ctxn), not ctxn alone.
#
# MODE=two_vf (default): contexts on VF_A and VF_B whose ctxns collide
#   (asserted from dump.log), dumped together and restored cross-slot
#   onto DST_A and DST_B. Checks:
#     - each context is reopened on its own destination cdev (plugin
#       open_uverbs_cdev log: source ibdev -> dest cdev);
#     - the restored tree holds exactly the source's uverbs fds, so no
#       second fd of a context is left in the workload;
#     - each restored context is functional (holder SIGUSR1 -> OK: PD
#       MR probe, CQ poll + destroy on every context);
#     - when the destination VFs have distinct non-zero node GUIDs, each
#       context's live node GUID is its own destination's.
#   SPLIT=1 (default) holds the two contexts in two processes of one
#   tree, one VF each. SPLIT=0 holds both in one process, which relies on
#   the async event file's fdinfo naming its device.
#
# MODE=one_vf: two contexts on VF_A, dumped together and restored
#   cross-slot onto DST_A. Every context of a VF maps the same cdev, so
#   restore must route each mapping to its own context from the "mmap:"
#   lines of the source contexts' fdinfo. Checks:
#     - the dump writes one record per context, with its mappings, and
#       SAVEs the VF once; the prerestore LOADs it once;
#     - the restored tree holds exactly the source's uverbs fds;
#     - after restore, each context's fdinfo lists exactly the mappings
#       it had on the source (a UAR mapped through the wrong context
#       moves its line to that context);
#     - each restored context is functional.
#   SPLIT=1 (default) holds the contexts in two processes of one tree,
#   SPLIT=0 in one process. HOPS=N (default 1) chains N migrations: each
#   hop after the first dumps the restored tree from the VF it is on,
#   recycles that VF and restores onto the other slot (so hop 2 rolls
#   back onto VF_A), with the same checks against the first source's
#   mappings.
#
# Hardware-only; self-skips to PASS when a precondition is missing. Set
# VFMIG_CR_HW=1 to turn a skip into a hard failure.
#
# Usage:
#   sudo PF=0000:08:00.0 VFMIG_TOOL=/path/to/mlx5_vfmig \
#       test/rdma/run_vfmig_multictx_cr.sh
#   sudo MODE=one_vf PF=... VFMIG_TOOL=... test/rdma/run_vfmig_multictx_cr.sh
#   sudo MODE=one_vf HOPS=3 PF=... VFMIG_TOOL=... test/rdma/run_vfmig_multictx_cr.sh
#   sudo VF_A=0 VF_B=1 DST_A=2 DST_B=3 SPLIT=0 PF=... VFMIG_TOOL=... \
#       test/rdma/run_vfmig_multictx_cr.sh
#
# Exits 0 on PASS (or a clean skip), non-zero on FAIL.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PLUGIN_DIR="$REPO/plugins/rdma/mlx5_sriov_vfmig"

MLX5_SO="${MLX5_SO:-$PLUGIN_DIR/rdma_mlx5_vfmig_plugin.so}"
RESTORE_TOOL="${RESTORE_TOOL:-$PLUGIN_DIR/mlx5_vfmig_restore_vf}"
HOLDER="$HERE/uverbs_ctx_holder"

if [[ -n "${CRIU:-}" ]]; then
	:
elif [[ -x "$REPO/criu/criu" ]]; then
	CRIU="$REPO/criu/criu"
else
	CRIU="/usr/local/sbin/criu"
fi

PF="${PF:-0000:08:00.0}"
VFMIG_TOOL="${VFMIG_TOOL:-mlx5_vfmig}"
DEV_DIR="/dev/mlx5_vfmig"
MODE="${MODE:-two_vf}"
SPLIT="${SPLIT:-1}"
VF_A="${VF_A:-0}"
VF_B="${VF_B:-1}"
DST_A="${DST_A:-2}"
DST_B="${DST_B:-3}"
HOPS="${HOPS:-1}"
# auto (default) | 1 (require hardware, fail on skip)
WANT_HW="${VFMIG_CR_HW:-auto}"

case "$MODE" in
two_vf)
	[[ "$VF_A" != "$VF_B" ]] || { echo "FAIL: VF_A and VF_B must differ" >&2; exit 1; }
	[[ "$DST_A" != "$DST_B" ]] || { echo "FAIL: DST_A and DST_B must differ" >&2; exit 1; }
	NUMVFS=$(printf '%s\n' "$VF_A" "$VF_B" "$DST_A" "$DST_B" | sort -n | tail -1)
	;;
one_vf)
	[[ "$HOPS" =~ ^[1-9][0-9]*$ ]] || { echo "FAIL: HOPS must be a positive integer (got '$HOPS')" >&2; exit 1; }
	NUMVFS=$(( VF_A > DST_A ? VF_A : DST_A ))
	;;
*)
	echo "FAIL: MODE must be two_vf or one_vf (got '$MODE')" >&2
	exit 1
	;;
esac
NUMVFS=$((NUMVFS + 1))

WORKDIR="$(mktemp -d /tmp/vfmig-multictx-XXXXXX)"
PIDS_TO_KILL=()
SRIOV_TOUCHED=0

die()  { echo "FAIL: $*" >&2; exit 1; }
note() { printf '  %s\n' "$*"; }
sect() { printf '\n== %s ==\n' "$*"; }

cleanup() {
	local p
	for p in "${PIDS_TO_KILL[@]}"; do
		kill -KILL "$p" 2>/dev/null || true
	done
	if [[ "$SRIOV_TOUCHED" == "1" ]]; then
		echo 0 >"/sys/bus/pci/devices/$PF/sriov_numvfs" 2>/dev/null || true
		echo 1 >"/sys/bus/pci/devices/$PF/sriov_drivers_autoprobe" 2>/dev/null || true
	fi
	rm -rf "$WORKDIR"
}
trap cleanup EXIT

skip_hw() { echo "[skip] $*"; echo; echo "PASS (skipped)"; exit 0; }
need_hw() {
	[[ "$WANT_HW" == "1" ]] && die "hardware run required (VFMIG_CR_HW=1) but $*"
	skip_hw "$*"
}

# SET_TRACKED needs the VF in a managed DMA-IOMMU domain; switch an
# identity-domain group to DMA while the VF is still unbound.
ensure_dma_domain() {
	local bdf="$1" type_f="/sys/bus/pci/devices/$1/iommu_group/type" t
	[[ -e "$type_f" ]] || die "VF $bdf has no iommu_group (IOMMU disabled?)"
	t="$(cat "$type_f")"
	case "$t" in
	DMA|DMA-FQ) return 0 ;;
	esac
	echo DMA >"$type_f" 2>/dev/null \
		|| die "VF $bdf iommu_group type is '$t' and could not be set to DMA (boot without iommu=pt)"
	note "VF $bdf iommu_group type $t -> $(cat "$type_f")"
}

vf_bdf()   { readlink "$PF_DEV/virtfn$1" | xargs basename; }
vf_query() { "$VFMIG_TOOL" "$PF" query_vf "$1"; }

# Unbind VF $1, take its UUID off, RECYCLE_VF (see run_vfmig_xvf_cr.sh).
recycle_slot() {
	local vf="$1" bdf uuid
	bdf="$(vf_bdf "$vf")"
	if [[ -e "/sys/bus/pci/devices/$bdf/driver" ]]; then
		echo "$bdf" >"/sys/bus/pci/devices/$bdf/driver/unbind"
	fi
	uuid="$(vf_query "$vf" | sed -nE 's/.* vf_uuid=([^ ]+) .*/\1/p')"
	if [[ -n "$uuid" && "$uuid" != "<unset>" ]]; then
		"$VFMIG_TOOL" "$PF" clear_vf_uuid "$vf" "$uuid"
	fi
	"$VFMIG_TOOL" "$PF" recycle_vf "$vf"
}

resolve_vf_ibdev() {
	local vf_bdf="$1" ib target
	for ib in /sys/class/infiniband/*; do
		[[ -e "$ib/device" ]] || continue
		target="$(readlink "$ib/device" | xargs basename)"
		[[ "$target" == "$vf_bdf" ]] && { basename "$ib"; return 0; }
	done
	return 1
}

wait_vf_ibdev() {
	local bdf="$1" ib=""
	for _ in $(seq 1 60); do
		ib="$(resolve_vf_ibdev "$bdf" || true)"
		[[ -n "$ib" ]] && { echo "$ib"; return 0; }
		sleep 0.5
	done
	return 1
}

ibdev_cdev() {
	local d
	d="$(ls "/sys/class/infiniband/$1/device/infiniband_verbs" 2>/dev/null | head -1)"
	[[ -n "$d" ]] && echo "/dev/infiniband/$d"
}

ibdev_guid() { cat "/sys/class/infiniband/$1/node_guid" 2>/dev/null || true; }

# Write "<pid> <fd> <start>-<end> <offset>" for every "mmap:" line of
# every fd of pids $3... open on cdev $1 into $2, sorted.
snapshot_mmaps() {
	local cdev="$1" out="$2" pid fd
	shift 2
	for pid in "$@"; do
		for fd in /proc/"$pid"/fd/*; do
			[[ "$(readlink "$fd" 2>/dev/null)" == "$cdev" ]] || continue
			awk -v p="$pid" -v f="${fd##*/}" '$1 == "mmap:" { print p, f, $2, $3 }' \
				"/proc/$pid/fdinfo/${fd##*/}"
		done
	done | sort >"$out"
}

# Write "<pid> <fd>" for every uverbs cdev fd of pids $2... into $1, sorted.
snapshot_uverbs_fds() {
	local out="$1" pid fd
	shift
	for pid in "$@"; do
		for fd in /proc/"$pid"/fd/*; do
			[[ "$(readlink "$fd" 2>/dev/null)" == /dev/infiniband/uverbs* ]] || continue
			echo "$pid ${fd##*/}"
		done
	done | sort >"$out"
}

# The restored tree must hold exactly the uverbs fds the source did:
# an extra one is a context fd the restore left open in the workload.
check_uverbs_fds() {
	local source="$1" restored="$2"
	shift 2
	snapshot_uverbs_fds "$restored" "$@"
	diff "$source" "$restored" >&2 \
		|| die "restored tree's uverbs fds (pid fd) differ from the source's (a context fd left open by the restore?)"
	note "the restored tree holds exactly the source's $(wc -l <"$source") uverbs fd(s)"
}

# Provision VF $1 as a tracked, migratable source stamped with UUID $2,
# bind it, and print its ibdev.
provision_source() {
	local vf="$1" uuid="$2" bdf
	bdf="$(vf_bdf "$vf")"
	ensure_dma_domain "$bdf" >&2
	"$VFMIG_TOOL" "$PF" set_tracked "$vf" 1 0 >&2
	"$VFMIG_TOOL" "$PF" enable_migratable "$vf" >&2
	"$VFMIG_TOOL" "$PF" set_vf_uuid "$vf" "$uuid" >&2
	echo mlx5_core >"/sys/bus/pci/devices/$bdf/driver_override"
	echo "$bdf" >/sys/bus/pci/drivers/mlx5_core/bind
	wait_vf_ibdev "$bdf" || die "source VF $vf ibdev did not appear (vf_bdf=$bdf)"
}

# Print status file $1 once it reads READY ($2 == READY) or, with $2
# empty, once it holds a verdict (anything but empty or READY).
wait_status() {
	local f="$1" want="$2" s=""
	for _ in $(seq 1 50); do
		s="$(cat "$f" 2>/dev/null || true)"
		if [[ "$want" == "READY" ]]; then
			[[ "$s" == "READY" ]] && break
		else
			[[ -n "$s" && "$s" != "READY" ]] && break
		fi
		sleep 0.1
	done
	echo "$s"
}

holder_pid() { pgrep -fx "$HOLDER $1 $2" | head -1 || true; }

wait_holder_pid() {
	local p=""
	for _ in $(seq 1 50); do
		p="$(holder_pid "$1" "$2")"
		[[ -n "$p" ]] && { echo "$p"; return 0; }
		sleep 0.1
	done
	return 1
}

# SIGUSR1 pid $1, expect "OK" in status file $2.
functional_check() {
	local pid="$1" status="$2" what="$3" got
	: >"$status"
	kill -USR1 "$pid" 2>/dev/null || die "could not signal $what (pid=$pid)"
	got="$(wait_status "$status" "")"
	[[ "$got" == "OK" ]] || die "$what not functional (status='$got', want OK)"
}

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
sect "Preconditions"

[[ -f "$MLX5_SO" ]]  || die "missing $MLX5_SO -- 'make -C $PLUGIN_DIR'"
[[ -x "$RESTORE_TOOL" ]] || die "missing $RESTORE_TOOL -- 'make -C $PLUGIN_DIR'"

[[ "$EUID" -eq 0 ]] || need_hw "not root (VF provisioning + cdev ioctls need root)"
command -v "$VFMIG_TOOL" >/dev/null 2>&1 \
	|| need_hw "orchestrator CLI '$VFMIG_TOOL' not found (set VFMIG_TOOL=...)"
[[ "$("$VFMIG_TOOL" 2>&1 || true)" == *recycle_vf* ]] \
	|| need_hw "orchestrator CLI '$VFMIG_TOOL' has no recycle_vf (rebuild it from the kernel tree)"
[[ -x "$CRIU" ]]   || need_hw "missing criu at $CRIU (set CRIU=... or build the repo)"
[[ -x "$HOLDER" ]] || need_hw "uverbs_ctx_holder not built ('make -C $HERE')"
command -v systemd-run >/dev/null 2>&1 \
	|| need_hw "systemd-run not found (needed to launch the holder in a clean fd table)"
PF_DEV="/sys/bus/pci/devices/$PF"
[[ -d "$PF_DEV" ]] || need_hw "PF $PF not present ($PF_DEV missing; set PF=...)"
[[ "$(cat "$PF_DEV/sriov_totalvfs" 2>/dev/null || echo 0)" -ge "$NUMVFS" ]] \
	|| need_hw "PF $PF has sriov_totalvfs < $NUMVFS"
[[ -d "$DEV_DIR" ]] || need_hw "$DEV_DIR missing (mlx5_vfmig kernel support not loaded)"

note "PF=$PF MODE=$MODE numvfs=$NUMVFS"

SANDBOX="$WORKDIR/plugins"
mkdir -p "$SANDBOX"
ln -sf "$MLX5_SO" "$SANDBOX/$(basename "$MLX5_SO")"

SRIOV_TOUCHED=1
echo 0 >"$PF_DEV/sriov_numvfs"
echo 0 >"$PF_DEV/sriov_drivers_autoprobe"
echo "$NUMVFS" >"$PF_DEV/sriov_numvfs"

IMG="$WORKDIR/img"
mkdir -p "$IMG"
HLOG="$WORKDIR/holder.log"
SA="$WORKDIR/holder_a.status"
SB="$WORKDIR/holder_b.status"

# ---------------------------------------------------------------------------
# MODE=one_vf: migrate two contexts on one VF, HOPS times
# ---------------------------------------------------------------------------
if [[ "$MODE" == "one_vf" ]]; then
	sect "Provision VF_A (vf_id=$VF_A), hold two contexts on it"
	UUID_A="$(cat /proc/sys/kernel/random/uuid)"
	IB_A="$(provision_source "$VF_A" "$UUID_A")"
	note "VF_A: vf_id=$VF_A ibdev=$IB_A uuid=$UUID_A"

	if [[ "$SPLIT" == "1" ]]; then
		systemd-run --scope --quiet --unit="vfmig-multictx-$$" \
			bash -c "exec </dev/null >'$HLOG' 2>&1; '$HOLDER' '$IB_A' '$SB' & exec '$HOLDER' '$IB_A' '$SA'" &
	else
		systemd-run --scope --quiet --unit="vfmig-multictx-$$" \
			bash -c "exec </dev/null >'$HLOG' 2>&1; HOLDER_EXTRA_CTX='$IB_A' exec '$HOLDER' '$IB_A' '$SA'" &
	fi
	disown "$!" 2>/dev/null || true
	PID_A="$(wait_holder_pid "$IB_A" "$SA")" || { cat "$HLOG" >&2 2>/dev/null || true; die "holder did not start"; }
	PIDS_TO_KILL+=("$PID_A")
	[[ "$(wait_status "$SA" READY)" == "READY" ]] || { cat "$HLOG" >&2; die "holder failed to reach READY"; }
	PID_B=""
	if [[ "$SPLIT" == "1" ]]; then
		PID_B="$(wait_holder_pid "$IB_A" "$SB")" || { cat "$HLOG" >&2; die "child holder did not start"; }
		PIDS_TO_KILL+=("$PID_B")
		[[ "$(wait_status "$SB" READY)" == "READY" ]] || { cat "$HLOG" >&2; die "child holder failed to reach READY"; }
		[[ "$(awk '{print $4}' "/proc/$PID_B/stat")" == "$PID_A" ]] \
			|| die "child holder (pid=$PID_B) is not a child of the root holder (pid=$PID_A)"
		note "holders ready: root pid=$PID_A and child pid=$PID_B, one context each on $IB_A"
	else
		note "holder ready (pid=$PID_A): two contexts on $IB_A"
	fi

	CDEV_A="$(ibdev_cdev "$IB_A")"
	snapshot_uverbs_fds "$WORKDIR/uverbs_fds.source" $PID_A $PID_B
	snapshot_mmaps "$CDEV_A" "$WORKDIR/mmaps.source" $PID_A $PID_B
	[[ "$(cut -d' ' -f1,2 "$WORKDIR/mmaps.source" | sort -u | wc -l)" == 2 ]] \
		|| { cat "$WORKDIR/mmaps.source" >&2; die "want mmap: lines from two contexts of $CDEV_A (kernel without them?)"; }
	note "source mappings, per context (pid fd start-end offset):"
	sed 's/^/    /' "$WORKDIR/mmaps.source"

	SRC_VF="$VF_A"
	DST_VF="$DST_A"
	SRC_IB="$IB_A"
	for hop in $(seq 1 "$HOPS"); do
		IMG="$WORKDIR/img$hop"
		mkdir -p "$IMG"

		sect "hop $hop/$HOPS: criu dump (SAVE vf_id=$SRC_VF with both contexts)"
		if ! "$CRIU" dump -t "$PID_A" -D "$IMG" -v4 -o dump.log --shell-job -L "$SANDBOX" >/dev/null 2>&1; then
			tail -80 "$IMG/dump.log" >&2 2>/dev/null || true
			die "criu dump failed (see $IMG/dump.log)"
		fi
		PIDS_TO_KILL=()
		[[ "$(grep -acE "vfmig: dump-uctx: captured .* ucontext for ibdev=$SRC_IB ctxn=[0-9]+ .* mmaps=[1-9][0-9]* owner_pid=[0-9]+" "$IMG/dump.log")" == 2 ]] \
			|| { grep -aE 'vfmig: dump-uctx' "$IMG/dump.log" >&2 || true; die "dump did not capture two contexts of $SRC_IB with their mappings"; }
		[[ "$(grep -acE "vfmig: appended state entry ctxn=[0-9]+ ibdev=$SRC_IB pf=$PF vf_id=$SRC_VF mmaps=[1-9]" "$IMG/dump.log")" == 2 ]] \
			|| { grep -aE 'vfmig: appended state entry' "$IMG/dump.log" >&2 || true; die "SAVE did not write one record per context"; }
		grep -qaE 'vfmig SAVE: claimed_vfs=1 records_written=1 failed=0' "$IMG/dump.log" \
			|| { grep -aE 'vfmig SAVE|vfmig: captured' "$IMG/dump.log" >&2 || true; die "SAVE did not save vf_id=$SRC_VF once"; }
		note "criu dump completed: two context records for vf_id=$SRC_VF, one blob"

		sect "hop $hop/$HOPS: recycle vf_id=$SRC_VF, stamp vf_id=$DST_VF"
		recycle_slot "$SRC_VF"
		DBDF="$(vf_bdf "$DST_VF")"
		ensure_dma_domain "$DBDF"
		"$VFMIG_TOOL" "$PF" set_tracked "$DST_VF" 1 0
		"$VFMIG_TOOL" "$PF" set_vf_uuid "$DST_VF" "$UUID_A"
		[[ ! -e "/sys/bus/pci/devices/$DBDF/driver" ]] \
			|| die "destination VF $DBDF is already bound before prerestore (expected unbound)"

		sect "hop $hop/$HOPS: firmware prerestore (LOAD onto vf_id=$DST_VF + bind)"
		FLOG="$IMG/fw_restore.log"
		"$RESTORE_TOOL" -D "$IMG" -p "$MLX5_SO" >"$FLOG" 2>&1 \
			|| { cat "$FLOG" >&2 || true; die "firmware prerestore tool returned non-zero"; }
		[[ "$(grep -acE "vfmig: loaded pf=$PF vf_id=$DST_VF \([0-9]+ bytes\)" "$FLOG")" == 1 ]] \
			|| { cat "$FLOG" >&2; die "LOAD_VHCA_STATE did not run exactly once against dest vf_id=$DST_VF"; }
		DIB="$(wait_vf_ibdev "$DBDF")" || die "vf_id=$DST_VF ($DBDF) has no ibdev after prerestore"
		DCDEV="$(ibdev_cdev "$DIB")"
		note "destination: vf_id=$DST_VF ibdev=$DIB cdev=$DCDEV"

		sect "hop $hop/$HOPS: criu restore"
		RLOG="$IMG/restore.log"
		PIDFILE="$IMG/restored.pid"
		"$CRIU" restore -D "$IMG" -v4 -o restore.log -d --pidfile "$PIDFILE" --shell-job -L "$SANDBOX" \
			>/dev/null 2>&1 || { tail -120 "$RLOG" >&2 2>/dev/null || true; die "criu restore failed (see $RLOG)"; }
		RPID_A="$(cat "$PIDFILE" 2>/dev/null || true)"
		[[ "$RPID_A" == "$PID_A" ]] || die "criu restore pidfile names '$RPID_A', want $PID_A"
		PIDS_TO_KILL+=("$RPID_A")
		kill -0 "$RPID_A" 2>/dev/null || die "restored root (pid=$RPID_A) is not alive"
		if [[ -n "$PID_B" ]]; then
			PIDS_TO_KILL+=("$PID_B")
			kill -0 "$PID_B" 2>/dev/null || die "restored child (pid=$PID_B) is not alive"
		fi
		[[ "$(grep -acE "vfmig: open_uverbs_cdev: ctxn=[0-9]+ -> dest_fd=[0-9]+ .* source_ibdev=$SRC_IB dest_cdev=$DCDEV( |\$)" "$RLOG")" -ge 2 ]] \
			|| { grep -aE 'vfmig: open_uverbs_cdev' "$RLOG" >&2 || true; die "both contexts were not reopened on $DCDEV"; }
		grep -aE 'vfmig: update_vma_map ' "$RLOG" | sed 's/^.*vfmig: /    vfmig: /'

		sect "hop $hop/$HOPS: no extra context fds, each mapping on its own context"
		check_uverbs_fds "$WORKDIR/uverbs_fds.source" "$IMG/uverbs_fds.restored" $PID_A $PID_B
		snapshot_mmaps "$DCDEV" "$IMG/mmaps.restored" $PID_A $PID_B
		diff "$WORKDIR/mmaps.source" "$IMG/mmaps.restored" >&2 \
			|| die "restored contexts' mmap: lines differ from the source's (a UAR mapped through the wrong context?)"
		note "every context lists exactly the mappings it had on the source"

		sect "hop $hop/$HOPS: functional check"
		functional_check "$RPID_A" "$SA" "restored root"
		[[ -n "$PID_B" ]] && functional_check "$PID_B" "$SB" "restored child"
		note "every restored context answered: OK"

		NEXT_DST="$SRC_VF"
		SRC_VF="$DST_VF"
		DST_VF="$NEXT_DST"
		SRC_IB="$DIB"
	done
	echo
	echo "PASS"
	exit 0
fi

# ---------------------------------------------------------------------------
# MODE=two_vf: dump two VFs with colliding ctxns, restore cross-slot
# ---------------------------------------------------------------------------
sect "Provision VF_A (vf_id=$VF_A) and VF_B (vf_id=$VF_B)"
UUID_A="$(cat /proc/sys/kernel/random/uuid)"
UUID_B="$(cat /proc/sys/kernel/random/uuid)"
IB_A="$(provision_source "$VF_A" "$UUID_A")"
IB_B="$(provision_source "$VF_B" "$UUID_B")"
note "VF_A: vf_id=$VF_A ibdev=$IB_A uuid=$UUID_A"
note "VF_B: vf_id=$VF_B ibdev=$IB_B uuid=$UUID_B"

if [[ "$SPLIT" == "1" ]]; then
	sect "Hold one context per VF in two processes (root on $IB_A, child on $IB_B)"
	# The child holder is forked by bash, which then execs into the root
	# holder, so the root is the child's parent: one tree for criu.
	systemd-run --scope --quiet --unit="vfmig-multictx-$$" \
		bash -c "exec </dev/null >'$HLOG' 2>&1; '$HOLDER' '$IB_B' '$SB' & exec '$HOLDER' '$IB_A' '$SA'" &
else
	sect "Hold contexts on both VFs in one process"
	systemd-run --scope --quiet --unit="vfmig-multictx-$$" \
		bash -c "exec </dev/null >'$HLOG' 2>&1; HOLDER_EXTRA_CTX='$IB_B' exec '$HOLDER' '$IB_A' '$SA'" &
fi
disown "$!" 2>/dev/null || true
PID_A="$(wait_holder_pid "$IB_A" "$SA")" || { cat "$HLOG" >&2 2>/dev/null || true; die "root holder did not start"; }
PIDS_TO_KILL+=("$PID_A")
[[ "$(wait_status "$SA" READY)" == "READY" ]] || { cat "$HLOG" >&2; die "root holder failed to reach READY"; }
PID_B=""
if [[ "$SPLIT" == "1" ]]; then
	PID_B="$(wait_holder_pid "$IB_B" "$SB")" || { cat "$HLOG" >&2; die "child holder did not start"; }
	PIDS_TO_KILL+=("$PID_B")
	[[ "$(wait_status "$SB" READY)" == "READY" ]] || { cat "$HLOG" >&2; die "child holder failed to reach READY"; }
	[[ "$(awk '{print $4}' "/proc/$PID_B/stat")" == "$PID_A" ]] \
		|| die "child holder (pid=$PID_B) is not a child of the root holder (pid=$PID_A)"
fi
note "holders ready: root pid=$PID_A${PID_B:+ child pid=$PID_B}"
snapshot_uverbs_fds "$WORKDIR/uverbs_fds.source" $PID_A $PID_B

sect "criu dump (SAVE both VFs)"
if ! "$CRIU" dump -t "$PID_A" -D "$IMG" -v4 -o dump.log --shell-job -L "$SANDBOX" >/dev/null 2>&1; then
	tail -80 "$IMG/dump.log" >&2 2>/dev/null || true
	die "criu dump failed (see $IMG/dump.log)"
fi
PIDS_TO_KILL=()
note "criu dump completed"

capture_ctxn() {
	sed -nE "s/.*rdma capture: pid=[0-9]+ ibdev=$1 ctxn=([0-9]+) .*/\1/p" "$IMG/dump.log" | head -1
}
CTXN_A="$(capture_ctxn "$IB_A")"
CTXN_B="$(capture_ctxn "$IB_B")"
[[ -n "$CTXN_A" && -n "$CTXN_B" ]] \
	|| { grep -aE 'rdma capture: pid=' "$IMG/dump.log" >&2 || true; die "dump.log names no captured context for $IB_A and $IB_B"; }
[[ "$CTXN_A" == "$CTXN_B" ]] \
	|| die "contexts did not collide ($IB_A ctxn=$CTXN_A, $IB_B ctxn=$CTXN_B); the gate would prove nothing"
note "ctxns collide: $IB_A ctxn=$CTXN_A, $IB_B ctxn=$CTXN_B"
for ib in "$IB_A" "$IB_B"; do
	grep -qaE "Dumping infinibandevent anon_inode [0-9]+ with id 0x[0-9a-f]+: async event file event_file_id [0-9]+ \\(default\\) ibdev=$ib ctxn $CTXN_A " "$IMG/dump.log" \
		|| { grep -aE 'Dumping infinibandevent' "$IMG/dump.log" >&2 || true; die "no async event file dumped for $ib"; }
done
note "each async event file resolved to its own ibdev"
grep -qaE 'vfmig SAVE: claimed_vfs=2 records_written=2 failed=0' "$IMG/dump.log" \
	|| { grep -aE 'vfmig SAVE|vfmig: captured' "$IMG/dump.log" >&2 || true; die "SAVE did not write one record per VF"; }

sect "Recycle the sources, stamp DST_A=$DST_A and DST_B=$DST_B"
recycle_slot "$VF_A"
recycle_slot "$VF_B"
DBDF_A="$(vf_bdf "$DST_A")"
DBDF_B="$(vf_bdf "$DST_B")"
for pair in "$DST_A:$UUID_A:$DBDF_A" "$DST_B:$UUID_B:$DBDF_B"; do
	IFS=: read -r vf uuid bdf <<<"$pair"
	ensure_dma_domain "$bdf"
	"$VFMIG_TOOL" "$PF" set_tracked "$vf" 1 0
	"$VFMIG_TOOL" "$PF" set_vf_uuid "$vf" "$uuid"
	[[ ! -e "/sys/bus/pci/devices/$bdf/driver" ]] \
		|| die "destination VF $bdf is already bound before prerestore (expected unbound)"
done

sect "Firmware prerestore (LOAD onto both destinations + bind)"
FLOG="$WORKDIR/fw_restore.log"
"$RESTORE_TOOL" -D "$IMG" -p "$MLX5_SO" >"$FLOG" 2>&1 \
	|| { cat "$FLOG" >&2 || true; die "firmware prerestore tool returned non-zero"; }
for pair in "$VF_A:$DST_A:$DBDF_A" "$VF_B:$DST_B:$DBDF_B"; do
	IFS=: read -r svf dvf bdf <<<"$pair"
	grep -qaE "vfmig: loaded pf=$PF vf_id=$dvf \([0-9]+ bytes\)" "$FLOG" \
		|| { cat "$FLOG" >&2; die "LOAD_VHCA_STATE did not run against dest vf_id=$dvf"; }
	grep -qaE "vfmig: restored VF: vf_uuid=[^ ]+ .*source\(pf=$PF vf_id=$svf\) -> dest\(pf=$PF vf_id=$dvf " "$FLOG" \
		|| { cat "$FLOG" >&2; die "prerestore did not map source vf_id=$svf -> dest vf_id=$dvf"; }
done
DIB_A="$(wait_vf_ibdev "$DBDF_A")" || die "DST_A ($DBDF_A) has no ibdev after prerestore"
DIB_B="$(wait_vf_ibdev "$DBDF_B")" || die "DST_B ($DBDF_B) has no ibdev after prerestore"
DCDEV_A="$(ibdev_cdev "$DIB_A")"
DCDEV_B="$(ibdev_cdev "$DIB_B")"
note "DST_A: vf_id=$DST_A ibdev=$DIB_A cdev=$DCDEV_A"
note "DST_B: vf_id=$DST_B ibdev=$DIB_B cdev=$DCDEV_B"

sect "criu restore"
RLOG="$IMG/restore.log"
PIDFILE="$WORKDIR/restored.pid"
"$CRIU" restore -D "$IMG" -v4 -o restore.log -d --pidfile "$PIDFILE" --shell-job -L "$SANDBOX" \
	>/dev/null 2>&1 || { tail -120 "$RLOG" >&2 2>/dev/null || true; die "criu restore failed (see $RLOG)"; }
RPID_A="$(cat "$PIDFILE" 2>/dev/null || true)"
[[ -n "$RPID_A" ]] || die "criu restore wrote no pidfile"
PIDS_TO_KILL+=("$RPID_A")
kill -0 "$RPID_A" 2>/dev/null || die "restored root (pid=$RPID_A) is not alive"
if [[ -n "$PID_B" ]]; then
	PIDS_TO_KILL+=("$PID_B")
	kill -0 "$PID_B" 2>/dev/null || die "restored child (pid=$PID_B) is not alive"
fi
note "restored root pid=$RPID_A${PID_B:+ child pid=$PID_B}"

for pair in "$IB_A:$DCDEV_A" "$IB_B:$DCDEV_B"; do
	IFS=: read -r sib dcdev <<<"$pair"
	grep -qaE "vfmig: open_uverbs_cdev: ctxn=$CTXN_A -> dest_fd=[0-9]+ .* source_ibdev=$sib dest_cdev=$dcdev( |\$)" "$RLOG" \
		|| { grep -aE 'vfmig: open_uverbs_cdev' "$RLOG" >&2 || true; die "context ($sib, ctxn=$CTXN_A) was not reopened on $dcdev"; }
	grep -qaE "Opened uverbs async ev fd id 0x[0-9a-f]+ ibdev=$sib ctxn $CTXN_A " "$RLOG" \
		|| { grep -aE 'async ev fd' "$RLOG" >&2 || true; die "async event file for ($sib, ctxn=$CTXN_A) not restored"; }
done
note "each context reopened on its own destination cdev, with its async event file"
check_uverbs_fds "$WORKDIR/uverbs_fds.source" "$WORKDIR/uverbs_fds.restored" $RPID_A $PID_B

sect "Functional check"
functional_check "$RPID_A" "$SA" "restored root"
[[ -n "$PID_B" ]] && functional_check "$PID_B" "$SB" "restored child"
note "every restored context answered: OK"

GUID_A="$(ibdev_guid "$DIB_A")"
GUID_B="$(ibdev_guid "$DIB_B")"
if [[ -z "$GUID_A" || -z "$GUID_B" || "$GUID_A" == "$GUID_B" || "$GUID_A" == "0000:0000:0000:0000" ]]; then
	note "destination node GUIDs not distinct ($GUID_A / $GUID_B): skipping the live GUID check"
else
	if [[ "$SPLIT" == "1" ]]; then
		got_a="$(awk -v d="$IB_A" '$1 == d { print $2 }' "$SA.guids")"
		got_b="$(awk -v d="$IB_B" '$1 == d { print $2 }' "$SB.guids")"
	else
		got_a="$(awk -v d="$IB_A" '$1 == d { print $2 }' "$SA.guids")"
		got_b="$(awk -v d="$IB_B" '$1 == d { print $2 }' "$SA.guids")"
	fi
	[[ "$got_a" == "$GUID_A" ]] || die "context from $IB_A is open on GUID $got_a, want $DIB_A's $GUID_A"
	[[ "$got_b" == "$GUID_B" ]] || die "context from $IB_B is open on GUID $got_b, want $DIB_B's $GUID_B"
	note "live node GUIDs match: $IB_A -> $DIB_A ($GUID_A), $IB_B -> $DIB_B ($GUID_B)"
fi

echo
echo "PASS"
