#!/usr/bin/env bash
#
# INTERNAL VALIDATION ONLY -- drop before upstream PR.
#
# Dump-refusal gate for objects restore cannot reproduce. For each kind
# in KINDS, a holder on one mlx5 vfmig VF creates one such object, and
# criu dump must:
#   - fail, naming the pid, ibdev, ctxn, count and object type;
#   - fail before any VF is suspended or saved;
#   - leave the holder running with its context functional.
#
# Kinds (uverbs_ctx_holder HOLDER_UNRESTORABLE):
#   cc   completion channel
#   srq  SRQ
#   wq   WQ
#   rwq  RWQ indirection table (over one WQ, which is refused too)
# A kind the device cannot create is reported and skipped.
#
# Hardware-only; self-skips to PASS when a precondition is missing. Set
# VFMIG_CR_HW=1 to turn a skip into a hard failure.
#
# Usage:
#   sudo PF=0000:08:00.0 VFMIG_TOOL=/path/to/mlx5_vfmig \
#       test/rdma/run_vfmig_unrestorable_cr.sh
#   sudo KINDS="srq wq" VF=1 PF=... VFMIG_TOOL=... \
#       test/rdma/run_vfmig_unrestorable_cr.sh
#
# Exits 0 on PASS (or a clean skip), non-zero on FAIL.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PLUGIN_DIR="$REPO/plugins/rdma/mlx5_sriov_vfmig"

MLX5_SO="${MLX5_SO:-$PLUGIN_DIR/rdma_mlx5_vfmig_plugin.so}"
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
VF="${VF:-0}"
KINDS="${KINDS:-cc srq wq rwq}"
# auto (default) | 1 (require hardware, fail on skip)
WANT_HW="${VFMIG_CR_HW:-auto}"
NUMVFS=$((VF + 1))

WORKDIR="$(mktemp -d /tmp/vfmig-unrestorable-XXXXXX)"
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

vf_bdf() { readlink "$PF_DEV/virtfn$1" | xargs basename; }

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
			[[ "$s" == "READY" || "$s" == UNSUPPORTED:* ]] && break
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

stop_holder() {
	local pid="$1"
	kill -TERM "$pid" 2>/dev/null || true
	for _ in $(seq 1 50); do
		kill -0 "$pid" 2>/dev/null || return 0
		sleep 0.1
	done
	kill -KILL "$pid" 2>/dev/null || true
}

kind_name() {
	case "$1" in
	cc)  echo "completion channel" ;;
	srq) echo "SRQ" ;;
	wq)  echo "WQ" ;;
	rwq) echo "RWQ indirection table" ;;
	*)   die "unknown kind '$1' in KINDS (want cc, srq, wq or rwq)" ;;
	esac
}

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
sect "Preconditions"

for k in $KINDS; do kind_name "$k" >/dev/null; done
[[ -f "$MLX5_SO" ]] || die "missing $MLX5_SO -- 'make -C $PLUGIN_DIR'"

[[ "$EUID" -eq 0 ]] || need_hw "not root (VF provisioning + cdev ioctls need root)"
command -v "$VFMIG_TOOL" >/dev/null 2>&1 \
	|| need_hw "orchestrator CLI '$VFMIG_TOOL' not found (set VFMIG_TOOL=...)"
[[ -x "$CRIU" ]]   || need_hw "missing criu at $CRIU (set CRIU=... or build the repo)"
[[ -x "$HOLDER" ]] || need_hw "uverbs_ctx_holder not built ('make -C $HERE')"
command -v systemd-run >/dev/null 2>&1 \
	|| need_hw "systemd-run not found (needed to launch the holder in a clean fd table)"
PF_DEV="/sys/bus/pci/devices/$PF"
[[ -d "$PF_DEV" ]] || need_hw "PF $PF not present ($PF_DEV missing; set PF=...)"
[[ "$(cat "$PF_DEV/sriov_totalvfs" 2>/dev/null || echo 0)" -ge "$NUMVFS" ]] \
	|| need_hw "PF $PF has sriov_totalvfs < $NUMVFS"
[[ -d "$DEV_DIR" ]] || need_hw "$DEV_DIR missing (mlx5_vfmig kernel support not loaded)"

note "PF=$PF VF=$VF KINDS='$KINDS'"

SANDBOX="$WORKDIR/plugins"
mkdir -p "$SANDBOX"
ln -sf "$MLX5_SO" "$SANDBOX/$(basename "$MLX5_SO")"

SRIOV_TOUCHED=1
echo 0 >"$PF_DEV/sriov_numvfs"
echo 0 >"$PF_DEV/sriov_drivers_autoprobe"
echo "$NUMVFS" >"$PF_DEV/sriov_numvfs"

sect "Provision VF $VF"
IB="$(provision_source "$VF" "$(cat /proc/sys/kernel/random/uuid)")"
note "VF $VF ibdev=$IB"

TESTED=()
SKIPPED=()
for kind in $KINDS; do
	name="$(kind_name "$kind")"
	sect "$kind: hold one $name on $IB"
	ST="$WORKDIR/holder_$kind.status"
	HLOG="$WORKDIR/holder_$kind.log"
	IMG="$WORKDIR/img_$kind"
	mkdir -p "$IMG"

	systemd-run --scope --quiet --unit="vfmig-unrestorable-$kind-$$" \
		bash -c "exec </dev/null >'$HLOG' 2>&1; HOLDER_UNRESTORABLE='$kind' exec '$HOLDER' '$IB' '$ST'" &
	disown "$!" 2>/dev/null || true
	PID="$(wait_holder_pid "$IB" "$ST" || true)"
	s="$(wait_status "$ST" READY)"
	if [[ "$s" == UNSUPPORTED:* ]]; then
		note "$IB cannot create a $name ($s); skipping"
		SKIPPED+=("$kind")
		[[ -n "$PID" ]] && stop_holder "$PID"
		continue
	fi
	[[ -n "$PID" ]] || { cat "$HLOG" >&2 2>/dev/null || true; die "holder did not start"; }
	PIDS_TO_KILL+=("$PID")
	[[ "$s" == "READY" ]] || { cat "$HLOG" >&2; die "holder failed to reach READY (status='$s')"; }
	note "holder ready (pid=$PID)"

	if "$CRIU" dump -t "$PID" -D "$IMG" -v4 -o dump.log --shell-job -L "$SANDBOX" >/dev/null 2>&1; then
		die "criu dump accepted a context holding a $name"
	fi
	grep -qaE "rdma capture: pid=$PID ibdev=$IB ctxn=[0-9]+ holds (at least )?[0-9]+ live $name object\(s\); refusing to dump: " "$IMG/dump.log" \
		|| { tail -60 "$IMG/dump.log" >&2; die "dump failed without naming the $name"; }
	if [[ "$kind" == "rwq" ]]; then
		grep -qaE "holds (at least )?[0-9]+ live WQ object\(s\)" "$IMG/dump.log" \
			|| die "dump did not also name the WQ under the indirection table"
	fi
	! grep -qaE "quiesced [0-9]+ ibdev datapath|vfmig: captured pf=$PF " "$IMG/dump.log" \
		|| die "dump suspended or saved the VF despite refusing"
	note "refused: $(grep -aE "live $name object" "$IMG/dump.log" | head -1 | sed 's/^.*rdma capture:/rdma capture:/')"

	kill -0 "$PID" 2>/dev/null || die "holder died after the refused dump"
	functional_check "$PID" "$ST" "holder after refused dump"
	note "holder functional after the refused dump: OK"

	stop_holder "$PID"
	PIDS_TO_KILL=()
	TESTED+=("$kind")
done

sect "Summary"
note "refused: ${TESTED[*]:-none}"
note "not creatable on $IB: ${SKIPPED[*]:-none}"
[[ "${#TESTED[@]}" -gt 0 ]] || die "no kind could be tested"
echo
echo "PASS"
