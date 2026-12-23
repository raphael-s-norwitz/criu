#!/usr/bin/env bash
#
# INTERNAL VALIDATION ONLY -- drop before upstream PR.
#
# Traffic-carrying QP gate for the rdma_mlx5_vfmig plugin's source-side
# mlx5e suspend (MLX5_VFMIG_RX_FENCE_F_ETH_SUSPEND) and for what the dump
# puts back when the tasks keep running.
#
# The harness plays orchestrator: it sets the VF admin MAC before binding,
# adds $IP to the VF netdev, and recycles VFs (unbind, clear_vf_uuid,
# recycle_vf) between runs instead of tearing SR-IOV down. The holder
# (qp_gid_holder) connects a self-loop RC QP through the RoCEv2 GID of $IP
# and sends itself a zero-length SEND; on SIGUSR1 it requires RTS and
# sends again.
#
# Modes (MODES="..."; default all of them, each from a freshly recycled VF):
#
#   migrate   criu dump; the plugin's fence must suspend mlx5e and the
#             source netdev must survive. Recycle the source, LOAD onto
#             DST_VF with the same admin MAC and IP, check the IP's GID is
#             at the same index, criu restore, and the restored QP must
#             pass traffic. The destination's drift-detection line must
#             show frag_buf=0 (no mlx5e objects carried in the image).
#   leaverun  criu dump --leave-running: SAVE runs, then the plugin resumes
#             mlx5e and lifts the fence, and the still-running source QP
#             must pass traffic.
#   faildump  CRIU_FAULT=139 fails the dump after suspend and fence: no
#             SAVE, mlx5e resumed, fence down, source QP passes traffic.
#   postdump  a post-dump action script returns 1: SAVE runs, criu dump
#             reports the script's failure, and the tasks keep running
#             with mlx5e resumed and the fence down.
#   noeth     CRIU_VFMIG_NO_ETH_SUSPEND=1 criu dump --leave-running: fence
#             raised without the mlx5e suspend or the mlx5_ib release,
#             lifted, source QP passes traffic.
#   rnrheld   the holder leaves one SEND held by RNR NAKs (no receive
#             posted). criu dump --leave-running must refuse it, naming
#             the QP, with no SAVE; the tasks keep running, the held send
#             completes once its receive is posted, and the retried dump
#             succeeds with the source QP passing traffic.
#   asyncev   the holder leaves an IBV_EVENT_COMM_EST queued unread, for a
#             QP left in RTR. criu dump --leave-running must carry it in
#             the image and leave it queued; then migrate as above, and
#             the restored holder must read that event, for that QP,
#             first. The --leave-running dump bounces the port, so the
#             PORT_ERR and PORT_ACTIVE it queues follow, and nothing else.
#   compch    two CQs on one completion channel: the main CQ with one event
#             taken and acked and armed again, a second CQ with its event
#             left queued, and an RTR QP whose COMM_EST was read. criu
#             dump --leave-running must record the channel, the counters
#             and the queued event; then migrate as above, and the
#             restored holder must read the queued event, for the second
#             CQ, and no other, and get the armed main CQ's event for a
#             new completion.
#   noasync   the holder closes the context's async event file. criu dump
#             --leave-running must refuse it, naming the file, with no
#             SAVE; the tasks keep running and the QP passes traffic.
#   srq       four basic SRQs, each with an RC QP receiving on it: A with
#             its limit armed, B fired with the event read, C never armed,
#             D fired with the event left queued. criu dump
#             --leave-running must capture each SRQ, B's reported event
#             and D's queued one; then migrate as above. The restore must
#             restore the SRQs with their limits and the QPs on them, and
#             the restored holder must read D's event first, get A's when
#             A drops below its limit, see receives complete in posting
#             order and no other SRQ event, and create a new SRQ whose
#             limit fires.
#
# Every restored holder must exit on SIGTERM: destroying a CQ or QP waits
# until the kernel's count of reported events matches what the process
# acked, so an unseeded counter hangs the holder.
#
# Hardware-only; needs >= max(SRC_VF,DST_VF)+1 VFs and a PF netdev (for the
# VF admin MAC). Self-skips to PASS when a precondition is missing; set
# VFMIG_CR_HW=1 to make a skip a failure.
#
# Usage:
#   sudo env PF=0000:08:00.0 VFMIG_TOOL=/path/to/mlx5_vfmig VFMIG_CR_HW=1 \
#       test/rdma/run_vfmig_qp_traffic_cr.sh
#   sudo env ... SRC_VF=0 DST_VF=0 MODES=migrate test/rdma/run_vfmig_qp_traffic_cr.sh
#
# The work dir is kept on failure (KEEP=1 keeps it always). Exits 0 on PASS
# (or a clean skip), non-zero on FAIL.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PLUGIN_DIR="$REPO/plugins/rdma/mlx5_sriov_vfmig"

MLX5_SO="${MLX5_SO:-$PLUGIN_DIR/rdma_mlx5_vfmig_plugin.so}"
RESTORE_TOOL="${RESTORE_TOOL:-$PLUGIN_DIR/mlx5_vfmig_restore_vf}"
HOLDER="$HERE/qp_gid_holder"

if [[ -n "${CRIU:-}" ]]; then
	:
elif [[ -x "$REPO/criu/criu" ]]; then
	CRIU="$REPO/criu/criu"
else
	CRIU="/usr/local/sbin/criu"
fi

PF="${PF:-0000:08:00.0}"
VFMIG_TOOL="${VFMIG_TOOL:-mlx5_vfmig}"
# SET_TRACKED iova_bits for every VF tracked here; 0 is the kernel default
IOVA_BITS="${IOVA_BITS:-0}"
DEV_DIR="/dev/mlx5_vfmig"
SRC_VF="${SRC_VF:-0}"
DST_VF="${DST_VF:-1}"
MODES="${MODES:-migrate leaverun faildump postdump noeth rnrheld asyncev compch noasync srq}"
IP="${IP:-192.168.250.10}"
MAC="${MAC:-02:00:00:fa:00:10}"
WANT_HW="${VFMIG_CR_HW:-auto}"
NUMVFS=$(( (SRC_VF > DST_VF ? SRC_VF : DST_VF) + 1 ))
FI_DUMP_AFTER_RDMA_UNBIND=139

WORKDIR="$(mktemp -d /tmp/vfmig-qptraffic-XXXXXX)"
PF_DEV="/sys/bus/pci/devices/$PF"
SRIOV_TOUCHED=0
FAILED=0
declare -A RESULT DETAIL

die()  { echo "FAIL: $*" >&2; exit 1; }
note() { printf '  %s\n' "$*"; }
sect() { printf '\n== %s ==\n' "$*"; }
kmark() { echo "vfmig_qp_traffic: $*" >/dev/kmsg 2>/dev/null || true; }

cleanup() {
	pkill -KILL -f "^$HOLDER " 2>/dev/null || true
	if [[ "$SRIOV_TOUCHED" == "1" ]]; then
		echo 0 >"$PF_DEV/sriov_numvfs" 2>/dev/null || true
		echo 1 >"$PF_DEV/sriov_drivers_autoprobe" 2>/dev/null || true
	fi
	if [[ "$FAILED" == "1" || "${KEEP:-0}" == "1" ]]; then
		echo "work dir kept: $WORKDIR"
	else
		rm -rf "$WORKDIR"
	fi
}
trap cleanup EXIT

skip_hw() { echo "[skip] $*"; echo; echo "PASS (skipped)"; exit 0; }
need_hw() {
	[[ "$WANT_HW" == "1" ]] && die "hardware run required (VFMIG_CR_HW=1) but $*"
	skip_hw "$*"
}

# See run_vfmig_xvf_cr.sh: SET_TRACKED needs a DMA-IOMMU domain.
ensure_dma_domain() {
	local type_f="/sys/bus/pci/devices/$1/iommu_group/type" t
	[[ -e "$type_f" ]] || die "VF $1 has no iommu_group (IOMMU disabled?)"
	t="$(cat "$type_f")"
	case "$t" in DMA|DMA-FQ) return 0 ;; esac
	echo DMA >"$type_f" 2>/dev/null \
		|| die "VF $1 iommu_group type is '$t' and could not be set to DMA (boot without iommu=pt)"
}

vf_bdf()   { readlink "$PF_DEV/virtfn$1" | xargs basename; }
vf_query() { "$VFMIG_TOOL" "$PF" query_vf "$1"; }

# Unbind, take the UUID off, RECYCLE_VF. The admin MAC survives. Unbinding
# a restored VF logs "poll_health ... Fatal error 3"; a known kernel issue.
recycle_slot() {
	local vf="$1" bdf uuid
	bdf="$(vf_bdf "$vf")"
	if [[ -e "/sys/bus/pci/devices/$bdf/driver" ]]; then
		echo "$bdf" >"/sys/bus/pci/devices/$bdf/driver/unbind" || return 1
	fi
	uuid="$(vf_query "$vf" | sed -nE 's/.* vf_uuid=([^ ]+) .*/\1/p')"
	if [[ -n "$uuid" && "$uuid" != "<unset>" ]]; then
		"$VFMIG_TOOL" "$PF" clear_vf_uuid "$vf" "$uuid" >/dev/null || return 1
	fi
	"$VFMIG_TOOL" "$PF" recycle_vf "$vf" >/dev/null
}

wait_ibdev() {
	local bdf="$1" ib
	for _ in $(seq 1 100); do
		for ib in /sys/class/infiniband/*; do
			[[ -e "$ib/device" ]] || continue
			[[ "$(readlink "$ib/device" | xargs basename)" == "$bdf" ]] \
				&& { basename "$ib"; return 0; }
		done
		sleep 0.1
	done
	return 1
}

vf_netdev() { ls "/sys/bus/pci/devices/$1/net" 2>/dev/null | head -1; }

wait_netdev() {
	local n
	for _ in $(seq 1 100); do
		n="$(vf_netdev "$1")"
		[[ -n "$n" ]] && { echo "$n"; return 0; }
		sleep 0.1
	done
	return 1
}

port_state() { cat "/sys/class/infiniband/$1/ports/1/state" 2>/dev/null || echo "?"; }

wait_active() {
	for _ in $(seq 1 100); do
		[[ "$(port_state "$1")" == *ACTIVE* ]] && return 0
		sleep 0.1
	done
	return 1
}

ipv4_gid() {
	local IFS=.
	set -- $IP
	printf '0000:0000:0000:0000:0000:ffff:%02x%02x:%02x%02x' "$1" "$2" "$3" "$4"
}

# Index of the RoCE v2 GID carrying $IP, waiting for ib_core to add it.
find_gid_index() {
	local p="/sys/class/infiniband/$1/ports/1" want g i
	want="$(ipv4_gid)"
	for _ in $(seq 1 100); do
		for g in "$p"/gids/*; do
			i="$(basename "$g")"
			[[ "$(cat "$g" 2>/dev/null)" == "$want" ]] || continue
			[[ "$(cat "$p/gid_attrs/types/$i" 2>/dev/null)" == "RoCE v2" ]] || continue
			echo "$i"
			return 0
		done
		sleep 0.1
	done
	return 1
}

configure_ip() { ip link set "$1" up && ip addr add "$IP/24" dev "$1"; }

# Signal the holder and wait for the status it writes back.
holder_ask() {
	local sig="$1" pid="$2" s
	: >"$STATUS"
	kill "-$sig" "$pid" 2>/dev/null || { echo "(holder gone)"; return 1; }
	for _ in $(seq 1 150); do
		s="$(cat "$STATUS" 2>/dev/null)"
		[[ -n "$s" ]] && { echo "$s"; return 0; }
		sleep 0.1
	done
	echo "(no answer)"
}

# Kernel log since the last "vfmig_qp_traffic: $1" marker.
dmesg_since() {
	dmesg | awk -v m="vfmig_qp_traffic: $1" '{l[NR] = $0} index($0, m) {s = NR} END {for (i = s + 1; s && i <= NR; i++) print l[i]}'
}

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
sect "Preconditions"

[[ -f "$MLX5_SO" ]]      || die "missing $MLX5_SO -- 'make -C $PLUGIN_DIR'"
[[ -x "$RESTORE_TOOL" ]] || die "missing $RESTORE_TOOL -- 'make -C $PLUGIN_DIR'"

[[ "$EUID" -eq 0 ]] || need_hw "not root (VF provisioning + cdev ioctls need root)"
command -v "$VFMIG_TOOL" >/dev/null 2>&1 \
	|| need_hw "orchestrator CLI '$VFMIG_TOOL' not found (set VFMIG_TOOL=...)"
[[ "$("$VFMIG_TOOL" 2>&1 || true)" == *recycle_vf* ]] \
	|| need_hw "orchestrator CLI '$VFMIG_TOOL' has no recycle_vf (rebuild it from the kernel tree)"
[[ -x "$CRIU" ]]   || need_hw "missing criu at $CRIU (set CRIU=... or build the repo)"
[[ -x "$HOLDER" ]] || need_hw "qp_gid_holder not built ('make -C $HERE')"
command -v systemd-run >/dev/null 2>&1 || need_hw "systemd-run not found"
[[ -d "$PF_DEV" ]] || need_hw "PF $PF not present (set PF=...)"
[[ "$(cat "$PF_DEV/sriov_totalvfs" 2>/dev/null || echo 0)" -ge "$NUMVFS" ]] \
	|| need_hw "PF $PF has sriov_totalvfs < $NUMVFS"
[[ -d "$DEV_DIR" ]] || need_hw "$DEV_DIR missing (mlx5_vfmig kernel support not loaded)"
PF_NET="$(ls "$PF_DEV/net" 2>/dev/null | head -1)"
[[ -n "$PF_NET" ]] || need_hw "PF $PF has no netdev (needed to set the VF admin MAC)"
for m in $MODES; do
	case "$m" in migrate|leaverun|faildump|postdump|noeth|rnrheld|asyncev|compch|noasync|srq) ;;
	*) die "unknown mode '$m'" ;;
	esac
done

note "PF=$PF ($PF_NET) SRC_VF=$SRC_VF DST_VF=$DST_VF numvfs=$NUMVFS IP=$IP MAC=$MAC"
note "modes: $MODES; work dir $WORKDIR"

SANDBOX="$WORKDIR/plugins"
mkdir -p "$SANDBOX"
ln -sf "$MLX5_SO" "$SANDBOX/$(basename "$MLX5_SO")"

POST_DUMP_FAIL="$WORKDIR/post_dump_fail.sh"
cat >"$POST_DUMP_FAIL" <<'EOF'
#!/bin/sh
[ "$CRTOOLS_SCRIPT_ACTION" = post-dump ] && exit 1
exit 0
EOF
chmod +x "$POST_DUMP_FAIL"

echo 1 >/sys/bus/auxiliary/drivers_autoprobe
SRIOV_TOUCHED=1
echo 0 >"$PF_DEV/sriov_numvfs"
echo 0 >"$PF_DEV/sriov_drivers_autoprobe"
echo "$NUMVFS" >"$PF_DEV/sriov_numvfs"

# ---------------------------------------------------------------------------
# One mode, in a subshell: fail() ends it, the main loop collects the result.
# ---------------------------------------------------------------------------
fail() {
	echo "FAIL [$MODE]: $*" >&2
	echo "$*" >"$W/detail"
	exit 1
}

# Provision SRC_VF from recycled, bind it, put $IP on it and start the holder.
start_source() {
	local st
	SRC_BDF="$(vf_bdf "$SRC_VF")"
	ensure_dma_domain "$SRC_BDF"
	ip link set "$PF_NET" vf "$SRC_VF" mac "$MAC" || fail "set source VF admin MAC"
	"$VFMIG_TOOL" "$PF" set_tracked "$SRC_VF" 1 "$IOVA_BITS" >/dev/null || fail "set_tracked $SRC_VF"
	"$VFMIG_TOOL" "$PF" enable_migratable "$SRC_VF" >/dev/null || fail "enable_migratable $SRC_VF"
	"$VFMIG_TOOL" "$PF" set_vf_uuid "$SRC_VF" "$UUID" >/dev/null || fail "set_vf_uuid $SRC_VF"
	echo mlx5_core >"/sys/bus/pci/devices/$SRC_BDF/driver_override"
	echo "$SRC_BDF" >/sys/bus/pci/drivers/mlx5_core/bind || fail "bind $SRC_BDF"
	SRC_IB="$(wait_ibdev "$SRC_BDF")" || fail "no source ibdev"
	SRC_NET="$(wait_netdev "$SRC_BDF")" || fail "no source netdev"
	configure_ip "$SRC_NET" || fail "ip on source $SRC_NET"
	wait_active "$SRC_IB" || fail "source port not ACTIVE: $(port_state "$SRC_IB")"
	IDX="$(find_gid_index "$SRC_IB")" || fail "no RoCEv2 GID for $IP on source"
	note "source vf_id=$SRC_VF bdf=$SRC_BDF ib=$SRC_IB net=$SRC_NET gid_index=$IDX"

	systemd-run --scope --quiet --unit="vfmig-qptraffic-$$-$MODE" \
		bash -c "exec </dev/null >'$W/holder.log' 2>&1; exec '$HOLDER' '$SRC_IB' '$STATUS' '$IDX' $HOLDER_EXTRA" &
	disown "$!" 2>/dev/null || true
	for _ in $(seq 1 100); do
		st="$(cat "$STATUS" 2>/dev/null)"
		[[ -n "$st" ]] && break
		sleep 0.1
	done
	[[ "$st" == READY ]] || { cat "$W/holder.log" >&2; fail "holder: ${st:-no status}"; }
	HOLDER_PID="$(pgrep -fx "$HOLDER $SRC_IB $STATUS $IDX${HOLDER_EXTRA:+ $HOLDER_EXTRA}" | head -1)"
	[[ -n "$HOLDER_PID" ]] || fail "holder pid not found"
	note "holder pid=$HOLDER_PID: $(cat "$W/holder.log")"
}

# criu dump, expecting exit status $1 (0 or nonzero), with extra args after;
# environment for criu in DUMP_ENV.
dump() {
	local want="$1" rc
	shift
	kmark "$MODE dump"
	env "${DUMP_ENV[@]}" "$CRIU" dump -t "$HOLDER_PID" -D "$IMG" -v4 -o dump.log --shell-job -L "$SANDBOX" "$@" \
		>/dev/null 2>&1
	rc=$?
	if [[ "$want" == 0 && "$rc" != 0 ]]; then
		tail -60 "$IMG/dump.log" >&2
		fail "criu dump failed ($rc)"
	elif [[ "$want" != 0 && "$rc" == 0 ]]; then
		fail "criu dump succeeded, expected it to fail"
	fi
	dmesg_since "$MODE dump" >"$W/dmesg.dump"
	grep -aE 'uobj DAG: tasks resume: .*(failed|unbacked)' "$IMG/dump.log" >&2 \
		&& fail "core could not put the ibdev back"
	return 0
}

expect_raised() {
	local eth="$1"
	grep -qaE "vfmig: fenced RoCE RX pf=$PF vf_id=$SRC_VF \($SRC_IB\): table 0x[0-9a-f]+ group 0x[0-9a-f]+$eth" \
		"$IMG/dump.log" || { grep -a 'fenced RoCE RX' "$IMG/dump.log" >&2; fail "plugin fence line lacks '$eth'"; }
	if [[ "$eth" == ", mlx5e suspended" ]]; then
		grep -qE "RoCE RX fence up on vf $SRC_VF \(.*\), mlx5e suspended" "$W/dmesg.dump" \
			|| { grep 'RoCE RX fence' "$W/dmesg.dump" >&2; fail "kernel did not log the fence up with mlx5e suspended"; }
	fi
}

expect_saved() {
	grep -qaE 'vfmig SAVE: claimed_vfs=[0-9]+ records_written=[1-9][0-9]* failed=0' "$IMG/dump.log" \
		|| { grep -aE 'vfmig SAVE|vfmig: captured|saved the device state' "$IMG/dump.log" >&2; fail "SAVE did not write a record"; }
}

# The tasks kept running: mlx5e back (if $1), fence down, same GID, QP passes.
expect_source_back() {
	local resumed="$1" out i
	if [[ "$resumed" == 1 ]]; then
		grep -qaE "vfmig: lifted RoCE RX fence pf=$PF vf_id=$SRC_VF \($SRC_IB\), mlx5e resumed; the tasks keep running" \
			"$IMG/dump.log" || { grep -a 'lifted RoCE RX' "$IMG/dump.log" >&2; fail "plugin did not lift with mlx5e resumed"; }
		grep -qE "RoCE RX fence down on vf $SRC_VF \(.*\), mlx5e resumed" "$W/dmesg.dump" \
			|| { grep 'RoCE RX fence' "$W/dmesg.dump" >&2; fail "kernel did not log the fence down with mlx5e resumed"; }
		grep -qa "port 1 not ACTIVE" "$IMG/dump.log" && note "warning: plugin timed out waiting for port ACTIVE"
	else
		grep -qaE "vfmig: lifted RoCE RX fence pf=$PF vf_id=$SRC_VF \($SRC_IB\); the tasks keep running" \
			"$IMG/dump.log" || { grep -a 'lifted RoCE RX' "$IMG/dump.log" >&2; fail "plugin did not lift the fence"; }
	fi
	kill -0 "$HOLDER_PID" 2>/dev/null || fail "source holder did not keep running"
	[[ "$(vf_netdev "$SRC_BDF")" == "$SRC_NET" ]] || fail "source netdev $SRC_NET gone"
	wait_active "$SRC_IB" || fail "source port not ACTIVE after the dump: $(port_state "$SRC_IB")"
	i="$(find_gid_index "$SRC_IB")" || fail "source lost the RoCEv2 GID for $IP"
	[[ "$i" == "$IDX" ]] || fail "source IP GID moved from index $IDX to $i"
	out="$(holder_ask USR1 "$HOLDER_PID")"
	note "source QP after the dump: $out"
	[[ "$out" == OK ]] || fail "source QP: $out"
}

# The dump peeked a COMM_EST (4) for a QP first. A --leave-running dump
# bounces the port, so a later dump also finds PORT_ERR (10) and
# PORT_ACTIVE (9) behind it. mlx5_ib reports every firmware port change as
# a DEVICE_SPEED_CHANGE (20) too, so one can follow whenever the VF's port
# changed after the holder opened the device. Nothing else may appear.
# Sets QUEUED to the count.
expect_queued_comm_est() {
	local other
	QUEUED="$(grep -acE 'infinibandevent id 0x[0-9a-f]+: queued event [0-9]+:' "$IMG/dump.log")"
	grep -qaE 'infinibandevent id 0x[0-9a-f]+: queued event 0: type 4 element 0x[0-9a-f]+ object type [1-9][0-9]* handle' \
		"$IMG/dump.log" \
		|| { grep -a 'infinibandevent' "$IMG/dump.log" >&2; fail "dump did not peek a queued COMM_EST first"; }
	other="$(grep -aE 'infinibandevent id 0x[0-9a-f]+: queued event [1-9][0-9]*:' "$IMG/dump.log" \
		| grep -avE ': type (9|10) element 0x[0-9a-f]+ object type 0 handle 0$' \
		| grep -avE ': type 20 element 0 object type 0 handle 0$')"
	[[ -z "$other" ]] || { echo "$other" >&2; fail "dump peeked a queued event other than COMM_EST and port events"; }
	note "dump peeked $QUEUED event(s): $(grep -aoE 'queued event [0-9]+: type [0-9]+' "$IMG/dump.log" | sed 's/queued event //' | paste -sd, -)"
}

# The dump captured the armed CQ with one event reported, the second CQ
# with one queued, both on a channel, and the RTR QP with its COMM_EST
# reported.
expect_comp_channel_state() {
	grep -qaE 'uobj DAG: CQ handle=[0-9]+ .* comp_channel_id=[1-9][0-9]* async_reported=0 comp_reported=1 async_queued=0 comp_queued=0$' \
		"$IMG/dump.log" || { grep -a 'events: async_file_id' "$IMG/dump.log" >&2; fail "dump did not capture the armed CQ's reported event"; }
	grep -qaE 'uobj DAG: CQ handle=[0-9]+ .* comp_channel_id=[1-9][0-9]* async_reported=0 comp_reported=0 async_queued=0 comp_queued=1$' \
		"$IMG/dump.log" || { grep -a 'events: async_file_id' "$IMG/dump.log" >&2; fail "dump did not capture the second CQ's queued event"; }
	grep -qaE 'uobj DAG: QP handle=[0-9]+ .* async_reported=1 comp_reported=0 async_queued=0 comp_queued=0$' \
		"$IMG/dump.log" || { grep -a 'events: async_file_id' "$IMG/dump.log" >&2; fail "dump did not capture the RTR QP's reported COMM_EST"; }
	grep -qaE 'Dumping infinibandevent .*: completion channel event_file_id [0-9]+' "$IMG/dump.log" \
		|| { grep -a 'Dumping infinibandevent' "$IMG/dump.log" >&2; fail "dump did not dump the completion channel"; }
	grep -aoE 'CQ handle=[0-9]+ .* comp_channel_id=[1-9].*' "$IMG/dump.log" | sed 's/^/  dump captured: /' 
}

# The dump captured four SRQs through the plugin, B's limit event
# reported (async_reported=1), D's queued (async_queued=1), and the
# queued SRQ_LIMIT_REACHED (15) itself.
expect_srq_state() {
	local n
	n="$(grep -acE 'vfmig: dump-srq: ibdev=[^ ]+ handle=[0-9]+ srqn=[0-9]+ ' "$IMG/dump.log")"
	[[ "$n" == 4 ]] || { grep -a 'dump-srq' "$IMG/dump.log" >&2; fail "plugin dumped $n SRQs, want 4"; }
	n="$(grep -acE 'uobj DAG: SRQ handle=[0-9]+ .* events: .* async_reported=0 comp_reported=0 async_queued=0 comp_queued=0$' "$IMG/dump.log")"
	[[ "$n" == 2 ]] || { grep -a 'SRQ handle=.* events' "$IMG/dump.log" >&2; fail "$n SRQs without events, want 2 (A and C)"; }
	grep -qaE 'uobj DAG: SRQ handle=[0-9]+ .* events: .* async_reported=1 comp_reported=0 async_queued=0 comp_queued=0$' \
		"$IMG/dump.log" || { grep -a 'SRQ handle=.* events' "$IMG/dump.log" >&2; fail "dump did not capture B's reported limit event"; }
	grep -qaE 'uobj DAG: SRQ handle=[0-9]+ .* events: .* async_reported=0 comp_reported=0 async_queued=1 comp_queued=0$' \
		"$IMG/dump.log" || { grep -a 'SRQ handle=.* events' "$IMG/dump.log" >&2; fail "dump did not capture D's queued limit event"; }
	grep -qaE 'infinibandevent id 0x[0-9a-f]+: queued event 0: type 15 element 0x[0-9a-f]+ object type [1-9][0-9]* handle' \
		"$IMG/dump.log" || { grep -a 'infinibandevent' "$IMG/dump.log" >&2; fail "dump did not peek D's queued SRQ_LIMIT_REACHED"; }
	note "dump captured: $(grep -aoE 'dump-srq: .*' "$IMG/dump.log" | sed 's/ibdev=[^ ]* //' | paste -sd';' -)"
}

# Firmware arm state of the restored channel-bound CQ, from mlx5 debugfs
# on BDF $1 (read-only; each read is a QUERY_CQ): 9 armed, 6 solicited
# only, 0xa fired. $2 says when, $3 what it should read.
note_comp_channel_cq() {
	local cqn st
	cqn="$(grep -aoE 'RESTORE_CQ_UHW_PACK ufile_handle=[0-9]+ cqn=[0-9]+' "$IMG/restore.log" | head -1 | sed 's/.*cqn=//')"
	[[ -n "$cqn" ]] || { note "channel CQ: no cqn in restore.log"; return 0; }
	st="$(cat "/sys/kernel/debug/mlx5/$1/CQs/$(printf '0x%x' "$cqn")/state" 2>/dev/null \
		|| cat "/sys/kernel/debug/mlx5/$1/CQs/$cqn/state" 2>/dev/null || echo '?')"
	note "channel CQ cqn=$cqn on the destination $2: firmware state $st (want $3)"
}

run_mode() {
	trap '[[ -n "${HOLDER_PID:-}" ]] && kill -KILL "$HOLDER_PID" 2>/dev/null; [[ -n "${RESTORED_PID:-}" ]] && kill -KILL "$RESTORED_PID" 2>/dev/null' EXIT
	W="$WORKDIR/$MODE"
	IMG="$W/img"
	STATUS="$W/holder.status"
	UUID="$(cat /proc/sys/kernel/random/uuid)"
	HOLDER_PID=""
	RESTORED_PID=""
	DUMP_ENV=()
	HOLDER_EXTRA=""
	[[ "$MODE" == rnrheld ]] && HOLDER_EXTRA=rnr-held
	[[ "$MODE" == asyncev ]] && HOLDER_EXTRA=comm-est
	[[ "$MODE" == compch ]] && HOLDER_EXTRA=comp-channel
	[[ "$MODE" == noasync ]] && HOLDER_EXTRA=close-async
	[[ "$MODE" == srq ]] && HOLDER_EXTRA=srq
	mkdir -p "$IMG"

	sect "[$MODE] source"
	recycle_slot "$SRC_VF" || fail "recycle source slot $SRC_VF"
	if [[ "$DST_VF" != "$SRC_VF" ]]; then
		recycle_slot "$DST_VF" || fail "recycle dest slot $DST_VF"
		# RECYCLE_VF keeps the admin MAC; one MAC on two VFs would clash.
		ip link set "$PF_NET" vf "$DST_VF" mac 00:00:00:00:00:00 || note "could not clear vf $DST_VF admin MAC"
	fi
	start_source

	case "$MODE" in
	leaverun)
		dump 0 --leave-running
		expect_raised ", mlx5e suspended"
		expect_saved
		expect_source_back 1
		;;
	noeth)
		DUMP_ENV=(CRIU_VFMIG_NO_ETH_SUSPEND=1)
		dump 0 --leave-running
		expect_raised ", mlx5e left up, mlx5_ib kept"
		grep -qE "RoCE RX fence up on vf $SRC_VF .*(mlx5e suspended|mlx5_ib released)" "$W/dmesg.dump" \
			&& fail "kernel suspended mlx5e or released mlx5_ib despite CRIU_VFMIG_NO_ETH_SUSPEND=1"
		expect_saved
		expect_source_back 0
		;;
	faildump)
		DUMP_ENV=(CRIU_FAULT=$FI_DUMP_AFTER_RDMA_UNBIND)
		dump 1
		grep -qa 'fault injection: failing the dump' "$IMG/dump.log" || fail "fault was not injected"
		expect_raised ", mlx5e suspended"
		grep -qaE 'vfmig: captured|vfmig SAVE:' "$IMG/dump.log" && fail "SAVE ran on a failed dump"
		expect_source_back 1
		;;
	postdump)
		dump 1 --action-script "$POST_DUMP_FAIL"
		# cr_system() folds the script's status into -1, so this reads 255.
		grep -qaE 'Post dump script passed with [1-9][0-9]*' "$IMG/dump.log" \
			|| { grep -aE 'Script .* exited|Post dump' "$IMG/dump.log" >&2; fail "post-dump script did not fail the dump"; }
		expect_raised ", mlx5e suspended"
		expect_saved
		expect_source_back 1
		;;
	rnrheld)
		dump 1 --leave-running
		out="$(grep -aoE 'dump-qp: .* a send is held by RNR NAKs \([^)]*\)' "$IMG/dump.log")" \
			|| { tail -40 "$IMG/dump.log" >&2; fail "dump did not refuse the RNR-held send"; }
		note "refused: $out"
		grep -qaE 'vfmig: captured|vfmig SAVE:' "$IMG/dump.log" && fail "SAVE ran on a refused dump"
		kill -0 "$HOLDER_PID" 2>/dev/null || fail "source holder did not keep running"
		out="$(holder_ask USR1 "$HOLDER_PID")"
		note "held send after its receive is posted: $out"
		[[ "$out" == OK ]] || fail "held send: $out"
		IMG="$W/img.retry"
		mkdir -p "$IMG"
		dump 0 --leave-running
		expect_saved
		expect_source_back 1
		;;
	asyncev)
		IMG="$W/img.leaverun"
		mkdir -p "$IMG"
		dump 0 --leave-running
		expect_queued_comm_est
		IMG="$W/img"
		dump 0
		HOLDER_PID=""
		expect_queued_comm_est
		migrate_to_dest
		grep -qaE "RDMA: ufile_id=(0x)?[0-9a-f]+ RESTORE_EVENTS\\($QUEUED events\\) ok" "$IMG/restore.log" \
			|| { grep -a 'RESTORE_EVENTS' "$IMG/restore.log" >&2; fail "pie did not restore the queued event"; }
		;;
	compch)
		IMG="$W/img.leaverun"
		mkdir -p "$IMG"
		dump 0 --leave-running
		expect_comp_channel_state
		IMG="$W/img"
		dump 0
		HOLDER_PID=""
		expect_comp_channel_state
		migrate_to_dest
		grep -qaE 'RDMA: ufile_id=(0x)?[0-9a-f]+ RESTORE_CQ\(target_handle=[0-9]+, cqe=[0-9]+, comp_channel=1, comp_events_queued=1, ' \
			"$IMG/restore.log" || { grep -a 'RESTORE_CQ' "$IMG/restore.log" >&2; fail "pie did not restore the second CQ on its channel with its queued event"; }
		[[ "$(grep -acE 'RESTORE_CQ\(target_handle=[0-9]+, cqe=[0-9]+, comp_channel=1, ' "$IMG/restore.log")" == 2 ]] \
			|| { grep -a 'RESTORE_CQ' "$IMG/restore.log" >&2; fail "pie did not restore both CQs on the channel"; }
		;;
	srq)
		IMG="$W/img.leaverun"
		mkdir -p "$IMG"
		dump 0 --leave-running
		expect_srq_state
		IMG="$W/img"
		dump 0
		HOLDER_PID=""
		expect_srq_state
		migrate_to_dest
		[[ "$(grep -acE 'RDMA: ufile_id=(0x)?[0-9a-f]+ RESTORE_SRQ\(target_handle=[0-9]+, driver_id=[0-9]+\) ok' "$IMG/restore.log")" == 4 ]] \
			|| { grep -a 'RESTORE_SRQ' "$IMG/restore.log" >&2; fail "pie did not restore 4 SRQs"; }
		[[ "$(grep -acE 'uobj DAG: SRQ handle=[0-9]+ queued for pie: .* limit=4 ' "$IMG/restore.log")" == 1 &&
		   "$(grep -acE 'uobj DAG: SRQ handle=[0-9]+ queued for pie: .* limit=0 ' "$IMG/restore.log")" == 3 ]] \
			|| { grep -a 'SRQ handle=.* queued for pie' "$IMG/restore.log" >&2; fail "want one SRQ restored with limit 4 and three with 0"; }
		[[ "$(grep -acE 'uobj DAG: QP handle=[0-9]+ queued for pie: .* on an SRQ ' "$IMG/restore.log")" == 4 ]] \
			|| { grep -a 'QP handle=.* queued for pie' "$IMG/restore.log" >&2; fail "want 4 QPs restored on SRQs"; }
		;;
	noasync)
		dump 1 --leave-running
		out="$(grep -aoE 'the default async event file, event_file_id [0-9]+, has no fd in the dumped tree' "$IMG/dump.log")" \
			|| { tail -40 "$IMG/dump.log" >&2; fail "dump did not refuse the closed async event file"; }
		note "refused: $out"
		grep -qaE 'vfmig: captured|vfmig SAVE:' "$IMG/dump.log" && fail "SAVE ran on a refused dump"
		expect_source_back 1
		;;
	migrate)
		dump 0
		HOLDER_PID=""
		expect_raised ", mlx5e suspended"
		expect_saved
		grep -qa 'lifted RoCE RX fence' "$IMG/dump.log" && fail "plugin lifted the fence after a dump that kills the tasks"
		[[ "$(vf_netdev "$SRC_BDF")" == "$SRC_NET" ]] || fail "source netdev $SRC_NET did not survive the suspend"
		note "dump ok: mlx5e suspended, netdev $SRC_NET kept, image $(du -sb "$IMG" | cut -f1) bytes"
		migrate_to_dest
		;;
	esac

	if [[ -n "$HOLDER_PID" ]]; then
		kill -TERM "$HOLDER_PID" 2>/dev/null
		HOLDER_PID=""
	fi
	exit 0
}

migrate_to_dest() {
	local dbdf dib dnet didx out

	sect "[$MODE] destination vf_id=$DST_VF"
	recycle_slot "$SRC_VF" || fail "recycle the dumped source (mlx5e suspended, fence up)"
	if [[ "$DST_VF" != "$SRC_VF" ]]; then
		ip link set "$PF_NET" vf "$SRC_VF" mac 00:00:00:00:00:00 \
			|| note "could not clear the source VF's admin MAC"
	fi
	dbdf="$(vf_bdf "$DST_VF")"
	ensure_dma_domain "$dbdf"
	ip link set "$PF_NET" vf "$DST_VF" mac "$MAC" || fail "set dest VF admin MAC"
	"$VFMIG_TOOL" "$PF" set_tracked "$DST_VF" 1 "$IOVA_BITS" >/dev/null || fail "dest set_tracked"
	"$VFMIG_TOOL" "$PF" set_vf_uuid "$DST_VF" "$UUID" >/dev/null || fail "dest set_vf_uuid"

	kmark "$MODE prerestore"
	"$RESTORE_TOOL" -D "$IMG" -p "$MLX5_SO" >"$W/fw_restore.log" 2>&1 \
		|| { tail -30 "$W/fw_restore.log" >&2; fail "prerestore tool"; }
	dib="$(wait_ibdev "$dbdf")" || fail "no dest ibdev"
	dnet="$(wait_netdev "$dbdf")" || fail "no dest netdev"
	configure_ip "$dnet" || fail "ip on dest $dnet"
	wait_active "$dib" || fail "dest port not ACTIVE: $(port_state "$dib")"
	didx="$(find_gid_index "$dib")" || fail "no RoCEv2 GID for $IP on dest"
	note "dest bdf=$dbdf ib=$dib net=$dnet gid_index=$didx"
	[[ "$didx" == "$IDX" ]] || fail "IP GID at index $didx on dest, $IDX on source"

	kmark "$MODE restore"
	"$CRIU" restore -D "$IMG" -v4 -o restore.log -d --pidfile "$W/restored.pid" --shell-job \
		-L "$SANDBOX" >/dev/null 2>&1 || { tail -60 "$IMG/restore.log" >&2; fail "criu restore"; }
	RESTORED_PID="$(cat "$W/restored.pid")"

	dmesg_since "$MODE prerestore" >"$W/dmesg.restore"
	out="$(grep -E "$dbdf.*vf $DST_VF drift detection armed" "$W/dmesg.restore" | tail -1)"
	[[ -n "$out" ]] || fail "no drift-detection line for dest vf $DST_VF"
	note "dest replays: ${out#*armed }"
	[[ "$out" == *" frag_buf=0 "* ]] || fail "image carried mlx5e buffers: $out"
	[[ "$MODE" == compch ]] && note_comp_channel_cq "$dbdf" "before traffic" "0x9, armed"
	grep -E "mlx5_comp[0-9]+@pci:$dbdf" /proc/interrupts >"$W/irq.before" 2>/dev/null
	out="$(holder_ask USR1 "$RESTORED_PID")"
	grep -E "mlx5_comp[0-9]+@pci:$dbdf" /proc/interrupts >"$W/irq.after" 2>/dev/null
	[[ "$MODE" == compch ]] && note_comp_channel_cq "$dbdf" "after the check" "0xa, fired"
	note "restored QP (pid $RESTORED_PID, $dib): $out"
	if [[ "$out" != OK && "$MODE" == compch ]]; then
		note "dest completion interrupts that moved across the check:"
		diff "$W/irq.before" "$W/irq.after" | sed -n 's/^> */    /p' | cut -c1-160
		[[ -s "$W/irq.before" ]] || note "  (no mlx5_comp lines for $dbdf in /proc/interrupts)"
	fi
	[[ "$out" == OK ]] || fail "restored QP: $out"
	out="$(holder_ask TERM "$RESTORED_PID")"
	[[ "$out" == EXITED ]] || fail "restored holder on SIGTERM: $out (destroy waiting on an event count?)"
	RESTORED_PID=""
}

for MODE in $MODES; do
	mkdir -p "$WORKDIR/$MODE"
	if (run_mode); then RESULT[$MODE]=PASS; else RESULT[$MODE]=FAIL; FAILED=1; fi
	DETAIL[$MODE]="$(cat "$WORKDIR/$MODE/detail" 2>/dev/null)"
done

sect "Summary (SRC_VF=$SRC_VF DST_VF=$DST_VF)"
for MODE in $MODES; do
	printf '  %-9s %s %s\n' "$MODE" "${RESULT[$MODE]}" "${DETAIL[$MODE]:-}"
done
echo
if [[ "$FAILED" == 1 ]]; then
	echo "FAIL"
	exit 1
fi
echo "PASS"
