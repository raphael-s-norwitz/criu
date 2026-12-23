#!/usr/bin/env bash
#
# INTERNAL VALIDATION ONLY -- drop before upstream PR.
#
# SRQ receiver migrated under live traffic from a peer that is not
# migrated.
#
# srq_peer rx (QPS RC QPs, all receiving on one basic SRQ, limit armed)
# runs on SRC_VF with $IP; srq_peer tx runs on PEER_VF with $PEER_IP and
# connects a QP to each. It sends SEND_WITH_IMM through every migration,
# paced, on whichever QP has no send in flight, the immediate data
# counting that QP's sends. Each hop dumps the receiver from the VF it is
# on while the sender is mid-stream, recycles that VF, LOADs the image
# onto the other one (SRC_VF and DST_VF take turns) with the same admin
# MAC and IP, and restores it. While the receiver is away every QP ends up
# with a send in flight, each retried until the restored QP answers it.
#
# Before each dump the sender has sent at least 60 messages since the
# receiver last re-armed its limit, so the limit event is queued in every
# image, from hop 2 on for an SRQ that was itself restored. Per hop:
#   - the dump captured one SRQ with its limit event queued, and SAVE ran;
#   - the restore restored the SRQ, disarmed, and all QPS QPs on it;
#   - the sender gets past the sends the dump caught, with no error;
#   - the restored receiver drains its CQ: every receive one posted and
#     not consumed before, and on each QP the immediate data counting on
#     with nothing lost or repeated across the hop, one more limit event
#     read; it reposts and re-arms.
# At the end the sender stops and the receiver must have received exactly
# what it sent on each QP, with HOPS + 1 limit events.
#
# OP=write runs the same with plain RDMA WRITEs (srq_peer.c, SRQ_PEER_OP):
# the receiver has no SRQ, and registers slots the sender writes each
# QP's k-th write into. A hop then checks that the dump captured no SRQ,
# and that the restore restored the slots' MR and all QPS QPs; the drain
# checks each QP's slots hold its writes in order with no gap and none
# lost since the last drain, and reports no limit events. At the end
# every write the sender completed must be in its slot.
#
# The sender sends an unanswered send again up to 7 times, each after an
# ack timeout of 4.096 us << PEER_TIMEOUT (default 21, about 8.6 s), so a
# hop from the fence to the restored QP must take under about a minute.
#
# The sender's netdev sits in its own network namespace: with both IPs
# local to one namespace, the kernel drops the ARP requests between them
# as martian. The sender runs in the default namespace; the rdma
# subsystem must be in shared netns mode for that.
#
# Hardware-only; needs >= max(SRC_VF,DST_VF,PEER_VF)+1 VFs and a PF netdev
# (for the VF admin MACs). Self-skips to PASS when a precondition is
# missing; VFMIG_CR_HW=1 makes a skip a failure.
#
# Usage:
#   sudo env PF=0000:08:00.0 VFMIG_TOOL=/path/to/mlx5_vfmig VFMIG_CR_HW=1 \
#       test/rdma/run_vfmig_srq_peer_cr.sh
#   sudo env ... HOPS=5 QPS=8 test/rdma/run_vfmig_srq_peer_cr.sh
#   sudo env ... OP=write test/rdma/run_vfmig_srq_peer_cr.sh
#
# The work dir is kept on failure (KEEP=1 keeps it always). Exits 0 on PASS
# (or a clean skip), non-zero on FAIL.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PLUGIN_DIR="$REPO/plugins/rdma/mlx5_sriov_vfmig"

MLX5_SO="${MLX5_SO:-$PLUGIN_DIR/rdma_mlx5_vfmig_plugin.so}"
RESTORE_TOOL="${RESTORE_TOOL:-$PLUGIN_DIR/mlx5_vfmig_restore_vf}"
PEER="$HERE/srq_peer"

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
PEER_VF="${PEER_VF:-2}"
HOPS="${HOPS:-2}"
PEER_TIMEOUT="${PEER_TIMEOUT:-21}"
QPS="${QPS:-4}"
OP="${OP:-send}"
IP="${IP:-192.168.250.10}"
MAC="${MAC:-02:00:00:fa:00:10}"
PEER_IP="${PEER_IP:-192.168.250.20}"
PEER_MAC="${PEER_MAC:-02:00:00:fa:00:20}"
WANT_HW="${VFMIG_CR_HW:-auto}"
MAXVF=$(( SRC_VF > DST_VF ? SRC_VF : DST_VF ))
NUMVFS=$(( (MAXVF > PEER_VF ? MAXVF : PEER_VF) + 1 ))
# Messages sent between re-arming the limit and the next dump; the limit
# fires after RX_POSTED - RX_LIMIT + 1 = 41 (srq_peer.c).
PER_HOP=60

WORKDIR="$(mktemp -d /tmp/vfmig-srqpeer-XXXXXX)"
PF_DEV="/sys/bus/pci/devices/$PF"
SRIOV_TOUCHED=0
FAILED=1
HOLDER_PID=""
PEER_PID=""
PEER_NS="vfmig-srqpeer-$$"

die()  { echo "FAIL: $*" >&2; exit 1; }
note() { printf '  %s\n' "$*"; }
sect() { printf '\n== %s ==\n' "$*"; }
kmark() { echo "vfmig_srq_peer: $*" >/dev/kmsg 2>/dev/null || true; }

cleanup() {
	[[ -n "$HOLDER_PID" ]] && kill -KILL "$HOLDER_PID" 2>/dev/null
	[[ -n "$PEER_PID" ]] && kill -KILL "$PEER_PID" 2>/dev/null
	ip netns del "$PEER_NS" 2>/dev/null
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

skip_hw() { echo "[skip] $*"; echo; echo "PASS (skipped)"; FAILED=0; exit 0; }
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

clear_mac() { ip link set "$PF_NET" vf "$1" mac 00:00:00:00:00:00 2>/dev/null || note "could not clear vf $1 admin MAC"; }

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
	set -- $1
	printf '0000:0000:0000:0000:0000:ffff:%02x%02x:%02x%02x' "$1" "$2" "$3" "$4"
}

# Index on ibdev $1 of the RoCE v2 GID carrying IPv4 $2, waiting for
# ib_core to add it.
find_gid_index() {
	local p="/sys/class/infiniband/$1/ports/1" want g i
	want="$(ipv4_gid "$2")"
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

# Netdev $1 up with IPv4 $2, in network namespace $3 if given.
configure_ip() {
	local nsa=()
	if [[ -n "${3:-}" ]]; then
		ip link set "$1" netns "$3" || return 1
		nsa=(-n "$3")
	fi
	ip "${nsa[@]}" link set "$1" up && ip "${nsa[@]}" addr add "$2/24" dev "$1"
}

# Signal the receiver and wait for the status it writes back.
holder_ask() {
	local sig="$1" s
	: >"$STATUS"
	kill "-$sig" "$HOLDER_PID" 2>/dev/null || { echo "(receiver gone)"; return 1; }
	for _ in $(seq 1 150); do
		s="$(cat "$STATUS" 2>/dev/null)"
		[[ -n "$s" ]] && { echo "$s"; return 0; }
		sleep 0.1
	done
	echo "(no answer)"
}

# Start srq_peer <role> on ibdev $2 with GID index $3, aimed at IPv4 $4,
# with its status in $5. Prints its pid.
start_peer() {
	local role="$1" ib="$2" idx="$3" peer_ip="$4" st="$5" pid
	systemd-run --scope --quiet --unit="vfmig-srqpeer-$$-$role" \
		bash -c "exec </dev/null >'$WORKDIR/$role.log' 2>&1; export TX_TIMEOUT=$PEER_TIMEOUT SRQ_PEER_QPS=$QPS SRQ_PEER_OP=$OP; exec '$PEER' $role '$ib' '$st' '$idx' '$peer_ip' '$WORKDIR'" &
	disown "$!" 2>/dev/null || true
	for _ in $(seq 1 50); do
		pid="$(pgrep -fx "$PEER $role $ib $st $idx $peer_ip $WORKDIR" | head -1)"
		[[ -n "$pid" ]] && { echo "$pid"; return 0; }
		sleep 0.1
	done
	return 1
}

wait_ready() {
	local st="$1" what="$2" s
	for _ in $(seq 1 400); do
		s="$(cat "$st" 2>/dev/null)"
		[[ -n "$s" ]] && break
		sleep 0.1
	done
	[[ "$s" == READY ]] || { cat "$WORKDIR/"*.log >&2; die "$what: ${s:-no status}"; }
}

# The sender's count of completed sends into SENT; dies if it failed.
peer_sent() {
	local s
	s="$(cat "$PSTATUS" 2>/dev/null)"
	case "$s" in
	READY) SENT=0 ;;
	"SENT "*|"DONE "*) read -r _ SENT _ <<<"$s" ;;
	*) die "sender: ${s:-no status} (see $WORKDIR/tx.log)" ;;
	esac
}

# Wait up to $2 s for the sender to have completed $1 sends.
wait_sent() {
	for _ in $(seq 1 $(($2 * 10))); do
		peer_sent
		[[ "$SENT" -ge "$1" ]] && return 0
		sleep 0.1
	done
	die "sender completed $SENT sends after $2 s, want $1"
}

# Bring VF $1 up with admin MAC $2 and IPv4 $3 (in netns $4 if given), from
# recycled, as a normal bind. Sets UP_BDF, UP_IB, UP_NET, UP_IDX.
bind_up() {
	local vf="$1" mac="$2" ip="$3"
	UP_BDF="$(vf_bdf "$vf")"
	ip link set "$PF_NET" vf "$vf" mac "$mac" || die "set vf $vf admin MAC"
	echo mlx5_core >"/sys/bus/pci/devices/$UP_BDF/driver_override"
	echo "$UP_BDF" >/sys/bus/pci/drivers/mlx5_core/bind || die "bind $UP_BDF"
	net_up "$vf" "$ip" "${4:-}"
}

net_up() {
	UP_IB="$(wait_ibdev "$UP_BDF")" || die "no ibdev on vf $1 ($UP_BDF)"
	UP_NET="$(wait_netdev "$UP_BDF")" || die "no netdev on vf $1 ($UP_BDF)"
	configure_ip "$UP_NET" "$2" "${3:-}" || die "ip $2 on $UP_NET${3:+ in netns $3}"
	wait_active "$UP_IB" || die "vf $1 port not ACTIVE: $(port_state "$UP_IB")"
	UP_IDX="$(find_gid_index "$UP_IB" "$2")" || die "no RoCEv2 GID for $2 on vf $1"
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
	|| need_hw "orchestrator CLI '$VFMIG_TOOL' has no recycle_vf"
[[ -x "$CRIU" ]] || need_hw "missing criu at $CRIU"
[[ -x "$PEER" ]] || need_hw "srq_peer not built ('make -C $HERE')"
command -v systemd-run >/dev/null 2>&1 || need_hw "systemd-run not found"
[[ "$(rdma system show 2>/dev/null)" == *"netns shared"* ]] \
	|| need_hw "rdma subsystem not in shared netns mode (the sender's netdev sits in its own netns)"
[[ -d "$PF_DEV" ]] || need_hw "PF $PF not present (set PF=...)"
[[ "$(cat "$PF_DEV/sriov_totalvfs" 2>/dev/null || echo 0)" -ge "$NUMVFS" ]] \
	|| need_hw "PF $PF has sriov_totalvfs < $NUMVFS"
[[ -d "$DEV_DIR" ]] || need_hw "$DEV_DIR missing (mlx5_vfmig kernel support not loaded)"
PF_NET="$(ls "$PF_DEV/net" 2>/dev/null | head -1)"
[[ -n "$PF_NET" ]] || need_hw "PF $PF has no netdev (needed to set the VF admin MACs)"
[[ "$HOPS" =~ ^[1-9][0-9]*$ ]] || die "HOPS must be a positive integer"
[[ "$QPS" =~ ^[1-9][0-9]*$ && "$QPS" -le 16 ]] || die "QPS must be 1..16"
[[ "$OP" == send || "$OP" == write ]] || die "OP must be send or write"
[[ "$SRC_VF" != "$DST_VF" && "$PEER_VF" != "$SRC_VF" && "$PEER_VF" != "$DST_VF" ]] \
	|| die "SRC_VF, DST_VF and PEER_VF must differ"

note "PF=$PF ($PF_NET) SRC_VF=$SRC_VF DST_VF=$DST_VF PEER_VF=$PEER_VF numvfs=$NUMVFS hops=$HOPS qps=$QPS op=$OP"
note "receiver $IP ($MAC), sender $PEER_IP ($PEER_MAC), sender ack timeout exponent $PEER_TIMEOUT; work dir $WORKDIR"

SANDBOX="$WORKDIR/plugins"
mkdir -p "$SANDBOX"
ln -sf "$MLX5_SO" "$SANDBOX/$(basename "$MLX5_SO")"
STATUS="$WORKDIR/rx.status"
PSTATUS="$WORKDIR/tx.status"
UUID="$(cat /proc/sys/kernel/random/uuid)"

echo 1 >/sys/bus/auxiliary/drivers_autoprobe
SRIOV_TOUCHED=1
echo 0 >"$PF_DEV/sriov_numvfs"
echo 0 >"$PF_DEV/sriov_drivers_autoprobe"
echo "$NUMVFS" >"$PF_DEV/sriov_numvfs"
for vf in "$SRC_VF" "$DST_VF" "$PEER_VF"; do
	recycle_slot "$vf" || die "recycle vf $vf"
	clear_mac "$vf"
done

# ---------------------------------------------------------------------------
# Sender on PEER_VF, receiver on SRC_VF
# ---------------------------------------------------------------------------
sect "Start"
ip netns add "$PEER_NS" || die "ip netns add $PEER_NS"
bind_up "$PEER_VF" "$PEER_MAC" "$PEER_IP" "$PEER_NS"
PEER_IB="$UP_IB"
PEER_IDX="$UP_IDX"
note "sender vf $PEER_VF: $UP_BDF ib=$PEER_IB net=$UP_NET gid_index=$PEER_IDX"

CUR_VF="$SRC_VF"
ensure_dma_domain "$(vf_bdf "$CUR_VF")"
"$VFMIG_TOOL" "$PF" set_tracked "$CUR_VF" 1 "$IOVA_BITS" >/dev/null || die "set_tracked $CUR_VF"
"$VFMIG_TOOL" "$PF" enable_migratable "$CUR_VF" >/dev/null || die "enable_migratable $CUR_VF"
"$VFMIG_TOOL" "$PF" set_vf_uuid "$CUR_VF" "$UUID" >/dev/null || die "set_vf_uuid $CUR_VF"
bind_up "$CUR_VF" "$MAC" "$IP"
IDX="$UP_IDX"
note "receiver vf $CUR_VF: $UP_BDF ib=$UP_IB net=$UP_NET gid_index=$IDX"

HOLDER_PID="$(start_peer rx "$UP_IB" "$IDX" "$PEER_IP" "$STATUS")" || die "receiver did not start"
PEER_PID="$(start_peer tx "$PEER_IB" "$PEER_IDX" "$IP" "$PSTATUS")" || die "sender did not start"
wait_ready "$STATUS" receiver
wait_ready "$PSTATUS" sender
note "receiver pid=$HOLDER_PID: $(cat "$WORKDIR/rx.log")"
note "sender pid=$PEER_PID: $(cat "$WORKDIR/tx.log")"
kill -USR1 "$PEER_PID"

# ---------------------------------------------------------------------------
# Hops
# ---------------------------------------------------------------------------
BASE=0
for hop in $(seq 1 "$HOPS"); do
	[[ "$CUR_VF" == "$SRC_VF" ]] && NEXT_VF="$DST_VF" || NEXT_VF="$SRC_VF"
	sect "hop $hop: vf $CUR_VF -> vf $NEXT_VF"
	wait_sent $((BASE + PER_HOP)) 60
	IMG="$WORKDIR/img-$hop"
	mkdir -p "$IMG"

	peer_sent
	AT_DUMP="$SENT"
	kmark "hop $hop dump"
	"$CRIU" dump -t "$HOLDER_PID" -D "$IMG" -v4 -o dump.log --shell-job -L "$SANDBOX" >/dev/null 2>&1 \
		|| { tail -60 "$IMG/dump.log" >&2; die "hop $hop: criu dump from vf $CUR_VF failed"; }
	HOLDER_PID=""
	peer_sent
	AFTER_DUMP="$SENT"
	grep -qaE 'vfmig SAVE: claimed_vfs=1 records_written=1 failed=0' "$IMG/dump.log" \
		|| { grep -aE 'vfmig SAVE|vfmig: captured' "$IMG/dump.log" >&2; die "hop $hop: SAVE did not write the record"; }
	n="$(grep -acE 'vfmig: dump-srq: ibdev=[^ ]+ handle=[0-9]+ srqn=[0-9]+ ' "$IMG/dump.log")"
	if [[ "$OP" == write ]]; then
		[[ "$n" == 0 ]] || { grep -a 'dump-srq' "$IMG/dump.log" >&2; die "hop $hop: plugin dumped $n SRQs, want none"; }
		note "dump: sender at $AT_DUMP writes when it started, $AFTER_DUMP when it finished"
	else
		[[ "$n" == 1 ]] || { grep -a 'dump-srq' "$IMG/dump.log" >&2; die "hop $hop: plugin dumped $n SRQs, want 1"; }
		grep -qaE 'uobj DAG: SRQ handle=[0-9]+ .* events: .* async_queued=1 comp_queued=0$' "$IMG/dump.log" \
			|| { grep -a 'SRQ handle=.* events' "$IMG/dump.log" >&2; die "hop $hop: the SRQ's limit event was not queued at the dump"; }
		grep -qaE 'infinibandevent id 0x[0-9a-f]+: queued event [0-9]+: type 15 element 0x[0-9a-f]+ object type [1-9][0-9]* handle' \
			"$IMG/dump.log" || { grep -a 'infinibandevent' "$IMG/dump.log" >&2; die "hop $hop: dump did not peek the queued SRQ_LIMIT_REACHED"; }
		note "dump: sender at $AT_DUMP sends when it started, $AFTER_DUMP when it finished; $(grep -aoE 'dump-srq: .*' "$IMG/dump.log" | sed 's/ibdev=[^ ]* //')"
	fi

	recycle_slot "$CUR_VF" || die "hop $hop: recycle vf $CUR_VF after the dump"
	clear_mac "$CUR_VF"
	UP_BDF="$(vf_bdf "$NEXT_VF")"
	ensure_dma_domain "$UP_BDF"
	ip link set "$PF_NET" vf "$NEXT_VF" mac "$MAC" || die "hop $hop: set vf $NEXT_VF admin MAC"
	"$VFMIG_TOOL" "$PF" set_tracked "$NEXT_VF" 1 "$IOVA_BITS" >/dev/null || die "hop $hop: set_tracked $NEXT_VF"
	"$VFMIG_TOOL" "$PF" set_vf_uuid "$NEXT_VF" "$UUID" >/dev/null || die "hop $hop: set_vf_uuid $NEXT_VF"
	kmark "hop $hop prerestore"
	"$RESTORE_TOOL" -D "$IMG" -p "$MLX5_SO" >"$IMG/fw_restore.log" 2>&1 \
		|| { tail -30 "$IMG/fw_restore.log" >&2; die "hop $hop: prerestore onto vf $NEXT_VF failed"; }
	net_up "$NEXT_VF" "$IP"
	[[ "$UP_IDX" == "$IDX" ]] || die "hop $hop: GID at index $UP_IDX on vf $NEXT_VF, $IDX on the source"

	kmark "hop $hop restore"
	"$CRIU" restore -D "$IMG" -v4 -o restore.log -d --pidfile "$IMG/restored.pid" --shell-job -L "$SANDBOX" \
		>/dev/null 2>&1 || { tail -60 "$IMG/restore.log" >&2; die "hop $hop: criu restore onto vf $NEXT_VF failed"; }
	HOLDER_PID="$(cat "$IMG/restored.pid")"
	if [[ "$OP" == write ]]; then
		n="$(grep -acE 'RDMA: ufile_id=(0x)?[0-9a-f]+ RESTORE_MR\(target_handle=[0-9]+, lkey=(0x)?[0-9a-f]+, rkey=(0x)?[0-9a-f]+, driver_id=[0-9]+\) ok' "$IMG/restore.log")"
		[[ "$n" == 1 ]] || { grep -a 'RESTORE_MR' "$IMG/restore.log" >&2; die "hop $hop: pie restored $n MRs, want 1"; }
		n="$(grep -acE 'RDMA: ufile_id=(0x)?[0-9a-f]+ RESTORE_QP\(target_handle=[0-9]+, qpn=(0x)?[0-9a-f]+, driver_id=[0-9]+\) ok' "$IMG/restore.log")"
		[[ "$n" == "$QPS" ]] || { grep -a 'RESTORE_QP' "$IMG/restore.log" >&2; die "hop $hop: pie restored $n QPs, want $QPS"; }
	else
		grep -qaE 'RDMA: ufile_id=(0x)?[0-9a-f]+ RESTORE_SRQ\(target_handle=[0-9]+, driver_id=[0-9]+\) ok' "$IMG/restore.log" \
			|| { grep -a 'RESTORE_SRQ' "$IMG/restore.log" >&2; die "hop $hop: pie did not restore the SRQ"; }
		grep -qaE 'uobj DAG: SRQ handle=[0-9]+ queued for pie: .* limit=0 ' "$IMG/restore.log" \
			|| { grep -a 'SRQ handle=.* queued for pie' "$IMG/restore.log" >&2; die "hop $hop: SRQ not restored disarmed"; }
		n="$(grep -acE 'uobj DAG: QP handle=[0-9]+ queued for pie: .* on an SRQ ' "$IMG/restore.log")"
		[[ "$n" == "$QPS" ]] \
			|| { grep -a 'QP handle=.* queued for pie' "$IMG/restore.log" >&2; die "hop $hop: $n QPs restored on the SRQ, want $QPS"; }
	fi

	wait_sent $((AFTER_DUMP + 1)) 120
	note "restored receiver pid=$HOLDER_PID on vf $NEXT_VF ($UP_IB); sender past the dump at $SENT sends"
	out="$(holder_ask USR1)"
	note "receiver drain: $out"
	[[ "$out" =~ ^OK\ received=([0-9]+)\ limit_events=([0-9]+)\ per_qp= ]] || die "hop $hop: receiver: $out"
	[[ "$OP" == write ]] && want=0 || want="$hop"
	[[ "${BASH_REMATCH[2]}" == "$want" ]] || die "hop $hop: receiver read ${BASH_REMATCH[2]} limit events, want $want"
	[[ "${BASH_REMATCH[1]}" -gt "$AFTER_DUMP" ]] \
		|| die "hop $hop: receiver drained ${BASH_REMATCH[1]} receives, the sender had $AFTER_DUMP acked by the dump's end"
	BASE="${BASH_REMATCH[1]}"
	CUR_VF="$NEXT_VF"
done

# ---------------------------------------------------------------------------
# Stop the sender; the receiver must have every message, once
# ---------------------------------------------------------------------------
sect "Finish"
wait_sent $((BASE + PER_HOP)) 60
kill -USR1 "$PEER_PID"
for _ in $(seq 1 300); do
	[[ "$(cat "$PSTATUS" 2>/dev/null)" == DONE* ]] && break
	peer_sent
	sleep 0.1
done
peer_sent
[[ "$(cat "$PSTATUS")" == DONE* ]] || die "sender did not stop"
SENT_PER_QP="$(sed -n 's/^DONE [0-9]* //p' "$PSTATUS")"
sleep 1
out="$(holder_ask USR1)"
note "sender sent $SENT, $SENT_PER_QP; receiver: $out"
[[ "$OP" == write ]] && n=0 || n=$((HOPS + 1))
want="OK received=$SENT limit_events=$n $SENT_PER_QP"
[[ "$out" == "$want" ]] || die "receiver: $out, want $want"
out="$(holder_ask TERM)"
[[ "$out" == EXITED ]] || die "restored receiver on SIGTERM: $out"
HOLDER_PID=""
kill -TERM "$PEER_PID" 2>/dev/null
PEER_PID=""

FAILED=0
echo
echo "PASS ($HOPS hops)"
