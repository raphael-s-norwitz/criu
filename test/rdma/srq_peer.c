// SPDX-License-Identifier: GPL-2.0
/*
 * INTERNAL VALIDATION ONLY -- drop before upstream PR.
 *
 * Two ends of $SRQ_PEER_QPS (default 4, at most MAX_QPS) RC connections
 * whose receiving QPs all take their receives from one SRQ, for
 * run_vfmig_srq_peer_cr.sh. The receiver is migrated; the sender is not,
 * and keeps sending through every migration.
 *
 *   srq_peer rx|tx <ibdev> <status_path> <sgid_index> <peer_ipv4> <dir>
 *
 * Each end creates a PD, a CQ and the RC QPs, writes their QPNs to
 * <dir>/<role>.qpn, waits for the other's, and connects its i-th QP to
 * the other's i-th through GID <sgid_index> on port 1 and the IPv4-mapped
 * GID of <peer_ipv4>. Then it writes "READY".
 *
 * rx: the QPs receive on one basic SRQ holding RX_POSTED receives, the
 *     k-th posted with wr_id k, armed with limit RX_LIMIT: it fires once
 *     more than RX_POSTED - RX_LIMIT receives have been consumed. Writes
 *     "READY", then:
 *       SIGUSR1  drain: poll the CQ until it is empty. Each receive must
 *                be one posted and not consumed before, and on each QP
 *                the immediate data must count 0, 1, 2, ... Read the async
 *                events: only this SRQ's limit events and port events.
 *                Post as many receives as were consumed and arm the limit
 *                again. Write "OK received=<n> limit_events=<m>
 *                per_qp=<n0>,<n1>,..." with the totals so far, or
 *                "FAIL: ...".
 *       SIGTERM  destroy everything, write "EXITED" and exit.
 *
 * tx: writes "READY", and on SIGUSR1 starts sending: every TX_PACE_MS, a
 *     signalled SEND_WITH_IMM on the next QP that has none in flight, the
 *     immediate data counting that QP's sends, writing "SENT <n>" with the
 *     total after each completion. While the receiver is away every QP
 *     ends up with a send in flight. A send the receiver does not answer
 *     is sent again up to 7 times, each after an ack timeout of
 *     4.096 us << $TX_TIMEOUT (default 21, about 8.6 s). A second SIGUSR1
 *     stops it for good once the sends in flight completed, and writes
 *     "DONE <n> per_qp=<n0>,<n1>,..."; a failed send writes "FAIL: ...".
 *     SIGTERM exits.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <infiniband/verbs.h>

#define MAX_QPS		16
#define RX_SRQ_WR	1023
#define RX_POSTED	1000
#define RX_LIMIT	960
#define RX_CQE		1024
#define TX_CQE		64
#define TX_PACE_MS	20

static struct ibv_context *ctx;
static struct ibv_pd *pd;
static struct ibv_cq *cq;
static struct ibv_srq *srq;
static struct ibv_qp *qps[MAX_QPS];
static int nqps;
static unsigned long per_qp[MAX_QPS];	/* rx: received, tx: sent, per QP */
static const char *status_path;
static volatile sig_atomic_t usr1, terminate;

static void status(const char *fmt, ...)
{
	char tmp[4096];
	va_list ap;
	FILE *f;

	snprintf(tmp, sizeof(tmp), "%s.tmp", status_path);
	f = fopen(tmp, "w");
	if (!f)
		return;
	va_start(ap, fmt);
	vfprintf(f, fmt, ap);
	va_end(ap);
	fputc('\n', f);
	fclose(f);
	rename(tmp, status_path);
}

/* "n0,n1,..." of per_qp[]. */
static const char *per_qp_str(void)
{
	static char s[MAX_QPS * 21];
	size_t off = 0;
	int i;

	s[0] = 0;
	for (i = 0; i < nqps; i++)
		off += snprintf(s + off, sizeof(s) - off, "%s%lu", i ? "," : "", per_qp[i]);
	return s;
}

static void on_sig(int sig)
{
	if (sig == SIGUSR1)
		usr1 = 1;
	else
		terminate = 1;
}

static void sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };

	nanosleep(&ts, NULL);
}

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static int write_qpns(const char *dir, const char *role)
{
	char path[4096], tmp[4096];
	FILE *f;
	int i;

	snprintf(path, sizeof(path), "%s/%s.qpn", dir, role);
	snprintf(tmp, sizeof(tmp), "%s/%s.qpn.tmp", dir, role);
	f = fopen(tmp, "w");
	if (!f)
		return -1;
	for (i = 0; i < nqps; i++)
		fprintf(f, "%u\n", qps[i]->qp_num);
	if (fclose(f))
		return -1;
	return rename(tmp, path);
}

/* The other end's QPNs, waiting up to 30 s for them to appear. */
static int read_qpns(const char *dir, const char *role, uint32_t *qpn)
{
	char path[4096];
	FILE *f;
	int i, k;

	snprintf(path, sizeof(path), "%s/%s.qpn", dir, role);
	for (i = 0; i < 300; i++) {
		f = fopen(path, "r");
		if (f) {
			for (k = 0; k < nqps && fscanf(f, "%u", &qpn[k]) == 1; k++)
				;
			fclose(f);
			if (k == nqps)
				return 0;
		}
		sleep_ms(100);
	}
	return -1;
}

static int connect_qp(struct ibv_qp *qp, uint32_t dest, int sgid_index, const char *peer_ip, int timeout)
{
	struct ibv_qp_attr a;
	struct in_addr in;

	if (inet_pton(AF_INET, peer_ip, &in) != 1)
		return fprintf(stderr, "bad peer ip %s\n", peer_ip), -1;

	memset(&a, 0, sizeof(a));
	a.qp_state = IBV_QPS_INIT;
	a.port_num = 1;
	a.qp_access_flags = IBV_ACCESS_LOCAL_WRITE;
	if (ibv_modify_qp(qp, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS))
		return fprintf(stderr, "INIT: %s\n", strerror(errno)), -1;

	memset(&a, 0, sizeof(a));
	a.qp_state = IBV_QPS_RTR;
	a.path_mtu = IBV_MTU_1024;
	a.dest_qp_num = dest;
	a.max_dest_rd_atomic = 1;
	a.min_rnr_timer = 12;
	a.ah_attr.is_global = 1;
	a.ah_attr.grh.dgid.raw[10] = 0xff;
	a.ah_attr.grh.dgid.raw[11] = 0xff;
	memcpy(&a.ah_attr.grh.dgid.raw[12], &in, 4);
	a.ah_attr.grh.sgid_index = sgid_index;
	a.ah_attr.grh.hop_limit = 64;
	a.ah_attr.port_num = 1;
	if (ibv_modify_qp(qp, &a,
			  IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN |
				  IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER))
		return fprintf(stderr, "RTR: %s\n", strerror(errno)), -1;

	memset(&a, 0, sizeof(a));
	a.qp_state = IBV_QPS_RTS;
	a.timeout = timeout;
	a.retry_cnt = 7;
	a.rnr_retry = 7;
	a.max_rd_atomic = 1;
	if (ibv_modify_qp(qp, &a,
			  IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN |
				  IBV_QP_MAX_QP_RD_ATOMIC))
		return fprintf(stderr, "RTS: %s\n", strerror(errno)), -1;
	return 0;
}

/* Create the QPs (on the SRQ, if any), swap QPNs through @dir, connect. */
static int setup_qps(const char *role, const char *other, int sgid_index, const char *peer_ip,
		     const char *dir, int timeout)
{
	struct ibv_qp_init_attr qia = {
		.send_cq = cq,
		.recv_cq = cq,
		.srq = srq,
		.qp_type = IBV_QPT_RC,
		.cap = { .max_send_wr = 1, .max_recv_wr = srq ? 0 : 1, .max_send_sge = 1, .max_recv_sge = srq ? 0 : 1 },
	};
	uint32_t dest[MAX_QPS];
	int i;

	for (i = 0; i < nqps; i++) {
		qps[i] = ibv_create_qp(pd, &qia);
		if (!qps[i])
			return fprintf(stderr, "create_qp %d: %s\n", i, strerror(errno)), -1;
	}
	if (write_qpns(dir, role) || read_qpns(dir, other, dest))
		return fprintf(stderr, "qpn exchange in %s failed\n", dir), -1;
	for (i = 0; i < nqps; i++)
		if (connect_qp(qps[i], dest[i], sgid_index, peer_ip, timeout))
			return -1;
	return 0;
}

/* IB_EVENT_DEVICE_SPEED_CHANGE, newer than the verbs.h some hosts have. */
#define IBV_EVENT_DEVICE_SPEED_CHANGE_LOCAL 20

/* An event from a port going down or up: mlx5 raises a device speed change with each. */
static bool port_event(enum ibv_event_type t)
{
	return t == IBV_EVENT_PORT_ERR || t == IBV_EVENT_PORT_ACTIVE ||
	       (int)t == IBV_EVENT_DEVICE_SPEED_CHANGE_LOCAL;
}

static int qp_index(uint32_t qp_num)
{
	int i;

	for (i = 0; i < nqps; i++)
		if (qps[i]->qp_num == qp_num)
			return i;
	return -1;
}

/* rx state: receives posted and completed so far, which were, and limit events read. */
static unsigned long rx_posted, rx_done, rx_limit_events;
static unsigned char *rx_consumed;

static int rx_post(unsigned long n, char *msg, size_t len)
{
	struct ibv_recv_wr wr = {}, *bad;
	unsigned char *c;

	c = realloc(rx_consumed, rx_posted + n);
	if (!c)
		return snprintf(msg, len, "FAIL: out of memory"), -1;
	rx_consumed = c;
	memset(rx_consumed + rx_posted, 0, n);
	for (; n; n--) {
		wr.wr_id = rx_posted;
		if (ibv_post_srq_recv(srq, &wr, &bad))
			return snprintf(msg, len, "FAIL: post_srq_recv %lu: %s", rx_posted, strerror(errno)), -1;
		rx_posted++;
	}
	return 0;
}

static int rx_drain(char *msg, size_t len)
{
	struct pollfd p = { .fd = ctx->async_fd, .events = POLLIN };
	struct ibv_srq_attr la = { .srq_limit = RX_LIMIT };
	unsigned long before = rx_done;
	struct ibv_async_event e;
	struct ibv_wc wc[16];
	int n, i, q;

	while ((n = ibv_poll_cq(cq, 16, wc))) {
		if (n < 0)
			return snprintf(msg, len, "FAIL: poll_cq: %d", n), -1;
		for (i = 0; i < n; i++, rx_done++) {
			if (wc[i].status != IBV_WC_SUCCESS)
				return snprintf(msg, len, "FAIL: receive %lu: %s", rx_done,
						ibv_wc_status_str(wc[i].status)),
				       -1;
			q = qp_index(wc[i].qp_num);
			if (wc[i].opcode != IBV_WC_RECV || !(wc[i].wc_flags & IBV_WC_WITH_IMM) || q < 0)
				return snprintf(msg, len, "FAIL: receive %lu: opcode %d flags 0x%x qpn 0x%x", rx_done,
						wc[i].opcode, wc[i].wc_flags, wc[i].qp_num),
				       -1;
			if (wc[i].wr_id >= rx_posted || rx_consumed[wc[i].wr_id])
				return snprintf(msg, len, "FAIL: receive %lu on QP %d: wr_id %lu %s", rx_done, q,
						(unsigned long)wc[i].wr_id,
						wc[i].wr_id >= rx_posted ? "never posted" : "consumed twice"),
				       -1;
			rx_consumed[wc[i].wr_id] = 1;
			if (ntohl(wc[i].imm_data) != per_qp[q])
				return snprintf(msg, len, "FAIL: QP %d receive %lu: imm %u, want %lu", q, rx_done,
						ntohl(wc[i].imm_data), per_qp[q]),
				       -1;
			per_qp[q]++;
		}
	}

	while (poll(&p, 1, 0) == 1 && (p.revents & POLLIN)) {
		if (ibv_get_async_event(ctx, &e))
			return snprintf(msg, len, "FAIL: ibv_get_async_event: %s", strerror(errno)), -1;
		ibv_ack_async_event(&e);
		if (port_event(e.event_type))
			continue;
		if (e.event_type != IBV_EVENT_SRQ_LIMIT_REACHED || e.element.srq != srq)
			return snprintf(msg, len, "FAIL: async event %s", ibv_event_type_str(e.event_type)), -1;
		rx_limit_events++;
	}
	if (rx_post(rx_done - before, msg, len))
		return -1;
	if (ibv_modify_srq(srq, &la, IBV_SRQ_LIMIT))
		return snprintf(msg, len, "FAIL: arm srq limit: %s", strerror(errno)), -1;
	return 0;
}

static int rx_setup(int sgid_index, const char *peer_ip, const char *dir)
{
	struct ibv_srq_init_attr sia = { .attr = { .max_wr = RX_SRQ_WR, .max_sge = 1 } };
	struct ibv_srq_attr la = { .srq_limit = RX_LIMIT };
	char msg[160];

	srq = ibv_create_srq(pd, &sia);
	if (!srq)
		return fprintf(stderr, "create_srq: %s\n", strerror(errno)), -1;
	if (rx_post(RX_POSTED, msg, sizeof(msg)))
		return fprintf(stderr, "%s\n", msg), -1;
	if (ibv_modify_srq(srq, &la, IBV_SRQ_LIMIT))
		return fprintf(stderr, "arm srq limit: %s\n", strerror(errno)), -1;
	return setup_qps("rx", "tx", sgid_index, peer_ip, dir, 14);
}

static int tx_setup(int sgid_index, const char *peer_ip, const char *dir)
{
	const char *t = getenv("TX_TIMEOUT");

	return setup_qps("tx", "rx", sgid_index, peer_ip, dir, t ? atoi(t) : 21);
}

/* Send until the second SIGUSR1; at most one SEND in flight per QP. */
static void tx_run(void)
{
	struct ibv_send_wr swr = { .opcode = IBV_WR_SEND_WITH_IMM, .send_flags = IBV_SEND_SIGNALED }, *bad;
	bool busy[MAX_QPS] = {}, stopping = false;
	unsigned long sent = 0;
	double next = now();
	struct ibv_wc wc[16];
	int r, i, q, rr = 0, inflight = 0;

	status("SENT 0");
	while (!terminate) {
		if (usr1) {
			usr1 = 0;
			stopping = true;
		}
		r = ibv_poll_cq(cq, 16, wc);
		if (r < 0) {
			status("FAIL: poll_cq: %d", r);
			return;
		}
		for (i = 0; i < r; i++) {
			q = wc[i].wr_id >> 32;
			if (wc[i].status != IBV_WC_SUCCESS || q >= nqps || !busy[q] ||
			    (wc[i].wr_id & 0xffffffff) != per_qp[q]) {
				status("FAIL: QP %d send %lu: wr_id 0x%lx %s", q, q < nqps ? per_qp[q] : 0,
				       (unsigned long)wc[i].wr_id, ibv_wc_status_str(wc[i].status));
				return;
			}
			busy[q] = false;
			inflight--;
			per_qp[q]++;
			status("SENT %lu", ++sent);
		}
		if (stopping) {
			if (!inflight) {
				status("DONE %lu per_qp=%s", sent, per_qp_str());
				return;
			}
		} else if (now() >= next) {
			for (i = 0; i < nqps && busy[(rr + i) % nqps]; i++)
				;
			if (i < nqps) {
				q = (rr + i) % nqps;
				swr.wr_id = (uint64_t)q << 32 | per_qp[q];
				swr.imm_data = htonl(per_qp[q]);
				if (ibv_post_send(qps[q], &swr, &bad)) {
					status("FAIL: QP %d post_send %lu: %s", q, per_qp[q], strerror(errno));
					return;
				}
				busy[q] = true;
				inflight++;
				rr = q + 1;
			}
			next += TX_PACE_MS / 1000.0;
			if (next < now())
				next = now();
		}
		sleep_ms(1);
	}
}

int main(int argc, char **argv)
{
	struct sigaction sa = { .sa_handler = on_sig };
	const char *nq = getenv("SRQ_PEER_QPS");
	struct ibv_device **list;
	sigset_t block, wait;
	char msg[160];
	bool rx, tx_ran = false;
	int i, n;

	if (argc != 7 || (strcmp(argv[1], "rx") && strcmp(argv[1], "tx")))
		return fprintf(stderr, "usage: %s rx|tx <ibdev> <status> <sgid_index> <peer_ipv4> <dir>\n", argv[0]),
		       2;
	rx = !strcmp(argv[1], "rx");
	status_path = argv[3];
	nqps = nq ? atoi(nq) : 4;
	if (nqps < 1 || nqps > MAX_QPS)
		return fprintf(stderr, "SRQ_PEER_QPS must be 1..%d\n", MAX_QPS), 2;

	list = ibv_get_device_list(&n);
	for (i = 0; list && i < n; i++)
		if (!strcmp(ibv_get_device_name(list[i]), argv[2]))
			ctx = ibv_open_device(list[i]);
	if (list)
		ibv_free_device_list(list);
	if (!ctx)
		return fprintf(stderr, "cannot open %s\n", argv[2]), 2;
	pd = ibv_alloc_pd(ctx);
	cq = pd ? ibv_create_cq(ctx, rx ? RX_CQE : TX_CQE, NULL, NULL, 0) : NULL;
	if (!cq)
		return fprintf(stderr, "pd/cq: %s\n", strerror(errno)), 2;
	if (rx ? rx_setup(atoi(argv[4]), argv[5], argv[6]) : tx_setup(atoi(argv[4]), argv[5], argv[6])) {
		status("FAIL: setup (see the log)");
		return 2;
	}

	sigemptyset(&block);
	sigaddset(&block, SIGUSR1);
	sigaddset(&block, SIGTERM);
	sigaddset(&block, SIGINT);
	sigprocmask(SIG_BLOCK, &block, &wait);
	sigdelset(&wait, SIGUSR1);
	sigdelset(&wait, SIGTERM);
	sigdelset(&wait, SIGINT);
	sigaction(SIGUSR1, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);

	printf("READY pid=%d qps=%d qpn0=0x%x sgid_index=%s\n", getpid(), nqps, qps[0]->qp_num, argv[4]);
	fflush(stdout);
	status("READY");

	while (!terminate) {
		if (usr1) {
			usr1 = 0;
			if (!rx) {
				if (!tx_ran) {
					tx_ran = true;
					sigprocmask(SIG_SETMASK, &wait, NULL);
					tx_run();
					sigprocmask(SIG_BLOCK, &block, NULL);
				}
			} else if (rx_drain(msg, sizeof(msg))) {
				status("%s", msg);
			} else {
				status("OK received=%lu limit_events=%lu per_qp=%s", rx_done, rx_limit_events,
				       per_qp_str());
			}
		}
		if (!terminate && !usr1)
			sigsuspend(&wait);
	}
	for (i = 0; i < nqps; i++)
		ibv_destroy_qp(qps[i]);
	if (srq)
		ibv_destroy_srq(srq);
	ibv_destroy_cq(cq);
	ibv_dealloc_pd(pd);
	ibv_close_device(ctx);
	free(rx_consumed);
	status("EXITED");
	return 0;
}
