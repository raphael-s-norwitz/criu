// SPDX-License-Identifier: GPL-2.0
/*
 * INTERNAL VALIDATION ONLY -- drop before upstream PR.
 *
 * Self-loop RC QP holder for run_vfmig_qp_traffic_cr.sh.
 *
 *   qp_gid_holder <ibdev> <status_path> <sgid_index>
 *                 [rnr-held|comm-est|comp-channel|close-async|srq|srq-hops]
 *
 * Creates a PD, CQ and RC QP, connects the QP to itself through GID
 * <sgid_index> on port 1, and exchanges one zero-length SEND with itself
 * (no MR needed). With "rnr-held" it then posts one more SEND with no
 * receive for it, which RNR NAKs hold until SIGUSR1 posts one; the RNR
 * timer is the longest, 491 ms, so the held send sits rewound between
 * retries. With "comm-est" it adds a CQ and two RC QPs, one left in RTR,
 * and sends it one SEND from the other, which queues IBV_EVENT_COMM_EST
 * for the RTR QP; the holder leaves it unread. With "comp-channel" both
 * CQs sit on one completion channel: the holder takes and acks one event
 * of the main CQ and arms it again, then arms the second CQ and raises
 * COMM_EST through it, leaving that CQ's event queued and reading the
 * COMM_EST, so the RTR QP has reported an async event. One CQ cannot be
 * armed with its event unread: libmlx5 advances the arm sequence number
 * only in ibv_get_cq_event(), and firmware ignores an arm with a stale
 * one.
 * With "close-async" it closes the context's async event file, which the
 * dump must refuse. With "srq" it adds four basic SRQs, each with an RC
 * QP receiving on it, in different limit states (see srq_setup()). With
 * "srq-hops", for run_vfmig_qp_traffic_loop.sh, it adds two, one armed
 * and one with its limit event queued, and every SIGUSR1 checks them and
 * leaves them so again (see srq_hops_check()).
 * Writes "READY" once that worked, then waits:
 *
 *   SIGUSR2  write "STATE <n>" (ibv_query_qp), touching nothing else
 *   SIGUSR1  check the QP is still RTS; with "comm-est", read the async
 *            events: the first must be the RTR QP's COMM_EST, and any
 *            others PORT_ERR or PORT_ACTIVE;
 *            with "comp-channel", read the queued CQ event, which must be
 *            the second CQ's and the only one, then exchange a SEND and
 *            wait for the main CQ's event; with "srq", run srq_check();
 *            with "srq-hops", srq_hops_check(), on every SIGUSR1;
 *            then post the held send's receive and wait for
 *            both, or exchange another zero-length SEND; write "OK" or
 *            "FAIL: ..."
 *   SIGTERM  destroy everything, which waits for every reported event to
 *            have been acked, write "EXITED" and exit
 */
#define _GNU_SOURCE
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

static struct ibv_context *ctx;
static struct ibv_pd *pd;
static struct ibv_cq *cq;
static struct ibv_comp_channel *channel;
static struct ibv_qp *qp;
static const char *status_path;
static volatile sig_atomic_t want_state, want_check, terminate;
static int rnr_held, comm_est, comp_channel, close_async;

static void status(const char *fmt, ...)
{
	va_list ap;
	FILE *f = fopen(status_path, "w");

	if (!f)
		return;
	va_start(ap, fmt);
	vfprintf(f, fmt, ap);
	va_end(ap);
	fputc('\n', f);
	fclose(f);
}

/* Connect @q to QP @dest on this port through GID @sgid_index, up to RTR or RTS. */
static int connect_qp(struct ibv_qp *q, uint32_t dest, int sgid_index, bool rts)
{
	struct ibv_qp_attr a;
	union ibv_gid gid;

	if (ibv_query_gid(ctx, 1, sgid_index, &gid)) {
		fprintf(stderr, "ibv_query_gid(%d): %s\n", sgid_index, strerror(errno));
		return -1;
	}

	memset(&a, 0, sizeof(a));
	a.qp_state = IBV_QPS_INIT;
	a.port_num = 1;
	a.qp_access_flags = IBV_ACCESS_LOCAL_WRITE;
	if (ibv_modify_qp(q, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS))
		return fprintf(stderr, "INIT: %s\n", strerror(errno)), -1;

	memset(&a, 0, sizeof(a));
	a.qp_state = IBV_QPS_RTR;
	a.path_mtu = IBV_MTU_1024;
	a.dest_qp_num = dest;
	a.max_dest_rd_atomic = 1;
	a.min_rnr_timer = rnr_held ? 31 : 12;
	a.ah_attr.is_global = 1;
	a.ah_attr.grh.dgid = gid;
	a.ah_attr.grh.sgid_index = sgid_index;
	a.ah_attr.grh.hop_limit = 64;
	a.ah_attr.port_num = 1;
	if (ibv_modify_qp(q, &a,
			  IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN |
				  IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER))
		return fprintf(stderr, "RTR: %s\n", strerror(errno)), -1;
	if (!rts)
		return 0;

	memset(&a, 0, sizeof(a));
	a.qp_state = IBV_QPS_RTS;
	a.timeout = 14;
	a.retry_cnt = 7;
	a.rnr_retry = 7;
	a.max_rd_atomic = 1;
	if (ibv_modify_qp(q, &a,
			  IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN |
				  IBV_QP_MAX_QP_RD_ATOMIC))
		return fprintf(stderr, "RTS: %s\n", strerror(errno)), -1;
	return 0;
}

static int qp_state_of(struct ibv_qp *q)
{
	struct ibv_qp_attr a = {};
	struct ibv_qp_init_attr ia = {};

	if (ibv_query_qp(q, &a, IBV_QP_STATE, &ia))
		return -errno;
	return a.qp_state;
}

static int qp_state(void)
{
	return qp_state_of(qp);
}

/* Wait up to @ms for the async event file to have an event, reading none. */
static bool async_event_ready(int ms)
{
	struct pollfd p = { .fd = ctx->async_fd, .events = POLLIN };

	return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

/* IB_EVENT_DEVICE_SPEED_CHANGE, newer than the verbs.h some hosts have. */
#define IBV_EVENT_DEVICE_SPEED_CHANGE_LOCAL 20

/*
 * An event from a port going down or up, as a --leave-running dump makes
 * it: mlx5 raises a device speed change with each.
 */
static bool port_event(enum ibv_event_type t)
{
	return t == IBV_EVENT_PORT_ERR || t == IBV_EVENT_PORT_ACTIVE ||
	       (int)t == IBV_EVENT_DEVICE_SPEED_CHANGE_LOCAL;
}

/*
 * QP @est_rx, left in RTR, receives one zero-length SEND from @est_tx in
 * RTS. The first packet to reach a QP in RTR raises IBV_EVENT_COMM_EST
 * for it, which stays queued until SIGUSR1 reads it.
 */
static struct ibv_qp *est_rx, *est_tx;
static struct ibv_cq *est_cq;

static int raise_comm_est(int sgid_index, char *msg, size_t len)
{
	struct ibv_qp_init_attr qia = {
		.qp_type = IBV_QPT_RC,
		.cap = { .max_send_wr = 1, .max_recv_wr = 1, .max_send_sge = 1, .max_recv_sge = 1 },
	};
	struct ibv_recv_wr rwr = { .wr_id = 1 }, *brw;
	struct ibv_send_wr swr = { .wr_id = 2, .opcode = IBV_WR_SEND, .send_flags = IBV_SEND_SIGNALED }, *bsw;
	struct ibv_wc wc[2];
	struct timespec t0, t;
	int got = 0, n, i;

	est_cq = ibv_create_cq(ctx, 4, NULL, channel, 0);
	if (!est_cq)
		return snprintf(msg, len, "FAIL: comm-est cq: %s", strerror(errno)), -1;
	if (channel && ibv_req_notify_cq(est_cq, 0))
		return snprintf(msg, len, "FAIL: comm-est req_notify_cq: %s", strerror(errno)), -1;
	qia.send_cq = qia.recv_cq = est_cq;
	est_rx = ibv_create_qp(pd, &qia);
	est_tx = est_rx ? ibv_create_qp(pd, &qia) : NULL;
	if (!est_tx)
		return snprintf(msg, len, "FAIL: comm-est qps: %s", strerror(errno)), -1;
	if (connect_qp(est_rx, est_tx->qp_num, sgid_index, false) ||
	    connect_qp(est_tx, est_rx->qp_num, sgid_index, true))
		return snprintf(msg, len, "FAIL: comm-est connect"), -1;
	if (ibv_post_recv(est_rx, &rwr, &brw) || ibv_post_send(est_tx, &swr, &bsw))
		return snprintf(msg, len, "FAIL: comm-est post: %s", strerror(errno)), -1;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	while (got < 2) {
		n = ibv_poll_cq(est_cq, 2 - got, wc + got);
		if (n < 0)
			return snprintf(msg, len, "FAIL: comm-est poll_cq: %d", n), -1;
		got += n;
		clock_gettime(CLOCK_MONOTONIC, &t);
		if (got < 2 && t.tv_sec - t0.tv_sec > 10)
			return snprintf(msg, len, "FAIL: comm-est: %d of 2 completions after 10s", got), -1;
	}
	for (i = 0; i < 2; i++)
		if (wc[i].status != IBV_WC_SUCCESS)
			return snprintf(msg, len, "FAIL: comm-est wr_id %lu: %s", (unsigned long)wc[i].wr_id,
					ibv_wc_status_str(wc[i].status)),
			       -1;
	if (!async_event_ready(5000))
		return snprintf(msg, len, "FAIL: no async event after the RTR QP received"), -1;
	return 0;
}

/* The COMM_EST raised before the dump must be the first event, for est_rx, and the only one but port events. */
static int read_comm_est(char *msg, size_t len)
{
	struct ibv_async_event e;
	int st;

	if (!async_event_ready(5000))
		return snprintf(msg, len, "FAIL: no async event queued"), -1;
	if (ibv_get_async_event(ctx, &e))
		return snprintf(msg, len, "FAIL: ibv_get_async_event: %s", strerror(errno)), -1;
	ibv_ack_async_event(&e);
	if (e.event_type != IBV_EVENT_COMM_EST || e.element.qp != est_rx)
		return snprintf(msg, len, "FAIL: event %s for %p, want %s for the RTR QP %p",
				ibv_event_type_str(e.event_type), (void *)e.element.qp,
				ibv_event_type_str(IBV_EVENT_COMM_EST), (void *)est_rx),
		       -1;
	/* A --leave-running dump bounces the port, which queues port events behind it. */
	while (async_event_ready(0)) {
		if (ibv_get_async_event(ctx, &e))
			return snprintf(msg, len, "FAIL: ibv_get_async_event: %s", strerror(errno)), -1;
		ibv_ack_async_event(&e);
		if (!port_event(e.event_type))
			return snprintf(msg, len, "FAIL: a second async event, %s, is queued",
					ibv_event_type_str(e.event_type)),
			       -1;
	}
	st = qp_state_of(est_rx);
	if (st != IBV_QPS_RTR)
		return snprintf(msg, len, "FAIL: RTR QP state %d after restore", st), -1;
	return 0;
}

/*
 * Zero-length SEND to ourselves; both completions must succeed. Posting
 * only the SEND returns at once and leaves it held by RNR NAKs; posting
 * only the receive then releases it.
 */
static int post(bool recv, bool send, char *msg, size_t len)
{
	struct ibv_recv_wr rwr = { .wr_id = 1 }, *brw;
	struct ibv_send_wr swr = { .wr_id = 2, .opcode = IBV_WR_SEND, .send_flags = IBV_SEND_SIGNALED }, *bsw;
	struct ibv_wc wc[2];
	struct timespec t0, t;
	int got = 0, n, i;

	if (recv && ibv_post_recv(qp, &rwr, &brw))
		return snprintf(msg, len, "FAIL: post_recv: %s", strerror(errno)), -1;
	if (send && ibv_post_send(qp, &swr, &bsw))
		return snprintf(msg, len, "FAIL: post_send: %s", strerror(errno)), -1;
	if (!recv)
		return 0;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	while (got < 2) {
		n = ibv_poll_cq(cq, 2 - got, wc + got);
		if (n < 0)
			return snprintf(msg, len, "FAIL: poll_cq: %d", n), -1;
		got += n;
		clock_gettime(CLOCK_MONOTONIC, &t);
		if (got < 2 && t.tv_sec - t0.tv_sec > 10)
			return snprintf(msg, len, "FAIL: %d of 2 completions after 10s", got), -1;
	}
	for (i = 0; i < 2; i++)
		if (wc[i].status != IBV_WC_SUCCESS)
			return snprintf(msg, len, "FAIL: wr_id %lu: %s", (unsigned long)wc[i].wr_id,
					ibv_wc_status_str(wc[i].status)),
			       -1;
	return 0;
}

static int exchange(char *msg, size_t len)
{
	return post(true, true, msg, len);
}

static bool comp_event_ready(int ms)
{
	struct pollfd p = { .fd = channel->fd, .events = POLLIN };

	return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

/* Take one CQ event off the channel, which must be for @want, and ack it. */
static int take_comp_event(struct ibv_cq *want, const char *what, char *msg, size_t len)
{
	struct ibv_cq *ev_cq;
	void *ev_ctx;

	if (!comp_event_ready(5000))
		return snprintf(msg, len, "FAIL: no CQ event %s", what), -1;
	if (ibv_get_cq_event(channel, &ev_cq, &ev_ctx))
		return snprintf(msg, len, "FAIL: ibv_get_cq_event %s: %s", what, strerror(errno)), -1;
	ibv_ack_cq_events(ev_cq, 1);
	if (ev_cq != want)
		return snprintf(msg, len, "FAIL: CQ event %s for %p, want %p", what, (void *)ev_cq, (void *)want), -1;
	return 0;
}

static int arm(char *msg, size_t len)
{
	if (ibv_req_notify_cq(cq, 0))
		return snprintf(msg, len, "FAIL: req_notify_cq: %s", strerror(errno)), -1;
	return 0;
}

/*
 * Before the dump: one event of cq taken and acked and cq armed again,
 * then est_cq's event left queued by raise_comm_est(), and its COMM_EST
 * read.
 */
static int queue_comp_event(int sgid_index, char *msg, size_t len)
{
	if (arm(msg, len) || exchange(msg, len) || take_comp_event(cq, "for the first exchange", msg, len) ||
	    arm(msg, len))
		return -1;
	if (raise_comm_est(sgid_index, msg, len) || read_comm_est(msg, len))
		return -1;
	if (!comp_event_ready(5000))
		return snprintf(msg, len, "FAIL: no CQ event queued for the comm-est CQ"), -1;
	return 0;
}

/* After restore: est_cq's queued event and nothing else, then the armed cq fires. */
static int check_comp_events(char *msg, size_t len)
{
	if (take_comp_event(est_cq, "queued before the dump", msg, len))
		return -1;
	if (comp_event_ready(0))
		return snprintf(msg, len, "FAIL: a second CQ event is queued"), -1;
	if (exchange(msg, len))
		return -1;
	return take_comp_event(cq, "for the armed CQ", msg, len);
}

/*
 * "srq": basic SRQs, each with SRQ_POSTED receives (wr_id srq_wr_id(i, k)
 * for the k-th posted) and one RC QP receiving on it from its own sender:
 *   A  limit SRQ_LIMIT armed, 3 receives consumed: armed at the dump;
 *   B  limit armed, 5 consumed: fired, its event read before the dump;
 *   C  never armed, 3 consumed;
 *   D  limit armed, 5 consumed: fired, its event left queued.
 * "srq-hops": A and B only, B with its event left queued like D; every
 * check verifies them and leaves them so again (see srq_hops_check()).
 */
#define SRQ_N		4
#define SRQ_WR		16
#define SRQ_POSTED	8
#define SRQ_LIMIT	4
#define SRQ_SEND_WR_ID	0xffff

enum { SRQ_A, SRQ_B, SRQ_C, SRQ_D, SRQ_NEW };

struct srq_pair {
	struct ibv_srq *srq;
	struct ibv_qp *rx, *tx;
	unsigned int posted;	/* receives posted so far */
	unsigned int next;	/* k of the receive the next SEND consumes */
};

static struct srq_pair srqs[SRQ_N + 1];
static int srq_mode, srq_hops;

static uint64_t srq_wr_id(int i, unsigned int k)
{
	return (uint64_t)(i + 1) * 1000000 + k;
}

/* Post @n more receives on SRQ @i. */
static int srq_post(int i, unsigned int n, char *msg, size_t len)
{
	struct ibv_recv_wr wr = {}, *bad;
	struct srq_pair *p = &srqs[i];

	for (; n; n--, p->posted++) {
		wr.wr_id = srq_wr_id(i, p->posted);
		if (ibv_post_srq_recv(p->srq, &wr, &bad))
			return snprintf(msg, len, "FAIL: SRQ %c post_srq_recv %u: %s", 'A' + i, p->posted,
					strerror(errno)),
			       -1;
	}
	return 0;
}

/* Create SRQ @i with @posted receives and its QP pair, connected. */
static int srq_create(int i, unsigned int posted, int sgid_index, char *msg, size_t len)
{
	struct ibv_srq_init_attr sia = { .attr = { .max_wr = SRQ_WR, .max_sge = 1 } };
	struct ibv_qp_init_attr qia = {
		.send_cq = cq,
		.recv_cq = cq,
		.qp_type = IBV_QPT_RC,
		.cap = { .max_send_wr = 8, .max_recv_wr = 1, .max_send_sge = 1, .max_recv_sge = 1 },
	};
	struct srq_pair *p = &srqs[i];

	p->srq = ibv_create_srq(pd, &sia);
	if (!p->srq)
		return snprintf(msg, len, "FAIL: SRQ %c create: %s", 'A' + i, strerror(errno)), -1;
	if (srq_post(i, posted, msg, len))
		return -1;
	p->tx = ibv_create_qp(pd, &qia);
	qia.srq = p->srq;
	p->rx = p->tx ? ibv_create_qp(pd, &qia) : NULL;
	if (!p->rx)
		return snprintf(msg, len, "FAIL: SRQ %c qps: %s", 'A' + i, strerror(errno)), -1;
	if (connect_qp(p->rx, p->tx->qp_num, sgid_index, true) || connect_qp(p->tx, p->rx->qp_num, sgid_index, true))
		return snprintf(msg, len, "FAIL: SRQ %c connect", 'A' + i), -1;
	return 0;
}

static int srq_arm(int i, unsigned int limit, char *msg, size_t len)
{
	struct ibv_srq_attr a = { .srq_limit = limit };

	if (ibv_modify_srq(srqs[i].srq, &a, IBV_SRQ_LIMIT))
		return snprintf(msg, len, "FAIL: SRQ %c arm limit %u: %s", 'A' + i, limit, strerror(errno)), -1;
	return 0;
}

/* @n SENDs to SRQ @i's QP; each must consume the next receive in posting order. */
static int srq_send(int i, int n, char *msg, size_t len)
{
	struct ibv_send_wr swr = { .wr_id = SRQ_SEND_WR_ID, .opcode = IBV_WR_SEND, .send_flags = IBV_SEND_SIGNALED };
	struct ibv_send_wr *bsw;
	struct srq_pair *p = &srqs[i];
	struct timespec t0, t;
	struct ibv_wc wc;
	uint64_t want;
	bool sent, received;
	int r;

	for (; n > 0; n--) {
		want = srq_wr_id(i, p->next);
		if (ibv_post_send(p->tx, &swr, &bsw))
			return snprintf(msg, len, "FAIL: SRQ %c post_send: %s", 'A' + i, strerror(errno)), -1;
		sent = received = false;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		while (!sent || !received) {
			r = ibv_poll_cq(cq, 1, &wc);
			if (r < 0)
				return snprintf(msg, len, "FAIL: SRQ %c poll_cq: %d", 'A' + i, r), -1;
			if (r == 0) {
				clock_gettime(CLOCK_MONOTONIC, &t);
				if (t.tv_sec - t0.tv_sec > 10)
					return snprintf(msg, len, "FAIL: SRQ %c: SEND %s after 10s", 'A' + i,
							sent ? "not received" : "not completed"),
					       -1;
				continue;
			}
			if (wc.status != IBV_WC_SUCCESS)
				return snprintf(msg, len, "FAIL: SRQ %c wr_id %lu: %s", 'A' + i,
						(unsigned long)wc.wr_id, ibv_wc_status_str(wc.status)),
				       -1;
			if (wc.wr_id == SRQ_SEND_WR_ID && wc.qp_num == p->tx->qp_num) {
				sent = true;
			} else if (wc.qp_num == p->rx->qp_num && wc.wr_id == want) {
				received = true;
			} else {
				return snprintf(msg, len, "FAIL: SRQ %c: completion wr_id %lu qpn 0x%x, want wr_id %lu",
						'A' + i, (unsigned long)wc.wr_id, wc.qp_num, (unsigned long)want),
				       -1;
			}
		}
		p->next++;
	}
	return 0;
}

static int srq_check_limit(int i, unsigned int want, const char *when, char *msg, size_t len)
{
	struct ibv_srq_attr a = {};

	if (ibv_query_srq(srqs[i].srq, &a))
		return snprintf(msg, len, "FAIL: SRQ %c query %s: %s", 'A' + i, when, strerror(errno)), -1;
	if (a.srq_limit != want)
		return snprintf(msg, len, "FAIL: SRQ %c limit %u %s, want %u", 'A' + i, a.srq_limit, when, want), -1;
	return 0;
}

/*
 * Read the next async event, which must be SRQ @i's limit event, past
 * PORT_ERR and PORT_ACTIVE (a --leave-running dump bounces the port).
 */
static int srq_take_limit_event(int i, const char *what, char *msg, size_t len)
{
	struct ibv_async_event e;

	for (;;) {
		if (!async_event_ready(5000))
			return snprintf(msg, len, "FAIL: no limit event for SRQ %c %s", 'A' + i, what), -1;
		if (ibv_get_async_event(ctx, &e))
			return snprintf(msg, len, "FAIL: ibv_get_async_event: %s", strerror(errno)), -1;
		ibv_ack_async_event(&e);
		if (port_event(e.event_type))
			continue;
		if (e.event_type != IBV_EVENT_SRQ_LIMIT_REACHED || e.element.srq != srqs[i].srq)
			return snprintf(msg, len, "FAIL: event %s for %p %s, want the limit event of SRQ %c (%p)",
					ibv_event_type_str(e.event_type), (void *)e.element.srq, what, 'A' + i,
					(void *)srqs[i].srq),
			       -1;
		return 0;
	}
}

/* No async event but port events within 1s. */
static int srq_no_event(const char *what, char *msg, size_t len)
{
	struct ibv_async_event e;

	while (async_event_ready(1000)) {
		if (ibv_get_async_event(ctx, &e))
			return snprintf(msg, len, "FAIL: ibv_get_async_event: %s", strerror(errno)), -1;
		ibv_ack_async_event(&e);
		if (!port_event(e.event_type))
			return snprintf(msg, len, "FAIL: event %s %s", ibv_event_type_str(e.event_type), what), -1;
	}
	return 0;
}

static int srq_setup(int sgid_index, char *msg, size_t len)
{
	int i;

	for (i = 0; i < SRQ_N; i++)
		if (srq_create(i, SRQ_POSTED, sgid_index, msg, len))
			return -1;
	if (srq_arm(SRQ_B, SRQ_LIMIT, msg, len) || srq_send(SRQ_B, 5, msg, len) ||
	    srq_take_limit_event(SRQ_B, "before the dump", msg, len))
		return -1;
	if (srq_arm(SRQ_A, SRQ_LIMIT, msg, len) || srq_send(SRQ_A, 3, msg, len) || srq_send(SRQ_C, 3, msg, len))
		return -1;
	if (srq_arm(SRQ_D, SRQ_LIMIT, msg, len) || srq_send(SRQ_D, 5, msg, len))
		return -1;
	if (!async_event_ready(5000))
		return snprintf(msg, len, "FAIL: no limit event queued for SRQ D"), -1;
	if (srq_check_limit(SRQ_A, SRQ_LIMIT, "before the dump", msg, len) ||
	    srq_check_limit(SRQ_B, 0, "before the dump", msg, len) ||
	    srq_check_limit(SRQ_C, 0, "before the dump", msg, len) ||
	    srq_check_limit(SRQ_D, 0, "before the dump", msg, len))
		return -1;
	return 0;
}

/*
 * After restore: the limits as dumped; D's queued event first; A fires on
 * its 5th receive, and a receive posted now completes after the 3 still
 * posted; B, C and D stay silent; then a new SRQ fires its own limit.
 */
static int srq_check(int sgid_index, char *msg, size_t len)
{
	if (srq_check_limit(SRQ_A, SRQ_LIMIT, "after restore", msg, len) ||
	    srq_check_limit(SRQ_B, 0, "after restore", msg, len) ||
	    srq_check_limit(SRQ_C, 0, "after restore", msg, len) ||
	    srq_check_limit(SRQ_D, 0, "after restore", msg, len))
		return -1;
	if (srq_take_limit_event(SRQ_D, "queued before the dump", msg, len))
		return -1;
	if (srq_send(SRQ_A, 2, msg, len) || srq_take_limit_event(SRQ_A, "after restore", msg, len))
		return -1;
	if (srq_post(SRQ_A, 1, msg, len) || srq_send(SRQ_A, 4, msg, len))
		return -1;
	if (srq_send(SRQ_B, 1, msg, len) || srq_send(SRQ_C, 5, msg, len) || srq_send(SRQ_D, 1, msg, len))
		return -1;
	if (srq_no_event("after the restored SRQs' receives", msg, len))
		return -1;
	if (srq_create(SRQ_NEW, 2, sgid_index, msg, len) || srq_arm(SRQ_NEW, 2, msg, len) ||
	    srq_send(SRQ_NEW, 1, msg, len) || srq_take_limit_event(SRQ_NEW, "created after restore", msg, len))
		return -1;
	return 0;
}

/* A armed with 3 consumed; B fired with 5 consumed, its event queued. */
static int srq_hops_leave(char *msg, size_t len)
{
	if (srq_arm(SRQ_A, SRQ_LIMIT, msg, len) || srq_send(SRQ_A, 3, msg, len))
		return -1;
	if (srq_arm(SRQ_B, SRQ_LIMIT, msg, len) || srq_send(SRQ_B, 5, msg, len))
		return -1;
	if (!async_event_ready(5000))
		return snprintf(msg, len, "FAIL: no limit event queued for SRQ B"), -1;
	if (srq_check_limit(SRQ_A, SRQ_LIMIT, "left armed", msg, len) ||
	    srq_check_limit(SRQ_B, 0, "left fired", msg, len))
		return -1;
	return 0;
}

static int srq_hops_setup(int sgid_index, char *msg, size_t len)
{
	if (srq_create(SRQ_A, SRQ_POSTED, sgid_index, msg, len) ||
	    srq_create(SRQ_B, SRQ_POSTED, sgid_index, msg, len))
		return -1;
	return srq_hops_leave(msg, len);
}

/*
 * The state srq_hops_leave() left: B's queued event first; A fires on its
 * 5th receive; no other event. Then refill both to SRQ_POSTED and leave
 * them so again. The receives keep their posting order across every hop.
 */
static int srq_hops_check(char *msg, size_t len)
{
	if (srq_check_limit(SRQ_A, SRQ_LIMIT, "after restore", msg, len) ||
	    srq_check_limit(SRQ_B, 0, "after restore", msg, len))
		return -1;
	if (srq_take_limit_event(SRQ_B, "queued before the dump", msg, len))
		return -1;
	if (srq_send(SRQ_A, 2, msg, len) || srq_take_limit_event(SRQ_A, "after restore", msg, len))
		return -1;
	if (srq_no_event("after the restored SRQs' receives", msg, len))
		return -1;
	if (srq_post(SRQ_A, 5, msg, len) || srq_post(SRQ_B, 5, msg, len))
		return -1;
	return srq_hops_leave(msg, len);
}

static void srq_destroy(void)
{
	int i;

	for (i = 0; i <= SRQ_N; i++) {
		if (srqs[i].rx)
			ibv_destroy_qp(srqs[i].rx);
		if (srqs[i].tx)
			ibv_destroy_qp(srqs[i].tx);
		if (srqs[i].srq)
			ibv_destroy_srq(srqs[i].srq);
	}
}

static void on_sig(int sig)
{
	if (sig == SIGUSR1)
		want_check = 1;
	else if (sig == SIGUSR2)
		want_state = 1;
	else
		terminate = 1;
}

int main(int argc, char **argv)
{
	struct ibv_device **list;
	struct sigaction sa = { .sa_handler = on_sig };
	sigset_t block, wait;
	char msg[160];
	int i, n, st;

	if (argc == 5 && !strcmp(argv[4], "rnr-held"))
		rnr_held = 1;
	else if (argc == 5 && !strcmp(argv[4], "comm-est"))
		comm_est = 1;
	else if (argc == 5 && !strcmp(argv[4], "comp-channel"))
		comp_channel = 1;
	else if (argc == 5 && !strcmp(argv[4], "close-async"))
		close_async = 1;
	else if (argc == 5 && !strcmp(argv[4], "srq"))
		srq_mode = 1;
	else if (argc == 5 && !strcmp(argv[4], "srq-hops"))
		srq_hops = 1;
	else if (argc != 4)
		return fprintf(stderr,
			       "usage: %s <ibdev> <status> <sgid_index> [rnr-held|comm-est|comp-channel|close-async|srq|srq-hops]\n",
			       argv[0]),
		       2;
	status_path = argv[2];

	list = ibv_get_device_list(&n);
	for (i = 0; list && i < n; i++)
		if (!strcmp(ibv_get_device_name(list[i]), argv[1]))
			ctx = ibv_open_device(list[i]);
	if (!ctx)
		return fprintf(stderr, "cannot open %s\n", argv[1]), 2;
	pd = ibv_alloc_pd(ctx);
	if (pd && comp_channel) {
		channel = ibv_create_comp_channel(ctx);
		if (!channel)
			return fprintf(stderr, "comp channel: %s\n", strerror(errno)), 2;
	}
	cq = pd ? ibv_create_cq(ctx, 16, NULL, channel, 0) : NULL;
	if (cq) {
		struct ibv_qp_init_attr qia = {
			.send_cq = cq,
			.recv_cq = cq,
			.qp_type = IBV_QPT_RC,
			.cap = { .max_send_wr = 8, .max_recv_wr = 8, .max_send_sge = 1, .max_recv_sge = 1 },
		};
		qp = ibv_create_qp(pd, &qia);
	}
	if (!qp)
		return fprintf(stderr, "pd/cq/qp: %s\n", strerror(errno)), 2;
	if (connect_qp(qp, qp->qp_num, atoi(argv[3]), true))
		return 2;
	if (exchange(msg, sizeof(msg))) {
		fprintf(stderr, "pre-dump exchange: %s\n", msg);
		status("%s (before dump)", msg);
		return 2;
	}
	if (rnr_held && post(false, true, msg, sizeof(msg))) {
		fprintf(stderr, "held send: %s\n", msg);
		status("%s (before dump)", msg);
		return 2;
	}
	if (comm_est && raise_comm_est(atoi(argv[3]), msg, sizeof(msg))) {
		fprintf(stderr, "comm-est: %s\n", msg);
		status("%s (before dump)", msg);
		return 2;
	}
	if (comp_channel && queue_comp_event(atoi(argv[3]), msg, sizeof(msg))) {
		fprintf(stderr, "comp-channel: %s\n", msg);
		status("%s (before dump)", msg);
		return 2;
	}
	if ((srq_mode && srq_setup(atoi(argv[3]), msg, sizeof(msg))) ||
	    (srq_hops && srq_hops_setup(atoi(argv[3]), msg, sizeof(msg)))) {
		fprintf(stderr, "srq: %s\n", msg);
		status("%s (before dump)", msg);
		return 2;
	}
	if (close_async && close(ctx->async_fd)) {
		fprintf(stderr, "close async fd: %s\n", strerror(errno));
		status("FAIL: close async fd (before dump)");
		return 2;
	}

	/* Signals stay blocked except inside sigsuspend(), so none is lost between checks. */
	sigemptyset(&block);
	sigaddset(&block, SIGUSR1);
	sigaddset(&block, SIGUSR2);
	sigaddset(&block, SIGTERM);
	sigaddset(&block, SIGINT);
	sigprocmask(SIG_BLOCK, &block, &wait);
	sigdelset(&wait, SIGUSR1);
	sigdelset(&wait, SIGUSR2);
	sigdelset(&wait, SIGTERM);
	sigdelset(&wait, SIGINT);
	sigaction(SIGUSR1, &sa, NULL);
	sigaction(SIGUSR2, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);

	printf("READY pid=%d qpn=0x%x sgid_index=%s\n", getpid(), qp->qp_num, argv[3]);
	fflush(stdout);
	status("READY");

	while (!terminate) {
		if (want_state) {
			want_state = 0;
			status("STATE %d", qp_state());
		}
		if (want_check) {
			want_check = 0;
			st = qp_state();
			if (st != IBV_QPS_RTS)
				status("FAIL: QP state %d, want RTS (%d)", st, IBV_QPS_RTS);
			else if (comm_est && read_comm_est(msg, sizeof(msg)))
				status("%s", msg);
			else if (comp_channel && check_comp_events(msg, sizeof(msg)))
				status("%s", msg);
			else if (srq_mode && srq_check(atoi(argv[3]), msg, sizeof(msg)))
				status("%s", msg);
			else if (srq_hops && srq_hops_check(msg, sizeof(msg)))
				status("%s", msg);
			else if (post(true, !rnr_held, msg, sizeof(msg)))
				status("%s", msg);
			else
				status("OK");
			rnr_held = 0;
			comm_est = 0;
			comp_channel = 0;
			srq_mode = 0;
		}
		if (!terminate && !want_state && !want_check)
			sigsuspend(&wait);
	}
	if (est_tx)
		ibv_destroy_qp(est_tx);
	if (est_rx)
		ibv_destroy_qp(est_rx);
	if (est_cq)
		ibv_destroy_cq(est_cq);
	srq_destroy();
	ibv_destroy_qp(qp);
	ibv_destroy_cq(cq);
	if (channel)
		ibv_destroy_comp_channel(channel);
	ibv_dealloc_pd(pd);
	ibv_close_device(ctx);
	status("EXITED");
	return 0;
}
