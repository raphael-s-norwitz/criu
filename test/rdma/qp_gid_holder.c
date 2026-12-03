// SPDX-License-Identifier: GPL-2.0
/*
 * INTERNAL VALIDATION ONLY -- drop before upstream PR.
 *
 * Self-loop RC QP holder for run_vfmig_qp_traffic_cr.sh.
 *
 *   qp_gid_holder <ibdev> <status_path> <sgid_index>
 *                 [rnr-held|comm-est|comp-channel|close-async]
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
 * dump must refuse. Writes "READY" once that worked, then waits:
 *
 *   SIGUSR2  write "STATE <n>" (ibv_query_qp), touching nothing else
 *   SIGUSR1  check the QP is still RTS; with "comm-est", read the async
 *            events: the first must be the RTR QP's COMM_EST, and any
 *            others PORT_ERR or PORT_ACTIVE;
 *            with "comp-channel", read the queued CQ event, which must be
 *            the second CQ's and the only one, then exchange a SEND and
 *            wait for the main CQ's event; then post the held send's receive and wait for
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
	/* A --leave-running dump bounces the port, which queues PORT_ERR and PORT_ACTIVE behind it. */
	while (async_event_ready(0)) {
		if (ibv_get_async_event(ctx, &e))
			return snprintf(msg, len, "FAIL: ibv_get_async_event: %s", strerror(errno)), -1;
		ibv_ack_async_event(&e);
		if (e.event_type != IBV_EVENT_PORT_ERR && e.event_type != IBV_EVENT_PORT_ACTIVE)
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
	else if (argc != 4)
		return fprintf(stderr,
			       "usage: %s <ibdev> <status> <sgid_index> [rnr-held|comm-est|comp-channel|close-async]\n",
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
			else if (post(true, !rnr_held, msg, sizeof(msg)))
				status("%s", msg);
			else
				status("OK");
			rnr_held = 0;
			comm_est = 0;
			comp_channel = 0;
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
	ibv_destroy_qp(qp);
	ibv_destroy_cq(cq);
	if (channel)
		ibv_destroy_comp_channel(channel);
	ibv_dealloc_pd(pd);
	ibv_close_device(ctx);
	status("EXITED");
	return 0;
}
