// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* THE MASTER KEEPS ITS CADENCE WHEN THE SYSTEM CLOCK IS SET.
 *
 * The launch-time backend works in CLOCK_TAI, and that clock follows every set of the
 * system time. Set back by N seconds, the pacer used to sleep for N seconds, and the etf
 * queue refuses a launch time earlier than the last one it released, so nothing left the
 * machine and every box on the segment lost its master.
 *
 * THE INSTRUMENT. The real slot loop (reac_pacer_start) against a simulated machine: the
 * clocks, the sleep and the sends are wrapped at link time, so time is virtual and a run of
 * six seconds takes milliseconds, needs no privilege and gives the same answer every time.
 * The queue is a model of sch_etf: it refuses a launch time that has passed or that is
 * earlier than the last one it released, drops a frame with no launch time, and releases a
 * frame one delta before its launch time. What is judged is the WIRE: when each frame left,
 * and with which counter.
 *
 * Arms: A control, no step. B set back, nobody renews the queue. C set back, the queue
 * renewed, and a renewal that answers another hold. D set forward. E set back twice.
 * F set back by less than a lead. G a live rate change: the launch grid takes the new
 * pace, with the clock left alone and with the queue on hold. H set back while the daemon
 * forbids the way past the queue. I the machine stalls: neither the thread nor the
 * queue's release timer runs. J the thread alone is late, and the queue goes on.
 * K the card launches: a frame is on the wire at the same moment after the wake as in arm A,
 * and a stall shorter than the launch offset is not heard. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include <linux/if_packet.h>
#include <linux/net_tstamp.h>

#include <reac/reac.h>
#include <reac/reac_master.h>
#include <reac/transport/reac_etf_qdisc.h>
#include <reac/transport/reac_pacer.h>

#include "reac_etf.h"
#include "reac_handle_priv.h"

static int fails;
static const char *arm = "?";
#define CHK(c, ...) do { \
	if (!(c)) { fails++; fprintf(stderr, "FAIL [%s] %s:%d: %s: ", arm, __FILE__, __LINE__, #c); \
	            fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } \
} while (0)

#define MS       1000000ull
#define SEC      1000000000ull
#define LEAD_US  REAC_ETF_LEAD_US_DEFAULT
#define DELTA    ((uint64_t)REAC_ETF_QDISC_DELTA_NS)
#define SEND_NS  15000u            /* what one slot's work costs */
#define T0       (100 * SEC)       /* the monotonic clock at the start of a run */

/* ---- the machine ----------------------------------------------------------- */

enum { NOT_PAST = 1, PAST };
enum { RENEW_THIS = 1, RENEW_OTHER };  /* which hold the pacer is told about */

struct action {
	uint64_t at;                   /* monotonic, from the start of the run */
	int64_t  step;                 /* added to the system clock */
	int      rate_hz;              /* a live rate change is asked for */
	int      renew;                /* the queue is replaced and the pacer told: RENEW_* */
	int      bypass;               /* the daemon: NOT_PAST the queue, or PAST again */
	uint64_t stall;                /* nothing on the machine runs for this long */
	uint64_t late;                 /* the pacing thread alone does not */
};

static struct {
	struct reac_pacer *p;
	uint64_t now;                  /* CLOCK_MONOTONIC */
	int64_t  tai_off;              /* CLOCK_TAI - CLOCK_MONOTONIC */
	uint64_t end;
	const struct action *act;
	int      n_act, i_act;
	/* the queue */
	struct { uint64_t launch, woke; uint16_t counter; } q[512];
	unsigned qn;
	uint64_t last;                 /* the last launch time released */
	int      bypass;
	int      hw;                   /* the card launches: it has the frame at once, and sends
	                                * it at the launch time with the machine stalled or not */
	int64_t  card_off;             /* the card's own clock: no set of the system one moves it */
	unsigned refused;
	uint64_t woke;                 /* the thread's last wake */
	uint64_t way_min, way_max;     /* from the wake to the wire, for a queued frame */
	uint64_t ahead_max;            /* the longest hand-down before a launch time */
	uint32_t hold;                 /* reac_pacer_launch_queue_stale at the renewal */
	/* the wire */
	uint64_t frames, wire_last, gap_max, gap_max_at;
	uint64_t gap_min;
	uint16_t top;                  /* the newest counter seen */
	unsigned old;                  /* frames whose counter is behind the newest one */
	uint64_t old_at;
	uint64_t direct_then;          /* `direct` when the daemon last spoke */
	uint64_t direct, launched, launched_last, direct_last;
	uint64_t dropped;              /* slots the pacer says it gave up */
	uint64_t mark;                 /* gaps are judged from here on */
} M;

static uint64_t tai_now(void) { return (uint64_t)((int64_t)M.now + M.tai_off); }

static void wire(uint64_t t, uint16_t counter, int direct)
{
	if (M.frames && t >= M.mark && M.wire_last >= M.mark) {
		uint64_t gap = t - M.wire_last;
		if (gap > M.gap_max) {
			M.gap_max = gap;
			M.gap_max_at = t - T0;
		}
		if (gap < M.gap_min)
			M.gap_min = gap;
	}
	if (M.frames && (int16_t)(uint16_t)(counter - M.top) <= 0) {
		M.old++;
		M.old_at = t - T0;
	} else {
		M.top = counter;
	}
	M.frames++;
	M.wire_last = t;
	if (direct) {
		M.direct++;
		M.direct_last = t - T0;
	} else {
		M.launched++;
		M.launched_last = t - T0;
	}
}

/* Release what is due up to the monotonic instant `to`, in order of launch time. */
static void queue_run(uint64_t to)
{
	while (M.qn) {
		unsigned k = 0;
		for (unsigned i = 1; i < M.qn; i++)
			if (M.q[i].launch < M.q[k].launch)
				k = i;
		int64_t due = M.hw ? (int64_t)M.q[k].launch - M.card_off
		                   : (int64_t)(M.q[k].launch - DELTA) - M.tai_off;
		if (due > (int64_t)to)
			return;
		uint64_t t = M.hw || due > (int64_t)M.now ? (uint64_t)due : M.now;
		uint64_t launch = M.q[k].launch;
		uint64_t woke = M.q[k].woke;
		uint16_t counter = M.q[k].counter;
		M.q[k] = M.q[--M.qn];
		if (!M.hw && launch < (uint64_t)((int64_t)t + M.tai_off)) {
			M.refused++;             /* it expired while it was queued */
			continue;
		}
		M.last = launch;
		if (t >= M.mark) {
			uint64_t way = t - woke;
			M.way_min = way < M.way_min ? way : M.way_min;
			M.way_max = way > M.way_max ? way : M.way_max;
		}
		wire(t, counter, 0);
	}
}

static void act_run(void)
{
	const struct action *a = &M.act[M.i_act++];
	M.tai_off += a->step;
	M.now += a->stall;
	if (a->late) {
		queue_run(M.now + a->late);
		M.now += a->late;
	}
	if (a->bypass) {
		reac_pacer_launch_queue_bypass(M.p, a->bypass == PAST);
		M.direct_then = M.direct;
	}
	if (a->rate_hz)
		reac_pacer_request_rate(M.p, a->rate_hz);
	if (a->renew) {
		M.hold = reac_pacer_launch_queue_stale(M.p);
		M.qn = 0;
		M.last = 0;
		reac_pacer_launch_queue_renewed(M.p, a->renew == RENEW_OTHER ? M.hold + 1 : M.hold);
	}
}

static void advance(uint64_t to)
{
	while (M.i_act < M.n_act && T0 + M.act[M.i_act].at <= to) {
		uint64_t at = T0 + M.act[M.i_act].at;
		if (at > M.now) {
			queue_run(at);
			M.now = at;
		}
		act_run();
	}
	queue_run(to);
	if (to > M.now)
		M.now = to;
	if (M.now >= M.end)
		atomic_store_explicit(&M.p->running, 0, memory_order_release);
}

/* ---- the doors the loop uses ------------------------------------------------ */

int __real_clock_gettime(clockid_t c, struct timespec *ts);
int __wrap_clock_gettime(clockid_t c, struct timespec *ts);
int __wrap_clock_gettime(clockid_t c, struct timespec *ts)
{
	if (!M.p)
		return __real_clock_gettime(c, ts);
	uint64_t v = c == CLOCK_TAI ? tai_now() : M.now;
	ts->tv_sec = (time_t)(v / SEC);
	ts->tv_nsec = (long)(v % SEC);
	return 0;
}

int __wrap_clock_nanosleep(clockid_t c, int flags, const struct timespec *d, struct timespec *r);
int __wrap_clock_nanosleep(clockid_t c, int flags, const struct timespec *d, struct timespec *r)
{
	(void)r;
	if (flags != TIMER_ABSTIME)
		abort();
	uint64_t want = (uint64_t)d->tv_sec * SEC + (uint64_t)d->tv_nsec;
	/* In pieces, so that a clock set during the sleep moves the end of a sleep on it. */
	while (atomic_load_explicit(&M.p->running, memory_order_acquire)) {
		int64_t left = (int64_t)(want - (c == CLOCK_TAI ? tai_now() : M.now));
		if (left <= 0)
			break;
		advance(M.now + (left > 50000 ? 50000ull : (uint64_t)left));
	}
	M.woke = M.now;
	return 0;
}

static ssize_t emit(const uint8_t *f, size_t n, const uint64_t *launch)
{
	uint16_t counter = (uint16_t)(f[REAC_HDR_COUNTER_OFF] | f[REAC_HDR_COUNTER_OFF + 1] << 8);
	advance(M.now + SEND_NS);
	if (M.bypass) {
		wire(M.now, counter, 1);
	} else if (!launch || *launch < tai_now() || *launch < M.last || M.qn >= 512) {
		M.refused++;
	} else {
		if (*launch - tai_now() > M.ahead_max)
			M.ahead_max = *launch - tai_now();
		M.q[M.qn].launch = *launch;
		M.q[M.qn].woke = M.woke;
		M.q[M.qn++].counter = counter;
	}
	return (ssize_t)n;
}

ssize_t __wrap_sendto(int fd, const void *b, size_t n, int fl, const struct sockaddr *a, socklen_t al);
ssize_t __wrap_sendto(int fd, const void *b, size_t n, int fl, const struct sockaddr *a, socklen_t al)
{
	(void)fd; (void)fl; (void)a; (void)al;
	return emit(b, n, NULL);
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *m, int fl);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *m, int fl)
{
	(void)fd; (void)fl;
	uint64_t launch = 0;
	int have = 0;
	for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR((struct msghdr *)m, c))
		if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TXTIME) {
			memcpy(&launch, CMSG_DATA(c), sizeof launch);
			have = 1;
		}
	return emit(m->msg_iov[0].iov_base, m->msg_iov[0].iov_len, have ? &launch : NULL);
}

int __wrap_setsockopt(int fd, int lvl, int opt, const void *v, socklen_t n);
int __wrap_setsockopt(int fd, int lvl, int opt, const void *v, socklen_t n)
{
	(void)fd;
	if (lvl == SOL_PACKET && opt == PACKET_QDISC_BYPASS && n == sizeof(int))
		memcpy(&M.bypass, v, sizeof(int));
	return 0;
}

ssize_t __wrap_recv(int fd, void *b, size_t n, int fl);
ssize_t __wrap_recv(int fd, void *b, size_t n, int fl)
{
	(void)fd; (void)b; (void)n; (void)fl;
	errno = EAGAIN;
	return -1;
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *m, int fl);
ssize_t __wrap_recvmsg(int fd, struct msghdr *m, int fl)
{
	(void)fd; (void)m; (void)fl;
	errno = EAGAIN;
	return -1;
}

/* ---- one run ---------------------------------------------------------------- */

static char said[8192];
static int hardware;                   /* the next runs are on a card that launches */

/* The gaps on the wire are judged from 100 ms on: the first lead is the start-up. */
static void run(const char *name, const struct action *act, int n_act, uint64_t length)
{
	static const uint8_t us[6] = { 0x00, 0x40, 0xab, 0x01, 0x02, 0x03 };
	const int fps = 8000;
	struct reac_pacer *p = calloc(1, sizeof *p);
	arm = name;
	int fd = open("/dev/null", O_RDWR);
	if (!p || fd < 0 || !(p->handle = reac_handle_adopt(fd)) ||
	    reac_frame_ring_init(&p->ring, 64, REAC_PACER_SLOT_SZ) != 0) {
		CHK(0, "the pacer could not be built");
		exit(1);
	}
	memcpy(p->src, us, 6);
	p->fps = fps;
	p->cpu = -1;
	p->period_ns = reac_pacer_period_ns(fps);
	p->slot_period_ns = p->period_ns;
	p->handle->etf_on = 1;
	p->handle->etf_lead_ns = hardware ? reac_etf_hw_launch_ns(LEAD_US) : LEAD_US * 1000u;
	p->handle->etf_release_ns = hardware ? REAC_ETF_HW_ROOM_NS : REAC_ETF_QDISC_DELTA_NS;
	struct reac_console_cfg idle = REAC_CONSOLE_CFG_IDLE;
	reac_master_init(&p->master, us, &idle, fps);

	memset(&M, 0, sizeof M);
	M.now = T0;
	M.hw = hardware;
	M.tai_off = (int64_t)(1700000000ull * SEC);
	M.card_off = M.tai_off;
	M.end = T0 + length;
	M.act = act;
	M.n_act = n_act;
	M.mark = T0 + 100 * MS;
	M.gap_min = M.way_min = UINT64_MAX;
	M.p = p;
	if (reac_pacer_start(p) != 0) {
		CHK(0, "the pacer thread did not start");
		exit(1);
	}
	pthread_join(p->thread, NULL);

	memset(said, 0, sizeof said);
	FILE *o = fmemopen(said, sizeof said - 1, "w");
	if (o) {
		reac_pacer_log_drain(p, o);
		fclose(o);
	}
	M.dropped = atomic_load_explicit(&p->slots_dropped, memory_order_relaxed);
	M.p = NULL;
	printf("  %-34s %6llu frames, gap %5llu..%-10llu ns, %u behind the count, %u refused, "
	       "%llu sent directly\n", name, (unsigned long long)M.frames,
	       (unsigned long long)M.gap_min, (unsigned long long)M.gap_max, M.old, M.refused,
	       (unsigned long long)M.direct);
	reac_pacer_close(p);
	free(p);
}

#define PERIOD 125000ull
/* The frames that are in the queue when the clock is set: one goes in a lead before its
 * launch time and leaves a delta before it. The span is no whole number of slots, so
 * one more can be part way at each end. */
#define LEAD_SLOTS ((LEAD_US * 1000ull - DELTA) / PERIOD + 2)

int main(void)
{
	printf("test_pacer_clock_step: the cadence on the wire when the system clock is set\n");

	run("A control", NULL, 0, 6 * SEC);
	CHK(M.frames >= 47970, "%llu frames in 6 s", (unsigned long long)M.frames);
	const uint64_t undisturbed = M.frames;
	CHK(M.gap_max <= PERIOD + 1000, "the longest gap is %llu ns", (unsigned long long)M.gap_max);
	CHK(M.old == 0 && M.refused == 0 && M.direct == 0, "every frame is launched, in order");
	CHK(M.ahead_max <= 2500000, "a frame waits %llu ns for its launch time: latency",
	    (unsigned long long)M.ahead_max);
	CHK(!strstr(said, "system clock"), "nothing is said about the clock: %s", said);

	{
		/* The old frames are the ones that were queued: they leave when the clock has
		 * caught up, in the cadence, and there are never more than one lead of them. */
		static const struct action a[] = { { .at = 1 * SEC + 70000, .step = -3 * (int64_t)SEC } };
		run("B back 3 s", a, 1, 6 * SEC);
		CHK(M.gap_max <= 2 * PERIOD + 50000, "the longest gap is %llu ns, at %llu ms",
		    (unsigned long long)M.gap_max, (unsigned long long)(M.gap_max_at / MS));
		CHK(M.frames >= 47970 && M.frames <= undisturbed + 8, "%llu frames in 6 s",
		    (unsigned long long)M.frames);
		CHK(M.old >= LEAD_SLOTS - 3 && M.old <= LEAD_SLOTS, "%u old frames", M.old);
		CHK(M.old_at < 4 * SEC + 5 * MS, "the last one at %llu ms",
		    (unsigned long long)(M.old_at / MS));
		CHK(M.refused == 0, "%u refused", M.refused);
		CHK(M.direct_last < 4 * SEC + 5 * MS && M.launched_last > 5900 * MS,
		    "launch times are used again when they are valid (last direct %llu ms)",
		    (unsigned long long)(M.direct_last / MS));
		CHK(strstr(said, "system clock was set back by 3.00") != NULL, "said: %s", said);
		CHK(strstr(said, "launch times are used again") != NULL, "said: %s", said);
	}
	{
		static const struct action a[] = {
			{ .at = 1 * SEC + 70000, .step = -3 * (int64_t)SEC },
			{ .at = 1 * SEC + 80 * MS, .renew = RENEW_THIS },
		};
		run("C back 3 s, queue renewed", a, 2, 6 * SEC);
		CHK(M.hold == 1, "the queue reads as stale while it is held");
		CHK(M.old == 0, "%u old frames", M.old);
		CHK(M.gap_max <= 2 * PERIOD + 50000, "the longest gap is %llu ns, at %llu ms",
		    (unsigned long long)M.gap_max, (unsigned long long)(M.gap_max_at / MS));
		CHK(M.frames >= 47950, "%llu frames in 6 s", (unsigned long long)M.frames);
		CHK(M.refused == 0, "%u refused", M.refused);
		CHK(M.direct_last < 1 * SEC + 85 * MS, "last direct %llu ms",
		    (unsigned long long)(M.direct_last / MS));
	}
	{
		static const struct action a[] = {
			{ .at = 1 * SEC + 70000, .step = -3 * (int64_t)SEC },
			{ .at = 1 * SEC + 80 * MS, .renew = RENEW_OTHER },
		};
		run("C renewal of another hold", a, 2, 3 * SEC);
		CHK(M.hold == 1 && M.launched_last < 1 * SEC + 5 * MS,
		    "it does not end this hold (last launch %llu ms)",
		    (unsigned long long)(M.launched_last / MS));
	}
	{
		static const struct action a[] = { { .at = 1 * SEC + 70000, .step = 3 * (int64_t)SEC } };
		run("D forward 3 s", a, 1, 6 * SEC);
		CHK(M.gap_max <= 2 * LEAD_US * 1000ull, "the longest gap is %llu ns",
		    (unsigned long long)M.gap_max);
		CHK(M.old == 0, "%u old frames", M.old);
		CHK(M.refused <= LEAD_SLOTS + 2, "%u refused", M.refused);
		CHK(M.direct == 0, "%llu sent directly", (unsigned long long)M.direct);
	}
	{
		static const struct action a[] = {
			/* 3 s in all: the counter is 16 bits, and 4.1 s of slots are half of it. */
			{ .at = 1 * SEC + 70000, .step = -2 * (int64_t)SEC },
			{ .at = 2 * SEC + 31000, .step = -1 * (int64_t)SEC },
		};
		run("E back 2 s, then 1 s", a, 2, 6 * SEC);
		CHK(M.gap_max <= 2 * PERIOD + 50000, "the longest gap is %llu ns, at %llu ms",
		    (unsigned long long)M.gap_max, (unsigned long long)(M.gap_max_at / MS));
		CHK(M.old <= LEAD_SLOTS + 1, "%u old frames", M.old);
		CHK(M.direct_last > 3900 * MS && M.direct_last < 4 * SEC + 5 * MS, "last direct %llu ms",
		    (unsigned long long)(M.direct_last / MS));
		CHK(M.refused == 0, "%u refused", M.refused);
	}
	{
		static const struct action a[] = { { .at = 1 * SEC + 70000, .step = -1 * (int64_t)MS } };
		run("F back 1 ms", a, 1, 3 * SEC);
		CHK(M.gap_max <= 1 * MS + PERIOD + 1000, "the longest gap is %llu ns",
		    (unsigned long long)M.gap_max);
		CHK(M.old == 0 && M.refused == 0 && M.direct == 0, "the launch grid waits for it");
	}

	{
		/* 96 kHz to 48 kHz: 8000 frames a second become 4000. */
		static const struct action a[] = { { .at = 1 * SEC + 70000, .rate_hz = 48000 } };
		run("G 96 kHz to 48 kHz", a, 1, 3 * SEC);
		CHK(M.frames >= 15950 && M.frames <= 16030, "%llu frames: 1 s at 8000 and 2 s at 4000",
		    (unsigned long long)M.frames);
		CHK(M.gap_max <= 2 * PERIOD + 50000, "the longest gap is %llu ns",
		    (unsigned long long)M.gap_max);
		CHK(M.refused == 0, "%u refused", M.refused);
	}
	{
		static const struct action a[] = {
			{ .at = 1 * SEC + 70000, .step = -1 * (int64_t)SEC },
			{ .at = 1 * SEC + 500 * MS, .rate_hz = 48000 },
		};
		run("G the same during a hold", a, 2, 4 * SEC);
		CHK(M.frames >= 21950 && M.frames <= 22040, "%llu frames: 1.5 s at 8000, 2.5 s at 4000",
		    (unsigned long long)M.frames);
		CHK(M.launched_last > 3900 * MS, "launch times are used again");
		CHK(M.refused == 0, "%u refused", M.refused);
	}

	{
		/* A port that a drop at the device's egress keeps silent: a frame past the queue
		 * is past the drop as well. Forbidden before the clock is set, allowed later. */
		static const struct action a[] = {
			{ .at = 500 * MS, .bypass = NOT_PAST },
			{ .at = 1 * SEC + 70000, .step = -3 * (int64_t)SEC },
			{ .at = 2 * SEC + 70000, .bypass = PAST },
		};
		run("H back 3 s on a silent port", a, 3, 6 * SEC);
		CHK(M.direct_then == 0, "%llu frames went past the queue",
		    (unsigned long long)M.direct_then);
		CHK(M.direct >= 15990 && M.direct <= 16010, "%llu sent directly in the 2 s after that",
		    (unsigned long long)M.direct);
		CHK(M.launched_last > 5900 * MS, "launch times are used again");
	}
	{
		/* Forbidden while the hold is already in force, and the queue renewed after. */
		static const struct action a[] = {
			{ .at = 1 * SEC + 70000, .step = -3 * (int64_t)SEC },
			{ .at = 1 * SEC + 500 * MS, .bypass = NOT_PAST },
			{ .at = 2 * SEC, .renew = RENEW_THIS },
		};
		run("H silenced during the hold", a, 3, 3 * SEC);
		CHK(M.direct <= M.direct_then + 1, "%llu frames went past the queue after that",
		    (unsigned long long)(M.direct - M.direct_then));
		CHK(M.direct_then > 3900 && M.old == 0, "%llu before it, %u old",
		    (unsigned long long)M.direct_then, M.old);
		CHK(M.launched_last > 2900 * MS, "launch times are used again");
	}

	{
		/* The longest stall that costs nothing. The frames go out late, and all go out. */
		static const struct action a[] = { { .at = 1 * SEC + 70000, .stall = 1200000 } };
		run("I stalled for 1.2 ms", a, 1, 3 * SEC);
		CHK(M.refused == 0, "%u frames lost", M.refused);
		CHK(M.old == 0, "%u old frames", M.old);
		CHK(M.gap_max <= 1200000 + 2 * PERIOD, "the longest gap is %llu ns",
		    (unsigned long long)M.gap_max);
		CHK(M.frames >= 23975, "%llu frames in 3 s", (unsigned long long)M.frames);
	}
	{
		/* The limit: a longer stall does lose what it passes, so the arm above can. */
		static const struct action a[] = { { .at = 1 * SEC + 70000, .stall = 3 * MS } };
		run("I stalled for 3 ms", a, 1, 3 * SEC);
		CHK(M.refused > 0 && M.refused <= LEAD_SLOTS, "%u frames lost", M.refused);
		CHK(M.launched_last > 2900 * MS, "the cadence goes on");
	}
	{
		/* Late by more than (lead - delta): handed down inside delta, the queue sends it
		 * at once. Every slot is still sent, so the grid must not be re-based. */
		static const struct action a[] = { { .at = 1 * SEC + 70000, .late = 2 * MS } };
		run("J the thread is 2 ms late", a, 1, 3 * SEC);
		CHK(M.refused == 0, "%u refused", M.refused);
		CHK(M.dropped == 0, "%llu slots given up", (unsigned long long)M.dropped);
		CHK(M.frames >= 23975, "%llu frames in 3 s", (unsigned long long)M.frames);
		CHK(M.gap_max <= 2 * MS - (LEAD_US * 1000ull - DELTA) + 3 * PERIOD,
		    "the longest gap is %llu ns", (unsigned long long)M.gap_max);
	}
	{
		/* Past the whole lead the launch times are over: re-based, not refused one by one. */
		static const struct action a[] = { { .at = 1 * SEC + 70000, .late = 4 * MS } };
		run("J the thread is 4 ms late", a, 1, 3 * SEC);
		CHK(M.refused <= 1, "%u refused", M.refused);
		CHK(M.dropped > 0, "the slots given up are counted");
		CHK(M.launched_last > 2900 * MS, "the cadence goes on");
	}

	hardware = 1;
	{
		/* The same wake, the same moment on the wire: the card may not add latency. */
		hardware = 0;
		run("K the kernel launches", NULL, 0, 3 * SEC);
		uint64_t sw_min = M.way_min, sw_max = M.way_max;
		hardware = 1;
		run("K the card launches", NULL, 0, 3 * SEC);
		printf("  wake to wire: software %llu..%llu ns, hardware %llu..%llu ns\n",
		       (unsigned long long)sw_min, (unsigned long long)sw_max,
		       (unsigned long long)M.way_min, (unsigned long long)M.way_max);
		CHK(sw_max && M.way_min == sw_min && M.way_max == sw_max, "the wire time after the wake "
		    "differs: software %llu..%llu ns, hardware %llu..%llu ns",
		    (unsigned long long)sw_min, (unsigned long long)sw_max,
		    (unsigned long long)M.way_min, (unsigned long long)M.way_max);
		CHK(M.refused == 0 && M.gap_max <= PERIOD + 1000, "%u refused, the longest gap is "
		    "%llu ns", M.refused, (unsigned long long)M.gap_max);
	}
	{
		/* Within the launch offset the card has the frames and the wire does not notice. */
		static const struct action a[] = { { .at = 1 * SEC + 70000, .stall = 1000000 } };
		run("K stalled for 1 ms", a, 1, 3 * SEC);
		CHK(M.refused == 0 && M.dropped == 0, "%u refused, %llu given up", M.refused,
		    (unsigned long long)M.dropped);
		CHK(M.gap_max <= PERIOD + 1000, "the longest gap is %llu ns",
		    (unsigned long long)M.gap_max);
	}
	{
		/* The limit: past it the owed slots are given up and counted, by a budget that is
		 * the launch offset and not the lead (9 slots at 8000 fps, not 19). */
		static const struct action a[] = { { .at = 1 * SEC + 70000, .stall = 1400000 } };
		run("K stalled for 1.4 ms", a, 1, 3 * SEC);
		CHK(M.refused <= 1, "%u refused one by one instead of re-based", M.refused);
		CHK(M.dropped > 0, "the slots given up are counted");
		CHK(M.launched_last > 2900 * MS, "the cadence goes on");
	}
	{
		/* The clock set back and right again: launch times resume near now, not one
		 * software delta away, which would be a longer silence. */
		static const struct action a[] = { { .at = 1 * SEC, .step = -3 * (int64_t)SEC },
		                                   { .at = 2 * SEC, .step = 3 * (int64_t)SEC } };
		run("K set back 3 s and forward", a, 2, 4 * SEC);
		CHK(M.launched_last > 3900 * MS, "launch times resume");
		CHK(M.gap_max <= REAC_ETF_HW_ROOM_NS + 2 * PERIOD, "the longest gap is %llu ns",
		    (unsigned long long)M.gap_max);
	}

	if (fails) {
		printf("test_pacer_clock_step: %d FAILED\n", fails);
		return 1;
	}
	printf("OK: the wire keeps its cadence through every set of the system clock\n");
	return 0;
}
