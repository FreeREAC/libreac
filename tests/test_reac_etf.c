// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* The ETF pacing backend, at the only three rates the console is ever driven at.
 *
 * WHAT THIS IS FOR. A launch time is ABSOLUTE. The userspace pacer's relative sleep
 * forgives a truncated period — it wakes, sends, and the next deadline is computed
 * from the grid it already holds — but a launch time that is 0.16 ns short is 0.16 ns
 * short of where the qdisc will release it, every slot, forever. At 44.1 kHz that is
 * 21 µs of phase after a minute and a whole slot after four hours. So the first test
 * here is not "does the period look right": it is that launch(n) equals the exact
 * rational grid for every one of 10 s of slots, at 3675, 4000 and 8000 fps.
 *
 * It was RED first, and the red was the naive implementation: advancing by
 * reac_pacer_period_ns(3675) = 272109 ns fails at slot 1 by 1 ns, ends the 10 s
 * window 5 750 ns adrift, and grows from there — a whole slot period of phase after
 * about eight minutes. The control below re-measures that number every run, so the
 * exactness test is never the only thing asserting it.
 *
 * The qdisc probe and the two qdisc doors have their own suite
 * (tests/test_reac_etf_qdisc.c), byte-exact against what iproute2 sends.
 *
 * The refusals are tested through the seam rather than by finding a kernel that
 * lacks SO_TXTIME: a fake setsockopt that refuses, and a TAI offset of 0 handed in.
 * Both are the conditions an operator will actually meet — a container without
 * CAP_NET_ADMIN, and a laptop whose clock nothing has disciplined. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "reac_etf.h"
#include <reac/transport/reac_etf_qdisc.h>   /* REAC_ETF_QDISC_PRIO */

#include <inttypes.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The 30-minute soak has 198 windows, and in 97 % of them the pacing thread's worst
 * oversleep is within this (reac_pacer.h, REAC_CATCHUP_MAX_DEFAULT_US). Restated here, so
 * that a change of delta in the headers is judged against the measurement and not against
 * itself. */
#define COMMON_WAKE_US 1000u

static int fails;
#define CHECK(cond, ...) do { \
	if (!(cond)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
	               printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* The exact grid, computed independently of the implementation: floor(n·10^9/fps).
 * n·10^9 for n = 80000 is 8·10^13, well inside uint64. */
static uint64_t ideal_ns(uint64_t n, unsigned fps)
{
	return (n * 1000000000ull) / fps;
}

/* ---- 1. the launch grid is exact over 10 s, at every pace ------------------ */
static void test_grid_is_exact(int fps)
{
	const uint64_t base = 1757800000000000000ull;   /* an arbitrary TAI instant */
	const uint64_t slots = (uint64_t)fps * 10;      /* 10 s of slots */

	struct reac_etf_grid g;
	CHECK(reac_etf_grid_init(&g, fps, base) == REAC_ETF_OK, "grid_init %d fps refused", fps);
	CHECK(g.launch_ns == base, "slot 0 launch %" PRIu64 " != base %" PRIu64, g.launch_ns, base);

	uint64_t prev = g.launch_ns;
	uint64_t worst_step_err = 0;
	for (uint64_t n = 1; n <= slots; n++) {
		uint64_t t = reac_etf_grid_advance(&g, 0);
		uint64_t want = base + ideal_ns(n, (unsigned)fps);

		/* ZERO DRIFT, to the nanosecond, at every slot — not just at the end.
		 * An implementation that drifts and then snaps back would pass an
		 * endpoint-only check while putting every frame in between on the wrong
		 * instant. */
		CHECK(t == want, "%d fps slot %" PRIu64 ": launch %" PRIu64 " want %" PRIu64
		      " (adrift %" PRId64 " ns)", fps, n, t, want, (int64_t)(t - want));
		if (t != want)
			return;   /* one line per rate is enough; the rest would repeat */

		/* Each step is the quotient or the quotient + 1, never anything else:
		 * the grid paces, it does not batch up a correction and pay it in a jump. */
		uint64_t step = t - prev;
		uint64_t q = 1000000000ull / (unsigned)fps;
		CHECK(step == q || step == q + 1, "%d fps slot %" PRIu64 ": step %" PRIu64
		      " is neither %" PRIu64 " nor %" PRIu64, fps, n, step, q, q + 1);
		if (step > q)
			worst_step_err = step - q;
		prev = t;
	}

	/* And the long-run rate is EXACTLY fps: 10 s of slots span exactly 10^10 ns
	 * where the rate divides it, and floor(10·10^9) where it does not. */
	uint64_t span = g.launch_ns - base;
	CHECK(span == ideal_ns(slots, (unsigned)fps),
	      "%d fps: 10 s of slots spans %" PRIu64 " ns, want %" PRIu64,
	      fps, span, ideal_ns(slots, (unsigned)fps));
	printf("  %4d fps: %" PRIu64 " slots, span %" PRIu64 " ns, drift 0 ns, "
	       "step jitter %" PRIu64 " ns (the remainder, by construction)\n",
	       fps, slots, span, worst_step_err);
}

/* The control for the test above: the NAIVE grid — advance by the rounded period the
 * userspace pacer uses — must FAIL the same check at 44.1 kHz. A drift test that
 * cannot tell a drifting grid from an exact one is not measuring drift. */
static void test_naive_grid_would_drift(void)
{
	const int fps = 3675;
	const long rounded = (long)(1000000000.0 / fps + 0.5);   /* reac_pacer_period_ns */
	const uint64_t slots = (uint64_t)fps * 10;

	uint64_t naive = 0;
	for (uint64_t n = 0; n < slots; n++)
		naive += (uint64_t)rounded;

	uint64_t exact = ideal_ns(slots, fps);
	int64_t drift = (int64_t)naive - (int64_t)exact;
	CHECK(drift != 0, "the naive grid did not drift — this control proves nothing");
	/* The bar is the exactness test's own resolution: the control has to drift by
	 * more than the 1 ns that test can see, or a green there would prove nothing.
	 * It drifts by 5 750 ns, three and a half orders of magnitude clear of it. */
	CHECK(drift > 1000, "the naive grid drifted only %" PRId64 " ns over 10 s; "
	      "the exactness test above could barely have caught it", drift);
	printf("  control: the rounded-period grid is %+" PRId64 " ns adrift after 10 s "
	       "at 3675 fps (%.2f us, %.1f us/min), and a whole slot period out after "
	       "%.0f s\n", drift, drift / 1000.0, drift * 6.0 / 1000.0,
	       272108.0 / (drift / 10.0));
}

/* ---- 2. a steered slot advances by the steer, and does not lose the phase --- */
static void test_steer_does_not_reset_the_remainder(void)
{
	const uint64_t base = 1757800000000000000ull;
	struct reac_etf_grid a, b;
	reac_etf_grid_init(&a, 3675, base);
	reac_etf_grid_init(&b, 3675, base);

	/* Run `a` nominal for 1000 slots. Run `b` the same, but with slot 500 steered
	 * to 272 200 ns by the clock discipline. */
	for (int n = 1; n <= 1000; n++) {
		reac_etf_grid_advance(&a, 0);
		reac_etf_grid_advance(&b, n == 500 ? 272200 : 0);
	}
	int64_t delta = (int64_t)b.launch_ns - (int64_t)a.launch_ns;

	/* The steered slot was 272 200 instead of the 272 108 or 272 109 the nominal
	 * grid would have taken, so the two grids part by that difference and by
	 * NOTHING ELSE. */
	CHECK(delta == 91 || delta == 92, "a single steered slot moved the grid by %"
	      PRId64 " ns; only the steer itself may move it", delta);

	/* THE REMAINDER WAS CARRIED, NOT RESET. A steered slot consumes no remainder,
	 * so `b`'s accumulator is legitimately one nominal step behind `a`'s — what it
	 * must never be is zero, which is what an implementation that re-initialised
	 * the grid on every steer would leave. */
	CHECK(b.frac != 0, "the steered slot reset the remainder accumulator to 0");

	/* And the divergence is BOUNDED: 5000 more nominal slots must not widen it by
	 * one nanosecond. A steer that quietly re-truncated the period would show up
	 * here as a growing gap, which is the whole failure this test exists for. */
	for (int n = 0; n < 5000; n++) {
		reac_etf_grid_advance(&a, 0);
		reac_etf_grid_advance(&b, 0);
	}
	int64_t delta2 = (int64_t)b.launch_ns - (int64_t)a.launch_ns;
	CHECK(delta2 == delta, "5000 slots after one steer the grids are %" PRId64
	      " ns apart, were %" PRId64 " — the steer re-truncated the period",
	      delta2, delta);
	printf("  steer: one steered slot moves the grid by %+" PRId64 " ns, carries the "
	       "remainder (frac %u), and 5000 slots later the gap is still %+" PRId64 " ns\n",
	       delta, b.frac, delta2);
}

/* ---- 3. the backend refuses without SO_TXTIME support ---------------------- */
static int fake_setopt_refuses(int fd, int level, int optname,
                               const void *val, socklen_t len)
{
	(void)fd; (void)level; (void)val; (void)len;
	/* An old kernel answers ENOPROTOOPT for SO_TXTIME; anything else must not be
	 * mistaken for support. */
	if (optname == SO_TXTIME) {
		errno = ENOPROTOOPT;
		return -1;
	}
	return 0;
}

/* The OTHER way SO_TXTIME fails, and it is not the same problem: the option is
 * there and this process may not set it. MEASURED on a remote build node, uid 0 in a container
 * without CAP_NET_ADMIN. */
static int fake_setopt_eperm(int fd, int level, int optname,
                             const void *val, socklen_t len)
{
	(void)fd; (void)level; (void)val; (void)len;
	if (optname == SO_TXTIME) {
		errno = EPERM;
		return -1;
	}
	return 0;
}

static int fake_setopt_accepts_calls;
static int fake_setopt_clockid;
static unsigned fake_setopt_flags;
static int fake_setopt_priority = -1;
static int fake_setopt_accepts(int fd, int level, int optname,
                               const void *val, socklen_t len)
{
	(void)fd;
	if (level == SOL_SOCKET && optname == SO_PRIORITY && len == sizeof(int) && val)
		fake_setopt_priority = *(const int *)val;
	if (optname == SO_TXTIME && len >= 8 && val) {
		const int32_t *p = val;
		fake_setopt_clockid = p[0];
		fake_setopt_flags = (unsigned)p[1];
		fake_setopt_accepts_calls++;
	}
	return 0;
}

static void test_refusals(void)
{
	/* No SO_TXTIME: refused by code, with a TAI offset that is otherwise fine. */
	enum reac_etf_refusal r = reac_etf_socket_arm(-1, 37, fake_setopt_refuses);
	CHECK(r == REAC_ETF_REFUSE_NO_TXTIME,
	      "a kernel without SO_TXTIME gave %d (%s), want REAC_ETF_REFUSE_NO_TXTIME",
	      (int)r, reac_etf_refusal_name(r));

	/* EPERM is a DIFFERENT refusal. Same syscall, same failure return, different
	 * fix — a capability, not a kernel. Collapsing the two would send an operator
	 * after an upgrade they do not need. */
	r = reac_etf_socket_arm(-1, 37, fake_setopt_eperm);
	CHECK(r == REAC_ETF_REFUSE_TXTIME_EPERM,
	      "an EPERM from SO_TXTIME gave %d (%s), want REAC_ETF_REFUSE_TXTIME_EPERM",
	      (int)r, reac_etf_refusal_name(r));
	CHECK(REAC_ETF_REFUSE_TXTIME_EPERM != REAC_ETF_REFUSE_NO_TXTIME,
	      "a capability failure and a missing feature share one code");

	/* TAI offset 0: refused BEFORE the socket is touched, because a clock nobody
	 * has disciplined would put every launch time 37 s from where the qdisc reads
	 * it, and the frames would be dropped as expired. */
	fake_setopt_accepts_calls = 0;
	r = reac_etf_socket_arm(-1, 0, fake_setopt_accepts);
	CHECK(r == REAC_ETF_REFUSE_TAI_UNSET,
	      "a zero TAI offset gave %d (%s), want REAC_ETF_REFUSE_TAI_UNSET",
	      (int)r, reac_etf_refusal_name(r));
	CHECK(fake_setopt_accepts_calls == 0,
	      "the socket was armed before the TAI offset was checked");

	/* The happy path arms CLOCK_TAI in STRICT mode: no SOF_TXTIME_DEADLINE_MODE,
	 * because deadline mode lets the qdisc send EARLY and a slave recovers its word
	 * clock from the interval — early is as wrong as late. */
	fake_setopt_accepts_calls = 0;
	r = reac_etf_socket_arm(-1, 37, fake_setopt_accepts);
	CHECK(r == REAC_ETF_OK, "the armed path gave %d (%s)", (int)r,
	      reac_etf_refusal_name(r));
	CHECK(fake_setopt_accepts_calls == 1, "SO_TXTIME was set %d times, want 1",
	      fake_setopt_accepts_calls);
	CHECK(fake_setopt_clockid == CLOCK_TAI,
	      "SO_TXTIME armed clockid %d, want CLOCK_TAI (%d)", fake_setopt_clockid,
	      (int)CLOCK_TAI);
	CHECK((fake_setopt_flags & 1u) == 0,
	      "SOF_TXTIME_DEADLINE_MODE is set; the qdisc may then release EARLY");
	CHECK((fake_setopt_flags & 2u) != 0,
	      "SOF_TXTIME_REPORT_ERRORS is clear; a dropped frame would vanish silently");
	/* THE HARDWARE FORM'S QUEUE IS CHOSEN BY THE SOCKET'S PRIORITY. mqprio maps
	 * REAC_ETF_QDISC_PRIO to the one traffic class whose hardware queue carries the
	 * offloaded etf; a socket left at priority 0 rides class 1, a queue with no
	 * launch-time qdisc, and every launch time it carries is ignored without a word. */
	CHECK(fake_setopt_priority == (int)REAC_ETF_QDISC_PRIO,
	      "the armed socket's SO_PRIORITY is %d, want REAC_ETF_QDISC_PRIO (%u): its frames "
	      "would ride a queue with no launch-time qdisc", fake_setopt_priority,
	      REAC_ETF_QDISC_PRIO);

	/* Every refusal has a name. A code an operator cannot read is a code they guess. */
	for (int i = REAC_ETF_OK; i <= REAC_ETF_REFUSE_BAD_LEAD; i++)
		CHECK(reac_etf_refusal_name((enum reac_etf_refusal)i)[0] != '\0',
		      "refusal %d has an empty name", i);

	printf("  refusals: no SO_TXTIME and TAI offset 0 both refuse by code; the armed "
	       "socket is CLOCK_TAI, strict mode, errors reported\n");
}

/* ---- 4. the lead is bounded ----------------------------------------------- */
static void test_lead_bounds(void)
{
	CHECK(reac_etf_lead_check(REAC_ETF_LEAD_US_DEFAULT) == REAC_ETF_OK,
	      "the default lead is outside its own bounds");
	CHECK(reac_etf_lead_check(REAC_ETF_LEAD_US_MIN - 1) == REAC_ETF_REFUSE_BAD_LEAD,
	      "a lead under the minimum was accepted");
	CHECK(reac_etf_lead_check(REAC_ETF_LEAD_US_MAX + 1) == REAC_ETF_REFUSE_BAD_LEAD,
	      "a 50 ms+ lead was accepted");
	CHECK(reac_etf_lead_check(0) == REAC_ETF_REFUSE_BAD_LEAD, "a zero lead was accepted");
	/* Delta is a part of the lead. What it leaves is the thread's: with less than its
	 * common wake there, the thread's lateness is on the wire again. */
	CHECK(REAC_ETF_LEAD_US_DEFAULT >= REAC_ETF_QDISC_DELTA_NS / 1000u + COMMON_WAKE_US,
	      "lead %u us less delta %u ns leaves the thread under %u us",
	      REAC_ETF_LEAD_US_DEFAULT, REAC_ETF_QDISC_DELTA_NS, COMMON_WAKE_US);
	printf("  lead: default %u us, of which delta %u us, bounds [%u, %u]\n",
	       REAC_ETF_LEAD_US_DEFAULT, REAC_ETF_QDISC_DELTA_NS / 1000u,
	       REAC_ETF_LEAD_US_MIN, REAC_ETF_LEAD_US_MAX);
}

/* ---- the catch-up budget: the lead in whole slots, less one ----------------- */
/* The hardware form's launch time after the wake: 300 us before the end of the lead, and
 * no hardware form (0) for a lead that leaves less than an ordinary wake. */
static void test_hw_launch_offset(void)
{
	static const struct { unsigned lead_us; uint32_t want; } row[] = {
		{ REAC_ETF_LEAD_US_DEFAULT, 1250000 }, { 4000, 2750000 },
		{ 1550, 300000 }, { 1549, 0 }, { 1250, 0 }, { 1249, 0 }, { REAC_ETF_LEAD_US_MIN, 0 }, { 0, 0 },
		{ REAC_ETF_LEAD_US_MAX, 48750000 }, { REAC_ETF_LEAD_US_MAX + 1, 0 },
		{ 4294968u, 0 },   /* x 1000 wraps to a small number in 32 bits */
	};
	for (size_t i = 0; i < sizeof row / sizeof row[0]; i++) {
		uint32_t got = reac_etf_hw_launch_ns(row[i].lead_us);
		CHECK(got == row[i].want, "a lead of %u us launches in hardware after %" PRIu32
		      " ns, not %" PRIu32, row[i].lead_us, got, row[i].want);
	}
	/* The budget follows the launch time: 9 slots of 125 us, where the lead gives 19. */
	uint32_t slots = reac_etf_catchup_slots(reac_etf_hw_launch_ns(REAC_ETF_LEAD_US_DEFAULT), 8000);
	CHECK(slots == 9, "the hardware form repays %" PRIu32 " slots at 8000 fps", slots);
}

static void test_catchup_slots(void)
{
	static const struct { unsigned lead_us; int fps; uint32_t want; } row[] = {
		{  2500, 3675,   8 }, {  2500, 4000,   9 }, {  2500, 8000,  19 },
		/* No rate, no slots; and never 0, which means "do not repay". */
		{  2500,    0,   1 }, {  2500,   -1,   1 },
		/* Less than a slot, then one, two and three slots at 8000 fps. */
		{    50, 8000,   1 }, {   125, 8000,   1 }, {   250, 8000,   1 }, {   375, 8000,   2 },
		{ REAC_ETF_LEAD_US_MAX, 8000, 399 },
	};
	for (size_t i = 0; i < sizeof row / sizeof row[0]; i++) {
		uint32_t got = reac_etf_catchup_slots(row[i].lead_us * 1000u, row[i].fps);
		CHECK(got == row[i].want, "a lead of %u us at %d fps repays %" PRIu32 " slots, not %"
		      PRIu32, row[i].lead_us, row[i].fps, got, row[i].want);
	}

	/* The last slot repaid still has its launch time to come. */
	static const int rates[] = { 3675, 4000, 8000 };
	for (size_t r = 0; r < sizeof rates / sizeof rates[0]; r++)
		for (unsigned us = REAC_ETF_LEAD_US_MIN; us <= REAC_ETF_LEAD_US_MAX; us++) {
			uint64_t lead = (uint64_t)us * 1000u * (uint64_t)rates[r];   /* in 1/fps ns */
			if (lead < 2 * 1000000000ull)
				continue;
			uint64_t debt = reac_etf_catchup_slots(us * 1000u, rates[r]) * 1000000000ull;
			CHECK(debt < lead, "the budget of a %u us lead at %d fps is not inside it",
			      us, rates[r]);
			if (debt >= lead)
				break;
		}
}

/* ---- 5. the control message carries the launch time, byte for byte -------- */
static void test_stamp_carries_the_launch_time(void)
{
	uint8_t buf[REAC_ETF_CMSG_SPACE];
	struct iovec iov = { .iov_base = (void *)"x", .iov_len = 1 };
	struct msghdr msg;
	memset(&msg, 0, sizeof msg);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	const uint64_t launch = 1757800000123456789ull;
	size_t n = reac_etf_stamp(&msg, buf, launch);
	CHECK(n == REAC_ETF_CMSG_SPACE, "stamp used %zu control bytes, want %zu",
	      n, (size_t)REAC_ETF_CMSG_SPACE);

	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	CHECK(c != NULL, "no control message was attached");
	if (!c)
		return;
	CHECK(c->cmsg_level == SOL_SOCKET, "cmsg_level %d, want SOL_SOCKET", c->cmsg_level);
	CHECK(c->cmsg_type == SCM_TXTIME, "cmsg_type %d, want SCM_TXTIME (%d)",
	      c->cmsg_type, (int)SCM_TXTIME);
	uint64_t got;
	memcpy(&got, CMSG_DATA(c), sizeof got);
	CHECK(got == launch, "the stamped launch time is %" PRIu64 ", want %" PRIu64,
	      got, launch);
	printf("  stamp: SCM_TXTIME carries the launch time unchanged\n");
}

int main(void)
{
	printf("test_reac_etf: the ETF pacing backend\n");
	test_naive_grid_would_drift();
	for (int i = 0; i < 3; i++) {
		static const int rates[3] = { 3675, 4000, 8000 };
		test_grid_is_exact(rates[i]);
	}
	test_steer_does_not_reset_the_remainder();
	test_refusals();
	test_lead_bounds();
	test_catchup_slots();
	test_hw_launch_offset();
	test_stamp_carries_the_launch_time();

	/* The real TAI offset on THIS machine, printed rather than asserted: a build
	 * host is not the desk, and a container's clock is the host's. It is the number
	 * the operator needs when a refusal fires. */
	printf("  this host: TAI offset %d s\n", reac_etf_tai_offset());

	if (fails) {
		printf("test_reac_etf: %d FAILED\n", fails);
		return 1;
	}
	printf("test_reac_etf: all checks passed\n");
	return 0;
}
