// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* THE M-5000 GRANTS OUR SLAVE AND THEN RE-HUNTS: the identity page goes unanswered.
 *
 * Replayed from two captures of the same desk (tests/slave_identity_golden.inc):
 *
 *   real S-1608   the desk's grant sweep sends six RQ1s on the identity page 0x0500
 *                 (0x0000/4, 0x0600/8, 0x1000/17, 0x1011/9, 0x1100/17, 0x1111/9). The
 *                 box answers 0x0000 with its 0016 DT1 0.7 ms later and 0x0600 with
 *                 its 001a DT1 1.5 ms later, and the sweep runs on to grant row 0x2f.
 *   our slave     the same six RQ1s; our slave sent 0016/001a only on its ~100 ms
 *                 cold-connect grid, so nothing answered them. The desk stopped the
 *                 sweep at row 0x25, 48 ms after the polls, and went back to its
 *                 scene pushes - the re-hunt W5 named.
 *
 * So the bound is the box's own: every identity RQ1 a box holds an answer for is
 * answered within REPLY_BOUND_US, the real box's slowest answer rounded up. Asserted
 * for EVERY phase of the join grid, because the grid's phase when a grant lands is
 * arbitrary - a reply that only fits one phase is a timer that got lucky.
 *
 * Controls: the bound is read off the real box in the golden itself (positive);
 * the frames we answer with are byte-identical to the real box's records; an RQ1
 * for an address the box does not answer (0x1000..0x1111 on an S-1608) gets no
 * identity block, and an RQ1 from a MAC that is not our master gets none either. */
#include <reac/reac.h>
#include <reac/reac_ctrl.h>
#include <reac/reac_ctrlblk.h>
#include <reac/transport/reac_slave.h>

#include <stdio.h>
#include <string.h>

#include "slave_identity_golden.inc"

static int fails;
#define CHK(c) do { \
	if (!(c)) { fails++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } \
} while (0)

#define RATE           96000
#define SLOT_US        (1000000 * REAC_SAMPLES_PER_PKT / RATE)   /* 125 us at 96 k */
#define REPLY_BOUND_US 2000
#define N(a)           ((int)(sizeof(a) / sizeof((a)[0])))

static const uint8_t DESK[6] = { 0x00, 0x40, 0xab, 0xca, 0x15, 0x4c };
static const uint8_t BOX[6]  = { 0x00, 0x40, 0xab, 0xc4, 0x80, 0x3b };

/* An identity RQ1 (Roland 0x11 on TAG 0x0500), read straight off the bytes so the
 * test does not lean on the code under test: returns the address, or -1. */
static int rq1_addr(const uint8_t *f)
{
	if (f[16] != 0xcd || f[17] != 0xea || f[18] != 0x04 || f[19] != 0x03)
		return -1;
	if (f[32] != 0x12 || f[33] != 0x11 || f[34] != 0x05 || f[35] != 0x00)
		return -1;
	return (f[36] << 8) | f[37];
}

/* A DT1 identity reply from `src`: returns the address, or -1. */
static int dt1_addr(const uint8_t *f, const uint8_t src[6])
{
	if (memcmp(f + 6, src, 6) != 0 || f[16] != 0xcd || f[17] != 0xea)
		return -1;
	if (f[18] != 0x04 || f[19] != 0x03 || f[32] != 0x12 || f[33] != 0x12 ||
	    f[34] != 0x05 || f[35] != 0x00)
		return -1;
	return (f[36] << 8) | f[37];
}

static enum reac_box_block block_for(int addr)
{
	return addr == 0x0000 ? REAC_BOX_BLOCK_CC0016 : REAC_BOX_BLOCK_CC001A;
}

/* The link comes up, the desk is learned from its heartbeat, the presence flood runs out. */
static void courting_again(struct reac_slave *s)
{
	reac_slave_step_phy(s, 1);
	struct reac_ctrl_parsed p;
	reac_ctrl_parse(M5000_COURTS_OUR_SLAVE[0].f, 50, &p);
	reac_slave_step_rx_frame(s, &p, M5000_COURTS_OUR_SLAVE[0].f, 50);
	for (int i = 0; i < 20000 && s->fsm.state != FSM_COLDCONNECT; i++)
		reac_slave_step_tick(s);
}

/* A slave at 96 k, S-1608 width, past its presence flood with the desk learned and
 * `extra` join-grid ticks into the cold-connect, so the grid's phase varies. */
static void courting_slave(struct reac_slave *s, int extra)
{
	struct reac_slave_cfg cfg;
	memset(&cfg, 0, sizeof cfg);
	cfg.box_channels = 16;
	cfg.sample_rate = RATE;
	cfg.src_mac = BOX;
	reac_slave_fsm_init(s, &cfg);
	courting_again(s);
	for (int i = 0; i < extra; i++) {
		struct reac_slave_decision d = reac_slave_step_tick(s);
		reac_slave_pick_slot(s, &d);
	}
}

struct reply_seen {
	int poll_us[2];       /* when the desk polled 0x0000 / 0x0600, -1 never   */
	int reply_us[2];      /* first slot at or after it carrying the answer     */
	int stray;            /* an identity block emitted with no poll behind it  */
};

/* Replay `g` on the slot clock: a slot whose window holds a golden frame is an RX
 * of that frame (several in one slot: each is its own RX, as the engine takes
 * them), every other slot a tick. Each RX/tick is one emitted slot. */
static void replay(struct reac_slave *s, const struct golden_frame *g, int n,
                   struct reply_seen *seen)
{
	seen->poll_us[0] = seen->poll_us[1] = -1;
	seen->reply_us[0] = seen->reply_us[1] = -1;
	seen->stray = 0;
	int end_us = g[n - 1].us + 2 * REPLY_BOUND_US;
	int gi = 0;
	for (int t = 0; t <= end_us; t += SLOT_US) {
		int fed = 0;
		do {
			struct reac_slave_decision d;
			int now = t;
			if (gi < n && g[gi].us < t + SLOT_US) {
				struct reac_ctrl_parsed p;
				reac_ctrl_parse(g[gi].f, 50, &p);
				now = g[gi].us;
				int a = rq1_addr(g[gi].f);
				if ((a == 0x0000 || a == 0x0600) && !memcmp(g[gi].f + 6, DESK, 6))
					seen->poll_us[a ? 1 : 0] = now;
				d = reac_slave_step_rx_frame(s, &p, g[gi].f, 50);
				gi++;
				fed = 1;
			} else {
				d = reac_slave_step_tick(s);
				fed = 0;
			}
			struct reac_slave_slot sl = reac_slave_pick_slot(s, &d);
			if (sl.kind != REAC_SLAVE_SLOT_BLOCK)
				continue;
			for (int k = 0; k < 2; k++) {
				if (sl.block != block_for(k ? 0x0600 : 0x0000))
					continue;
				if (seen->poll_us[k] < 0)
					seen->stray++;
				else if (seen->reply_us[k] < 0)
					seen->reply_us[k] = now;
			}
		} while (fed && gi < n && g[gi].us < t + SLOT_US);
	}
}

/* The bound is the real box's: measured in the golden, not chosen. */
static void real_box_sets_the_bound(void)
{
	const struct golden_frame *g = M5000_COURTS_REAL_S1608;
	int poll[2] = { -1, -1 }, reply[2] = { -1, -1 };
	for (int i = 0; i < N(M5000_COURTS_REAL_S1608); i++) {
		int a = rq1_addr(g[i].f);
		if ((a == 0x0000 || a == 0x0600) && poll[a ? 1 : 0] < 0)
			poll[a ? 1 : 0] = g[i].us;
		a = dt1_addr(g[i].f, BOX);
		if ((a == 0x0000 || a == 0x0600) && reply[a ? 1 : 0] < 0)
			reply[a ? 1 : 0] = g[i].us;
	}
	for (int k = 0; k < 2; k++) {
		CHK(poll[k] >= 0 && reply[k] > poll[k]);
		CHK(reply[k] - poll[k] <= REPLY_BOUND_US);
		printf("real S-1608: RQ1 0x%04x answered in %d us\n", k ? 0x0600 : 0, reply[k] - poll[k]);
	}
	/* And the desk polled ours with the same six records it polled the real box with. */
	int polls = 0;
	for (int i = 0; i < N(M5000_COURTS_OUR_SLAVE); i++)
		polls += rq1_addr(M5000_COURTS_OUR_SLAVE[i].f) >= 0;
	CHK(polls == 6);
}

/* What we answer with is what the real box answered with, record for record. */
static void our_answer_is_the_box_record(void)
{
	for (int i = 0; i < N(M5000_COURTS_REAL_S1608); i++) {
		const uint8_t *f = M5000_COURTS_REAL_S1608[i].f;
		int a = dt1_addr(f, BOX);
		if (a != 0x0000 && a != 0x0600)
			continue;
		uint8_t ours[2048];
		size_t n = a == 0x0000
			? reac_ctrl_build_coldconnect_0016(ours, DESK, BOX, 0, 16, NULL, 0)
			: reac_ctrl_build_coldconnect_001a(ours, DESK, BOX, 0, 16, NULL, 0);
		CHK(n >= 50);
		int sysex_end = 27 + f[26];             /* the record runs to its f7 */
		CHK(f[sysex_end - 1] == 0xf7);
		CHK(memcmp(ours + 16, f + 16, (size_t)(sysex_end - 16)) == 0);
	}
}

static void every_grid_phase_answers_in_time(void)
{
	int worst[2] = { 0, 0 }, late = 0;
	for (int extra = 0; extra < REAC_FSM_JOIN_RETRY_PERIOD; extra += 7) {
		struct reac_slave s;
		courting_slave(&s, extra);
		CHK(s.fsm.state == FSM_COLDCONNECT);
		struct reply_seen seen;
		replay(&s, M5000_COURTS_OUR_SLAVE, N(M5000_COURTS_OUR_SLAVE), &seen);
		for (int k = 0; k < 2; k++) {
			CHK(seen.poll_us[k] >= 0);
			int lat = seen.reply_us[k] < 0 ? 1 << 30 : seen.reply_us[k] - seen.poll_us[k];
			if (lat > worst[k])
				worst[k] = lat;
			if (lat > REPLY_BOUND_US)
				late++;
		}
	}
	printf("our slave, worst over the grid phases: 0x0000 %d us, 0x0600 %d us (bound %d), "
	       "%d late\n", worst[0], worst[1], REPLY_BOUND_US, late);
	CHK(late == 0);
}

/* An RQ1 from a MAC that is not our master is not ours to answer; the polls a
 * S-1608 never answers (0x1000..0x1111) get no identity block either. */
static void only_our_master_and_only_what_we_hold(void)
{
	/* The firmware poll alone comes from another sender, same bytes. (The FSM
	 * re-learns its master from any master frame while courting, so flipping every
	 * poll would make the second one "ours" - the control is the poll that arrives
	 * while the desk is still the master.) Nothing in the run may carry the 0016:
	 * 27 steps from a fresh grid reach only its first record, the 0014. */
	static struct golden_frame g[N(M5000_COURTS_OUR_SLAVE)];
	memcpy(g, M5000_COURTS_OUR_SLAVE, sizeof g);
	int flipped = 0;
	for (int i = 1; i < N(g) && !flipped; i++)
		if (rq1_addr(g[i].f) == 0x0000) {
			g[i].f[11] ^= 0x01;
			flipped = 1;
		}
	CHK(flipped);
	struct reac_slave s;
	courting_slave(&s, 0);
	struct reac_ctrl_parsed p;
	int answered = 0;
	for (int i = 0; i < N(g); i++) {
		reac_ctrl_parse(g[i].f, 50, &p);
		struct reac_slave_decision d = reac_slave_step_rx_frame(&s, &p, g[i].f, 50);
		struct reac_slave_slot sl = reac_slave_pick_slot(&s, &d);
		if (sl.kind == REAC_SLAVE_SLOT_BLOCK && sl.block == REAC_BOX_BLOCK_CC0016)
			answered++;
	}
	CHK(answered == 0);

	/* the four polls an S-1608 leaves unanswered, from our real master */
	struct reac_slave s2;
	courting_slave(&s2, 0);
	int wrong = 0;
	for (int i = 0; i < N(M5000_COURTS_OUR_SLAVE); i++) {
		const uint8_t *f = M5000_COURTS_OUR_SLAVE[i].f;
		reac_ctrl_parse(f, 50, &p);
		struct reac_slave_decision d = reac_slave_step_rx_frame(&s2, &p, f, 50);
		struct reac_slave_slot sl = reac_slave_pick_slot(&s2, &d);
		int a = rq1_addr(f);
		if (a >= 0x1000 && sl.kind == REAC_SLAVE_SLOT_BLOCK &&
		    (sl.block == REAC_BOX_BLOCK_IDENT_FIRST || sl.block == REAC_BOX_BLOCK_IDENT_LAST))
			wrong++;
	}
	CHK(wrong == 0);
}

/* What is owed is owed to the desk that asked. The link drops between the poll and the
 * slot that would answer it: the desk on the next link never asked, so it gets nothing. */
static void a_dropped_link_owes_nothing(void)
{
	static const int addrs[2] = { 0x0000, 0x0600 };
	for (int k = 0; k < 2; k++) {
		struct reac_slave s;
		courting_slave(&s, 0);
		int polled = 0;
		for (int i = 1; i < N(M5000_COURTS_OUR_SLAVE) && !polled; i++) {
			const uint8_t *f = M5000_COURTS_OUR_SLAVE[i].f;
			struct reac_ctrl_parsed p;
			if (rq1_addr(f) != addrs[k])
				continue;
			reac_ctrl_parse(f, 50, &p);
			reac_slave_step_rx_frame(&s, &p, f, 50);   /* owed, and no slot follows */
			polled = 1;
		}
		CHK(polled);
		CHK(s.ident_due != 0);
		reac_slave_step_phy(&s, 0);
		courting_again(&s);
		CHK(s.fsm.state == FSM_COLDCONNECT);
		struct reac_slave_decision d = reac_slave_step_tick(&s);
		struct reac_slave_slot sl = reac_slave_pick_slot(&s, &d);
		CHK(!(sl.kind == REAC_SLAVE_SLOT_BLOCK && sl.block == block_for(addrs[k])));
	}
}

int main(void)
{
	real_box_sets_the_bound();
	our_answer_is_the_box_record();
	every_grid_phase_answers_in_time();
	only_our_master_and_only_what_we_hold();
	a_dropped_link_owes_nothing();
	if (fails) {
		fprintf(stderr, "test_slave_identity_reply: %d FAILED\n", fails);
		return 1;
	}
	printf("OK: the identity page is answered inside the box's own bound on every grid phase\n");
	return 0;
}
