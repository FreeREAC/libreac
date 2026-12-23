// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* A BOX IS SENT ITS OWN HEAD-AMP VALUES AND NEVER ANOTHER BOX'S.
 *
 * The master used to hold one head-amp table for a segment, addressed by wire channel. Two
 * boxes of one model have the same channels, so a box that took another's place was sent
 * the other's values with its first scene: 48 V on input 2 because somebody had asked for
 * it on the box that was there before. A ribbon microphone does not survive that.
 *
 * Driven through the real ingest (reac_pacer_rx_ingest), and read where a box reads: every
 * slot is built as the pacer's loop builds it, and the head-amp records are parsed out of
 * the frame, the grant sweep's and the scene's alike.
 *
 *   1. the box that is there: 48 V asked for input 2 reaches it (the control: a reader that
 *      cannot see 48 V go on cannot say it stayed off);
 *   2. another box of the same model in its place: its scene arrives whole, and no record
 *      in it lights a pin;
 *   3. the first box back: its 48 V is back, without what was set on the second one;
 *   4. a box that takes the place of another in the middle of its grant, and the sweep it
 *      is granted with;
 *   5. a write that names a box which is gone changes that box's values and sends nothing;
 *   6. the values a master starts with: a cell for every box is sent to every box, one kept
 *      for a box wins over it there and is sent to no other;
 *   7. the bank forgets the box set longest ago, and then it has nothing;
 *   8. a box that takes another's place at once, before the master's opening transfer is
 *      over: its join waits, the master takes it in a slot of its own and not on a frame,
 *      and the box says nothing more until the grant has gone out. */
#define _GNU_SOURCE
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <reac/reac.h>
#include <reac/reac_ctrl.h>
#include <reac/reac_ctrlblk.h>
#include <reac/reac_headamp_bank.h>
#include <reac/reac_macaddr.h>
#include <reac/reac_master.h>
#include <reac/transport/reac_pacer.h>

static int fails;
#define CHK(c) do { \
	if (!(c)) { fails++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } \
} while (0)

static const uint8_t US[6]    = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
static const uint8_t BOX_A[6] = { 0x00, 0x40, 0xab, 0x01, 0x01, 0x01 };
static const uint8_t BOX_B[6] = { 0x00, 0x40, 0xab, 0x06, 0x06, 0x06 };
static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

/* What an S-1608 sends: 16 in and 8 out at strap 2 (base 0x20), its goodbye, its join. */
static const uint8_t CFG16[32] = { 0x01, 0x03, 0x00, 0x10, 0x82, 0, 0, 0x02,
                                   2, 2, 2, 2, 1, 1, 3, 3, 3, 3, 3, 3 };
static const uint8_t BYE[32]   = { 0x01, 0x03, 0x00, 0x01, 0x00 };
static const uint8_t JOIN[32]  = { 0x04, 0x03, 0x00, 0x14, 0x00, 0x02, 0x00, 0xfe, 0x0f, 0xf0,
                                   0x41, 0x0a, 0, 0, 0x12, 0x12, 0x01, 0x00, 0x06, 0x00,
                                   0x01, 0x00, 0x78, 0xf7 };
#define BASE   0x20
#define INPUTS 16
#define IN2    (BASE + 1)
#define IN3    (BASE + 2)

/* The records that went out since the last clear, for each channel and parameter: how many,
 * and how many of them carried 1. */
static int sent[REAC_HEADAMP_MAX_CH][REAC_HEADAMP_NPARAMS];
static int ones[REAC_HEADAMP_MAX_CH][REAC_HEADAMP_NPARAMS];

static void clear(void)
{
	memset(sent, 0, sizeof sent);
	memset(ones, 0, sizeof ones);
}

/* The pins lit by any record since the last clear. */
static int lit(void)
{
	int n = 0;
	for (int c = 0; c < REAC_HEADAMP_MAX_CH; c++)
		n += ones[c][REAC_HEADAMP_PHANTOM];
	return n;
}

/* Every cell of the box had a record since the last clear. */
static int whole(void)
{
	for (int c = BASE; c < BASE + INPUTS; c++)
		for (int k = 0; k < REAC_HEADAMP_NPARAMS; k++)
			if (!sent[c][k])
				return 0;
	return 1;
}

/* One slot of the pacer's loop: the master's step, the commands of the controller, the
 * head-amp overlay on a filler; then what a box reads in it. */
static void slot(struct reac_pacer *p)
{
	static uint8_t f[REAC_FRAME_BYTES];
	struct reac_ctrl_parsed r;
	uint16_t counter;
	uint8_t ch, param, value;
	int idx;

	memset(f, 0, sizeof f);
	memcpy(f, BCAST, 6);
	memcpy(f + 6, US, 6);
	f[12] = 0x88; f[13] = 0x19;
	f[sizeof f - 2] = REAC_END_MARKER_0;
	f[sizeof f - 1] = REAC_END_MARKER_1;
	enum reac_master_emit emit = reac_master_next(&p->master, &counter, &idx);
	reac_master_stamp(&p->master, f, emit, idx);
	reac_pacer_headamp_drain(p);
	if (emit == REAC_M_EMIT_FILLER && p->master.state == REAC_M_ESTABLISHED &&
	    reac_headamp_tx_next(&p->headamp, &ch, &param, &value))
		reac_ctrl_stamp_headamp(f, ch, param, value);
	if (reac_ctrl_parse(f, sizeof f, &r) != REAC_CTRL_HEADAMP)
		return;
	CHK(r.ch < REAC_HEADAMP_MAX_CH && r.param < REAC_HEADAMP_NPARAMS);
	sent[r.ch][r.param]++;
	ones[r.ch][r.param] += r.value == 1;
}

static void slots(struct reac_pacer *p, int n)
{
	while (n--)
		slot(p);
}

static void says(struct reac_pacer *p, const uint8_t dst[6], const uint8_t box[6],
                 const uint8_t blk[32])
{
	static uint8_t f[52 + 8 * 36];
	memset(f, 0, sizeof f);
	memcpy(f, dst, 6);
	memcpy(f + 6, box, 6);
	f[12] = 0x88; f[13] = 0x19;
	f[16] = 0xcd; f[17] = 0xea;
	memcpy(f + 18, blk, 32);
	f[sizeof f - 2] = REAC_END_MARKER_0;
	f[sizeof f - 1] = REAC_END_MARKER_1;
	reac_ctrl_checksum_apply(f);
	reac_pacer_rx_ingest(p, f, sizeof f);
}

/* The box declares itself and stays until its first scene is over. */
static void arrives(struct reac_pacer *p, const uint8_t box[6])
{
	slots(p, 20000);
	clear();
	says(p, US, box, CFG16);
	for (int i = 0; i < 60000 && p->master.state != REAC_M_ESTABLISHED; i++) {
		slot(p);
		if (i % 400 == 0)
			says(p, US, box, CFG16);
	}
	CHK(p->master.state == REAC_M_ESTABLISHED);
	CHK(memcmp(p->master.box_mac, box, 6) == 0);
	slots(p, INPUTS * REAC_HEADAMP_NPARAMS * REAC_HEADAMP_SWEEP_STRIDE + 100);
	CHK(whole());
}

/* What a controller does: one cell of the box it means. */
static int set(struct reac_pacer *p, const uint8_t box[6], uint8_t ch, uint8_t param,
               uint8_t value)
{
	return reac_pacer_headamp_set(p, reac_mac48_pack(box), ch, param, value);
}

static void leaves(struct reac_pacer *p, const uint8_t box[6])
{
	says(p, US, box, BYE);
	CHK(p->master.state == REAC_M_PROBING);
}

static struct reac_pacer *fresh(const struct reac_headamp_bank *from)
{
	struct reac_pacer *p = calloc(1, sizeof *p);
	if (!p)
		exit(2);
	memcpy(p->src, US, 6);
	struct reac_console_cfg idle = REAC_CONSOLE_CFG_IDLE;
	reac_master_init(&p->master, US, &idle, 4000);
	reac_pacer_headamp_start(p, from);
	reac_master_set_headamp_src(&p->master, &p->headamp);
	return p;
}

/* 7. The bank alone: it remembers the boxes set last, and a box it forgot has nothing. */
static void bank(void)
{
	struct reac_headamp_bank b = { 0 };
	struct reac_headamp_tx t;

	for (uint64_t m = 1; m <= REAC_HEADAMP_BANK_BOXES; m++)
		CHK(reac_headamp_bank_set(&b, m, IN2, REAC_HEADAMP_SENS, (uint8_t)m) == 0);
	CHK(reac_headamp_bank_set(&b, 1, IN3, REAC_HEADAMP_PAD, 1) == 0);  /* 1 is the last now */
	CHK(b.n == REAC_HEADAMP_BANK_BOXES);
	CHK(reac_headamp_bank_set(&b, 99, IN2, REAC_HEADAMP_PHANTOM, 1) == 0);
	CHK(b.n == REAC_HEADAMP_BANK_BOXES);
	CHK(reac_headamp_bank_box(&b, 2) == NULL);
	for (uint64_t m = 1; m <= REAC_HEADAMP_BANK_BOXES; m++) {
		const struct reac_headamp_cells *c = reac_headamp_bank_box(&b, m);
		CHK(m == 2 || (c && c->value[IN2][REAC_HEADAMP_SENS] == m));
		CHK(m == 2 || (c && c->set[IN3][REAC_HEADAMP_PAD] == (m == 1)));
	}
	const struct reac_headamp_cells *c = reac_headamp_bank_box(&b, 99);
	CHK(c && c->set[IN2][REAC_HEADAMP_PHANTOM] && !c->set[IN2][REAC_HEADAMP_SENS]);
	CHK(reac_headamp_bank_set(&b, 100, IN2, REAC_HEADAMP_SENS, 0x38) == -1);
	CHK(reac_headamp_bank_box(&b, 100) == NULL && reac_headamp_bank_box(&b, 3));

	/* what waited for one box is not sent to the next, and the period stays */
	reac_headamp_tx_init(&t);
	reac_headamp_tx_set_resweep(&t, 77);
	reac_headamp_tx_set(&t, IN2, REAC_HEADAMP_PHANTOM, 1);
	reac_headamp_tx_arm_scene(&t, BASE, INPUTS);
	reac_headamp_bank_load(&b, 3, &t);
	uint8_t ch, param, value;
	CHK(reac_headamp_tx_next(&t, &ch, &param, &value) == 0);
	CHK(t.resweep_period == 77 && t.active);
	CHK(!t.set[IN2][REAC_HEADAMP_PHANTOM] && t.value[IN2][REAC_HEADAMP_SENS] == 3);
}

int main(void)
{
	struct reac_pacer *p = fresh(NULL);

	/* 1. the control */
	arrives(p, BOX_A);
	CHK(lit() == 0);
	CHK(set(p, BOX_A, IN2, REAC_HEADAMP_PHANTOM, 1) == 1);
	slots(p, 10);
	CHK(ones[IN2][REAC_HEADAMP_PHANTOM] == 1);

	/* 2. another box of the same model in its place */
	leaves(p, BOX_A);
	arrives(p, BOX_B);
	CHK(lit() == 0);
	CHK(set(p, BOX_B, IN3, REAC_HEADAMP_PAD, 1) == 1);
	slots(p, 10);
	CHK(ones[IN3][REAC_HEADAMP_PAD] == 1);

	/* 3. the first box back */
	leaves(p, BOX_B);
	arrives(p, BOX_A);
	CHK(ones[IN2][REAC_HEADAMP_PHANTOM] >= 1);
	CHK(lit() == ones[IN2][REAC_HEADAMP_PHANTOM]);
	CHK(ones[IN3][REAC_HEADAMP_PAD] == 0);

	/* 4. swapped in the middle of a grant: A courts, B joins before A is established */
	leaves(p, BOX_A);
	slots(p, 20000);
	says(p, US, BOX_A, CFG16);
	for (int i = 0; i < 60000 && p->master.state != REAC_M_GRANTING; i++) {
		slot(p);
		if (i % 400 == 0)
			says(p, US, BOX_A, CFG16);
	}
	CHK(p->master.state == REAC_M_GRANTING);
	clear();
	says(p, BCAST, BOX_B, JOIN);
	CHK(memcmp(p->master.box_mac, BOX_B, 6) == 0);
	/* the grant's own sweep, to its end: B says nothing that would cut it short */
	for (int i = 0; i < 60000 && p->master.state == REAC_M_GRANTING && !whole(); i++)
		slot(p);
	CHK(p->master.state == REAC_M_GRANTING && whole());
	CHK(lit() == 0);

	/* ... and its scene behind it */
	for (int i = 0; i < 60000 && p->master.state != REAC_M_ESTABLISHED; i++) {
		slot(p);
		if (i % 400 == 0)
			says(p, US, BOX_B, CFG16);
	}
	CHK(p->master.state == REAC_M_ESTABLISHED);
	slots(p, 1000);
	CHK(lit() == 0);

	/* 5. a write for the box that is no longer there */
	CHK(set(p, BOX_A, IN3, REAC_HEADAMP_PHANTOM, 1) == 1);
	slots(p, 1000);
	CHK(lit() == 0);
	leaves(p, BOX_B);
	arrives(p, BOX_A);
	CHK(ones[IN2][REAC_HEADAMP_PHANTOM] >= 1 && ones[IN3][REAC_HEADAMP_PHANTOM] >= 1);
	CHK(lit() == ones[IN2][REAC_HEADAMP_PHANTOM] + ones[IN3][REAC_HEADAMP_PHANTOM]);
	/* ... and one that names no box, or no cell */
	CHK(reac_pacer_headamp_set(p, 0, IN2, REAC_HEADAMP_PHANTOM, 1) == -1);
	CHK(set(p, BOX_A, REAC_HEADAMP_MAX_CH, REAC_HEADAMP_PHANTOM, 1) == -1);
	CHK(set(p, BOX_A, IN2, REAC_HEADAMP_PHANTOM, 2) == -1);
	free(p);

	/* 6. what a master starts with: cells for every box, and those kept for box A, which
	 * win over them. A change that waits for box A does not go to box B. */
	struct reac_headamp_bank kept = { 0 };
	CHK(reac_headamp_bank_set(&kept, 0, IN2, REAC_HEADAMP_PHANTOM, 1) == 0);
	CHK(reac_headamp_bank_set(&kept, reac_mac48_pack(BOX_A), IN2, REAC_HEADAMP_PHANTOM, 0) == 0);
	CHK(reac_headamp_bank_set(&kept, reac_mac48_pack(BOX_A), IN3, REAC_HEADAMP_PHANTOM, 1) == 0);
	p = fresh(&kept);
	arrives(p, BOX_A);
	CHK(ones[IN3][REAC_HEADAMP_PHANTOM] >= 1);
	CHK(lit() == ones[IN3][REAC_HEADAMP_PHANTOM]);
	CHK(set(p, BOX_A, IN3 + 1, REAC_HEADAMP_PHANTOM, 1) == 1);
	reac_pacer_headamp_drain(p);
	leaves(p, BOX_A);
	arrives(p, BOX_B);
	CHK(ones[IN2][REAC_HEADAMP_PHANTOM] >= 1);
	CHK(lit() == ones[IN2][REAC_HEADAMP_PHANTOM]);
	free(p);

	bank();

	/* 8. B declares itself the moment A has gone, and is then silent */
	p = fresh(NULL);
	arrives(p, BOX_A);
	CHK(set(p, BOX_A, IN2, REAC_HEADAMP_PHANTOM, 1) == 1);
	slots(p, 10);
	CHK(ones[IN2][REAC_HEADAMP_PHANTOM] == 1);
	leaves(p, BOX_A);
	says(p, US, BOX_B, CFG16);
	CHK(p->master.state == REAC_M_PROBING && p->master.join_held);
	clear();
	for (int i = 0; i < 60000 && !whole(); i++)
		slot(p);
	CHK(whole());
	CHK(memcmp(p->master.box_mac, BOX_B, 6) == 0);
	CHK(lit() == 0);
	free(p);

	if (fails) {
		fprintf(stderr, "test_headamp_per_box: %d check(s) failed\n", fails);
		return 1;
	}
	printf("test_headamp_per_box: PASS -- a box is sent its own head-amp values and never "
	       "another box's\n");
	return 0;
}
