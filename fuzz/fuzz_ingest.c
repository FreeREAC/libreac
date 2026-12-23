// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* libFuzzer harness: THE MASTER'S INGEST (reac_pacer_rx_ingest, transport/src/reac_pacer.c),
 * the one function every frame a master's socket receives goes through: the discovery
 * sighting, the identity page, the box's declaration and the establishment machine
 * (src/reac_master.c) behind them.
 *
 * The pacer is never opened: no socket, no thread. The harness hands it frames and runs
 * the slots between them itself, with the step of the pacer's own loop
 * (reac_pacer_master_step).
 *
 * Input:  operations, at most OPS_MAX, each [op]:
 *           op & 3 == 0   a frame of the input's own bytes: [u16 LE len, mod FRAME_CAP + 1];
 *                         a frame shorter than an Ethernet header is not one a packet
 *                         socket delivers and is skipped;
 *           op & 3 == 1   a control frame around 32 block bytes of the input, its
 *                         checksum made right: source MAC op >> 2 & 3 (3 is the master's
 *                         own), broadcast with op & 0x10, as wide as WIDTHS[op >> 5];
 *           op & 3 == 2   the same around a block a box really sends, [which, mod 4]:
 *                         a 16-in declaration at strap 2, a 40-in declaration, the
 *                         goodbye, the join;
 *           op & 3 == 3   [u16 LE n]: n % 4096 + 1 slots pass.
 *
 * Properties, each an abort():
 *   - the head-amp cells of the box a master holds fit the head-amp space: its last
 *     cell, base + width - 1, never passes 0x2f, whatever a frame declared;
 *   - an established link is bound to its box: a frame from any other source changes
 *     neither the state, nor the box's address, base and width, nor what the box
 *     declared, nor the identity page read from it;
 *   - the head-amp table a master with a box sends from is that box's: the cells set on
 *     it, the ones set for every box, and no cell that was set on another box. Three are
 *     set before the first frame: 48 V and a gain on the box, a pad on the other.
 *
 * reac_pacer_rx_ingest reads the monotonic clock to pace its discovery log; nothing
 * these properties look at depends on it.
 *
 * Each property's comment records a mutant (a one-line change that makes the library
 * wrong on purpose) and a seed of fuzz/corpus/ingest on which the property stops it. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <reac/reac.h>
#include <reac/reac_ctrl.h>
#include <reac/reac_ctrlblk.h>
#include <reac/reac_headamp_bank.h>
#include <reac/reac_macaddr.h>
#include <reac/reac_master.h>
#include <reac/transport/reac_pacer.h>

#include "fuzz.h"

#define OPS_MAX   512
/* contract: transport/src/reac_pacer.c (the loop's receive buffer is a frame and its
 * capture residue) */
#define FRAME_CAP (REAC_FRAME_BYTES + 64)
/* contract: include/reac/reac_grant.h (the head-amp space ends at cell 0x2f) */
#define CELL_LAST 0x2f

static const uint8_t MACS[4][6] = {
	{ 0x00, 0x40, 0xab, 0x01, 0x01, 0x01 },   /* the box */
	{ 0x00, 0x40, 0xab, 0x06, 0x06, 0x06 },   /* another */
	{ 0x00, 0x40, 0xab, 0x07, 0x07, 0x07 },   /* a third */
	{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 },   /* the master itself */
};
#define US MACS[3]
static const int WIDTHS[8] = { 8, 2, 16, 32, 40, 4, 24, 12 };

/* contract: tests/test_peer_binding.c (the blocks a box sends, as captured) */
static const uint8_t BLOCKS[4][32] = {
	{ 0x01, 0x03, 0x00, 0x10, 0x82, 0, 0, 0x02, 2, 2, 2, 2, 1, 1, 3, 3, 3, 3, 3, 3 },
	{ 0x01, 0x03, 0x00, 0x10, 0x84, 0, 0, 0x00, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3 },
	{ 0x01, 0x03, 0x00, 0x01, 0x00 },
	{ 0x04, 0x03, 0x00, 0x14, 0x00, 0x02, 0x00, 0xfe, 0x0f, 0xf0, 0x41, 0x0a, 0, 0,
	  0x12, 0x12, 0x01, 0x00, 0x06, 0x00, 0x01, 0x00, 0x78, 0xf7 },
};

/* The cells set before the first frame, and the box each is set on, by its place in MACS;
 * EVERY for all of them. */
#define EVERY (-1)
static const struct { int box; uint8_t ch, param, value; } CELLS[] = {
	{ EVERY, 0x21, REAC_HEADAMP_SENS, 20 },
	{ 0, 0x20, REAC_HEADAMP_PHANTOM, 1 },
	{ 0, 0x21, REAC_HEADAMP_SENS, 42 },
	{ 1, 0x20, REAC_HEADAMP_PAD, 1 },
};
#define NCELLS (sizeof CELLS / sizeof CELLS[0])

/* The send table holds the cells of the box at `mac` and no other. */
static int table_is_of(const struct reac_headamp_tx *t, const uint8_t mac[6])
{
	struct reac_headamp_cells want = { 0 };
	for (size_t i = 0; i < NCELLS; i++) {
		if (CELLS[i].box != EVERY && memcmp(mac, MACS[CELLS[i].box], 6) != 0)
			continue;
		want.set[CELLS[i].ch][CELLS[i].param] = 1;
		want.value[CELLS[i].ch][CELLS[i].param] = CELLS[i].value;
	}
	return memcmp(t->set, want.set, sizeof want.set) == 0 &&
	       memcmp(t->value, want.value, sizeof want.value) == 0;
}

/* What an established link holds, as bytes. */
struct held {
	int state, base, width, declared_in, declared_out;
	uint8_t box[6];
	struct reac_identity id;
};

static void hold(struct held *h, const struct reac_pacer *p)
{
	memset(h, 0, sizeof *h);
	h->state = (int)p->master.state;
	h->base = p->master.alloc.base;
	h->width = p->master.alloc.width;
	h->declared_in = p->declared_in;
	h->declared_out = p->declared_out;
	memcpy(h->box, p->master.box_mac, 6);
	memcpy(&h->id, &p->rx_identity, sizeof h->id);
}

static int held_same(const struct held *a, const struct held *b)
{
	return a->state == b->state && a->base == b->base && a->width == b->width &&
	       a->declared_in == b->declared_in && a->declared_out == b->declared_out &&
	       memcmp(a->box, b->box, 6) == 0 && memcmp(&a->id, &b->id, sizeof a->id) == 0;
}

/* The frame of one operation on the heap, or NULL when the input holds none long enough. */
static uint8_t *frame_of(struct fuzz_in *in, uint8_t op, size_t *len)
{
	const uint8_t *src;
	if ((op & 3) == 0) {
		*len = fuzz_take(in, fuzz_u16(in) % (FRAME_CAP + 1u), &src);
		return *len < 14 ? NULL : fuzz_dup(src, *len);
	}
	uint8_t blk[32] = { 0 };
	if ((op & 3) == 1) {
		size_t got = fuzz_take(in, sizeof blk, &src);
		memcpy(blk, src, got);
	} else {
		memcpy(blk, BLOCKS[fuzz_u8(in) % 4], sizeof blk);
	}
	*len = 52 + (size_t)WIDTHS[op >> 5] * 36;
	uint8_t *frame = calloc(*len, 1);
	/* not a property: the harness's own allocation failed */
	if (!frame)
		abort();
	memset(frame, (op & 0x10) ? 0xff : 0, 6);
	if (!(op & 0x10))
		memcpy(frame, US, 6);
	memcpy(frame + 6, MACS[op >> 2 & 3], 6);
	frame[12] = 0x88;
	frame[13] = 0x19;
	frame[16] = 0xcd;
	frame[17] = 0xea;
	memcpy(frame + 18, blk, sizeof blk);
	frame[*len - 2] = REAC_END_MARKER_0;
	frame[*len - 1] = REAC_END_MARKER_1;
	reac_ctrl_checksum_apply(frame);
	return frame;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size >= FUZZ_INPUT_MAX)
		return 0;
	struct fuzz_in in = fuzz_in(data, size);

	struct reac_pacer *p = calloc(1, sizeof *p);
	/* not a property: the harness's own allocation failed */
	if (!p)
		abort();
	memcpy(p->src, US, 6);
	struct reac_console_cfg idle = REAC_CONSOLE_CFG_IDLE;
	reac_master_init(&p->master, US, &idle, 4000);
	struct reac_headamp_bank bank = { 0 };
	for (size_t i = 0; i < NCELLS; i++)
		reac_headamp_bank_set(&bank,
		                      CELLS[i].box == EVERY ? 0 : reac_mac48_pack(MACS[CELLS[i].box]),
		                      CELLS[i].ch, CELLS[i].param, CELLS[i].value);
	reac_pacer_headamp_start(p, &bank);

	static const uint8_t NONE[6] = { 0 };
	for (int i = 0; i < OPS_MAX && in.n; i++) {
		const uint8_t op = fuzz_u8(&in);
		struct held before, after;
		int bound = 0;   /* a frame of a source that is not the box of the link */
		hold(&before, p);
		if ((op & 3) == 3) {
			int n = fuzz_u16(&in) % 4096 + 1;
			while (n--) {
				uint16_t c;
				int x;
				reac_pacer_master_step(p, &c, &x);
			}
		} else {
			size_t len;
			uint8_t *frame = frame_of(&in, op, &len);
			if (!frame)
				continue;
			bound = p->master.state == REAC_M_ESTABLISHED && before.width > 0 &&
			        memcmp(before.box, NONE, 6) != 0 &&
			        memcmp(frame + 6, before.box, 6) != 0;
			reac_pacer_rx_ingest(p, frame, len);
			free(frame);
		}

		hold(&after, p);
		/* contract: include/reac/reac_master.h (reac_master_peer_accepts: once a box is
		 * established, a frame from any other source neither re-declares the box nor
		 * reaches the state machine) and transport/src/reac_pacer.c (only the enrolled
		 * box's identity page is read). The first record is the sabotage patch
		 * fuzz/sabotage/ingest.patch.
		 * mutant: src/reac_master.c:824 ` && m->state == REAC_M_GRANTING` -> ``
		 * input: other-join
		 * mutant: src/reac_master.c:824 `ev == REAC_M_RX_BOX_JOIN && m->state == REAC_M_GRANTING` -> `ev == REAC_M_RX_BOX_CONFIG`
		 * input: other-declaration
		 * mutant: src/reac_master.c:824 `ev == REAC_M_RX_BOX_JOIN && m->state == REAC_M_GRANTING` -> `ev == REAC_M_RX_BOX_BYE`
		 * input: other-goodbye
		 * mutant: transport/src/reac_pacer.c:621 `from_ours &&` -> ``
		 * input: other-identity
		 */
		if (bound && !held_same(&before, &after))
			abort();
		/* contract: include/reac/reac_grant.h (admission: the cells a box claims fit
		 * the head-amp space, or the box is refused). Two places refuse it, the
		 * grant's admission and the builder of the sweep, each on a limit of its own,
		 * so what is left to break is the refusal: a box refused and kept all the same.
		 * mutant: src/reac_master.c:856 `!= 0)` -> `!= 0 && (m->alloc.base = (uint8_t)headamp_base, m->alloc.width = (uint8_t)in_ch))`
		 * input: strap-3-16-in
		 */
		if (after.width > 0 && (after.base < 0 || after.base + after.width - 1 > CELL_LAST))
			abort();
		/* contract: include/reac/reac_headamp_bank.h (a cell belongs to the box it was
		 * set on; a box with none is sent the ones set for every box). A box is
		 * latched by a frame, or by the slot that takes a join the master had held.
		 * mutant: transport/src/reac_pacer.c:496 `headamp_follow_box(p);` -> ``
		 * input: swap-held
		 * mutant: transport/src/reac_pacer.c:718 `headamp_follow_box(p);` -> ``
		 * input: established
		 * mutant: transport/src/reac_pacer.c:485 `mac48 == p->headamp_mac` -> `p->headamp_mac`
		 * input: another-box
		 * mutant: src/reac_headamp_bank.c:12 `b->box[i].mac48 == mac48` -> `1`
		 * input: another-box
		 */
		if (memcmp(after.box, NONE, 6) != 0 && !table_is_of(&p->headamp, after.box))
			abort();
	}
	free(p);
	return 0;
}
