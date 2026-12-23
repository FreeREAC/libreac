// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* reac_headamp_bank — the head-amp values of every box a segment has had, one table a box.
 *
 * A CELL BELONGS TO A BOX, NOT TO A WIRE CHANNEL. The channel says where on the wire a
 * preamp is addressed, and every box of one model has the same channels: a table kept for
 * the segment sends the 48 V somebody asked for on one box to the box that takes its place,
 * with that box's first scene and before any controller has said a word. So the values are
 * kept under the address of the box they were set on (its MAC), and a box nobody set
 * anything on is sent the enrolling defaults, 48 V off.
 *
 * ONE TABLE IS NOBODY'S: `every`, the cells configured for the segment, which are for
 * whatever box is on it. A box's own cell wins over it.
 *
 * IT REMEMBERS REAC_HEADAMP_BANK_BOXES BOXES. One more takes the place of the box whose
 * values were set longest ago, which is then a box nobody set anything on: what is
 * forgotten goes to 48 V off, never on. The order is the order of the sets and of nothing
 * else, so two banks given the same sets hold the same tables; that is how a reader on
 * another thread keeps a copy that is true without asking the pacer.
 *
 * PURE: no clock, no thread, no allocation. The pacer thread calls set and load. */
#ifndef REAC_HEADAMP_BANK_H
#define REAC_HEADAMP_BANK_H

#include <stdint.h>

#include <reac/reac_headamp_tx.h>

#define REAC_HEADAMP_BANK_BOXES 8

/* One table: `set` tells a deliberate 0 from a cell nobody set. */
struct reac_headamp_cells {
	uint8_t value[REAC_HEADAMP_MAX_CH][REAC_HEADAMP_NPARAMS];
	uint8_t set[REAC_HEADAMP_MAX_CH][REAC_HEADAMP_NPARAMS];
};

/* All zero is an empty bank. */
struct reac_headamp_bank {
	struct reac_headamp_cells every;
	struct reac_headamp_box {
		uint64_t mac48;                  /* reac_mac48_pack */
		struct reac_headamp_cells own;
	} box[REAC_HEADAMP_BANK_BOXES];          /* [0, n), the one set last at the end */
	int n;
};

/* Set one cell of one box.
 *
 * Before: mac48 is the box's address packed by reac_mac48_pack, or 0 for the cells of every
 *         box.
 * After:  0 and the box holds the cell and is the one set last, or -1 and nothing changed:
 *         no send table holds this cell (reac_headamp_cell_ok). */
int reac_headamp_bank_set(struct reac_headamp_bank *b, uint64_t mac48, uint8_t ch,
                          uint8_t param, uint8_t value);

/* The cells set on this box and on no other, or NULL when there are none. */
const struct reac_headamp_cells *reac_headamp_bank_box(const struct reac_headamp_bank *b,
                                                       uint64_t mac48);

/* The table of one box: its own cells, and `every` where it has none.
 *
 * Before: mac48 0 is no box: the cells of every box.
 * After:  *out is that table and nothing else. */
void reac_headamp_bank_cells(const struct reac_headamp_bank *b, uint64_t mac48,
                             struct reac_headamp_cells *out);

/* Give the sender the table of one box (reac_headamp_bank_cells).
 *
 * Before: t came from reac_headamp_tx_init.
 * After:  t holds exactly those cells, with no change waiting and no replay armed: what was
 *         on its way to the box before does not go to this one. Its establishment arms the
 *         complete scene. The re-assert period is as it was. */
void reac_headamp_bank_load(const struct reac_headamp_bank *b, uint64_t mac48,
                            struct reac_headamp_tx *t);

#endif /* REAC_HEADAMP_BANK_H */
