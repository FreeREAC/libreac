// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

#include <reac/reac_headamp_bank.h>

#include <string.h>

/* The box's place in the bank, or -1. */
static int find(const struct reac_headamp_bank *b, uint64_t mac48)
{
	for (int i = 0; i < b->n; i++)
		if (b->box[i].mac48 == mac48)
			return i;
	return -1;
}

int reac_headamp_bank_set(struct reac_headamp_bank *b, uint64_t mac48, uint8_t ch,
                          uint8_t param, uint8_t value)
{
	struct reac_headamp_cells *c = &b->every;

	if (!reac_headamp_cell_ok(ch, param, value))
		return -1;
	if (mac48) {
		struct reac_headamp_box box = { .mac48 = mac48 };
		int i = find(b, mac48);
		if (i < 0 && b->n < REAC_HEADAMP_BANK_BOXES) {
			i = b->n++;
		} else if (i < 0) {
			i = 0;             /* the one set longest ago makes room */
		} else {
			box = b->box[i];
		}
		memmove(&b->box[i], &b->box[i + 1], (size_t)(b->n - 1 - i) * sizeof b->box[0]);
		b->box[b->n - 1] = box;
		c = &b->box[b->n - 1].own;
	}
	c->value[ch][param] = value;
	c->set[ch][param] = 1;
	return 0;
}

const struct reac_headamp_cells *reac_headamp_bank_box(const struct reac_headamp_bank *b,
                                                       uint64_t mac48)
{
	int i = find(b, mac48);
	return i < 0 ? NULL : &b->box[i].own;
}

void reac_headamp_bank_cells(const struct reac_headamp_bank *b, uint64_t mac48,
                             struct reac_headamp_cells *out)
{
	const struct reac_headamp_cells *own = reac_headamp_bank_box(b, mac48);

	*out = b->every;
	for (int c = 0; own && c < REAC_HEADAMP_MAX_CH; c++) {
		for (int p = 0; p < REAC_HEADAMP_NPARAMS; p++) {
			if (!own->set[c][p])
				continue;
			out->value[c][p] = own->value[c][p];
			out->set[c][p] = 1;
		}
	}
}

void reac_headamp_bank_load(const struct reac_headamp_bank *b, uint64_t mac48,
                            struct reac_headamp_tx *t)
{
	const uint32_t period = t->resweep_period;
	struct reac_headamp_cells cells;

	reac_headamp_bank_cells(b, mac48, &cells);
	reac_headamp_tx_init(t);
	reac_headamp_tx_set_resweep(t, period);
	memcpy(t->value, cells.value, sizeof t->value);
	memcpy(t->set, cells.set, sizeof t->set);
	t->active = memchr(cells.set, 1, sizeof cells.set) != NULL;
}
