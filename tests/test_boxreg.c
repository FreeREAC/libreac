// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* reac_boxreg — where a box's AUDIO lands in the 40-slot fabric.
 *
 * 1. THE FABRIC BOUND (include/reac/reac_slots.h, #69). The allocator's space is
 *    the 40 slots a downstream frame carries, never the 48-wide head-amp space.
 *    An S-1608 (16 wide) at audio slot 32 would end at 47: it must be refused,
 *    pinned or auto-allocated. This is the guard reac_slots.h's MUTATION-CHECKED
 *    note names: widening REAC_AUDIO_FABRIC_SLOTS to 48 turns this file red
 *    (sabotage-verified 2026-09-25; before this file, `make test` stayed green).
 * 2. A PINNED BASE CANNOT OVERFLOW the bound (libreac review 2026-09-25, M5): a
 *    CLI base near INT_MAX once wrapped `base + nch` negative and registered a
 *    box at slot 2147483643.
 * 3. The ordinary contract: lowest-free allocation, pre-declared slots bind by
 *    width, a known MAC is idempotent.
 * 4. The cases that only reac-pw's copy of this test had (cases_from_reac_pw). */
#include <reac/reac_boxreg.h>
#include <reac/reac.h>

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHK(cond) do { \
	if (!(cond)) { fails++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

static const uint8_t S4000[6] = { 0x00, 0x40, 0xab, 0xc4, 0x06, 0x80 };
static const uint8_t S1608[6] = { 0x00, 0x40, 0xab, 0x16, 0x08, 0x01 };
static const uint8_t S0808[6] = { 0x00, 0x40, 0xab, 0x08, 0x08, 0x01 };
static const uint8_t ZERO[6] = { 0 };

/* A gap that is used again, slots that wait for a box, a full fabric.
 * PRE:  none of the three boxes above is the zero address.
 * POST: `fails` is higher by one for each check below that does not hold. */
static void cases_from_reac_pw(void)
{
	struct reac_boxreg r;

	/* three boxes land one after the other, and a refused width changes nothing */
	reac_boxreg_init(&r, 0);
	CHK(reac_boxreg_add(&r, S1608, 16) == 0 && r.box[0].base == 0 && r.box[0].nch == 16);
	CHK(reac_boxreg_add(&r, S0808, 8) == 1 && r.box[1].base == 16 && r.box[1].nch == 8);
	CHK(reac_boxreg_find(&r, ZERO) == -1);
	CHK(reac_boxreg_add(&r, S4000, 0) == -1);
	CHK(reac_boxreg_add(&r, S4000, REAC_MAX_CHANNELS + 2) == -1);
	CHK(reac_boxreg_add(&r, S4000, 8) == 2 && r.box[2].base == 24 && r.n == 3);

	/* the first box leaves: its sixteen slots go to the next box that is 16 wide */
	reac_boxreg_init(&r, 0);
	CHK(reac_boxreg_add(&r, S1608, 16) == 0 && reac_boxreg_add(&r, S0808, 8) == 1);
	r.box[0] = r.box[1];
	r.n = 1;
	CHK(reac_boxreg_add(&r, S4000, 16) == 1 && r.box[1].base == 0);

	/* two declared slots, one of them pinned, wait with no address; a box that joins
	 * takes the slot of its width and keeps the slot's base and name */
	reac_boxreg_init(&r, 0);
	CHK(reac_boxreg_declare(&r, 16, "Drums", -1) == 0 && r.box[0].base == 0);
	CHK(!strcmp(r.box[0].name, "Drums") && !memcmp(r.box[0].mac, ZERO, 6));
	CHK(reac_boxreg_declare(&r, 8, "Vocals", 24) == 1 && r.box[1].base == 24 && r.box[1].pinned);
	CHK(reac_boxreg_add(&r, S1608, 16) == 0 && !memcmp(r.box[0].mac, S1608, 6));
	CHK(!strcmp(r.box[0].name, "Drums"));
	CHK(reac_boxreg_add(&r, S0808, 8) == 1 && r.box[1].base == 24);
	CHK(!strcmp(r.box[1].name, "Vocals"));
	CHK(reac_boxreg_declare(&r, 8, "X", 0) == -1);   /* base 0 is taken */
	reac_boxreg_set_name(&r, 0, "Kit");
	CHK(!strcmp(r.box[0].name, "Kit"));

	/* boxes 8 wide fill the fabric, and the next one is refused */
	reac_boxreg_init(&r, 0);
	uint8_t mac[6] = { 0x00, 0x40, 0xab, 0, 0, 0 };
	int placed = 0;
	for (int k = 0; k < 8; k++) {
		mac[5] = (uint8_t)k;
		if (reac_boxreg_add(&r, mac, 8) >= 0)
			placed++;
	}
	CHK(placed == REAC_MAX_CHANNELS / 8);
}

int main(void)
{
	struct reac_boxreg r;

	/* ---- 1. the fabric is the frame's width ---- */
	CHK(REAC_BOXREG_FABRIC == REAC_MAX_CHANNELS);   /* bound to the facts by test_facts */
	reac_boxreg_init(&r, 0);
	CHK(r.fabric == REAC_MAX_CHANNELS);
	CHK(reac_boxreg_declare(&r, 16, "late S-1608", 32) == -1);   /* would end at 47 */
	CHK(reac_boxreg_declare(&r, 8, "last S-0808", 32) == 0);     /* ends at 39: fits */

	/* The same bound through the JOIN door: an S-4000S takes 0..31, and a 16-wide
	 * box that joins after it has nowhere to land inside the frame. */
	reac_boxreg_init(&r, 0);
	CHK(reac_boxreg_add(&r, S4000, 32) == 0 && r.box[0].base == 0);
	CHK(reac_boxreg_add(&r, S1608, 16) == -1);
	int i = reac_boxreg_add(&r, S0808, 8);
	CHK(i == 1 && r.box[1].base == 32 && r.box[1].base + r.box[1].nch <= REAC_MAX_CHANNELS);

	/* ---- 2. a pinned base cannot overflow the bound ---- */
	reac_boxreg_init(&r, 0);
	CHK(reac_boxreg_declare(&r, 8, "late", 36) == -1);
	CHK(reac_boxreg_declare(&r, 8, "huge", INT_MAX - 4) == -1);
	CHK(reac_boxreg_declare(&r, 2, "huge", INT_MAX) == -1);
	CHK(r.n == 0);

	/* ---- 3. the contract ---- */
	reac_boxreg_init(&r, 0);
	CHK(reac_boxreg_declare(&r, 16, "stage left", -1) == 0 && r.box[0].base == 0);
	CHK(reac_boxreg_add(&r, S0808, 8) == 1 && r.box[1].base == 16);   /* no 8-wide slot declared */
	CHK(reac_boxreg_add(&r, S1608, 16) == 0);                          /* binds the declared one */
	CHK(reac_boxreg_add(&r, S1608, 16) == 0 && r.n == 2);              /* idempotent */
	CHK(reac_boxreg_find(&r, S1608) == 0 && reac_boxreg_find(&r, S0808) == 1);
	CHK(reac_boxreg_add(&r, S4000, 7) == -1);                          /* odd width */
	CHK(reac_boxreg_add(&r, ZERO, 8) == -1 && r.n == 2);   /* "unbound" is not a box */

	/* ---- 4. what only reac-pw's copy asked ---- */
	cases_from_reac_pw();

	if (fails) {
		printf("%d reac_boxreg check(s) failed\n", fails);
		return 1;
	}
	printf("OK: reac_boxreg — audio lands inside the 40-slot frame (a 16-wide box at "
	       "slot 32 is refused, pinned or joined), a pinned base cannot overflow the "
	       "bound, and allocation is lowest-free with declared slots bound by width\n");
	return 0;
}
