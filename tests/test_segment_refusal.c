// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* A BOX HEARD AND NOT YET JOINED IS NOT A REFUSAL: OUR PUSH WAKES IT (§6 Q4).
 *
 * `box-present-not-joining` rested on "a REAC box cold-connects only on link-up", so a
 * box heard while we probed was a dead end only a cable could fix. Measured false twice:
 * a desk captures a linked, silent box with a completed scene push (reac-captures
 * desk-arrival-q4-2026-09-14), and so does our own master. On a rig, 2026-12-03, a
 * real S-4000S-3212 (00:40:ab:c4:07:8c), linked and silent, carrier_changes 2 before and
 * after, was enrolled by reac-pw 1.0.44 twice with no cable touched: the box's first
 * frame 0.693 s after PROBING both times (a complete HUNT push at 96 kHz ends at 0.684 s),
 * rx_box_frames 186371 and 138315.
 *
 * So the segment refusal is a rival's or nothing. Controls: both rival codes still
 * refuse, and a segment with nothing on it still reads none. */
#include <reac/reac_arbitration.h>

#include <stdio.h>
#include <string.h>

static int fails;
#define CHK(c) do { \
	if (!(c)) { fails++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } \
} while (0)

int main(void)
{
	/* the retired case: probing, a box heard, no JOIN yet */
	CHK(strcmp(reac_segment_refusal(REAC_RIVAL_NONE, 1, 1, 0), "none") == 0);
	/* controls */
	CHK(strcmp(reac_segment_refusal(REAC_RIVAL_BOX, 1, 1, 0), "rival-master-box") == 0);
	CHK(strcmp(reac_segment_refusal(REAC_RIVAL_UNKNOWN, 0, 0, 0), "rival-master-unknown") == 0);
	CHK(strcmp(reac_segment_refusal(REAC_RIVAL_DESK, 1, 1, 0), "none") == 0);
	CHK(strcmp(reac_segment_refusal(REAC_RIVAL_NONE, 0, 0, 0), "none") == 0);
	if (fails) {
		fprintf(stderr, "test_segment_refusal: %d FAILED\n", fails);
		return 1;
	}
	printf("OK: a box heard and not yet joined is no refusal; rivals still refuse\n");
	return 0;
}
