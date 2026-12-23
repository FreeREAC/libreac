// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* libFuzzer harness: THE TAP'S SURVEY (reac_tap_survey_frame, transport/src/reac_tap.c),
 * the listener that sorts every frame of a segment into the streams it will serve: one
 * per source, the desk's downstream or a box's return.
 *
 * Input:  [flags] bit 0 the tap knows its own host's MAC (MACS[0]);
 *         then frames, at most OPS_MAX, each [op][u16 LE len, mod FRAME_CAP + 1]
 *         [u16 LE microseconds since the frame before]:
 *           op & 1 == 0   the input's own bytes, as many as there are;
 *           op & 1 == 1   a frame made well-formed: the ethertype, the end marker,
 *                         broadcast with op & 2, the source MAC op >> 2 & 15 (more
 *                         sources than the roster holds), snapped to a box width with
 *                         op & 0x40, over the input's bytes.
 *
 * Properties, each an abort():
 *   - the answer is one of the four refusals of reac_tap.h or the index of a stream
 *     of the roster, and that stream is the frame's source;
 *   - a frame is counted as seen exactly when it carries the REAC ethertype, and is
 *     refused as the host's own exactly when its source is the MAC the tap was given;
 *   - the roster never holds more than REAC_TAP_MAX_STREAMS streams, never two for
 *     one source, never one for the host itself, and never loses one;
 *   - a stream's width is a box width, and a stream once resolved to the desk or to
 *     a box is not unresolved again;
 *   - a new source heard on a unicast frame is a box.
 *
 * Each property's comment records a mutant (a one-line change that makes the library
 * wrong on purpose) and a seed of fuzz/corpus/tap on which the property stops it. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <reac/reac.h>
#include <reac/transport/reac_tap.h>

#include "fuzz.h"

#define OPS_MAX   1024
/* contract: transport/src/reac_tap.c (the survey's frame buffer) */
#define FRAME_CAP (REAC_FRAME_BYTES + 64)

static void mac_of(uint8_t out[6], unsigned k)
{
	static const uint8_t base[6] = { 0x00, 0x40, 0xab, 0xc4, 0x80, 0x40 };
	memcpy(out, base, 6);
	out[5] = (uint8_t)(out[5] + k);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size >= FUZZ_INPUT_MAX)
		return 0;
	struct fuzz_in in = fuzz_in(data, size);
	const int have_self = fuzz_u8(&in) & 1;
	uint8_t self[6];
	mac_of(self, 0);

	static struct reac_tap_survey s;
	reac_tap_survey_init(&s);
	if (have_self)
		reac_tap_survey_set_self(&s, self);

	uint64_t now = 1;
	static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	for (int i = 0; i < OPS_MAX && in.n; i++) {
		const uint8_t op = fuzz_u8(&in);
		size_t len = fuzz_u16(&in) % (FRAME_CAP + 1u);
		now += fuzz_u16(&in);
		if ((op & 0x41) == 0x41)
			len = 52 + (size_t)(2 + 2 * (len % 20)) * 36;
		const uint8_t *src;
		size_t got = fuzz_take(&in, len, &src);
		if (!(op & 1))
			len = got;
		uint8_t *frame = calloc(len ? len : 1, 1);
		/* not a property: the harness's own allocation failed */
		if (!frame)
			abort();
		memcpy(frame, src, got < len ? got : len);
		if ((op & 1) && len >= 16) {
			if (op & 2)
				memcpy(frame, BCAST, 6);
			else
				mac_of(frame, 15);
			mac_of(frame + 6, op >> 2 & 15);
			frame[12] = 0x88;
			frame[13] = 0x19;
			frame[len - 2] = REAC_END_MARKER_0;
			frame[len - 1] = REAC_END_MARKER_1;
		}
		uint8_t *exact = fuzz_dup(frame, len);
		free(frame);

		const unsigned n0 = s.n;
		const uint64_t seen0 = s.frames_seen;
		enum reac_tap_stream_kind kind0[REAC_TAP_MAX_STREAMS];
		uint8_t src0[REAC_TAP_MAX_STREAMS][6];
		for (unsigned k = 0; k < n0; k++) {
			kind0[k] = s.stream[k].kind;
			memcpy(src0[k], s.stream[k].src, 6);
		}
		/* contract: include/reac/reac.h (a REAC frame carries ethertype 0x8819 after
		 * its two addresses) */
		const int is_reac = len >= 14 && exact[12] == 0x88 && exact[13] == 0x19;
		const int is_self = is_reac && have_self && memcmp(exact + 6, self, 6) == 0;
		int known = 0;
		for (unsigned k = 0; is_reac && k < n0; k++)
			known |= memcmp(src0[k], exact + 6, 6) == 0;

		const int r = reac_tap_survey_frame(&s, exact, len, now);

		/* contract: include/reac/transport/reac_tap.h:146-157
		 * mutant: transport/src/reac_tap.c:72 `REAC_TAP_FULL` -> `REAC_TAP_FULL - 2`
		 * input: twelve-sources
		 * mutant: transport/src/reac_tap.c:79 `s->n++` -> `++s->n`
		 * input: twelve-sources
		 */
		if (r < 0 ? (r != REAC_TAP_NOT_REAC && r != REAC_TAP_DUPLICATE &&
		             r != REAC_TAP_FULL && r != REAC_TAP_SELF)
		          : (unsigned)r >= s.n)
			abort();
		/* Seen is the REAC ethertype, no more and no less.
		 * contract: include/reac/transport/reac_tap.h:118 (0x8819 frames offered)
		 * mutant: transport/src/reac_tap.c:177 `!reac_frame_is_reac(frame, len)` -> `len < 14`
		 * input: not-reac
		 * mutant: transport/src/reac_tap.c:179 `s->frames_seen++;` -> ``
		 * input: desk-and-twin
		 */
		if (s.frames_seen - seen0 != (uint64_t)is_reac)
			abort();
		/* The host's own frames are refused, and only when the tap was told its MAC.
		 * contract: include/reac/transport/reac_tap.h:129-141
		 * mutant: transport/src/reac_tap.c:188 `s->have_self` -> `0`
		 * input: twelve-sources
		 * mutant: transport/src/reac_tap.c:188 `s->have_self && ` -> ``
		 * input: self-unset
		 */
		if ((r == REAC_TAP_SELF) != is_self)
			abort();
		/* The stream a frame is accepted into is its source's. The first record is the
		 * sabotage patch fuzz/sabotage/tap.patch.
		 * contract: include/reac/transport/reac_tap.h:146
		 * mutant: transport/src/reac_tap.c:68 `memcmp(s->stream[i].src, src, 6)` -> `memcmp(s->stream[i].src, src, 5)`
		 * input: twelve-sources
		 * mutant: transport/src/reac_tap.c:77 `src, 6);` -> `src, 5);`
		 * input: twelve-sources
		 */
		if (r >= 0 && memcmp(s.stream[r].src, exact + 6, 6) != 0)
			abort();
		/* The roster: bounded, never shrinking, one stream more at most.
		 * mutant: transport/src/reac_tap.c:79 `(int)s->n++` -> `(int)(s->n += 2) - 2`
		 * input: twelve-sources
		 */
		if (s.n > REAC_TAP_MAX_STREAMS || s.n < n0 || s.n > n0 + 1)
			abort();
		for (unsigned k = 0; k < n0; k++) {
			/* The old streams stay where they were, the newcomer to a full roster
			 * included.
			 * contract: include/reac/transport/reac_tap.h:149
			 * mutant: transport/src/reac_tap.c:71 `s->frames_overflow++;` -> `s->frames_overflow++; memcpy(s->stream[0].src, src, 6);`
			 * input: twelve-sources
			 */
			if (memcmp(s.stream[k].src, src0[k], 6) != 0)
				abort();
			/* What a source proved to be, it stays.
			 * contract: include/reac/transport/reac_tap.h:63-70 (only an unresolved
			 * stream is resolved)
			 * mutant: transport/src/reac_tap.c:89 `st->kind != REAC_TAP_STREAM_UNRESOLVED` -> `0`
			 * input: box-then-announce
			 * mutant: transport/src/reac_tap.c:125 `st->kind != REAC_TAP_STREAM_UNRESOLVED` -> `0`
			 * input: desk-counter-jump
			 */
			if (kind0[k] != REAC_TAP_STREAM_UNRESOLVED && s.stream[k].kind != kind0[k])
				abort();
		}
		if (s.n == n0 + 1) {
			const struct reac_tap_stream *st = &s.stream[n0];
			/* A new stream is this frame's source, not one already held, not us, and
			 * the frame is accepted into it.
			 * contract: include/reac/transport/reac_tap.h:146-152
			 * mutant: transport/src/reac_tap.c:67 `i < s->n` -> `i + 1 < s->n`
			 * input: desk-and-twin
			 * mutant: transport/src/reac_tap.c:267 `return idx;` -> `return REAC_TAP_NOT_REAC;`
			 * input: twelve-sources
			 */
			if (known || is_self || r != (int)n0 || memcmp(st->src, exact + 6, 6) != 0)
				abort();
			/* contract: include/reac/reac.h (a box is an even 2 to 40 channels wide)
			 * mutant: transport/src/reac_tap.c:209 `(unsigned)width` -> `(unsigned)width + 1`
			 * input: twelve-sources
			 * mutant: src/reac_upstream.c:29 `!reac_box_width_ok((int)nch)` -> `0`
			 * input: three-wide
			 */
			if (st->channels < 2 || st->channels > 40 || (st->channels & 1))
				abort();
			/* contract: include/reac/transport/reac_tap.h:151-152 (a unicast one mints a
			 * box stream)
			 * mutant: transport/src/reac_tap.c:208 `unicast ? REAC_TAP_STREAM_BOX : REAC_TAP_STREAM_UNRESOLVED` -> `REAC_TAP_STREAM_UNRESOLVED`
			 * input: unverified
			 * mutant: transport/src/reac_tap.c:208 `REAC_TAP_STREAM_BOX :` -> `REAC_TAP_STREAM_MASTER :`
			 * input: twelve-sources
			 */
			if (memcmp(exact, BCAST, 6) != 0 && st->kind != REAC_TAP_STREAM_BOX)
				abort();
		}
		free(exact);
	}
	return 0;
}
