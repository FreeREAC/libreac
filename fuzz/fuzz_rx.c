// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* libFuzzer harness: THE RECEIVE PATH (transport/src/reac_rx.c), from the door of its
 * loop to the ring the audio graph reads: which frames belong to the stream a receiver
 * decodes, and what one accepted frame puts in the ring.
 *
 * The loop itself reads a socket and a clock, so the harness makes the calls the loop
 * makes on each frame, in the loop's order (reac_frame_is_reac, reac_frame_clean_len,
 * the gate, the feed), on a receiver that was never opened. The two functions are
 * static: this file includes the source to reach them.
 *
 * Input:  [flags] bit 0 the stream (0 a master's downstream, 1 a box's return),
 *                 bit 1 the caller names the peer before the first frame;
 *         [ring] the ring holds 1 + ring % 64 frames, rounded up to a power of two;
 *         then operations, at most OPS_MAX, each [op]:
 *           op & 3 == 3   the caller names a peer (reac_rx_peer_reset), MAC op >> 2 & 1
 *           otherwise     a frame: [u16 LE len, mod FRAME_CAP + 1], then
 *             op & 3 == 0 the input's own bytes, as many as there are;
 *             op & 3 == 1 a frame made well-formed: the ethertype, the end marker, the
 *                         destination (broadcast with op & 4, else ours), the source
 *                         MAC op >> 3 & 1, over the input's bytes;
 *             op & 3 == 2 as 1, with the length snapped to a box width (op >> 4) so the
 *                         return path is reached more often than chance allows;
 *           op & 0x80     the reader takes everything out of the ring before the frame.
 *
 * Properties, each an abort():
 *   - the gate's verdict is the one reac_rx.h states: a downstream receiver takes the
 *     1492-byte broadcast and nothing else, a return receiver takes a box-width frame
 *     from the one peer it is locked to, locks on the first unicast return when no
 *     peer was named, and never moves the lock by itself;
 *   - a frame that passed the gate is counted once, as decoded or as bad, and a frame
 *     that did not is not counted at all;
 *   - a decoded frame adds its twelve samples to the ring, or what the ring had room
 *     for, and the ring never holds more than its capacity;
 *   - the samples in the ring are the frame's, channel by channel, as the decoders of
 *     libreac read them, and every row above the frame's width is silent.
 *
 * Each property's comment records a mutant (a one-line change that makes the library
 * wrong on purpose) and a seed of fuzz/corpus/rx on which the property stops it. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../transport/src/reac_rx.c"

#include "fuzz.h"

#define OPS_MAX   512
/* contract: transport/src/reac_rx.c (the loop's frame buffer, REAC_FRAME_BYTES + 64) */
#define FRAME_CAP (REAC_FRAME_BYTES + 64)
/* contract: include/reac/reac_upstream.h (a return is 52 bytes and 36 per channel; a box
 * is an even 2 to 40 channels wide) */
#define UP_OVERHEAD 52
#define UP_PER_CH   36
#define WIDTH_MAX   40
#define SAMPLES     12

static const uint8_t MACS[2][6] = {
	{ 0x00, 0x40, 0xab, 0xc4, 0x80, 0x41 },
	{ 0x00, 0x40, 0xab, 0xc4, 0x80, 0x42 },
};
static const uint8_t OURS[6] = { 0x00, 0x40, 0xab, 0x01, 0x02, 0x03 };

/* The width of a return of `len` bytes, by the protocol's arithmetic; -1 when no box
 * sends that length. */
static int model_width(size_t len)
{
	if (len < UP_OVERHEAD + 2 * UP_PER_CH || (len - UP_OVERHEAD) % UP_PER_CH)
		return -1;
	size_t w = (len - UP_OVERHEAD) / UP_PER_CH;
	return (w > WIDTH_MAX || (w & 1)) ? -1 : (int)w;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size >= FUZZ_INPUT_MAX)
		return 0;
	struct fuzz_in in = fuzz_in(data, size);
	const uint8_t flags = fuzz_u8(&in);
	const int upstream = flags & 1;

	struct reac_ring ring;
	/* not a property: the harness's own allocation failed */
	if (reac_ring_init(&ring, WIDTH_MAX, 1u + fuzz_u8(&in) % 64u) != 0)
		abort();
	static struct reac_rx rx;
	memset(&rx, 0, sizeof rx);
	rx.cfg.accept = upstream ? REAC_RX_ACCEPT_UPSTREAM : REAC_RX_ACCEPT_DOWNSTREAM;
	rx.ring = &ring;
	rx.sample_rate = 48000;
	const struct reac_mode *mode = reac_mode_for(rx.sample_rate);

	/* The harness's own record of the lock. */
	int locked = 0;
	uint8_t lock[6] = { 0 };
	if (flags & 2) {
		reac_rx_peer_reset(&rx, MACS[0], 1);
		locked = 1;
		memcpy(lock, MACS[0], 6);
	}

	static float rows[WIDTH_MAX][SAMPLES * 8];
	float *dst[WIDTH_MAX];
	for (int c = 0; c < WIDTH_MAX; c++)
		dst[c] = rows[c];

	for (int i = 0; i < OPS_MAX && in.n; i++) {
		const uint8_t op = fuzz_u8(&in);
		if ((op & 3) == 3) {
			const uint8_t *m = MACS[op >> 2 & 1];
			reac_rx_peer_reset(&rx, m, 1);
			locked = 1;
			memcpy(lock, m, 6);
			continue;
		}
		size_t len = fuzz_u16(&in) % (FRAME_CAP + 1u);
		if ((op & 3) == 2)
			len = UP_OVERHEAD + (size_t)(2 + 2 * ((op >> 4 & 7) * 3 % 20)) * UP_PER_CH;
		const uint8_t *src;
		size_t got = fuzz_take(&in, len, &src);
		if ((op & 3) == 0)
			len = got;
		uint8_t *frame = calloc(len ? len : 1, 1);
		/* not a property: the harness's own allocation failed */
		if (!frame)
			abort();
		memcpy(frame, src, got < len ? got : len);
		if ((op & 3) != 0 && len >= 16) {
			memcpy(frame, (op & 4) ? (const uint8_t[6]){ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
			                       : OURS, 6);
			memcpy(frame + 6, MACS[op >> 3 & 1], 6);
			frame[12] = 0x88;
			frame[13] = 0x19;
			frame[len - 2] = REAC_END_MARKER_0;
			frame[len - 1] = REAC_END_MARKER_1;
		}
		/* An exact-size copy, so a read past the frame is the sanitizer's. */
		uint8_t *exact = fuzz_dup(frame, len);
		free(frame);

		if (op & 0x80)
			reac_ring_trim(&ring, 0);

		/* The loop's door. */
		if (!reac_frame_is_reac(exact, len)) {
			free(exact);
			continue;
		}
		const size_t clean = reac_frame_clean_len(len);
		/* contract: include/reac/reac.h (the clean length is the frame's own, never
		 * longer than what arrived)
		 * mutant: src/reac.c:75 `len - 2` -> `len + 2`
		 * input: downstream
		 */
		if (clean > len)
			abort();

		/* The verdict the header states, from the harness's own lock. */
		static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
		const int bcast = memcmp(exact, BCAST, 6) == 0;
		int want;
		if (!upstream) {
			want = clean == REAC_FRAME_BYTES && bcast &&
			       (!locked || memcmp(lock, exact + 6, 6) == 0);
		} else if (model_width(clean) < 0) {
			want = 0;
		} else if (!locked) {
			want = !bcast;
			if (want) {
				locked = 1;
				memcpy(lock, exact + 6, 6);
			}
		} else {
			want = memcmp(lock, exact + 6, 6) == 0;
		}

		const uint64_t ok0 = atomic_load(&rx.frames_ok), bad0 = atomic_load(&rx.frames_bad);
		const int took = gate_accepts(&rx, exact, clean);
		/* contract: include/reac/transport/reac_rx.h:38-47 (one stream per receiver),
		 * :106-110 (the lock on the first box's source MAC) and :172-180 (a peer the
		 * caller names replaces it)
		 * mutant: transport/src/reac_rx.c:168 `|| !broadcast` -> ``
		 * input: downstream
		 * mutant: transport/src/reac_rx.c:168 `len != (size_t)REAC_FRAME_BYTES ||` -> ``
		 * input: downstream-short
		 * mutant: transport/src/reac_rx.c:170 `!rx->up_src_locked || memcmp(rx->up_src, frame + 6, 6) == 0` -> `1`
		 * input: downstream-other-desk
		 * mutant: transport/src/reac_rx.c:172 `reac_upstream_channels(len) < 0` -> `0`
		 * input: return-no-box-width
		 * mutant: transport/src/reac_rx.c:180 `if (broadcast)` -> `if (0)`
		 * input: return-broadcast-first
		 * mutant: transport/src/reac_rx.c:186 `memcmp(rx->up_src, frame + 6, 6) == 0` -> `1`
		 * input: return-other-box
		 * mutant: transport/src/reac_rx.c:134 `memcmp(rx->up_src, mac, 6) == 0` -> `1`
		 * input: named-peer
		 */
		if (took != want)
			abort();
		/* The lock the receiver holds is the one the frames and the caller made.
		 * contract: include/reac/transport/reac_rx.h:106-110
		 * mutant: transport/src/reac_rx.c:182 `frame + 6` -> `frame`
		 * input: return-16
		 * mutant: transport/src/reac_rx.c:183 `rx->up_src_locked = 1;` -> ``
		 * input: return-16
		 */
		if (rx.up_src_locked != locked || (locked && memcmp(rx.up_src, lock, 6) != 0))
			abort();
		if (!took) {
			/* A frame that is not ours is not counted as decoded or bad.
			 * contract: transport/src/reac_rx.c (the loop counts it in frames_other)
			 * mutant: transport/src/reac_rx.c:169 `return 0;` -> `return (atomic_fetch_add(&rx->frames_bad, 1), 0);`
			 * input: downstream
			 */
			if (atomic_load(&rx.frames_ok) != ok0 || atomic_load(&rx.frames_bad) != bad0)
				abort();
			free(exact);
			continue;
		}

		const uint32_t before = reac_ring_readable(&ring);
		const uint32_t room = reac_ring_writable(&ring);
		feed_frame(&rx, mode, exact, clean);
		const uint64_t ok = atomic_load(&rx.frames_ok) - ok0;
		const uint64_t bad = atomic_load(&rx.frames_bad) - bad0;
		/* Counted once, one way or the other.
		 * mutant: transport/src/reac_rx.c:95 `atomic_fetch_add_explicit(&rx->frames_bad, 1, memory_order_relaxed);` -> ``
		 * input: downstream-bad-marker
		 * mutant: transport/src/reac_rx.c:120 `&rx->frames_ok, 1` -> `&rx->frames_ok, 2`
		 * input: downstream
		 */
		if (ok + bad != 1)
			abort();
		const uint32_t after = reac_ring_readable(&ring);
		/* The ring never holds more than its capacity less the one empty slot.
		 * contract: include/reac/transport/reac_ring.h:28-50 (the mask is the capacity
		 * less one, and the consumer sees the frames available)
		 * mutant: transport/src/reac_ring.c:97 `(h - t) & r->mask` -> `h - t`
		 * input: return-narrows
		 */
		if (after > ring.mask)
			abort();
		if (bad) {
			/* A frame that did not decode puts nothing in the ring.
			 * mutant: transport/src/reac_rx.c:95 `memory_order_relaxed);` -> `memory_order_relaxed); reac_ring_write(rx->ring, (const float[480]){ 0 }, 12, 40);`
			 * input: downstream-bad-marker
			 */
			if (after != before)
				abort();
			free(exact);
			continue;
		}
		/* Twelve samples, or what there was room for.
		 * contract: include/reac/transport/reac_ring.h:17-21 (a full ring drops the newest)
		 * mutant: transport/src/reac_ring.c:143 `w = free_slots;` -> ``
		 * input: named-peer
		 * mutant: transport/src/reac_ring.c:103 `r->mask - ` -> `r->capacity - `
		 * input: named-peer
		 */
		if (after - before != (room < SAMPLES ? room : SAMPLES))
			abort();

		if (before == 0 && after == SAMPLES) {
			/* The ring holds this frame and nothing else: read it back. */
			uint8_t s24[WIDTH_MAX * SAMPLES * 3];
			int nch, ns;
			if (upstream) {
				nch = model_width(clean);
				ns = reac_upstream_decode(exact, clean, s24);
			} else {
				nch = mode->n_channels > WIDTH_MAX ? WIDTH_MAX : mode->n_channels;
				ns = reac_decode(exact, clean, mode, s24, sizeof s24);
			}
			/* The feed decoded it, so the decoder does.
			 * mutant: transport/src/reac_rx.c:94 `ns < 0` -> `ns < 0 && (ns = 12) < 0`
			 * input: downstream-bad-marker
			 */
			if (ns != SAMPLES)
				abort();
			/* Twelve samples were there, so twelve are read.
			 * contract: include/reac/transport/reac_ring.h:78-82 (the samples read)
			 * mutant: transport/src/reac_ring.c:166 `avail < n ? avail : n` -> `avail < n ? avail : n - 1`
			 * input: return-16
			 */
			if (reac_ring_read_planar(&ring, dst, WIDTH_MAX, SAMPLES) != SAMPLES)
				abort();
			for (int c = 0; c < WIDTH_MAX; c++)
				for (int s = 0; s < SAMPLES; s++) {
					/* contract: include/reac/transport/reac_ring.h:52-74 (the rows a
					 * narrower source does not write are silent) */
					const float want_s = c < nch
						? reac_s24le_to_f32(&s24[(size_t)(c * ns + s) * 3]) : 0.0f;
					/* The second record is the sabotage patch fuzz/sabotage/rx.patch.
					 * mutant: transport/src/reac_rx.c:118 `(ch * ns + s) * 3` -> `(s * nch + ch) * 3`
					 * input: downstream
					 * mutant: transport/src/reac_ring.c:116 `c = src_channels` -> `c = src_channels + 1`
					 * input: return-narrows
					 * mutant: transport/src/reac_ring.c:155 `(pos + 1) & r->mask` -> `pos + 1`
					 * input: return-narrows
					 */
					if (memcmp(&rows[c][s], &want_s, sizeof want_s) != 0)
						abort();
				}
		}
		free(exact);
	}
	reac_ring_free(&ring);
	return 0;
}
