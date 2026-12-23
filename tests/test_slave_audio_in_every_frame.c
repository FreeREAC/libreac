// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* THE BOX ROLE'S AUDIO GOES ON THROUGH ITS CONTROL FRAMES.
 *
 * A box puts one frame on the wire per counter value, so a control frame takes the place of
 * an audio frame, and the inputs' samples of that slot have to be in it. In the captures of
 * a real S-1608, S-0808 and S-4000S the heartbeat and the config announce carry the running
 * signal: the step from the frame before into a heartbeat is as small as between any two
 * frames. A control frame without it is 12 samples of silence on every input, and the
 * heartbeat comes once a second.
 *
 * The engine thread runs as it is. Its recv() and sendto() are the test's: a desk that grants
 * and then streams, one frame per call, and no waiting. Each input carries a count that never
 * is zero and never repeats a value within a frame, so a missing or repeated sample shows. */
#include <reac/reac.h>
#include <reac/reac_ctrl.h>
#include <reac/reac_ctrlblk.h>
#include <reac/reac_encode.h>
#include <reac/reac_upstream.h>
#include <reac/transport/reac_ring.h>
#include <reac/transport/reac_slave.h>

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "reac_handle_priv.h"

static int fails;
#define CHK(c, ...) do { \
	if (!(c)) { fails++; fprintf(stderr, "FAIL [%s] %s:%d: %s: ", T.name, __FILE__, __LINE__, #c); \
	            fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } \
} while (0)

#define RATE   48000
#define FPS    (RATE / REAC_SAMPLES_PER_PKT)
#define STEPS  4001                       /* the count's length: a prime, no multiple of 12 */

static const uint8_t DESK[6] = { 0x00, 0x40, 0xab, 0xca, 0x15, 0x4c };
static const uint8_t BOX[6]  = { 0x00, 0x40, 0xab, 0xc4, 0x80, 0x3b };

static struct {
	const char *name;
	struct reac_slave *s;
	struct reac_ring *ring;
	uint64_t fed;                     /* samples per input written so far          */
	uint16_t desk_counter;
	int established;                  /* desk frames given since the grant took    */
	int frames, control, heartbeats;  /* what the box sent                         */
	int silent, broken;               /* ... without audio, or with a gap in it    */
	int silent_control;
	int last, have_last;
	char first[64];                   /* the first frame that was wrong            */
} T;

/* What input `ch` carries at sample n, as the 24-bit number on the wire. */
static int value_at(uint64_t n, int ch)
{
	return (int)(((n + (uint64_t)ch * 7) % STEPS) + 1) * 256;
}

static void feed_inputs(void)
{
	static float buf[REAC_MAX_CHANNELS * REAC_SAMPLES_PER_PKT];
	for (int c = 0; c < T.s->box_channels; c++)
		for (int i = 0; i < REAC_SAMPLES_PER_PKT; i++)
			buf[c * REAC_SAMPLES_PER_PKT + i] =
				(float)value_at(T.fed + (uint64_t)i, c) / 8388608.0f;
	T.fed += reac_ring_write(T.ring, buf, REAC_SAMPLES_PER_PKT, (uint32_t)T.s->box_channels);
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags)
{
	(void)fd; (void)flags;
	uint8_t *f = buf;
	size_t n;
	if (T.s->fsm.state == FSM_ESTABLISHED && ++T.established > 3 * FPS + 10) {
		errno = EBADF;                /* the test is over: the loop ends */
		return -1;
	}
	if (T.s->fsm.state != FSM_ESTABLISHED)
		/* The desk's grant is the box's own join record, sent back to it. */
		n = reac_ctrl_build_coldconnect(f, BOX, DESK, T.desk_counter++, 16, NULL, 0);
	else
		n = (size_t)reac_downstream_build(f, NULL, 0, REAC_SAMPLES_PER_PKT,
		                                  T.desk_counter++, DESK);
	feed_inputs();
	return n <= len ? (ssize_t)n : -1;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *to, socklen_t tolen)
{
	(void)fd; (void)flags; (void)to; (void)tolen;
	static uint8_t pcm[REAC_MAX_CHANNELS * REAC_SAMPLES_PER_PKT * 3];
	const uint8_t *f = buf;
	int nch = reac_upstream_channels(len), silent = 1, broken = 0;
	T.frames++;
	int control = f[16] == 0xcd && f[17] == 0xea;
	int hb = control && f[18] == 0x01 && f[19] == 0x03 && f[21] == 0x01;
	T.control += control;
	T.heartbeats += hb;
	CHK(nch == T.s->box_channels, "a frame of %zu bytes", len);
	if (reac_upstream_decode(f, len, pcm) != REAC_SAMPLES_PER_PKT) {
		CHK(0, "a frame of %zu bytes does not decode", len);
		return (ssize_t)len;
	}
	int first = 0;
	for (int c = 0; c < nch; c++)
		for (int i = 0; i < REAC_SAMPLES_PER_PKT; i++) {
			const uint8_t *q = pcm + (c * REAC_SAMPLES_PER_PKT + i) * 3;
			int v = (int)((uint32_t)q[0] << 8 | (uint32_t)q[1] << 16 |
			              (uint32_t)q[2] << 24) >> 8;
			if (v)
				silent = 0;
			if (!c && !i)
				first = v / 256 - 1;    /* where in the count this frame starts */
			if (v != value_at((uint64_t)(first < 0 ? 0 : first) + (uint64_t)i, c))
				broken = 1;
		}
	if (T.have_last && first != (T.last + REAC_SAMPLES_PER_PKT) % STEPS)
		broken = 1;
	T.last = T.have_last ? (T.last + REAC_SAMPLES_PER_PKT) % STEPS : first;
	T.have_last = 1;
	T.silent += silent;
	T.silent_control += silent && control;
	T.broken += broken;
	if (broken && !T.first[0])
		snprintf(T.first, sizeof T.first, "frame %d: %02x%02x %02x%02x %02x%02x%s",
		         T.frames, f[16], f[17], f[18], f[19], f[20], f[21],
		         silent ? ", all zero" : "");
	return (ssize_t)len;
}

static void run(const char *name, const struct reac_box_model *model, int width)
{
	static struct reac_slave s;
	static struct reac_ring ring;
	struct reac_slave_cfg cfg;
	memset(&T, 0, sizeof T);
	T.name = name;
	T.s = &s;
	T.ring = &ring;
	memset(&cfg, 0, sizeof cfg);
	cfg.box_channels = width;
	cfg.sample_rate = RATE;
	cfg.src_mac = BOX;
	cfg.model = model;
	cfg.tag = "[test] ";
	reac_slave_fsm_init(&s, &cfg);
	CHK(reac_ring_init(&ring, (uint32_t)s.box_channels, 256) == 0, "no ring");
	s.tx_ring = &ring;
	s.handle = reac_handle_adopt(dup(2));
	reac_slave_set_phy_up(&s, 1);
	feed_inputs();
	CHK(reac_slave_start(&s) == 0, "no thread");
	pthread_join(s.thread, NULL);
	atomic_store(&s.running, 0);

	printf("  %-10s %d inputs: %5d frames, %3d control frames, %d of them heartbeats, "
	       "%d without audio, %d broken%s%s\n", name, s.box_channels, T.frames, T.control,
	       T.heartbeats, T.silent, T.broken, T.first[0] ? "; first " : "", T.first);
	CHK(s.fsm.state == FSM_ESTABLISHED, "the desk's grant did not take");
	CHK(T.heartbeats >= 3, "%d heartbeats in three seconds", T.heartbeats);
	CHK(T.control > T.heartbeats, "the enrolment was not seen");
	CHK(T.silent == 0, "%d frames without audio, %d of them control frames", T.silent,
	    T.silent_control);
	CHK(T.broken == 0, "%d frames do not go on where the one before ended", T.broken);
	reac_ring_free(&ring);
	reac_slave_close(&s);
}

int main(void)
{
	/* A box named by its width, the two models that differ in what they send while they
	 * enrol (the NAME halves), and the widest captured one. */
	run("by width", NULL, 16);
	run("s0808", reac_box_catalogue_by_token("s0808"), 0);
	run("s4000s", reac_box_catalogue_by_token("s4000s"), 0);
	if (fails) {
		fprintf(stderr, "test_slave_audio_in_every_frame: %d FAILED\n", fails);
		return 1;
	}
	printf("OK: the box's inputs run on through every control frame it sends\n");
	return 0;
}
