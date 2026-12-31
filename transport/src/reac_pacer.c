// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* clock_nanosleep / TIMER_ABSTIME, sched_setscheduler */
#endif
#include <reac/transport/reac_pacer.h>
#include "reac_handle_priv.h"
#include "reac_etf.h"          /* the launch-time pacing backend */
#include "reac_phc.h"          /* is the interface a VLAN */
#include "reac_etf_hwstamp.h"  /* the hardware launch's instrument of record */
static void pacer_hw_take(struct msghdr *m, void *ctx);   /* the drain hands it each message */
#include <reac/transport/reac_rt.h>
#include <reac/transport/reac_carrier.h>   /* the wire before the protocol */
#include <reac/reac_ctrl.h>     /* reac_ctrl_classify_box_frame */
#include <reac/transport/reac_mac.h>

#include <reac/reac.h>     /* REAC_FRAME_BYTES, REAC_HDR_COUNTER_OFF, ... */
#include <reac/reac_ports.h> /* the box's declared port table (config-announce) */
#include <reac/reac_box_facts.h> /* the family a box's identity page names */
#include <reac/reac_tunables.h>  /* the daemon's REACPW_GUARD_FLOOR_FRAMES/NO_HEADAMP */
#include <reac/reac_code.h>      /* reac_code_emit — the ignored-override line */
#include <reac/reac_packet_socket.h> /* the one door every AF_PACKET socket goes through */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <sched.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <arpa/inet.h>     /* htons */
#include "reac_rx_ppm.h"   /* the one ppm -> int-milli saturation (also update_ppm's) */
#include "reac_pow2.h"     /* the power-of-two ceiling, shared with the audio ring */

/* ---- lock-free SPSC frame ring (whole encoded frames) -------------------- */

int reac_frame_ring_init(struct reac_frame_ring *r, uint32_t slots, uint32_t slot_sz)
{
	memset(r, 0, sizeof *r);
	uint32_t n = reac_next_pow2(slots);
	/* Refuse what the ring cannot hold, before anything is allocated. next_pow2
	 * wraps to 0 when the power-of-two ceiling exceeds UINT32_MAX: a 0-slot
	 * calloc (non-NULL under glibc) with mask 0xFFFFFFFF, and the first push
	 * writes far outside it (reac_ring_init guards the same case). The slot must
	 * hold one frame, its length rides a u16, and the byte count must fit size_t
	 * (the SIZE_MAX test can only fire on 32-bit targets: with slot_sz <= UINT16_MAX
	 * and n <= 2^31 the product is below 2^47). */
	if (slots == 0 || n == 0 || slot_sz < REAC_FRAME_BYTES || slot_sz > UINT16_MAX ||
	    (size_t)n > SIZE_MAX / slot_sz)
		return -1;
	r->buf = calloc((size_t)n * slot_sz, 1);
	r->len = calloc(n, sizeof *r->len);
	if (!r->buf || !r->len) {
		free(r->buf); free(r->len);
		r->buf = NULL; r->len = NULL;
		return -1;
	}
	r->slots = n;
	r->mask = n - 1;
	r->slot_sz = slot_sz;
	atomic_store_explicit(&r->head, 0, memory_order_relaxed);
	atomic_store_explicit(&r->tail, 0, memory_order_relaxed);
	return 0;
}

void reac_frame_ring_free(struct reac_frame_ring *r)
{
	free(r->buf); free(r->len);
	r->buf = NULL; r->len = NULL;
}

uint32_t reac_frame_ring_readable(const struct reac_frame_ring *r)
{
	uint32_t h = atomic_load_explicit(&r->head, memory_order_acquire);
	uint32_t t = atomic_load_explicit(&r->tail, memory_order_acquire);
	return (h - t) & r->mask;
}

int reac_frame_ring_push(struct reac_frame_ring *r, const uint8_t *frame, uint16_t n)
{
	if (n > r->slot_sz)
		n = (uint16_t)r->slot_sz;
	uint32_t h = atomic_load_explicit(&r->head, memory_order_relaxed);
	uint32_t t = atomic_load_explicit(&r->tail, memory_order_acquire);
	if (((h + 1) & r->mask) == (t & r->mask)) {  /* full: drop the newest */
		atomic_fetch_add_explicit(&r->overruns, 1, memory_order_relaxed);
		return 0;
	}
	uint32_t slot = h & r->mask;
	memcpy(r->buf + (size_t)slot * r->slot_sz, frame, n);
	r->len[slot] = n;
	atomic_store_explicit(&r->head, (h + 1) & r->mask, memory_order_release);
	return 1;
}

/* PROCESS-WIDE, set once by the daemon before any pacer runs (reac_tunables.h). */
static struct reac_pacer_tunables g_pacer_tunables = REAC_PACER_TUNABLES_DEFAULT;

void reac_pacer_tunables_set(const struct reac_pacer_tunables *t)
{
	g_pacer_tunables = t ? *t : (struct reac_pacer_tunables)REAC_PACER_TUNABLES_DEFAULT;
}

/* The floor, resolved once. See reac_pacer.h for why this is overridable: it makes
 * the spec's M5 ring-depth sweep a restart per step instead of a rebuild per step.
 * A tunable outside [MIN, MAX] keeps the compiled floor and SAYS SO -- a typo'd sweep
 * step that silently ran at the default would produce a whole row of measurements
 * attributed to the wrong depth, which is worse than no measurement. */
uint32_t reac_pacer_guard_floor(void)
{
	static uint32_t resolved;
	static int done;
	if (done)
		return resolved;
	done = 1;
	resolved = REAC_PACER_GUARD_FLOOR_FRAMES;
	unsigned int v = g_pacer_tunables.guard_floor_frames;
	if (v != 0) {
		if (v >= REAC_PACER_GUARD_FLOOR_MIN && v <= REAC_PACER_GUARD_FLOOR_MAX) {
			resolved = v;
			reac_code_emit(stderr, "reac-pacer", RC_S_KNOB_SET,
			                "guard floor %u frames (REACPW_GUARD_FLOOR_FRAMES, "
			                "default %u)\n", resolved, REAC_PACER_GUARD_FLOOR_FRAMES);
		} else {
			reac_code_emit(stderr, "reac-pacer", RC_S_KNOB_IGNORED,
			                "REACPW_GUARD_FLOOR_FRAMES=%u — not in [%u, %u]. The "
			                "guard floor stays at %u frames; any measurement taken "
			                "now belongs to the DEFAULT depth, not the one you "
			                "asked for.\n",
			                v, REAC_PACER_GUARD_FLOOR_MIN, REAC_PACER_GUARD_FLOOR_MAX,
			                resolved);
		}
	}
	return resolved;
}

int reac_discard_watch_step(struct reac_discard_watch *w, uint64_t now,
                            uint64_t trim_frames, double *frames_per_s)
{
	if (!w->win_ns) {                 /* first call: open the window, decide nothing */
		w->win_ns = now;
		w->win_frames = trim_frames;
		return 0;
	}
	if (now - w->win_ns < REAC_PACER_DISCARD_WIN_NS)
		return 0;                     /* window still open */

	uint64_t dropped = trim_frames - w->win_frames;
	double secs = (double)(now - w->win_ns) / 1e9;
	int warn = 0;
	if (dropped) {
		/* A window that discarded ANY audio counts. The threshold is deliberately
		 * one frame and not a rate: a rate threshold would need a number nobody
		 * can defend, and sustained loss of one frame per window is still
		 * sustained loss. The RUN length is what keeps a one-off quiet. */
		if (++w->run >= REAC_PACER_DISCARD_WIN_RUN && !w->warned) {
			w->warned = 1;
			warn = 1;
			if (frames_per_s)
				*frames_per_s = (double)dropped / secs;
		}
	} else {
		w->run = 0;                   /* a clean window breaks the run */
	}
	w->win_ns = now;
	w->win_frames = trim_frames;
	return warn;
}

uint32_t reac_pacer_guard_high(uint32_t quantum_frames)
{
	uint32_t floor = reac_pacer_guard_floor();
	uint32_t burst = REAC_PACER_GUARD_BURST_MULT * quantum_frames;
	return burst > floor ? burst : floor;
}

uint32_t reac_frame_ring_trim_count(uint32_t depth, uint32_t high, uint32_t target)
{
	if (depth <= high)
		return 0;
	if (target >= depth)   /* defensive: never an underflowing "drop" */
		return 0;
	return depth - target;
}

uint32_t reac_frame_ring_trim(struct reac_frame_ring *r, uint32_t high, uint32_t target)
{
	uint32_t depth = reac_frame_ring_readable(r);
	uint32_t drop = reac_frame_ring_trim_count(depth, high, target);
	if (drop == 0)
		return 0;
	/* CONSUMER moves tail — legal in SPSC (mirrors reac_ring_trim). */
	uint32_t t = atomic_load_explicit(&r->tail, memory_order_relaxed);
	atomic_store_explicit(&r->tail, (t + drop) & r->mask, memory_order_release);
	return drop;
}

uint16_t reac_frame_ring_pop(struct reac_frame_ring *r, uint8_t *out)
{
	uint32_t t = atomic_load_explicit(&r->tail, memory_order_relaxed);
	uint32_t h = atomic_load_explicit(&r->head, memory_order_acquire);
	if ((t & r->mask) == (h & r->mask)) {        /* empty: underrun */
		atomic_fetch_add_explicit(&r->underruns, 1, memory_order_relaxed);
		return 0;
	}
	uint32_t slot = t & r->mask;
	uint16_t n = r->len[slot];
	memcpy(out, r->buf + (size_t)slot * r->slot_sz, n);
	atomic_store_explicit(&r->tail, (t + 1) & r->mask, memory_order_release);
	return n;
}

/* ---- timing ------------------------------------------------------------- */

long reac_pacer_period_ns(int fps)
{
	if (fps <= 0)
		fps = 8000;
	return (long)(1000000000.0 / (double)fps + 0.5);  /* 125000 @8000, 250000 @4000 */
}

/* ---- which backend owns the egress instant (reac_pacer.h) ------------------ */

const char *reac_pacer_backend_name(enum reac_pacer_backend b)
{
	return b == REAC_PACER_BACKEND_ETF ? "etf" : "thread";
}

enum reac_pacer_backend reac_pacer_backend_resolve(const char *segment, const char *home,
                                                   enum reac_conf_layer *layer,
                                                   int *understood)
{
	if (layer)
		*layer = REAC_CONF_NONE;
	if (understood)
		*understood = 1;
	char v[32];
	enum reac_conf_layer l = reac_conf_lookup("REACPW_PACER", segment, home, v, sizeof v);
	if (layer)
		*layer = l;
	/* THE DEFAULT IS ETF (operator ruling, 2026-09-14). A caller that needs to know
	 * whether this was a choice or a default reads `layer`: REAC_CONF_NONE means
	 * nobody asked, and only then may a missing precondition fall back. */
	if (l == REAC_CONF_NONE)
		return REAC_PACER_BACKEND_ETF;
	if (!strcmp(v, "etf"))
		return REAC_PACER_BACKEND_ETF;
	if (!strcmp(v, "thread"))
		return REAC_PACER_BACKEND_THREAD;
	/* A word nobody can parse is not consent (reac_envflag.h's rule, applied to a
	 * string knob): take the default and let the caller say so. */
	if (understood)
		*understood = 0;
	return REAC_PACER_BACKEND_ETF;
}

unsigned reac_pacer_lead_us_resolve(const char *segment, const char *home,
                                    enum reac_conf_layer *layer, int *understood)
{
	if (layer)
		*layer = REAC_CONF_NONE;
	if (understood)
		*understood = 1;
	char v[32];
	enum reac_conf_layer l = reac_conf_lookup("REACPW_PACER_LEAD_US", segment, home,
	                                          v, sizeof v);
	if (layer)
		*layer = l;
	if (l == REAC_CONF_NONE)
		return REAC_ETF_LEAD_US_DEFAULT;
	char *end = NULL;
	long n = strtol(v, &end, 10);
	if (end == v || (end && *end) || n <= 0 ||
	    reac_etf_lead_check((unsigned)n) != REAC_ETF_OK) {
		if (understood)
			*understood = 0;
		return REAC_ETF_LEAD_US_DEFAULT;
	}
	return (unsigned)n;
}

uint32_t reac_pacer_launch_queue_stale(const struct reac_pacer *p)
{
	return p && p->handle ? atomic_load_explicit(&p->handle->etf_stale, memory_order_acquire) : 0;
}

void reac_pacer_launch_queue_renewed(struct reac_pacer *p, uint32_t hold)
{
	/* Release: the queue was replaced before this is seen. */
	if (p && p->handle && hold)
		atomic_store_explicit(&p->handle->etf_renewed, hold, memory_order_release);
}

void reac_pacer_launch_queue_bypass(struct reac_pacer *p, int allowed)
{
	if (p && p->handle)
		atomic_store_explicit(&p->handle->etf_no_bypass, !allowed, memory_order_release);
}

const char *reac_pacer_backend_refusal(const struct reac_pacer *p)
{
	return (p && p->handle) ? p->handle->etf_refusal : NULL;
}

enum reac_pacer_backend reac_pacer_backend(const struct reac_pacer *p)
{
	/* Read off the HANDLE, never off the knob: a pacer whose ETF arming was refused
	 * must not be able to report the backend the operator asked for. */
	return (p && p->handle && p->handle->etf_on) ? REAC_PACER_BACKEND_ETF
	                                             : REAC_PACER_BACKEND_THREAD;
}

/* CLOCK_MONOTONIC in ns. Exposed (reac_pacer.h) rather than file-static so the sink
 * node's property poll timestamps reac.discovery.* ages against the SAME clock the
 * pacer's sighting timestamps and staleness aging use — two clocks here would let a
 * device read as fresh in one place and withdrawn in the other. */
uint64_t reac_pacer_mono_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t mono_ns(void) { return reac_pacer_mono_ns(); }

/* Build a silent downstream FILLER (zero audio, zero control block) for an
 * underrun slot — keeps the cadence + counter + link alive when the graph has
 * nothing queued. The master control block is stamped afterwards by the caller. */
static void build_silent_filler(uint8_t *f, const uint8_t src[6])
{
	memset(f, 0, REAC_FRAME_BYTES);
	memset(f, 0xFF, 6);                    /* broadcast dst */
	memcpy(f + 6, src, 6);                 /* our master src */
	f[12] = (REAC_ETHERTYPE >> 8) & 0xFF;  /* 0x88 */
	f[13] = REAC_ETHERTYPE & 0xFF;         /* 0x19 */
	/* type 00 00 + zero control block; audio is silence (already zeroed). */
	f[REAC_FRAME_BYTES - 2] = REAC_END_MARKER_0;
	f[REAC_FRAME_BYTES - 1] = REAC_END_MARKER_1;
}

/* ---- the FSM event log ring (producer side: RT-safe, no I/O) ------------- */

/* Push one event; drop-newest on full (SPSC: the producer never moves tail). */
static void pev_push(struct reac_pacer *p, uint8_t kind, uint8_t a, uint8_t b,
                     const uint8_t src[6], const uint8_t blk[32])
{
	uint32_t h = atomic_load_explicit(&p->ev_head, memory_order_relaxed);
	uint32_t t = atomic_load_explicit(&p->ev_tail, memory_order_acquire);
	if (h - t >= REAC_PACER_EVRING) {
		atomic_fetch_add_explicit(&p->ev_drops, 1, memory_order_relaxed);
		return;
	}
	struct reac_pacer_event *e = &p->evring[h % REAC_PACER_EVRING];
	e->mono_ns = mono_ns();
	e->kind = kind; e->a = a; e->b = b;
	if (src) memcpy(e->src, src, 6); else memset(e->src, 0, 6);
	if (blk) memcpy(e->blk, blk, 32); else memset(e->blk, 0, 32);
	atomic_store_explicit(&p->ev_head, h + 1, memory_order_release);
}

/* A state transition happened (rx- or timer-driven): mirror it + log it.
 * Owns p->prev_state so an rx-driven transition is never re-logged by the
 * per-slot timer check. */
static void note_transition(struct reac_pacer *p, enum reac_master_state from,
                            enum reac_master_state to, uint8_t cause)
{
	p->prev_state = to;
	/* A RE-ESTABLISHMENT IS A NEW SESSION, and this is the one door every
	 * transition passes through — so the receiver is reset here, not by the next
	 * housekeeping tick. The tick was a whole tick late: the box's first frames
	 * of the new session arrived against the old session's counter and the seam
	 * was booked as lost frames (measured: 134 on a clean warm replug, where the
	 * correct answer is 0). Idempotent and allocation-free, so it is safe on this
	 * RT path; the epoch's release store publishes the new identity to the rx
	 * thread, which acquires it before using it. */
	if (p->on_session) {
		if (to == REAC_M_ESTABLISHED)
			p->on_session(p->session_ctx, p->master.box_mac,
			              p->master.session_seq);
		else if (from == REAC_M_ESTABLISHED)
			p->on_session(p->session_ctx, NULL, 0);   /* the session ENDED */
	}
	/* A rate change's re-establish is "pending" (reac.cfg.rate.state) exactly
	 * until the FSM completes one, whatever path it takes to get there — this
	 * is a no-op on every OTHER transition into ESTABLISHED (the flag is
	 * already 0), so ordinary establishment is unaffected. */
	if (to == REAC_M_ESTABLISHED)
		atomic_store_explicit(&p->rate_reestablishing, 0, memory_order_release);
	atomic_store_explicit(&p->fsm_state, to, memory_order_release);
	atomic_store_explicit(&p->grant_attempts, p->master.grant_attempts,
	                      memory_order_relaxed);
	memset(p->rx_since_change, 0, sizeof p->rx_since_change);
	p->probing_slots = 0;

	/* Every entry into ESTABLISHED replays the COMPLETE head-amp scene for the
	 * granted slots — the M-200's own answer to a box that power-cycled and came
	 * back with blank pins (measured: m200-s1608-BIDIR-reboot, the full width x 3
	 * scene 10 ms behind the re-grant). The grant-window sweep alone is not
	 * enough: a fast lock (box heartbeat accept) cuts it off mid-burst, and a
	 * partial scene mutes the unconfigured channels. Same thread as the table's
	 * emitter, so no synchronisation is needed. */
	/* HEAD-AMP MUST FOLLOW THE COMMIT, and that is now structural rather than a
	 * race we happen to win. The box's state-4 commit rewrites the ACTIVE head-amp
	 * table for every slot out of the scene body, so a record delivered before it
	 * is erased — which is what "byte-perfect records, 48 V never lit" was.
	 *
	 * Arming here, on entry to ESTABLISHED, is provably after the commit: leaving
	 * PROBING now REQUIRES a completed scene push (reac_master.c holds the forward
	 * edge until the final chunk), and GRANTING runs enroll + dwell + the full
	 * sweep after that. Measured: transfer completes 14.02, box commit report
	 * 15.81, grant burst 17.42, ESTABLISHED 17.6.
	 *
	 * It is deliberately NOT armed on the commit report itself. That fires 1.6 s
	 * BEFORE the grant burst, and a head-amp record for a slot our sweep has not
	 * yet enrolled is silently discarded by the box (reac_grant.h, live
	 * 2026-07-17). The correct window is after BOTH, which is exactly here.
	 *
	 * The invariant is checked, not assumed: if the ordering is ever broken by a
	 * later edit, this says so instead of failing as silent staging again. */
	/* REACPW_NO_HEADAMP=1 suppresses our own head-amp push entirely, so what the
	 * box ends up holding is whatever ITS OWN state-4 commit promoted out of the
	 * scene body and nothing else. Without this there is no way to see the commit's
	 * promotion at all: we overwrite it ~1.7 s later with our own records, which is
	 * correct in service and blinding in an experiment. A diagnostic affordance,
	 * off by default, never a service mode — a master that pushes no head-amp
	 * leaves the operator's phantom and gain unasserted. */
	if (to == REAC_M_ESTABLISHED && from != REAC_M_ESTABLISHED &&
	    g_pacer_tunables.no_headamp) {
		reac_code_emit(stderr, "reac-pw", RC_S_HEADAMP_SUPPRESSED,
		                "REACPW_NO_HEADAMP — not arming the head-amp scene; the box "
		                "keeps whatever its own commit promoted\n");
	} else if (to == REAC_M_ESTABLISHED && from != REAC_M_ESTABLISHED) {
		if (!p->master.commit_seen)
			fprintf(stderr, "reac-pw: head-amp armed with NO commit report seen "
			        "(cdea 01 03 0010) — the box has not run its state-4 commit, "
			        "so these records will be written to STAGING and erased. The "
			        "scene push did not complete.\n");
		reac_headamp_tx_arm_scene(&p->headamp, p->master.alloc.base,
		                          p->master.alloc.width);
	}

	if (from == REAC_M_GRANTING && to == REAC_M_PROBING &&
	    p->master.drop_reason == REAC_M_DROP_GRANT_TIMEOUT) {
		atomic_fetch_add_explicit(&p->drops[REAC_M_DROP_GRANT_TIMEOUT], 1,
		                          memory_order_relaxed);
		pev_push(p, REAC_PEV_GRANT_TIMEOUT,
		         (uint8_t)(p->master.grant_attempts & 0xff), 0,
		         p->master.box_mac, NULL);
		return;
	}
	if (from == REAC_M_ESTABLISHED && to != REAC_M_ESTABLISHED) {
		enum reac_master_drop_reason r = p->master.drop_reason;
		atomic_fetch_add_explicit(&p->drops[r & 7], 1, memory_order_relaxed);
		pev_push(p, REAC_PEV_DROP, (uint8_t)r, (uint8_t)to, p->master.box_mac, NULL);
		return;
	}
	uint8_t blk[32] = { cause };
	pev_push(p, REAC_PEV_STATE, (uint8_t)from, (uint8_t)to, p->master.box_mac, blk);
}

/* The published box model is a MIRROR of the master's box identity, never a
 * parallel truth. The master forgets its box on every fall back to PROBING
 * (enter_probing -> reac_master_forget_box), so the published model has to go with
 * it — otherwise reac.box-model / reac.box-width keep naming a box that has left
 * the wire, and a consumer computing a head-amp address from that width addresses
 * a box that is not there. Call after every step of the master. */
/* Seqlock writer bracket for rx_identity (see reac_pacer.h). The pacer thread is
 * the ONLY writer, so no writer lock is needed — the bracket just publishes an
 * odd sequence while the struct is mid-write and an even one when it is stable,
 * with release fences so a reader that saw the same even sequence twice saw a
 * consistent snapshot. */
static inline unsigned identity_write_begin(struct reac_pacer *p)
{
	unsigned s = atomic_load_explicit(&p->identity_seq, memory_order_relaxed);
	atomic_store_explicit(&p->identity_seq, s + 1, memory_order_relaxed);  /* odd */
	atomic_thread_fence(memory_order_release);
	return s;
}
static inline void identity_write_end(struct reac_pacer *p, unsigned s)
{
	atomic_thread_fence(memory_order_release);
	atomic_store_explicit(&p->identity_seq, s + 2, memory_order_relaxed);  /* even */
}

/* THE SEND TABLE FOLLOWS THE BOX. The master has just latched a box: when it is not the one
 * the table was loaded for, the table becomes that box's, and the grant sweep is built again
 * from it. Called after BOTH steps that latch a box, on the pacer thread: the frame that
 * brings a join (reac_pacer_rx_ingest) and the slot that takes a join the master had held
 * (reac_pacer_master_step). So no grant goes out between the latch and this: neither the
 * sweep nor the scene of a box ever carries a value set on another. A master with no box
 * keeps the last box's table, which is that box's own when it comes back. */
static void headamp_follow_box(struct reac_pacer *p)
{
	const uint64_t mac48 = reac_mac48_pack(p->master.box_mac);

	if (!mac48 || mac48 == p->headamp_mac)
		return;
	p->headamp_mac = mac48;
	reac_headamp_bank_load(&p->headamp_bank, mac48, &p->headamp);
	reac_master_set_headamp_src(&p->master, &p->headamp);
}

enum reac_master_emit reac_pacer_master_step(struct reac_pacer *p, uint16_t *counter,
                                             int *tmpl_idx)
{
	const enum reac_master_emit emit = reac_master_next(&p->master, counter, tmpl_idx);
	headamp_follow_box(p);
	return emit;
}

static void sync_published_box(struct reac_pacer *p)
{
	/* THE BOX'S OWN MAC, mirrored on its own atomic (reac.box.mac). Taken from
	 * the master unconditionally rather than inside the has_box arm, because the
	 * two facts latch at different moments: the address arrives with the JOIN
	 * (enter_granting), the allocation only once the box declares its geometry.
	 * A box that JOINs and never declares is still a box whose address we know,
	 * and reac_master_forget_box zeroes the MAC with everything else, so the
	 * cleared state comes out of the same read. */
	atomic_store_explicit(&p->recognized_box_mac,
	                      reac_mac48_pack(p->master.box_mac),
	                      memory_order_release);

	if (!reac_master_has_box(&p->master)) {
		if (atomic_load_explicit(&p->recognized_box, memory_order_relaxed))
			atomic_store_explicit(&p->recognized_box, NULL, memory_order_release);
		atomic_store_explicit(&p->recognized_headamp_base, -1,
		                      memory_order_release);
		/* Forget the declared geometry with the box, so a re-declaration after
		 * a drop re-fires set_box instead of deduping into silence. */
		p->declared_in = p->declared_out = 0;
		/* And forget the box's identity — a NEW box on this segment must not
		 * wear the departed one's firmware or REAC version until it answers for
		 * itself. */
		if (p->rx_identity.has_fw || p->rx_identity.has_model_name ||
		    p->rx_identity.has_reac_version) {
			unsigned s = identity_write_begin(p);
			reac_identity_init(&p->rx_identity);
			identity_write_end(p, s);
		}
		memset(&p->rx_identity_frag, 0, sizeof p->rx_identity_frag);
		reac_master_identity_answered(&p->master, 0);
	} else {
		/* The base the master is actually granting with, which is the one the
		 * box announced. Mirrored, never recomputed downstream. */
		atomic_store_explicit(&p->recognized_headamp_base,
		                      p->master.alloc.base, memory_order_release);
	}
}

uint64_t reac_pacer_box_mac48(const struct reac_pacer *p)
{
	if (!p)
		return 0;
	return atomic_load_explicit(&p->recognized_box_mac, memory_order_acquire);
}

void reac_pacer_read_identity(const struct reac_pacer *p, struct reac_identity *out)
{
	unsigned s1, s2;
	do {
		s1 = atomic_load_explicit(&p->identity_seq, memory_order_acquire);
		if (s1 & 1u)
			continue;                       /* a write is in flight */
		*out = p->rx_identity;                  /* struct-copy the snapshot */
		atomic_thread_fence(memory_order_acquire);
		s2 = atomic_load_explicit(&p->identity_seq, memory_order_relaxed);
	} while ((s1 & 1u) || s1 != s2);
}

void reac_pacer_rx_ingest(struct reac_pacer *p, const uint8_t *frame, size_t len)
{
	/* INGEST'S ONE JOB BEFORE ANYTHING PARSES: strip the capture path's +2. A
	 * mirrored or trunked tap leaves two bytes of the frame's own Ethernet FCS
	 * after the end marker; a plain NIC never does (<reac/reac.h> carries the
	 * census). Everything below reads the frame's GEOMETRY off its length and
	 * refuses a residue length as no geometry at all, so the strip lives at the
	 * door — here — and in no parser. */
	len = reac_frame_clean_len(len);

	/* PASSIVE DISCOVERY first, and independently. The socket is already
	 * promiscuous (see the PACKET_ADD_MEMBERSHIP rationale below), so every 0x8819
	 * frame on this segment arrives here — including the ones the master classifier
	 * is about to discard as none of its business: another master's broadcast
	 * (reac_ctrl.c:141) and unicast between third parties (reac_ctrl.c:144). Those
	 * discards ARE the discovery. Classify for sighting BEFORE the FSM filter, and
	 * with a separate ownership-blind classifier, so recording what is out there can
	 * never alter what the master does about it.
	 *
	 * _on_segment (not the bare classifier): this segment's own p->disco_peer_lock
	 * closes the FILLER-frame gap the Roland-OUI removal opened (reac_disco.h). */
	struct reac_disco_sighting sight;
	if (reac_disco_classify_on_segment(&p->disco_peer_lock, frame, len, p->src, &sight) == 0 &&
	    reac_disco_gate_should_push(&p->disco_gate, &sight, mono_ns())) {
		/* The ring slot is bytes, not pointers: the frame's GEOMETRY travels in the
		 * block's first byte and the declaration, when the frame is one, in the next
		 * three (has, in, out). Without the width the main thread cannot
		 * tell a desk from a stagebox strapped to master — which is the one distinction
		 * arbitration exists to make, and it was being dropped here. A legal geometry is
		 * at most REAC_MAX_CHANNELS, so it fits a byte. */
		uint8_t blk[32];
		memset(blk, 0, sizeof blk);
		blk[0] = sight.channels > REAC_MAX_CHANNELS ? (uint8_t)REAC_MAX_CHANNELS
		                                            : (uint8_t)sight.channels;
		blk[1] = sight.has_decl;
		blk[2] = sight.decl_in;
		blk[3] = sight.decl_out;
		blk[4] = sight.announced_slots;
		pev_push(p, REAC_PEV_SIGHTING, (uint8_t)sight.role, 0, sight.mac, blk);
	}

	/* IDENTITY replies, BEFORE the FSM filter. The box answers the identity poll
	 * the grant sweep's group B sends (DT1 tag 0x0500) with single-record replies
	 * — firmware (0x0000) and the hardware block (0x0600). The master classifier
	 * discards them as a link-4 record it has no FSM action for, so extract here,
	 * on the same reasoning as the discovery pass above: recording what the box
	 * SAID never alters what the master DOES. Fold into rx_identity under the
	 * seqlock so the non-RT property poll (reac.box-firmware / reac.box-hw) reads a
	 * consistent snapshot. */
	{
		uint16_t addr_lo;
		const uint8_t *payload;
		size_t plen;
		/* A single-record reply (firmware, hw block), or the name record closed
		 * by its LAST fragment (the S-0808 sends one). */
		/* ONLY THE ENROLLED BOX'S PAGE: another REAC peer on the segment must not
		 * rename or re-version the node. Before a box is enrolled there is no
		 * filter to apply, and the accumulator is reset when one is forgotten. */
		const int from_ours = !reac_master_has_box(&p->master) ||
		        memcmp(frame + 6, p->master.box_mac, 6) == 0 ||
		        memcmp(p->master.box_mac, "\0\0\0\0\0\0", 6) == 0;
		if (from_ours &&
		    (reac_ctrl_identity_reply(frame, len, &addr_lo, &payload, &plen) == 1 ||
		     reac_ctrl_identity_fragment(&p->rx_identity_frag, frame, len, &addr_lo,
		                                 &payload, &plen) == 1)) {
			unsigned s = identity_write_begin(p);
			reac_identity_ingest(&p->rx_identity, addr_lo, payload, plen);
			identity_write_end(p, s);
			/* The master re-polls the identity page until both answers are in. */
			reac_master_identity_answered(&p->master,
			        p->rx_identity.has_fw && p->rx_identity.has_reac_version);
		}
	}

	struct reac_ctrl_parsed parsed;
	enum reac_master_rx_event ev;
	if (reac_ctrl_classify_box_frame(frame, len, p->src, &parsed, &ev) != 0)
		return;

	/* THE PEER BINDING (reac_master_peer_accepts): once a box is latched or
	 * established, a frame from any other source neither re-declares the box's
	 * geometry below nor reaches the FSM. Counted nowhere as box traffic. */
	if (!reac_master_peer_accepts(&p->master, parsed.src, ev))
		return;

	atomic_fetch_add_explicit(&p->rx_box_frames, 1, memory_order_relaxed);
	if (parsed.kind != REAC_CTRL_FILLER)
		atomic_fetch_add_explicit(&p->rx_box_ctrl, 1, memory_order_relaxed);
	if (ev == REAC_M_RX_BOX_JOIN)
		atomic_fetch_add_explicit(&p->rx_joins, 1, memory_order_relaxed);

	/* MASTER as mixer: SELF-CONFIGURATION FROM THE WIRE. THE box geometry comes
	 * from what the box DECLARED — the config-announce port table (libreac
	 * reac_ports_parse) — never a hand-kept list. Everything downstream — the
	 * head-amp base, the grant sweep, the ENROLL group map, the cfea width, the
	 * published node props, the node widths — derives from set_box and from
	 * nothing else. The catalogue entry the declaration is byte-equal to is kept
	 * ONLY so a binding can report a catalogue defect (reac_box_facts.h); it never
	 * sizes or names the box. Emit once per
	 * declared geometry (the box repeats its config-announce ~1/s). */
	struct reac_box_ports ports;
	if (len >= REAC_CTRL_BLOCK_OFF + REAC_CTRL_BLOCK_LEN &&
	    reac_ports_parse(frame + REAC_CTRL_BLOCK_OFF, &ports) == 0) {
		const struct reac_box_model *bm = reac_box_catalogue_match(frame, len);
		const struct reac_box_model *prev_bm =
			atomic_load_explicit(&p->recognized_box, memory_order_relaxed);
		if (bm && bm != prev_bm)
			atomic_store_explicit(&p->recognized_box, bm, memory_order_release);
		if (ports.in_ch != p->declared_in || ports.out_ch != p->declared_out) {
			int prev_w = p->master.alloc.width;   /* the width ALREADY granted */
			reac_master_set_box(&p->master, ports.in_ch, ports.out_ch,
			                    ports.headamp_base);
			/* set_box refuses a width it cannot place (it must not half-apply);
			 * record the declaration ONLY once it actually holds, so the box's
			 * next announce retries instead of being deduped into silence. */
			if (p->master.alloc.width == ports.in_ch) {
				/* set_box rebuilds the sweep for the declared width but does NOT
				 * re-emit it, and a box already GRANTED at a different width is
				 * holding an enrollment for slots that are not its own. Re-fire so
				 * it gets the corrected sweep (the S-4000S 8->32 fix, and the
				 * correct 8-wide base-0x00 grant for an S-0808 that had been
				 * granted 16 wide). A box declaring the width we already granted
				 * does NOT re-fire -> its establishment stays byte-identical.
				 *
				 * The `box_seen` term this gate also carried is gone. It is the
				 * 600-frame presence DECAY flag, and we are standing inside the
				 * handler for a frame from that very box — a "is the box there"
				 * test that can read 0 while we hold the box's own frame in our
				 * hands is a stale diagnostic gating a correctness action, which
				 * is how a wrong-width enrollment gets to survive on the wire. */
				if (ports.in_ch != prev_w &&
				    (p->master.state == REAC_M_GRANTING ||
				     p->master.state == REAC_M_ESTABLISHED))
					reac_master_regrant(&p->master);
				p->declared_in  = ports.in_ch;
				p->declared_out = ports.out_ch;
				/* WHAT WE COULD NOT READ TRAVELS WITH WHAT WE COULD. A slot
				 * code nobody has captured no longer refuses the table (the
				 * 2026-09-17 spec's second amendment: any stagebox enrols on
				 * what it declares), so the box is sized from the groups we
				 * understand — and the ones we do not have to be SAID, or a
				 * silently narrowed enrolment looks exactly like a correct
				 * one. blk[0] is the channel count, blk[1] the first code. */
				uint8_t note[REAC_CTRL_BLOCK_LEN];
				memset(note, 0, sizeof note);
				int unknown = reac_ports_unknown(frame + REAC_CTRL_BLOCK_OFF,
				                                 &note[1]);
				note[0] = unknown > 0 ? (uint8_t)unknown : 0;
				note[2] = (uint8_t)ports.out_ch;
				pev_push(p, REAC_PEV_RECOGNIZED, (uint8_t)ports.in_ch, 0,
				         parsed.src, note);
			}
		}
	}

	enum reac_master_state from = p->master.state;
	int changed = reac_master_rx(&p->master, ev, parsed.src,
	                             ev == REAC_M_RX_BOX_JOIN ? frame + 18 : NULL);
	headamp_follow_box(p);
	sync_published_box(p);   /* a BYE / MAC-change drop forgets the box here */

	/* presence GAINED edge (LOST decays in the per-slot path) */
	if (p->master.box_seen && !p->presence_seen)
		pev_push(p, REAC_PEV_PRESENCE, 1, (uint8_t)ev, parsed.src, NULL);
	p->presence_seen = p->master.box_seen;

	/* JOIN and BYE always log with the full 32-byte block (the rig-capture
	 * substitute: if the real box's bytes differ from the zoneA template the
	 * drained log shows exactly what to update the matcher with). */
	if (ev == REAC_M_RX_BOX_JOIN) {
		pev_push(p, REAC_PEV_JOIN, parsed.is_broadcast ? 1 : 0,
		         (uint8_t)p->master.state, parsed.src, frame + 18);
	} else if (ev == REAC_M_RX_BOX_BYE) {
		pev_push(p, REAC_PEV_RX, (uint8_t)ev, (uint8_t)p->master.state,
		         parsed.src, frame + 18);
	} else {
		/* Rate-limited: the first frame of each kind after a state change in
		 * full; unicast HEARTBEATS thereafter 1-in-8; FILLER presence only on
		 * edges (above). Gate the 1-in-8 on the heartbeat KIND, not on
		 * BOX_UNICAST at large: the box's established upstream is audio FILLER
		 * unicast at wire rate (8000 fps @96k), which the classifier also maps
		 * to BOX_UNICAST — logging 1-in-8 of THAT floods the 128-slot ring
		 * (~1000 pev/s) and drop-newest silently evicts the JOIN/BYE/re-JOIN
		 * blocks the rig transcript exists to capture. For an established
		 * heartbeat, stash the latency since our last chanmap walk in blk[0..3]
		 * LE (healthy lockstep is 0.5-1.9 ms in the golden capture). */
		uint32_t seen = p->rx_since_change[ev & 3]++;
		int is_hb = (ev == REAC_M_RX_BOX_UNICAST &&
		             parsed.kind == REAC_CTRL_BOX_HB);
		int log_it = (seen == 0) || (is_hb && (seen & 7) == 0);
		if (log_it && ev != REAC_M_RX_BOX_BCAST_FILLER) {
			uint8_t blk[32] = { 0 };
			if (ev == REAC_M_RX_BOX_UNICAST && p->last_chanmap_ns) {
				uint32_t lat_us =
					(uint32_t)((mono_ns() - p->last_chanmap_ns) / 1000u);
				blk[0] = (uint8_t)lat_us; blk[1] = (uint8_t)(lat_us >> 8);
				blk[2] = (uint8_t)(lat_us >> 16); blk[3] = (uint8_t)(lat_us >> 24);
			}
			pev_push(p, REAC_PEV_RX, (uint8_t)ev, (uint8_t)p->master.state,
			         parsed.src, blk);
		}
	}

	if (changed)
		note_transition(p, from, p->master.state, (uint8_t)ev);
}

/* ---- the FSM event log (consumer side: any non-RT thread) ---------------- */

static void fmt_mac(char *out, const uint8_t m[6])
{
	sprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void fmt_blk(char *out, const uint8_t blk[32])
{
	for (int i = 0; i < 32; i++)
		sprintf(out + 2 * i + (i / 8), "%02x%s", blk[i], ((i & 7) == 7) ? " " : "");
}

/* WHY a state transition happened, as a phrase an operator can act on. Naming the
 * codes matters more than it looks: a bare `rx ?` is what a rate change printed
 * before #95 (the cause byte is out of the rx-event enum's range), and a cable
 * fault reported as anything but a cable sends the operator to the wrong end of
 * the room — the same defect the PROBING watchdog's carrier line exists to stop. */
static const char *pev_cause_phrase(uint8_t c, char *buf, size_t sz)
{
	switch (c) {
	case REAC_PEV_CAUSE_TIMER:       return "timer";
	case REAC_PEV_CAUSE_RATE_CHANGE: return "rate change";
	case REAC_PEV_CAUSE_LINK_UP:     return "LINK-UP on the wire";
	case REAC_PEV_CAUSE_LINK_DOWN:   return "LINK-DOWN on the wire";
	default:
		snprintf(buf, sz, "rx %s",
		         reac_master_rx_event_name((enum reac_master_rx_event)c));
		return buf;
	}
}

int reac_pacer_log_drain(struct reac_pacer *p, FILE *out)
{
	int count = 0;
	char mac[18], hex[80];
	uint32_t t = atomic_load_explicit(&p->ev_tail, memory_order_relaxed);
	for (;;) {
		uint32_t h = atomic_load_explicit(&p->ev_head, memory_order_acquire);
		if (t == h)
			break;
		struct reac_pacer_event e = p->evring[t % REAC_PACER_EVRING];
		atomic_store_explicit(&p->ev_tail, ++t, memory_order_release);
		count++;

		double ts = (double)e.mono_ns / 1e9;
		fmt_mac(mac, e.src);
		switch (e.kind) {
		case REAC_PEV_STATE: {
			char cbuf[48];
			fprintf(out, "reac-master: [%.6f] %s -> %s (%s)\n", ts,
			        reac_master_state_name((enum reac_master_state)e.a),
			        reac_master_state_name((enum reac_master_state)e.b),
			        pev_cause_phrase(e.blk[0], cbuf, sizeof cbuf));
			break;
		}
		case REAC_PEV_JOIN:
			fmt_blk(hex, e.blk);
			fprintf(out, "reac-master: [%.6f] box JOIN seen (cdea 04 03, %s from %s)"
			        " -> %s\n  blk: %s\n", ts,
			        e.a ? "broadcast" : "unicast", mac,
			        reac_master_state_name((enum reac_master_state)e.b), hex);
			break;
		case REAC_PEV_RX:
			if ((enum reac_master_rx_event)e.a == REAC_M_RX_BOX_BYE) {
				fmt_blk(hex, e.blk);
				fprintf(out, "reac-master: [%.6f] box BYE (hb sel=0x00) from %s "
				        "(state %s)\n  blk: %s\n", ts, mac,
				        reac_master_state_name((enum reac_master_state)e.b), hex);
			} else {
				uint32_t lat_us = (uint32_t)e.blk[0] | ((uint32_t)e.blk[1] << 8) |
				                  ((uint32_t)e.blk[2] << 16) | ((uint32_t)e.blk[3] << 24);
				if (lat_us)
					fprintf(out, "reac-master: [%.6f] rx %s from %s (state %s, "
					        "%.1f ms after last chanmap)\n", ts,
					        reac_master_rx_event_name((enum reac_master_rx_event)e.a),
					        mac,
					        reac_master_state_name((enum reac_master_state)e.b),
					        (double)lat_us / 1000.0);
				else
					fprintf(out, "reac-master: [%.6f] rx %s from %s (state %s)\n",
					        ts,
					        reac_master_rx_event_name((enum reac_master_rx_event)e.a),
					        mac,
					        reac_master_state_name((enum reac_master_state)e.b));
			}
			break;
		case REAC_PEV_PRESENCE:
			if (e.a)
				fprintf(out, "reac-master: [%.6f] box presence GAINED "
				        "(%s from %s)\n", ts,
				        reac_master_rx_event_name((enum reac_master_rx_event)e.b),
				        mac);
			else
				fprintf(out, "reac-master: [%.6f] box presence LOST "
				        "(%d frames silent)\n", ts, REAC_M_PRESENCE_TIMEOUT);
			break;
		case REAC_PEV_GRANT_TIMEOUT:
			fprintf(out, "reac-master: [%.6f] GRANT window expired with no box "
			        "unicast — returning to PROBING (attempt #%u)\n", ts, e.a);
			break;
		case REAC_PEV_DROP:
			fprintf(out, "reac-master: [%.6f] ESTABLISHED -> %s (drop: %s)\n", ts,
			        reac_master_state_name((enum reac_master_state)e.b),
			        reac_master_drop_name((enum reac_master_drop_reason)e.a));
			break;
		case REAC_PEV_WATCHDOG: {
			uint64_t frames = atomic_load_explicit(&p->rx_box_frames,
			                                       memory_order_relaxed);
			uint64_t joins  = atomic_load_explicit(&p->rx_joins,
			                                       memory_order_relaxed);
			/* CARRIER FIRST — the wire before the protocol. "Bounce the box PHY"
			 * is the right remedy only when there IS a link; with the cable out it
			 * sends the operator to the wrong end of the room. And a box leaves
			 * BOOT for ANNOUNCE on PHY LINK-UP and nothing else (reac-firmware-re
			 * REAC-PROTOCOL-FROM-SOURCE §10.2), so no-carrier explains the silence
			 * completely and no amount of waiting resolves it. -1 is UNKNOWN and
			 * says nothing: an unreadable probe is never evidence of a dead link. */
			int carrier = reac_link_carrier(p->ifname[0] ? p->ifname : NULL);
			if (carrier == 0)
				fprintf(out, "reac-master: [%.6f] still PROBING: NO CARRIER on %s "
				        "— the cable is out or the peer is down. A box only "
				        "cold-connects on link-up, so this cannot resolve until "
				        "the link returns.\n", ts, p->ifname[0] ? p->ifname : "?");
			else if (frames == 0 && carrier < 0)
				/* The kernel would not say. An interface that is administratively
				 * DOWN answers EINVAL on carrier, not 0 — so this is also what a
				 * `ip link set <if> down` looks like from here. Report the not
				 * knowing; a guess would be the same defect as reporting "down". */
				fprintf(out, "reac-master: [%.6f] still PROBING: rx_box_frames=0 "
				        "rx_joins=0 (carrier UNKNOWN on %s — the interface may be "
				        "administratively down, or gone. The box is emitting "
				        "nothing either way.)\n", ts,
				        p->ifname[0] ? p->ifname : "?");
			else if (frames == 0) {
				/* WHAT WE HAVE ACTUALLY DONE, AND WHAT IS LEFT. This line used
				 * to end "so do not bounce it yet", which is true of the
				 * S-4000S it was written from (reac-captures
				 * desk-arrival-q4-2026-09-14: a completed transfer captured a
				 * linked, silent box with its cable never touched) and FALSE as
				 * a general law. 2026-09-16, on the desk: an S-1608 that dropped while
				 * the desk was suspended ignored ~1620 completed pushes over 73
				 * minutes and two processes. Its own firmware says why — "PHY
				 * LINK-UP (the only establish trigger; a data gap does NOT)",
				 * REAC-PROTOCOL-FROM-SOURCE §10.2 — so no frame was ever going
				 * to end that silence, and the sentence kept the operator
				 * waiting for one.
				 *
				 * So the count of COMPLETED transfers is on the line now. It is
				 * the only number that separates "our push never finished" from
				 * "the far end ignored a whole one", and until now nothing
				 * printed it anywhere. */
				unsigned pushes = __atomic_load_n(&p->master.scene_complete,
				                                  __ATOMIC_RELAXED);
				fprintf(out, "reac-master: [%.6f] still PROBING: rx_box_frames=0 "
				        "rx_joins=0 after %u COMPLETED scene push(es) (carrier is "
				        "up. A box that is LINKED AND SILENT looks like this, and "
				        "a whole push is what captures one — but a box that has "
				        "DROPPED leaves that state on a PHY link-up and on "
				        "nothing else, so if this count keeps climbing the wire "
				        "needs an edge, not more frames. A box that is not there "
				        "looks the same: check it is powered and cabled to THIS "
				        "segment.)\n", ts, pushes);
			}
			else
				fprintf(out, "reac-master: [%.6f] still PROBING: "
				        "rx_box_frames=%llu rx_joins=%llu (%s — it is hearing us "
				        "and not enrolling: capture the segment and check our scene "
				        "push completes)\n", ts,
				        (unsigned long long)frames, (unsigned long long)joins,
				        e.a ? "box present, not joining" : "no sustained presence");
			break;
		}
		case REAC_PEV_RECOGNIZED: {
			/* a = declared inputs, blk[2] = declared outputs: the box as it declared
			 * itself. Its name waits for its identity page (reac_box_facts.h). */
			/* The groups the port decoder could not place, carried on blk[0:2].
			 * Printed BESIDE the recognition, never instead of it: the box is
			 * enrolled at the width we read, and this is the byte a capture
			 * has to answer for. */
			char unknown[128] = "";
			if (e.blk[0])
				snprintf(unknown, sizeof unknown,
				         " — %u channel(s) declared with slot code 0x%02x, which "
				         "nothing has captured: they are NOT enrolled",
				         (unsigned)e.blk[0], (unsigned)e.blk[1]);
			fprintf(out, "reac-master: [%.6f] box declared %u in / %u out from %s "
			        "(sized from the declaration)%s\n",
			        ts, (unsigned)e.a, (unsigned)e.blk[2], mac, unknown);
			break;
		}
		case REAC_PEV_CLOCK: {
			/* The reference in use is NEVER implicit (#75). Every change of source
			 * or state prints role + pace + reference + the device behind it, and
			 * free-run is printed as free-run — we never dress it up as lock.
			 * The pacer is the master path by construction; the slave path runs no
			 * pacer, so no slave line can ever come out of here. */
			char line[224];
			int32_t applied = (int32_t)((uint32_t)e.blk[0] |
			                            ((uint32_t)e.blk[1] << 8) |
			                            ((uint32_t)e.blk[2] << 16) |
			                            ((uint32_t)e.blk[3] << 24));
			char label[REAC_CLOCK_LABEL_MAX];
			memcpy(label, e.blk + 4, REAC_CLOCK_LABEL_MAX);
			label[REAC_CLOCK_LABEL_MAX - 1] = '\0';
			/* State and quality were packed into one byte at the RT end (#77). */
			reac_clock_describe_full(REAC_ROLE_MASTER,
			                         (enum reac_clock_source)e.a,
			                         (enum reac_clock_state)(e.b & 0x0f),
			                         (enum reac_clock_quality)(e.b >> 4),
			                         label, line, sizeof line);
			/* Derived, not read across the thread boundary: the applied ppm in the
			 * event and the immutable nominal period give the steered period
			 * exactly (reac_dll_period_ns' formula). */
			double ppm = (double)applied / 1000.0;
			long steered = (long)((double)p->period_ns / (1.0 + ppm / 1e6) + 0.5);
			fprintf(out, "reac-clock: [%.6f] %s (applied %+.3f ppm, "
			        "period %ld ns vs nominal %ld ns)\n", ts, line,
			        ppm, steered, p->period_ns);
			break;
		}
		case REAC_PEV_LAUNCH_QUEUE: {
			uint64_t by = 0;
			for (int i = 7; i >= 0; i--)
				by = by << 8 | e.blk[i];
			if (e.a)
				fprintf(out, "reac-pacer: [%.6f] the system clock was set back by "
				        "%.3f s: the etf queue refuses every launch time until the "
				        "clock has caught up or the queue is renewed, so this "
				        "master times its own frames until then\n", ts,
				        (double)by / 1e9);
			else
				fprintf(out, "reac-pacer: [%.6f] launch times are used again: %s\n",
				        ts, e.b ? "the etf queue was renewed"
				                : "the system clock has caught up");
			break;
		}
		case REAC_PEV_SIGHTING: {
			/* MAIN THREAD: fold the sighting into the discovery table the sink node
			 * publishes from. `owned` is decided HERE, against the master's current
			 * peer, so the pacer thread never has to reason about ownership. */
			struct reac_disco_sighting s;
			memset(&s, 0, sizeof s);
			memcpy(s.mac, e.src, 6);
			s.role = (enum reac_disco_role)e.a;
			s.has_decl = e.blk[1];
			s.decl_in = e.blk[2];
			s.decl_out = e.blk[3];
			s.announced_slots = e.blk[4];
			/* The geometry the classifier read, carried over the ring: it is what
			 * separates a desk's 40-channel downstream from a stagebox strapped to
			 * master, and the table merges the WIDEST it has seen from a peer. */
			s.channels = e.blk[0];
			int owned = (p->master.state == REAC_M_ESTABLISHED &&
			             memcmp(p->master.box_mac, e.src, 6) == 0);
			/* A box declares itself ONCE, at enrolment; every frame after that is
			 * FILLER. For OUR peer the master holds the declaration and the identity
			 * page, so discovery reports what the box said rather than "unknown". */
			if (owned) {
				if (!s.has_decl && p->declared_in + p->declared_out > 0) {
					s.has_decl = 1;
					s.decl_in = (uint8_t)p->declared_in;
					s.decl_out = (uint8_t)p->declared_out;
				}
				struct reac_identity id;
				reac_pacer_read_identity(p, &id);
				s.family = (uint8_t)reac_box_family_of(&id);
			}
			if (reac_disco_table_observe(&p->disco, &s, owned, e.mono_ns))
				fprintf(out, "reac-disco: [%.6f] %s %s declared=%s%u/%u%s\n", ts,
				        reac_disco_role_name(s.role), mac,
				        s.has_decl ? "" : "none ", (unsigned)s.decl_in,
				        (unsigned)s.decl_out, owned ? " (ours)" : "");
			break;
		}
		default:
			fprintf(out, "reac-master: [%.6f] event kind %u a=%u b=%u\n",
			        ts, e.kind, e.a, e.b);
			break;
		}
	}

	/* Fix 2a: ring-depth telemetry, GATED so the long-lived master's journald log
	 * isn't flooded. The depth SAWTOOTHS with each producer burst (measured live
	 * ~38..113 frames), so a per-change band is useless — it fires every drain.
	 * Emit the depth line ONLY on the ~10 s heartbeat (a periodic health marker
	 * carrying the interval min/max/last depth) or when the guard trimmed this
	 * interval (rare + important). min/max are read-and-reset only when we emit,
	 * so each line covers the whole interval, not just the last 200 ms. NOT counted
	 * as a drained event (callers key off the event count). */
	uint64_t rtrims = atomic_load_explicit(&p->ring_trims, memory_order_relaxed);
	uint64_t now = mono_ns();

	/* Withdraw devices that have gone silent. Aging runs on the DRAIN cadence, not on
	 * arrival, so a box that stops talking altogether — the case where no frame ever
	 * arrives to trigger anything — still disappears. A stagebox vanishing with the UI
	 * still showing it is precisely the silent-failure this exists to prevent. */
	int gone = reac_disco_table_age(&p->disco, now);
	if (gone)
		fprintf(out, "reac-disco: [%.6f] %d device(s) went silent > %llu s — withdrawn\n",
		        (double)now / 1e9, gone,
		        (unsigned long long)(REAC_DISCO_STALE_NS / 1000000000ULL));
	/* A SUSTAINED trim is not bounded-latency housekeeping, it is a RATE MISMATCH,
	 * and it must say so instead of hiding as a rising number in the telemetry
	 * line below. The guard exists because the graph clock can run marginally fast
	 * against the wire, which trims RARELY. When the two are at different RATES the
	 * producer outruns the consumer forever, the guard trims for ever, and each
	 * trim throws away the whole band between HIGH and TARGET — with nothing in
	 * the log that names a cause. reac-pw has no TX resampler, so this warning is
	 * the only honest thing it can say.
	 *
	 * MEASURED AS A DISCARD RATE, NOT AS A RUN OF DRAINS, and that is the whole
	 * point of this version. The previous detector counted CONSECUTIVE drains that
	 * trimmed and needed twenty of them. On the rig, 2026-08-23, the guard trimmed
	 * 356 times over an hour — one trim every ~24 s, 258 frames each, 64 ms of
	 * audio discarded every time — and this warning fired ZERO times, because a
	 * single non-trimming drain in between reset the run to zero and the drain
	 * cadence is 200 ms. The detector was unreachable in precisely the condition it
	 * was written for: it could only see a mismatch gross enough to trim four
	 * seconds running, and was blind to a few-thousand-ppm drift that is still
	 * discarding audio continuously.
	 *
	 * So: measure frames discarded per second over a fixed window, and require
	 * several consecutive windows to have discarded something. That excludes the
	 * one-off trim a startup or a scene recall can legitimately cause, and catches
	 * any rate error large enough to matter however slowly it accumulates. The ppm
	 * figure is the actionable number — it is the graph's excess over the wire. */
	uint64_t rframes_now = atomic_load_explicit(&p->ring_trim_frames,
	                                            memory_order_relaxed);
	double discard_per_s;
	if (reac_discard_watch_step(&p->discard, now, rframes_now, &discard_per_s)) {
		double fps = 1e9 / (double)p->period_ns;
		fprintf(out, "reac-pacer: WIRE/GRAPH RATE MISMATCH — the depth guard has "
		        "discarded audio in %u consecutive %llu s windows: %.1f frames/s "
		        "= %.0f ppm of graph-over-wire excess (%llu trims, %llu frames "
		        "total). This is not latency housekeeping. reac-pw has NO TX "
		        "resampler, so every bit of that drift leaves as a dropout — run "
		        "the wire at the graph's rate (--rate), or fix the rate match. "
		        "The buffering only decides how BIG each dropout is, never "
		        "whether there is one.\n",
		        p->discard.run,
		        (unsigned long long)(REAC_PACER_DISCARD_WIN_NS / 1000000000ull),
		        discard_per_s, discard_per_s / fps * 1e6,
		        (unsigned long long)rtrims, (unsigned long long)rframes_now);
	}

	int emit = (rtrims != p->log_last_trims) ||
	           (now - p->log_last_ns >= REAC_PACER_DEPTH_LOG_HB_NS);
	if (emit) {
		uint32_t rdepth = reac_frame_ring_readable(&p->ring);
		uint32_t rmax = atomic_exchange_explicit(&p->ring_depth_peak, rdepth,
		                                         memory_order_relaxed);
		uint32_t rmin = atomic_exchange_explicit(&p->ring_depth_min, rdepth,
		                                         memory_order_relaxed);
		if (rmin > rmax)   /* nothing recorded yet (pre-first-slot): flatten to now */
			rmin = rmax = rdepth;
		uint64_t rframes = atomic_load_explicit(&p->ring_trim_frames,
		                                        memory_order_relaxed);
		double slot_ms = (double)p->period_ns / 1e6;
		/* tx_errors and late_wakes ride this line because until now they existed
		 * ONLY in the shutdown summary. The fast-path spec's §12 Q2 — are the
		 * 26.5%..84.6% tx_errors seen in two old summaries real during established
		 * audio, or an artifact of a failed establishment? — could not be answered
		 * without killing the daemon, which is exactly the state you cannot kill
		 * when you want to know. Same for late_wakes, which the spec names as the
		 * jitter margin instrument (M3). Both are cumulative counts; a rate is a
		 * subtraction of two heartbeats. */
		uint64_t txe = atomic_load_explicit(&p->tx_errors, memory_order_relaxed);
		uint64_t txf = atomic_load_explicit(&p->tx_frames, memory_order_relaxed);
		uint64_t lw  = atomic_load_explicit(&p->late_wakes, memory_order_relaxed);
		fprintf(out, "reac-pacer: ring depth %u frames (%.2f ms) [interval min %u "
		        "(%.2f ms) max %u (%.2f ms)] | guard trims=%llu dropped=%llu frames"
		        " | tx=%llu tx_errors=%llu late_wakes=%llu catchup=%llu"
		        " dropped_slots=%llu\n",
		        rdepth, (double)rdepth * slot_ms,
		        rmin, (double)rmin * slot_ms, rmax, (double)rmax * slot_ms,
		        (unsigned long long)rtrims, (unsigned long long)rframes,
		        (unsigned long long)txf, (unsigned long long)txe,
		        (unsigned long long)lw,
		        (unsigned long long)atomic_load_explicit(&p->slots_catchup,
		                                                 memory_order_relaxed),
		        (unsigned long long)atomic_load_explicit(&p->slots_dropped,
		                                                 memory_order_relaxed));
		p->log_last_ns = now;
		p->log_last_trims = rtrims;
	}

	return count;
}

/* ---- health, windowed (workstream CLK) ---------------------------------- *
 *
 * Every number here is a RATE over the window that just closed, because a
 * cumulative counter answers the wrong question: an operator standing at the desk
 * needs to know whether audio is being dropped NOW, and a lifetime total says only
 * that it once was. The two raw counters that survive as totals do so because an
 * operator may legitimately want to difference two heartbeat lines by hand.
 *
 * MAIN LOOP ONLY. The pacer thread publishes into atomics; this reads them. */
int reac_pacer_health_poll(struct reac_pacer *p, uint64_t now_ns,
                           struct reac_pacer_health *out)
{
	uint64_t tx     = atomic_load_explicit(&p->tx_frames, memory_order_relaxed);
	uint64_t trim   = atomic_load_explicit(&p->ring_trim_frames, memory_order_relaxed);
	uint64_t late   = atomic_load_explicit(&p->late_wakes, memory_order_relaxed);
	uint64_t drop   = atomic_load_explicit(&p->slots_dropped, memory_order_relaxed);
	uint64_t catch_ = atomic_load_explicit(&p->slots_catchup, memory_order_relaxed);

	if (!p->health_win_ns || now_ns < p->health_win_ns) {
		p->health_win_ns = now_ns;
		p->health_tx_frames = tx;
		p->health_trim_frames = trim;
		p->health_late_wakes = late;
		p->health_slots_dropped = drop;
		p->health_slots_catchup = catch_;
		return 0;
	}
	uint64_t dt_ns = now_ns - p->health_win_ns;
	if (dt_ns < REAC_PACER_HEALTH_WINDOW_NS)
		return 0;

	double dt = (double)dt_ns / 1e9;
	double emitted_ps = (double)(tx - p->health_tx_frames) / dt;
	double nominal_ps = 1e9 / (double)p->period_ns;
	uint32_t rdepth = reac_frame_ring_readable(&p->ring);

	out->valid           = 1;
	out->window_s        = dt;
	/* POSITIVE = we emitted fewer frames than the rate asks for, so the ring grows.
	 * This is measured against the frames that actually left, not against the
	 * period we intended — the whole point is that those two disagreed. */
	out->drift_ppm       = (nominal_ps - emitted_ps) / nominal_ps * 1e6;
	out->discard_fps     = (double)(trim - p->health_trim_frames) / dt;
	out->discard_ms_per_s = out->discard_fps * (double)p->period_ns / 1e6;
	out->late_wakes_ps   = (double)(late - p->health_late_wakes) / dt;
	out->slots_dropped_ps = (double)(drop - p->health_slots_dropped) / dt;
	out->slots_catchup_ps = (double)(catch_ - p->health_slots_catchup) / dt;
	out->tx_errors       = atomic_load_explicit(&p->tx_errors, memory_order_relaxed);
	out->late_wakes      = late;
	out->ring_frames     = rdepth;
	/* Read-and-reset: each window reports ITS OWN worst case, so a single stall an
	 * hour ago cannot go on colouring every line after it. */
	out->slot_debt_max   = atomic_exchange_explicit(&p->slot_debt_max, 0,
	                                                memory_order_relaxed);
	out->ring_ms         = (double)rdepth * (double)p->period_ns / 1e6;

	p->health_win_ns = now_ns;
	p->health_tx_frames = tx;
	p->health_trim_frames = trim;
	p->health_late_wakes = late;
	p->health_slots_dropped = drop;
	p->health_slots_catchup = catch_;
	return 1;
}

/* ---- live head-amp control handoff --------------------------- *
 * A controller sets a per-channel phantom/pad/sens prop on the
 * master node; the change must reach the box preamps at runtime. The head-amp
 * send TABLE (reac_headamp_tx) is read AND advanced by the RT pacer thread every
 * emit (reac_headamp_tx_next clears dirty flags + walks the re-assert sweep), so
 * it must stay single-writer on that thread — a second writer from the loop
 * thread would race the sweep cursor and the dirty bitmap. Instead the loop
 * thread PACKS its change into one 64-bit word and pushes it through this SPSC
 * ring; the RT thread drains + applies it (still the sole writer of the tables).
 * One atomic word per command means the RT reader can never observe a torn
 * (box,ch,param,value). Same lock-free idiom as the event ring, roles
 * reversed (loop = producer, pacer = consumer). */

int reac_pacer_headamp_set(struct reac_pacer *p, uint64_t mac48, uint8_t ch,
                           uint8_t param, uint8_t value)
{
	if (!mac48 || !reac_headamp_cell_ok(ch, param, value))
		return -1;
	uint32_t h = atomic_load_explicit(&p->ha_cmd_head, memory_order_relaxed);
	uint32_t t = atomic_load_explicit(&p->ha_cmd_tail, memory_order_acquire);
	if (h - t >= REAC_HEADAMP_CMD_RING) {
		/* Full: drop this command. The DMX re-assert model makes this benign —
		 * an absolute value is not a delta, so a later set of the same cell
		 * supersedes it wholesale; nothing accumulates a wrong offset. */
		atomic_fetch_add_explicit(&p->ha_cmd_drops, 1, memory_order_relaxed);
		return 0;
	}
	atomic_store_explicit(&p->ha_cmd[h % REAC_HEADAMP_CMD_RING],
	                      reac_headamp_pack(mac48, ch, param, value),
	                      memory_order_relaxed);
	/* Release: publish the cell store before the consumer can observe the new
	 * head index (pairs with the acquire load in the drain below). */
	atomic_store_explicit(&p->ha_cmd_head, h + 1, memory_order_release);
	return 1;
}

int reac_pacer_headamp_drain(struct reac_pacer *p)
{
	int applied = 0;
	uint32_t t = atomic_load_explicit(&p->ha_cmd_tail, memory_order_relaxed);
	for (;;) {
		uint32_t h = atomic_load_explicit(&p->ha_cmd_head, memory_order_acquire);
		if (t == h)
			break;
		uint64_t w = atomic_load_explicit(&p->ha_cmd[t % REAC_HEADAMP_CMD_RING],
		                                  memory_order_relaxed);
		atomic_store_explicit(&p->ha_cmd_tail, ++t, memory_order_release);
		uint64_t mac48;
		uint8_t ch, param, value;
		reac_headamp_unpack(w, &mac48, &ch, &param, &value);
		/* TO THE BOX IT WAS MADE FOR. Its values change whether it is here or not;
		 * the send table changes only when it is the table of that box.
		 * reac_headamp_tx_set arms the table and marks the cell dirty so the change
		 * goes out as an edge on the next eligible FILLER slot, then re-asserts.
		 * Pure array writes — no alloc, no syscall — RT-safe. */
		reac_headamp_bank_set(&p->headamp_bank, mac48, ch, param, value);
		if (mac48 == p->headamp_mac)
			reac_headamp_tx_set(&p->headamp, ch, param, value);
		applied++;
	}
	if (applied)
		atomic_fetch_add_explicit(&p->ha_cmd_applied, (uint64_t)applied,
		                          memory_order_relaxed);
	return applied;
}

void reac_pacer_headamp_start(struct reac_pacer *p, const struct reac_headamp_bank *from)
{
	static const struct reac_headamp_bank none;
	p->headamp_bank = from ? *from : none;
	p->headamp_mac = 0;
	reac_headamp_tx_init(&p->headamp);
	reac_headamp_bank_load(&p->headamp_bank, 0, &p->headamp);
}

/* ---- live rate re-establish (2026-08-26-reac-runtime-config) --------- */

/* Resolve a reac_pacer_cfg.catchup_max_slots RAW value into the slot budget
 * for the pacer's backend and fps. reac_pacer_open asks once the backend is known,
 * and a live rate change (reac_pacer_apply_rate) asks again for the NEW fps, because
 * a default budget is a time and its slot count follows the rate (see
 * REAC_CATCHUP_MAX_DEFAULT_US). cfg_val 0 = the backend's default, negative = off,
 * positive = an explicit sweep count that is left exactly as given: a rate change
 * must not rescale it.
 *
 * On ETF the default is the lead: a slot that is late by less still has its launch time
 * to come, and a re-base would throw it away (reac_etf_catchup_slots). */
static uint32_t resolve_catchup_slots(const struct reac_pacer *p)
{
	int cfg_val = p->catchup_max_slots_cfg;
	if (cfg_val == 0 && p->handle && p->handle->etf_on)
		return reac_etf_catchup_slots(p->handle->etf_lead_ns, p->fps);
	if (cfg_val == 0)
		return reac_catchup_default_slots(p->fps);
	if (cfg_val < 0)
		return 0u;
	return (uint32_t)cfg_val;
}

void reac_pacer_request_rate(struct reac_pacer *p, int hz)
{
	atomic_store_explicit(&p->rate_req_hz, hz, memory_order_relaxed);
	atomic_store_explicit(&p->reestab_cause, REAC_PEV_CAUSE_RATE_CHANGE,
	                      memory_order_relaxed);
	/* Release: publish the value store before the consumer can observe the
	 * new seq (pairs with the acquire load in reac_pacer_rate_drain). */
	atomic_fetch_add_explicit(&p->rate_req_seq, 1, memory_order_release);
}

void reac_pacer_request_reestablish(struct reac_pacer *p, int cause)
{
	/* THE STANDING RATE, not a new one. A cable coming back says nothing about
	 * the pace, and re-deriving one here would let a link bounce silently
	 * re-pace a segment the operator had set by hand. */
	int hz = atomic_load_explicit(&p->rate_hz, memory_order_acquire);
	atomic_store_explicit(&p->rate_req_hz, hz, memory_order_relaxed);
	atomic_store_explicit(&p->reestab_cause, cause, memory_order_relaxed);
	atomic_fetch_add_explicit(&p->rate_req_seq, 1, memory_order_release);
}
int reac_pacer_apply_rate(struct reac_pacer *p, int hz)
{
	int fps = hz / REAC_SAMPLES_PER_PKT;

	p->period_ns = reac_pacer_period_ns(fps);
	p->fps = fps;
	p->slot_period_ns = p->period_ns;
	reac_clock_disc_init(&p->clock, REAC_ROLE_MASTER, p->period_ns);
	/* The catch-up budget bounds a DURATION, not a slot count (see
	 * REAC_CATCHUP_MAX_DEFAULT_US) — re-resolve it for the new fps the same
	 * way reac_pacer_open resolved it for the opening one. */
	p->catchup_max_slots = resolve_catchup_slots(p);

	/* RE-ESTABLISH: re-run the same init reac_pacer_open used to bring the FSM
	 * up the first time, at the new fps. This is what makes the change an
	 * INTERNAL re-establish rather than a redesign — the box re-enrolls
	 * through the exact grant/dwell machinery a cold start uses, just scaled
	 * to a different cadence. The console cfg survives (m.cfg was set once
	 * from the operator's --mixer/--box choice and a rate change does not
	 * touch it); m->cfg.out_channels == 0 means "never configured", the same
	 * sentinel reac_pacer_open reads off cfg->console. head-amp is NOT
	 * replayed here — reac_master_set_headamp_src below re-points the sweep at
	 * the SAME table (p->headamp), so the operator's current settings enroll
	 * again exactly as they would on any other establishment. */
	struct reac_console_cfg saved_cfg = p->master.cfg;
	/* cfea[19] = the PACE CODE (reac_pace_code above): derived from the pace so a rate
	 * change re-stamps it and the box re-paces. Tool+rig verified at 48/96 k; 44.1 k
	 * measured 2026-09-11. */
	saved_cfg.pace_code = reac_pace_code(fps);
	const struct reac_console_cfg *ccfg = saved_cfg.out_channels ? &saved_cfg : NULL;
	/* Captured BEFORE reac_master_init overwrites p->master: note_transition and
	 * sync_published_box normally read the OLD state straight off p->master, but
	 * here the re-init that PRODUCES the new state has to run first (it is what
	 * computes the new cfg/fps-derived fields), so the old values have to be
	 * saved by hand instead of read back out of a struct that no longer holds
	 * them. Getting this order backwards would log the drop with an
	 * already-zeroed box_mac/drop_reason — worth being explicit about here. */
	enum reac_master_state old_state = p->master.state;
	uint8_t old_box_mac[6];
	memcpy(old_box_mac, p->master.box_mac, 6);
	int was_established = (old_state == REAC_M_ESTABLISHED);

	reac_master_init(&p->master, p->src, ccfg, fps);
	reac_master_set_headamp_src(&p->master, &p->headamp);
	/* Same seconds, a different number of frames: the head-amp table counts slots
	 * and the slot rate has just changed. Re-stating it here is what keeps the
	 * re-assert 2 s at 96 k and 2 s at 48 k rather than 2 s at whichever rate the
	 * pacer happened to open on. */
	reac_headamp_tx_set_resweep(&p->headamp,
	                            (uint32_t)fps * REAC_HEADAMP_RESWEEP_SECONDS);

	p->prev_state = REAC_M_IDLE;
	atomic_store_explicit(&p->fsm_state, REAC_M_IDLE, memory_order_relaxed);
	atomic_store_explicit(&p->grant_attempts, 0, memory_order_relaxed);
	memset(p->rx_since_change, 0, sizeof p->rx_since_change);
	p->probing_slots = 0;

	/* A RE-ESTABLISHMENT IS A NEW SESSION (note_transition's own law): end the
	 * old one if it was live. This is deliberately NOT counted into p->drops[]
	 * — those count FAULTS (grant timeout, peer-gone, BYE), and an operator's
	 * `reac.cfg.rate` is not one. */
	if (p->on_session && was_established)
		p->on_session(p->session_ctx, NULL, 0);

	/* The box the FSM just forgot is no longer recognized either — the same
	 * consequence enter_probing's reac_master_forget_box has on any other
	 * backward transition, applied here by hand because sync_published_box
	 * would otherwise read the has_box the re-init above already cleared. */
	if (atomic_load_explicit(&p->recognized_box, memory_order_relaxed))
		atomic_store_explicit(&p->recognized_box, NULL, memory_order_release);
	atomic_store_explicit(&p->recognized_headamp_base, -1, memory_order_release);
	atomic_store_explicit(&p->recognized_box_mac, 0, memory_order_release);
	p->declared_in = p->declared_out = 0;

	{
		/* NAME THE REASON. A caller that drove this directly (the offline test,
		 * and every path before #95) set no cause and means the historical one. */
		int cause = atomic_load_explicit(&p->reestab_cause, memory_order_relaxed);
		if (cause == 0)
			cause = REAC_PEV_CAUSE_RATE_CHANGE;
		uint8_t blk[32] = { (uint8_t)cause };
		pev_push(p, REAC_PEV_STATE, (uint8_t)old_state, (uint8_t)REAC_M_IDLE,
		        old_box_mac, blk);
		atomic_store_explicit(&p->reestab_cause, 0, memory_order_relaxed);
	}

	atomic_store_explicit(&p->rate_hz, hz, memory_order_release);
	atomic_store_explicit(&p->rate_asserted, 1, memory_order_release);
	atomic_store_explicit(&p->rate_reestablishing, 1, memory_order_release);
	return fps;
}

int reac_pacer_rate_drain(struct reac_pacer *p)
{
	/* Acquire: pairs with the release in reac_pacer_request_rate — seeing the
	 * new seq guarantees the value store beside it is visible too. */
	uint32_t seq = atomic_load_explicit(&p->rate_req_seq, memory_order_acquire);
	if (seq == p->rate_req_seen)
		return 0;
	p->rate_req_seen = seq;
	int hz = atomic_load_explicit(&p->rate_req_hz, memory_order_relaxed);
	reac_pacer_apply_rate(p, hz);
	return 1;
}

/* ---- clock discipline (#75) --------------------------------------------- *
 * The pacer has always free-run on CLOCK_MONOTONIC. That is correct only when
 * nothing else on the rig is the clock master; the moment a sound card or a PHC
 * is the reference (never a stagebox: it follows our pace), our
 * cadence and the true clock walk apart — small per second, inexorable over a
 * set, and heard as periodic resampling artefacts or a link that behaves for
 * twenty minutes and then does not.
 *
 * This closes the loop we were already measuring: reac_rx is the rate authority
 * and already publishes a filtered ppm error (the source node feeds it to
 * PipeWire's io_rate_match). We simply never steered TX with it. */

int reac_clock_label_set(struct reac_clock_label *l, const char *name)
{
	if (!name)
		return 0;
	if (strncmp(l->name, name, REAC_CLOCK_LABEL_MAX) == 0)
		return 0;                     /* the common case: nothing to publish */
	uint32_t s = atomic_load_explicit(&l->seq, memory_order_relaxed);
	atomic_store_explicit(&l->seq, s + 1, memory_order_release);   /* odd: writing */
	strncpy(l->name, name, REAC_CLOCK_LABEL_MAX - 1);
	l->name[REAC_CLOCK_LABEL_MAX - 1] = '\0';
	atomic_store_explicit(&l->seq, s + 2, memory_order_release);   /* even: done */
	return 1;
}

int reac_clock_label_get(const struct reac_clock_label *l, char *out, size_t cap)
{
	uint32_t before = atomic_load_explicit(&l->seq, memory_order_acquire);
	if (before & 1u)
		return 0;                     /* a write is in flight */
	strncpy(out, l->name, cap - 1);
	out[cap - 1] = '\0';
	uint32_t after = atomic_load_explicit(&l->seq, memory_order_acquire);
	return before == after;           /* 0 = torn; print nothing, not half a name */
}

void reac_pacer_clock_publish_graph(struct reac_pacer *p, const char *name, int freewheel,
                                    double rate_diff, uint64_t nsec, const char *clock_ref)
{
	if (!p || !p->clock_follow)
		return;
	/* AN UNUSABLE DRIVER PUBLISHES NOTHING, rather than publishing "not present".
	 *
	 * Both of a segment's nodes take this sample now, and they need not sit in the same
	 * PipeWire driver group: a capture node linked to a console driven by the RME and a
	 * playback node nobody has patched, idle in the dummy driver's group, would take
	 * turns setting and clearing one presence bit — the reference would flap at graph
	 * rate on our own report. Silence from the node that has nothing to offer removes
	 * that by construction, and it costs no honesty: presence AGES OUT
	 * (REAC_CLOCK_STALE_NS in reac_pacer_clock_tick), so a graph clock that really goes
	 * away is dropped by the same holdover path as a publisher that died. */
	if (freewheel || !reac_clock_name_is_hardware(name))
		return;
	enum reac_clock_quality q = reac_clock_grade_name(name, clock_ref);
	reac_pacer_clock_publish(p, REAC_CLOCK_SRC_GRAPH, 1,
	                         reac_rx_ppm_to_milli(reac_clock_ppm_from_rate_diff(rate_diff)),
	                         name, q, nsec);
}

void reac_pacer_clock_publish(struct reac_pacer *p, enum reac_clock_source src,
                              int present, int ppm_milli, const char *label,
                              enum reac_clock_quality quality, uint64_t now_ns)
{
	if ((unsigned)src >= REAC_CLOCK_SRC_COUNT || src == REAC_CLOCK_SRC_FREERUN)
		return;   /* free-run is not published; it is what "nothing" means */
	if (present) {
		reac_clock_label_set(&p->clock_label[src], label);
		atomic_store_explicit(&p->clock_quality[src], (int)quality,
		                      memory_order_relaxed);
		atomic_store_explicit(&p->clock_ppm_milli[src], ppm_milli,
		                      memory_order_relaxed);
		/* Release: the stamp is what the consumer keys freshness off, so it must
		 * become visible AFTER the value it vouches for. */
		atomic_store_explicit(&p->clock_stamp_ns[src], now_ns, memory_order_release);
		atomic_fetch_or_explicit(&p->clock_present, 1u << src, memory_order_relaxed);
	} else {
		atomic_fetch_and_explicit(&p->clock_present, ~(1u << src),
		                          memory_order_relaxed);
	}
}

long reac_pacer_clock_tick(struct reac_pacer *p, uint64_t now_ns)
{
	/* INERT. Not "the discipline decided to do nothing" — the discipline is never
	 * consulted, so the deadline advances by exactly the constant it always did. */
	if (!p->clock_follow)
		return p->period_ns;

	if (++p->clock_slots < REAC_CLOCK_TICK_SLOTS)
		return p->slot_period_ns;
	p->clock_slots = 0;

	/* What is actually available right now: a presence bit AND a sample no older
	 * than REAC_CLOCK_STALE_NS. A publisher that died leaves its bit set; ageing
	 * it out here is what turns that into an honest holdover instead of a lock
	 * claim against a reference that stopped talking. */
	uint32_t present = atomic_load_explicit(&p->clock_present, memory_order_relaxed);
	uint32_t avail = 0;
	for (int s = 1; s < REAC_CLOCK_SRC_COUNT; s++) {
		if (!(present & (1u << s)))
			continue;
		uint64_t stamp = atomic_load_explicit(&p->clock_stamp_ns[s],
		                                      memory_order_acquire);
		/* `now_ns` was read before the stamp, so a publisher that ran in between is
		 * newer than it. That is fresh, not the age an unsigned difference makes of it. */
		uint64_t apart = stamp > now_ns ? stamp - now_ns : now_ns - stamp;
		if (stamp && apart < REAC_CLOCK_STALE_NS)
			avail |= 1u << s;
		/* Hand the publisher's inferred grade to the discipline (#77) before it
		 * selects, so a structurally disqualified reference is skipped in the same
		 * walk that skips an absent one. */
		reac_clock_disc_set_quality(&p->clock, (enum reac_clock_source)s,
		                            (enum reac_clock_quality)
		                            atomic_load_explicit(&p->clock_quality[s],
		                                                 memory_order_relaxed));
	}

	/* Only a NEW sample steers the loop: re-feeding the same estimate every tick
	 * would inflate the update count and let a stalled publisher's last value look
	 * like continuous evidence of lock. */
	/* The SAME selection the discipline is about to make — graded, so the source
	 * we test for a fresh sample can never be one the discipline then refuses. */
	enum reac_clock_source sel = reac_clock_select_graded(p->clock.role, avail,
	                                                      p->clock.quality,
	                                                      p->clock.min_quality);
	double ppm = 0.0;
	int have = 0;
	if (sel != REAC_CLOCK_SRC_FREERUN) {
		uint64_t stamp = atomic_load_explicit(&p->clock_stamp_ns[sel],
		                                      memory_order_acquire);
		if (stamp != p->clock_stamp_seen[sel]) {
			p->clock_stamp_seen[sel] = stamp;
			ppm = (double)atomic_load_explicit(&p->clock_ppm_milli[sel],
			                                   memory_order_relaxed) / 1000.0;
			have = 1;
		}
	}

	reac_clock_disc_update(&p->clock, avail, ppm, have);

	/* The reference in use must never be implicit: every change of source or state
	 * goes into the transcript. RT-safe — the event ring, same as every other
	 * pacer-thread log. */
	if (p->clock.generation != p->clock_gen_seen) {
		p->clock_gen_seen = p->clock.generation;
		int32_t applied = (int32_t)(reac_dll_applied_ppm(&p->clock.dll) * 1000.0);
		uint8_t blk[32] = { 0 };
		blk[0] = (uint8_t)applied;         blk[1] = (uint8_t)(applied >> 8);
		blk[2] = (uint8_t)(applied >> 16); blk[3] = (uint8_t)(applied >> 24);
		/* Name the actual device in the same event, so the drain never has to
		 * reach back into pacer-thread state to format the line. */
		if (p->clock.src != REAC_CLOCK_SRC_FREERUN)
			reac_clock_label_get(&p->clock_label[p->clock.src],
			                     (char *)blk + 4, REAC_CLOCK_LABEL_MAX);
		/* State and quality share `b`: blk is full (4 bytes of ppm + the 28-byte
		 * label) and both enums are well under 16 values. Unpacked in the drain. */
		uint8_t b = (uint8_t)(p->clock.state |
		                      (reac_clock_disc_quality(&p->clock) << 4));
		pev_push(p, REAC_PEV_CLOCK, (uint8_t)p->clock.src, b, NULL, blk);
	}

	/* AND THE SEGMENT'S PUBLISHED PACE FOLLOWS THE DISCIPLINE, not a constant. Written
	 * every evaluation rather than on the generation edge: the reader wants the current
	 * state, not the last change, and one relaxed store per REAC_CLOCK_TICK_SLOTS costs
	 * nothing on the RT thread. */
	atomic_store_explicit(&p->clock_pace,
	                      (uint32_t)p->clock.src | ((uint32_t)p->clock.state << 8),
	                      memory_order_relaxed);

	p->slot_period_ns = reac_clock_disc_period_ns(&p->clock);
	return p->slot_period_ns;
}

enum reac_pace_source reac_pacer_pace_source(const struct reac_pacer *p)
{
	if (!p)
		return REAC_PACE_FREE_RUN;
	/* FOLLOWING OFF IS FREE-RUN AND MUST READ AS ONE. With the knob off the discipline
	 * is never consulted, so the mirror never moves from its zero — which says exactly
	 * that — but the branch is here rather than left to a coincidence of zeroes. */
	if (!p->clock_follow)
		return REAC_PACE_FREE_RUN;
	uint32_t v = atomic_load_explicit(&p->clock_pace, memory_order_relaxed);
	return reac_pace_from_clock((enum reac_clock_source)(v & 0xff),
	                            (enum reac_clock_state)((v >> 8) & 0xff));
}

/* ---- the RT pacer thread ------------------------------------------------ */

/* Leave the etf queue, or go back to it, and say so: `hold` is the number of the hold
 * that begins, 0 when one ends. Two of these per set of the system clock, never one per
 * slot. A socket that refuses the option stays as it was, and the refused sends count. */
static void pacer_launch_queue(struct reac_pacer *p, uint32_t hold, int renewed, uint64_t by_ns)
{
	uint8_t blk[32] = { 0 };
	for (int i = 0; i < 8; i++)
		blk[i] = (uint8_t)(by_ns >> (8 * i));
	atomic_store_explicit(&p->handle->etf_stale, hold, memory_order_release);
	pev_push(p, REAC_PEV_LAUNCH_QUEUE, hold != 0, (uint8_t)renewed, NULL, blk);
}

static void *pacer_loop(void *arg)
{
	struct reac_pacer *p = arg;

	/* RT setup (the reac_repacer.c recipe): lock memory, pin, go SCHED_FIFO.
	 * Best-effort — if we lack privilege the thread still runs at SCHED_OTHER
	 * (jittery but functional for the loopback demo). The priority itself, and
	 * why it sits UNDER the PipeWire graph rather than over it, is reac_rt.h;
	 * it was resolved in reac_pacer_open, on the thread that can read files. */
	mlockall(MCL_CURRENT | MCL_FUTURE);
	if (p->cpu >= 0) {
		cpu_set_t set;
		CPU_ZERO(&set);
		CPU_SET(p->cpu, &set);
		sched_setaffinity(0, sizeof set, &set);
	}
	reac_rt_thread_go("reac_pacer", p->prio, p->prio_src);

	/* Block all signals on this thread. SIGINT/SIGTERM are serviced by the pw/main
	 * loop, not here; a signal delivered to this thread would only cut the slot
	 * sleep short (EINTR) and emit a frame ahead of cadence. */
	sigset_t allsig;
	sigfillset(&allsig);
	pthread_sigmask(SIG_BLOCK, &allsig, NULL);

	/* REAC_PACER_SLOT_SZ, not REAC_FRAME_BYTES: the pop below writes straight into
	 * this buffer, so it must be able to hold the ring's widest slot rather than
	 * the frame we intend to send. Only REAC_FRAME_BYTES are ever transmitted. */
	uint8_t frame[REAC_PACER_SLOT_SZ];
	uint8_t rxbuf[REAC_PACER_SLOT_SZ];

	/* THE SLOT CLOCK, AND WHAT `deadline` MEANS ON EACH BACKEND.
	 *
	 *   thread: CLOCK_MONOTONIC, and `deadline` IS the instant the frame leaves,
	 *           because this thread is what puts it on the wire.
	 *   etf:    CLOCK_TAI (what the etf qdisc compares against), and `deadline` is
	 *           only the instant we hand the frame DOWN — one lead ahead of the
	 *           launch time the kernel will release it at. Being late here costs
	 *           lead, not cadence, until the lead is exhausted.
	 *
	 * THE SLEEP IS ON CLOCK_MONOTONIC FOR BOTH. CLOCK_TAI follows every set of the
	 * system time, so an absolute sleep on it lasts for as long as the clock was set
	 * back, and the wire is silent for all of it.
	 *
	 * Everything between the two is identical, which is the point: one pacer. */
	struct reac_handle *h = p->handle;
	int etf = h && h->etf_on;      /* this slot's frame carries a launch time */
	/* A HOLD: the clock was set back and the etf queue refuses every launch time. Not 0
	 * while it lasts, and then the CLOCK_TAI hand-down at which the launch grid stopped. */
	uint64_t etf_held = 0;
	int etf_past = 0;                    /* the socket's PACKET_QDISC_BYPASS */
	uint32_t etf_hold = 0;         /* how many holds there have been */
	uint64_t etf_fill = 0;         /* slots that may still go out early, to fill a lead */
	uint64_t deadline;
	if (etf) {
		/* Base the grid a full lead plus a slot into the future, so the very first
		 * frame is submitted early rather than already late. */
		uint64_t base = reac_etf_tai_ns() + h->etf_lead_ns + (uint64_t)p->period_ns;
		reac_etf_grid_init(&h->etf_grid, p->fps, base);
		deadline = h->etf_grid.launch_ns - h->etf_lead_ns;
		p->catchup_max_slots = resolve_catchup_slots(p);
	} else {
		deadline = mono_ns() + (uint64_t)p->period_ns;
	}
	uint64_t etf_drain_countdown = 0;
	unsigned etf_hw_countdown = 0;
	atomic_store_explicit(&p->started, 1, memory_order_release);

	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof sll);
	sll.sll_family  = AF_PACKET;
	sll.sll_ifindex = p->ifindex;
	sll.sll_halen   = 6;
	memset(sll.sll_addr, 0xFF, 6);  /* broadcast dst */

	while (atomic_load_explicit(&p->running, memory_order_acquire)) {
		uint64_t wake = deadline;
		if (etf_held) {
			uint64_t tai = reac_etf_tai_ns();
			int renewed = atomic_load_explicit(&h->etf_renewed, memory_order_acquire)
			              == etf_hold;
			if (renewed || tai >= etf_held) {
				/* THE GRID GOES ON WHERE IT STOPPED when the clock has just come
				 * round to it: the frames of the lead that were queued then are
				 * leaving now, and the next launch time follows theirs. On an empty
				 * queue it starts one slot from now instead, and the lead is filled
				 * at once, so the wire does not wait for it. */
				if (renewed || tai - etf_held > (uint64_t)p->period_ns) {
					reac_etf_grid_rebase(&h->etf_grid,
					                     tai + h->etf_release_ns);
					etf_fill = h->etf_lead_ns / (uint64_t)p->period_ns + 1;
				}
				deadline = h->etf_grid.launch_ns - h->etf_lead_ns;
				etf_held = 0;
				etf = 1;
				pacer_launch_queue(p, 0, renewed, 0);
			}
		}
		if (etf) {
			/* A hand-down is never more than one slot away, unless the clock went
			 * back. By less than a lead it is waited for: the frames that are queued
			 * wait as well, none is lost and none overtakes another. By more, this
			 * thread times the frames until launch times are valid again. */
			uint64_t tai = reac_etf_tai_ns();
			uint64_t ahead = deadline > tai ? deadline - tai : 0;
			wake = mono_ns() + ahead;
			if (ahead > h->etf_lead_ns + (uint64_t)p->period_ns) {
				etf_held = deadline;
				etf = 0;
				pacer_launch_queue(p, ++etf_hold, 0, ahead);
				wake = deadline = mono_ns();
			}
		}
		/* Past the queue while it refuses, and only while the daemon allows it: a frame
		 * that skips the queue skips the drop that keeps a port silent. */
		int past = etf_held && !atomic_load_explicit(&h->etf_no_bypass, memory_order_acquire);
		if (past != etf_past) {
			(void)reac_etf_bypass(reac_handle_fd(p->handle), past);
			etf_past = past;
		}
		struct timespec d = { wake / 1000000000ull, wake % 1000000000ull };
		/* Re-arm the SAME absolute deadline if interrupted (belt-and-braces: all
		 * signals are blocked on this thread). An EINTR return means the slot sleep
		 * was cut short — sleeping again to the same absolute target keeps cadence;
		 * just emitting would put a frame ahead of the beat. */
		while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &d, NULL) == EINTR)
			;

		/* Bounded non-blocking RX drain: apply the box's frames to the FSM BEFORE
		 * deciding this slot's emission. Budget 8 = 8x wire-rate headroom per slot;
		 * a kernel-queue overflow only costs box FILLER, and a dropped JOIN is
		 * retried by the box on its ~100 ms grid. */
		for (int i = 0; i < REAC_PACER_RX_BUDGET; i++) {
			ssize_t rn = recv(reac_handle_fd(p->handle), rxbuf, sizeof rxbuf, MSG_DONTWAIT);
			if (rn <= 0)
				break;                      /* EAGAIN = drained */
			reac_pacer_rx_ingest(p, rxbuf, (size_t)rn);
		}

		/* Bound the graph->wire buffering. The graph clock can run
		 * marginally fast vs. the fixed wire clock, walking the ring depth up over
		 * long uptime toward the ~250 ms cap. As the ring's consumer (we own tail)
		 * drop the OLDEST excess back to TARGET once depth exceeds HIGH — latency
		 * stays bounded instead of drifting. HIGH is derived from the ACTUAL
		 * producer burst (the graph pushes up to one quantum = quantum/12 frames per
		 * callback, so the depth sawtooths by that much): HIGH clears several bursts
		 * so normal operation NEVER trims; TARGET = HIGH/2. Also track the depth
		 * min/max for the non-RT telemetry drain. All a handful of atomic ops;
		 * RT-safe. */
		uint32_t depth = reac_frame_ring_readable(&p->ring);
		if (depth > atomic_load_explicit(&p->ring_depth_peak, memory_order_relaxed))
			atomic_store_explicit(&p->ring_depth_peak, depth, memory_order_relaxed);
		if (depth < atomic_load_explicit(&p->ring_depth_min, memory_order_relaxed))
			atomic_store_explicit(&p->ring_depth_min, depth, memory_order_relaxed);
		uint32_t qframes = atomic_load_explicit(&p->graph_quantum,
		                                        memory_order_relaxed)
		                   / (uint32_t)REAC_SAMPLES_PER_PKT;
		uint32_t high = reac_pacer_guard_high(qframes);
		uint32_t trimmed = reac_frame_ring_trim(&p->ring, high, high / 2);
		if (trimmed) {
			atomic_fetch_add_explicit(&p->ring_trims, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&p->ring_trim_frames, trimmed,
			                          memory_order_relaxed);
		}

		/* Pull the next encoded frame; on underrun emit a silent FILLER so the
		 * slot — and the master sequence — never stalls.
		 *
		 * The pop lands DIRECTLY in `frame`. It used to land in a staging buffer
		 * that was then memcpy'd here, 1492 bytes per slot, 4000 times a second,
		 * inside the SCHED_FIFO loop. A short pop leaving `frame` half-written is
		 * not a hazard: build_silent_filler memsets the whole frame before it
		 * writes anything, so the underrun branch overwrites every byte the pop
		 * could have touched. */
		uint16_t n = reac_frame_ring_pop(&p->ring, frame);
		if (n < REAC_FRAME_BYTES)
			build_silent_filler(frame, p->src);

		/* Apply an accepted `reac.cfg.rate` change BEFORE this slot's master
		 * step, so the frame about to be built already belongs to the new
		 * cadence rather than the one about to be replaced. See
		 * reac_pacer_apply_rate: this re-runs the FSM's own init at the new
		 * fps, which is the internal re-establish the spec calls for — no
		 * process restart, no new socket, the box simply re-enrolls. */
		if (reac_pacer_rate_drain(p) && h && h->etf_on)
			/* The launch grid counts in the new pace from this slot's launch time on.
			 * With following on the discipline hands it each period, and without it
			 * the grid would go on at the pace it was started with. */
			reac_etf_grid_init(&h->etf_grid, p->fps, h->etf_grid.launch_ns);

		/* Advance the master FSM by one frame; stamp the counter + control block.
		 * This turns a plain audio FILLER into the right cdea/cfea control frame
		 * (probe / grant / chanmap / announce) when the sequence calls for it. */
		uint16_t counter;
		int tmpl_idx;
		enum reac_master_emit emit = reac_pacer_master_step(p, &counter, &tmpl_idx);
		frame[REAC_HDR_COUNTER_OFF]     = (uint8_t)(counter & 0xFF);
		frame[REAC_HDR_COUNTER_OFF + 1] = (uint8_t)((counter >> 8) & 0xFF);
		reac_master_stamp(&p->master, frame, emit, tmpl_idx);
		if (emit == REAC_M_EMIT_CHANMAP)
			p->last_chanmap_ns = mono_ns();     /* hb-after-walk latency base */

		/* Absorb any LIVE head-amp control changes a controller pushed since the
		 * last slot. Drained on THIS thread so the head-amp table stays
		 * single-writer here: reac_pacer_headamp_set only enqueues; we apply. Run
		 * every slot regardless of FSM state so a change is already in the table the
		 * instant we reach an ESTABLISHED FILLER slot below — cheap when the ring is
		 * empty (two atomic loads). */
		reac_pacer_headamp_drain(p);

		/* MASTER head-amp overlay, STRICTLY GUARDED so it can never
		 * touch establishment: it only ever OVERWRITES a FILLER slot, and only once
		 * ESTABLISHED. It never replaces a PROBE/GRANT/CHANMAP/CFEA/ENROLL frame, so
		 * the verified grant/chanmap/announce cadence (reac_master_next) is
		 * untouched. It fires for a pending operator edge OR for the one-shot
		 * complete-scene replay note_transition arms at every establishment (the
		 * power-cycle restore); once both are drained the wire goes silent again.
		 * The counter + audio the frame already carries are preserved (stamp only
		 * rewrites the control block [16:50]). */
		if (emit == REAC_M_EMIT_FILLER &&
		    p->master.state == REAC_M_ESTABLISHED &&
		    (p->headamp.active || p->headamp.replay_width)) {
			uint8_t hch, hparam, hval;
			if (reac_headamp_tx_next(&p->headamp, &hch, &hparam, &hval))
				reac_ctrl_stamp_headamp(frame, hch, hparam, hval);
		}

		/* Timer-driven backward transitions (the undeclared-box hold, peer-gone
		 * budget) happen inside reac_master_next — mirror + log them here. */
		if (p->master.state != p->prev_state) {
			note_transition(p, p->prev_state, p->master.state,
			                REAC_PEV_CAUSE_TIMER);
			sync_published_box(p);   /* a peer-gone drop forgets the box */
		}
		/* presence LOST edge (the 600-frame decay ran out in next()) */
		if (!p->master.box_seen && p->presence_seen) {
			pev_push(p, REAC_PEV_PRESENCE, 0, 0, NULL, NULL);
			p->presence_seen = 0;
		}
		/* fruitless-probing watchdog: one summary line every 10 s */
		if (p->master.state == REAC_M_PROBING) {
			if (++p->probing_slots % ((uint64_t)p->fps * 10) == 0)
				pev_push(p, REAC_PEV_WATCHDOG,
				         (uint8_t)p->master.box_seen, 0, NULL, NULL);
		} else {
			p->probing_slots = 0;
		}

		/* Non-blocking send (the socket carries SOCK_NONBLOCK). The pacer runs
		 * SCHED_FIFO: a blocking sendto() on a backed-up NIC tx queue would stall
		 * THIS thread mid-period and smear the cadence the pacer exists to protect.
		 * On EAGAIN/EWOULDBLOCK we drop this slot (bump tx_errors) and move on — the
		 * absolute-deadline snap-forward below keeps the next slot on time. */
		ssize_t r;
		if (etf) {
			/* THE ONE LINE THE BACKEND CHANGES. The frame carries the instant it
			 * is to leave; the kernel holds it until then. MSG_DONTWAIT still
			 * applies — a full qdisc must not stall a SCHED_FIFO thread. */
			struct iovec iov = { .iov_base = frame, .iov_len = REAC_FRAME_BYTES };
			union {
				uint8_t b[REAC_ETF_CMSG_SPACE + REAC_ETF_HW_CMSG_SPACE];
				struct cmsghdr align;
			} cbuf;
			struct msghdr msg;
			memset(&msg, 0, sizeof msg);
			msg.msg_name    = &sll;
			msg.msg_namelen = sizeof sll;
			msg.msg_iov     = &iov;
			msg.msg_iovlen  = 1;
			reac_etf_stamp(&msg, cbuf.b, h->etf_grid.launch_ns);
			/* THE INSTRUMENT OF RECORD, sampled: every Nth frame also asks the
			 * NIC for its TX stamp, and its launch time is remembered for the
			 * drain to pair it with. Off (NULL) unless armed. */
			if (h->etf_hw && !etf_hw_countdown--) {
				etf_hw_countdown = h->etf_hw_every - 1;
				struct cmsghdr *c = (struct cmsghdr *)(cbuf.b + msg.msg_controllen);
				memset(c, 0, REAC_ETF_HW_CMSG_SPACE);
				reac_etf_hw_request(c);
				msg.msg_controllen += REAC_ETF_HW_CMSG_SPACE;
				reac_etf_hw_expect(h->etf_hw, h->etf_grid.launch_ns);
			}
			r = sendmsg(reac_handle_fd(p->handle), &msg, MSG_DONTWAIT);
		} else {
			r = sendto(reac_handle_fd(p->handle), frame, REAC_FRAME_BYTES, MSG_DONTWAIT,
			           (struct sockaddr *)&sll, sizeof sll);
		}
		if (r < 0)
			atomic_fetch_add_explicit(&p->tx_errors, 1, memory_order_relaxed);
		else
			atomic_fetch_add_explicit(&p->tx_frames, 1, memory_order_relaxed);

		/* A LAUNCH TIME THE QDISC REFUSED IS A FRAME THAT NEVER LEFT, and sendmsg
		 * returned 0 for it. SOF_TXTIME_REPORT_ERRORS puts it on the error queue;
		 * draining it is the only way that loss is ever visible, and the prior art
		 * not draining it is why its ETF ran as a silent no-op for months. Eight
		 * times a second at any rate, bounded budget: never on the hot path's
		 * critical section. */
		if (etf && !etf_drain_countdown--) {
			etf_drain_countdown = (uint64_t)p->fps / 8;
			uint8_t code = 0;
			/* Armed, the queue also carries the sampled TX stamps (up to
			 * fps/every a second, 125 at 4000 fps every 32nd), so the budget
			 * grows to drain them all; unarmed it is the 8 it always was. */
			unsigned bad = h->etf_hw
				? reac_etf_drain(reac_handle_fd(p->handle), 64, &code,
				                 pacer_hw_take, h->etf_hw)
				: reac_etf_drain_errors(reac_handle_fd(p->handle), 8, &code);
			if (bad) {
				h->etf_refused += bad;
				if (!h->etf_first_code)
					h->etf_first_code = code;
				atomic_fetch_add_explicit(&p->tx_errors, bad, memory_order_relaxed);
			}
		}

		/* Advance the absolute deadline by exactly one period (no drift).
		 *
		 * The period is a CONSTANT unless clock following is enabled (#75). With
		 * the knob unset this is `p->period_ns`, the same expression as before —
		 * reac_pacer_clock_tick is not even entered, so the cadence and every
		 * emitted byte are identical to a build without this code. When enabled,
		 * the discipline steers the period CONTINUOUSLY and the deadline still
		 * advances by exactly one period: the phase is never stepped, so a
		 * correction is a slow pull rather than an audible click. */
		long slot_ns = p->clock_follow ? reac_pacer_clock_tick(p, mono_ns())
		                               : p->period_ns;
		if (etf) {
			/* The grid is advanced, never the deadline: `deadline` is derived
			 * from the launch time so the lead stays exactly a lead. With
			 * following off the advance is the EXACT rational grid (reac_etf.h)
			 * rather than slot_ns, because a launch time accumulates what a
			 * relative sleep would have absorbed. */
			uint64_t launch = reac_etf_grid_advance(&h->etf_grid,
			                                        p->clock_follow ? slot_ns : 0);
			deadline = launch - h->etf_lead_ns;
		} else {
			deadline += (uint64_t)slot_ns;
		}
		uint64_t now = etf ? reac_etf_tai_ns() : mono_ns();
		if (now <= deadline) {
			etf_fill = 0;
		} else if (etf_fill) {
			etf_fill--;        /* filling a lead from empty: early, not late */
		} else {
			/* WE OVERSLEPT. What this branch does with the debt is the whole
			 * difference between a clock master and a process that happens to
			 * send packets.
			 *
			 * It used to read `deadline = now + period` unconditionally. That
			 * re-bases the grid onto the hiccup, so every slot we overslept is
			 * gone for good — and MEASURED on the live rig that is not a rare
			 * event: 3.6 slots per second, 900 ppm of transmit deficit, which is
			 * the entire reason the TX ring grows and the depth guard discards
			 * 256 frames (64 ms of audio) every eighty-odd seconds. The
			 * discipline in reac_clock cannot see it, because it steers the
			 * period from a REFERENCE's rate error and the reference is fine:
			 * the RME graph clock measures -5.6 ppm against CLOCK_MONOTONIC and
			 * the boxes return within 20 ppm of nominal. Nothing was wrong with
			 * the oscillator. We were simply not putting the frames out.
			 *
			 * So: STAY ON THE GRID and repay the debt. Leaving `deadline` in the
			 * past makes the next clock_nanosleep return immediately and the owed
			 * slots go out back to back, which costs 12 us of wire each and
			 * restores the long-run rate to exactly `fps` frames per second of
			 * monotonic time. That is the definition of owning the clock.
			 *
			 * BOUNDED, because an unbounded catch-up is the thing the old comment
			 * was right to fear: a process stalled for 100 ms would dump 400
			 * frames onto the wire in one burst and smear the cadence the pacer
			 * exists to protect. Past the budget we re-base exactly as before —
			 * but we COUNT the slots we abandoned instead of losing them
			 * silently, because a dropout the daemon cannot name is a dropout
			 * nobody will ever find. */
			atomic_fetch_add_explicit(&p->late_wakes, 1, memory_order_relaxed);
			uint64_t behind = (now - deadline) / (uint64_t)p->period_ns + 1;
			/* Record the WORST single debt, not just the total. Two relaxed
			 * atomics on the rare path; the common slot never reaches here. */
			uint32_t b32 = behind > UINT32_MAX ? UINT32_MAX : (uint32_t)behind;
			if (b32 > atomic_load_explicit(&p->slot_debt_max, memory_order_relaxed))
				atomic_store_explicit(&p->slot_debt_max, b32, memory_order_relaxed);
			if (p->catchup_max_slots && behind <= (uint64_t)p->catchup_max_slots) {
				atomic_fetch_add_explicit(&p->slots_catchup, 1,
				                          memory_order_relaxed);
			} else {
				atomic_fetch_add_explicit(&p->slots_dropped, behind,
				                          memory_order_relaxed);
				/* The same re-base, on whichever grid this backend keeps. On
				 * ETF the launch grid is re-based one lead into the future, so
				 * the first frame after the re-base is submitted early rather
				 * than stamped with an instant that has already passed — which
				 * the qdisc would refuse, one frame per slot, until it caught
				 * up. */
				if (etf) {
					reac_etf_grid_rebase(&h->etf_grid,
					                     now + (uint64_t)h->etf_lead_ns);
					deadline = h->etf_grid.launch_ns - h->etf_lead_ns;
				} else {
					deadline = now + (uint64_t)p->period_ns;
				}
			}
		}
	}
	return NULL;
}

/* ---- lifecycle ---------------------------------------------------------- */


/* ---- the hardware launch's instrument of record (reac_etf_hwstamp.h) -------- */

static void pacer_hw_take(struct msghdr *m, void *ctx)
{
	uint64_t hw;
	if (reac_etf_hw_stamp_of(m, &hw))
		reac_etf_hw_take(ctx, hw);
}

int reac_pacer_launch_stamps_arm(struct reac_pacer *p, unsigned every)
{
	if (!p || !p->handle || every == 0)
		return -EINVAL;
	if (atomic_load_explicit(&p->running, memory_order_acquire))
		return -EBUSY;   /* the slot loop reads the instrument without a lock */
	struct reac_handle *h = p->handle;
	if (!h->etf_on)
		return -ENOTSUP; /* no launch time on the frame: nothing to judge against */
	if (h->etf_hw)
		return -EALREADY;
	int r = reac_etf_hw_arm(reac_handle_fd(h), p->ifname);
	if (r < 0) {
		fprintf(stderr, "reac-pacer: launch stamps NOT armed on %s: %s (TX hardware "
		        "timestamping needs CAP_NET_ADMIN and a NIC that stamps on transmit)\n",
		        p->ifname, strerror(-r));
		return r;
	}
	struct reac_etf_hw *hw = calloc(1, sizeof *hw);
	if (!hw)
		return -ENOMEM;
	reac_etf_hw_init(hw, (uint64_t)p->period_ns);
	h->etf_hw_every = every;
	h->etf_hw = hw;
	fprintf(stderr, "reac-pacer: launch stamps armed on %s: every %u%s frame asks the "
	        "NIC for its TX hardware stamp; launch error = stamp - SCM_TXTIME\n",
	        p->ifname, every, every == 1 ? "st" : "th");
	return 0;
}

int reac_pacer_launch_stamps(const struct reac_pacer *p, struct reac_pacer_launch_stamps *out)
{
	if (!p || !out)
		return -EINVAL;
	memset(out, 0, sizeof *out);
	if (!p->handle || !p->handle->etf_hw)
		return -ENODATA;
	struct reac_etf_hw_summary s;
	reac_etf_hw_read(p->handle->etf_hw, &s);
	out->every    = p->handle->etf_hw_every;
	out->paired   = s.paired;
	out->unpaired = s.unpaired;
	out->outside  = s.outside;
	out->mean_ns  = s.mean_ns;
	out->sd_ns    = s.sd_ns;
	out->min_ns   = s.min_ns;
	out->max_ns   = s.max_ns;
	out->p50_ns   = s.p50_ns;
	out->p99_ns   = s.p99_ns;
	out->p999_ns  = s.p999_ns;
	return 0;
}

/* Arm the ETF backend on an already-open handle, or say exactly why not.
 *
 * ORDER MATTERS AND IS THE CHEAPEST-FIRST, LOUDEST-LAST: the lead is arithmetic, the
 * TAI offset is one adjtimex, the qdisc is one netlink dump, the socket option is
 * the only thing that changes state. Nothing is armed until everything that can be
 * checked has been. */
static enum reac_etf_refusal pacer_arm_etf(struct reac_pacer *p, const char *ifname,
                                           unsigned lead_us)
{
	struct reac_handle *h = p->handle;

	enum reac_etf_refusal r = reac_etf_lead_check(lead_us);
	if (r != REAC_ETF_OK)
		return r;

	int tai = reac_etf_tai_offset();
	if (tai < 0)
		return REAC_ETF_REFUSE_NO_TAI_CLOCK;

	/* THE QDISC, BEFORE ANYTHING IS STAMPED. An UNREADABLE dump is not an absence
	 * and must not refuse a correctly configured rig — it is reported and the arming
	 * continues, because the alternative is a probe that fails closed on every
	 * kernel whose netlink we could not read. An ABSENT verdict is a real reading
	 * and does refuse. */
	char kind[32] = { 0 };
	enum reac_etf_qdisc_state q = reac_etf_qdisc_state(p->ifindex, kind, sizeof kind);
	if (q == REAC_ETF_QDISC_NONE) {
		reac_code_emit(stderr, "reac-pacer", RC_E_ETF_REFUSED,
		                "%s carries root qdisc '%s' and no etf qdisc anywhere; a "
		                "SCM_TXTIME launch time would be stamped on every frame and "
		                "ignored by the kernel. See docs/ETF-PACING.md for the exact "
		                "tc command for this device.\n", ifname ? ifname : "?",
		                kind[0] ? kind : "(none)");
		return REAC_ETF_REFUSE_NO_QDISC;
	}
	if (q == REAC_ETF_QDISC_UNREADABLE)
		reac_code_emit(stderr, "reac-pacer", RC_E_QDISC_READ_FAILED,
		                "could not read %s's qdisc table over netlink — "
		                "arming ETF anyway, because an unreadable probe is not evidence of "
		        "an absent qdisc. If the cadence does not tighten, check "
		        "`tc qdisc show dev %s` by hand.\n",
		        ifname ? ifname : "?", ifname ? ifname : "?");

	r = reac_etf_socket_arm(reac_handle_fd(h), tai, NULL);
	if (r != REAC_ETF_OK)
		return r;

	/* A VLAN'S FRAMES KEEP OUT OF THE LAUNCH QUEUE OF THE CARD BELOW. The VLAN's own etf has
	 * released them at the right moment, and the priority goes down with the frame: at
	 * REAC_ETF_QDISC_PRIO a card in the hardware form would hold each one again, until its
	 * launch time. At priority 0 it takes a queue beside that one and leaves at once. The
	 * card's form is not asked for, so it may come and go while this runs. */
	char below[16];
	int prio = 0;
	if (reac_phc_vlan_on(ifname ? ifname : "", below))
		(void)setsockopt(reac_handle_fd(h), SOL_SOCKET, SO_PRIORITY, &prio, sizeof prio);

	/* WHO LAUNCHES IS READ ONCE, HERE, AND HOLDS UNTIL THE PACER CLOSES. The hardware form
	 * sends at the launch time and the software form one delta before it, so each has its
	 * own launch time for the same instant on the wire (reac_etf_qdisc.h). A form that
	 * cannot be read is timed as the software one: that is late on a card that launches,
	 * and the other way round would shorten the software queue's margin. */
	uint32_t hw_ns = reac_etf_qdisc_offloaded(p->ifindex) == 1 ? reac_etf_hw_launch_ns(lead_us) : 0;
	h->etf_lead_ns = hw_ns ? hw_ns : lead_us * 1000u;
	h->etf_release_ns = hw_ns ? REAC_ETF_HW_ROOM_NS : REAC_ETF_QDISC_DELTA_NS;
	h->etf_on = 1;
	fprintf(stderr, "reac-pacer: backend ETF — SO_TXTIME on CLOCK_TAI (kernel TAI "
	        "offset %d s), qdisc %s, %s, lead %u us, launch grid exact at %d fps "
	        "(%u + %u/%u ns per slot)\n",
	        tai, q == REAC_ETF_QDISC_PRESENT ? "etf" : "unverified",
	        hw_ns ? "HARDWARE launch (the card sends at the launch time)" : "software launch",
	        h->etf_lead_ns / 1000u, p->fps,
	        (unsigned)(1000000000u / (unsigned)p->fps),
	        (unsigned)(1000000000u % (unsigned)p->fps), (unsigned)p->fps);
	return REAC_ETF_OK;
}

int reac_pacer_open(struct reac_pacer *p, const struct reac_pacer_cfg *cfg)
{
	memset(p, 0, sizeof *p);
	p->handle = NULL;
	/* No box yet, and 0 is a REAL base (the S-0808's), so the zeroed struct
	 * would otherwise publish a base for a box that is not there. */
	atomic_store_explicit(&p->recognized_headamp_base, -1, memory_order_relaxed);
	/* reac_rt.h owns the ladder: a caller's explicit prio wins, then
	 * REACPW_RT_PRIO, then the built-in that sits below the audio graph. */
	p->prio = reac_rt_prio_resolve(cfg->prio, NULL, &p->prio_src);
	p->cpu  = cfg->cpu;
	p->fps  = cfg->fps > 0 ? cfg->fps : 8000;
	p->period_ns = reac_pacer_period_ns(cfg->fps);
	p->catchup_max_slots_cfg = cfg->catchup_max_slots;
	p->prev_state = REAC_M_IDLE;
	atomic_store_explicit(&p->fsm_state, REAC_M_IDLE, memory_order_relaxed);

	/* Drivability + the standing rate (2026-08-26-reac-runtime-config §0):
	 * a zero-initialised cfg means "declare the whole closed list drivable" —
	 * the honest default for a daemon with no real probe (see reac_rate_cfg.h).
	 * The rate the caller opened at (cfg->fps * REAC_SAMPLES_PER_PKT) is
	 * published as the standing rate. cfg->rate_asserted says whether it was
	 * ASSERTED (--rate, a conf file) or picked by the best-drivable
	 * CONVENTION — the source label starts truthful instead of defaulting
	 * to a word the operator has ruled is not a value. */
	p->drivable_mask = cfg->drivable_mask ? cfg->drivable_mask : REAC_RATE_ALL_BITS;
	atomic_store_explicit(&p->rate_hz, cfg->fps * REAC_SAMPLES_PER_PKT,
	                      memory_order_relaxed);
	atomic_store_explicit(&p->rate_asserted, cfg->rate_asserted ? 1 : 0, memory_order_relaxed);
	atomic_store_explicit(&p->rate_refused, REAC_RATE_REFUSE_NONE, memory_order_relaxed);
	atomic_store_explicit(&p->rate_reestablishing, 0, memory_order_relaxed);

	/* Clock discipline (#75). The object is always initialised — it costs a memset
	 * — but it is only ever CONSULTED when the knob is set. With clock_follow == 0
	 * the pacer advances its deadline by p->period_ns exactly as it always has.
	 * The pacer is the MASTER path by definition (a slave runs no pacer; frame
	 * arrival is its slot clock), hence the master hierarchy. */
	p->clock_follow = cfg->clock_follow;
	p->slot_period_ns = p->period_ns;
	reac_clock_disc_init(&p->clock, REAC_ROLE_MASTER, p->period_ns);
	if (p->clock_follow) {
		char line[160];
		fprintf(stderr, "reac-clock: following ENABLED (the default; REACPW_CLOCK_FOLLOW=0 "
		        "opts out) — %s, nominal period %ld ns; the reference in use is reported "
		        "on every change\n",
		        reac_clock_disc_describe(&p->clock, line, sizeof line),
		        p->period_ns);
	} else {
		/* FREE-RUN IS THE FALLBACK, AND IT IS ANNOUNCED. It stopped
		 * being the silent normal when the discipline became the default: a segment
		 * whose pace is disciplined by nothing is a state an operator must be able to
		 * read off the journal, not one they infer from a missing line. */
		fprintf(stderr, "reac-clock: following DISABLED (REACPW_CLOCK_FOLLOW=0) — this "
		        "master FREE-RUNS its pace on CLOCK_MONOTONIC at %ld ns; every box on "
		        "the segment locks to a rhythm disciplined by nothing\n", p->period_ns);
	}
	/* min starts at "unset" so the pacer thread's first slot records the true low;
	 * the drain flattens min>max to the current depth if no slot has run yet. */
	atomic_store_explicit(&p->ring_depth_min, UINT32_MAX, memory_order_relaxed);

	/* Default source MAC: the Roland OUI + this NIC's host part (reac_mac.h). The
	 * master path in main.c always supplies cfg->src_mac (the impersonated desk's
	 * MAC), so this is a defensive fallback that keeps the collision-safe default
	 * in one helper rather than a scattered hard-coded host part. */
	if (cfg->src_mac)
		memcpy(p->src, cfg->src_mac, 6);
	else
		reac_mac_default_src(cfg->ifname, p->src);

	/* The TX NIC's name, copied for diagnostics — the watchdog asks the kernel
	 * whether this link still has carrier, and the caller's cfg need not outlive us. */
	if (cfg->ifname) {
		strncpy(p->ifname, cfg->ifname, sizeof p->ifname - 1);
		p->ifname[sizeof p->ifname - 1] = '\0';
	}

	/* A zero out_channels means the caller left the console cfg unset -> the
	 * S-1608 default (reac_master_init(NULL)). */
	/* cfea[19] is the PACE CODE (reac_pace_code, <reac/reac.h>): 0 = 48 kHz,
	 * 1 = 96 kHz, 2 = 44.1 kHz. The box follows it, so a rate change re-stamps
	 * it here and the box re-paces. Tool+rig verified at 48/96 kHz 2026-08-26;
	 * 44.1 kHz measured 2026-09-11. */
	struct reac_console_cfg ccfg_buf =
		cfg->console.out_channels ? cfg->console : REAC_CONSOLE_CFG_IDLE;
	ccfg_buf.pace_code = reac_pace_code(cfg->fps);
	reac_master_init(&p->master, p->src, &ccfg_buf, cfg->fps);

	/* MASTER head-amp DMX send table. Off unless the caller passes at
	 * least one cell: an all-unset table's next() always returns 0, so the
	 * downstream stays byte-identical to a no-head-amp master. Loaded here (before
	 * the pacer thread starts) so the tables are single-writer from the RT thread on
	 * — no cross-thread mutation, no race with establishment. */
	reac_pacer_headamp_start(p, cfg->headamps);
	/* The re-assert cadence, converted from seconds to FRAMES at this wire rate
	 * (docs/HEADAMP-REASSERT-POLICY.md). The table counts silent slots, not time,
	 * so the period is rate-relative and has to be re-stated whenever the pace
	 * changes — reac_pacer_apply_rate does exactly that. */
	reac_headamp_tx_set_resweep(&p->headamp,
	                            (uint32_t)p->fps * REAC_HEADAMP_RESWEEP_SECONDS);

	/* Point the master's GRANT sweep at this table: group A of the enrollment sweep
	 * IS the initial head-amp state push (reac_grant.h), so the state we enroll a
	 * box with must be the state the operator configured — not a second, divergent
	 * copy. Borrowed pointer; both live in `p` and are touched only by the pacer
	 * thread once running, so the sweep and the DMX re-assert always agree.
	 * Rebuilt again on box recognition (reac_master_set_box) and by any later live
	 * change, since the sweep is only consumed at grant time. */
	reac_master_set_headamp_src(&p->master, &p->headamp);

	/* ~250 ms of frame ring at this rate (power-of-two rounded inside init). */
	uint32_t depth = (uint32_t)(cfg->fps / 4);
	if (depth < 8)
		depth = 8;
	if (reac_frame_ring_init(&p->ring, depth, REAC_PACER_SLOT_SZ) != 0)
		return -1;

	/* CREATED DEAF AND BOUND IN ONE STEP (reac_packet_socket.h, #18/#19). This fd also
	 * RXes the box's upstream control frames for the per-slot drain, so the protocol is
	 * real — it just belongs to the bind, where the interface goes with it. With it at
	 * socket() the master spent the ifindex lookup as a sniffer for every 0x8819 frame
	 * in the machine, which is how a cold cable came to report a box on another NIC.
	 * The lookup moves first because if_nametoindex() needs no socket, where the
	 * SIOCGIFINDEX ioctl it replaces did — that ioctl is the reason the window existed.
	 *
	 * SOCK_NONBLOCK so the RT pacer thread's sendto() can never block on a backed-up
	 * NIC tx queue (it also passes MSG_DONTWAIT per-send; either alone suffices). */
	unsigned idx = if_nametoindex(cfg->ifname);
	if (idx == 0) {
		reac_frame_ring_free(&p->ring);
		return -1;
	}
	p->ifindex = (int)idx;

	int fd = reac_packet_socket_bound(p->ifindex, REAC_ETHERTYPE, SOCK_NONBLOCK);
	if (fd < 0) {
		reac_frame_ring_free(&p->ring);
		return -1;
	}

	/* PROMISCUOUS mode is MANDATORY for the master role. We TX with a SPOOFED
	 * Roland-OUI src MAC (our mixer identity), NOT the NIC's hardware MAC. A box
	 * ESTABLISHES by UNICASTING its config-announce + upstream to THAT spoofed
	 * MAC — which the NIC's hardware filter drops (it isn't the card's real MAC),
	 * so without promisc the master receives nothing and stays PROBING forever
	 * while the box streams to us (verified live: real S-0808 -> reac-pw master,
	 * 31.9k unicast frames on the mirror, rx_box_frames=1 without promisc). */
	{
		struct packet_mreq mr;
		memset(&mr, 0, sizeof mr);
		mr.mr_ifindex = p->ifindex;
		mr.mr_type    = PACKET_MR_PROMISC;
		if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr) < 0)
			reac_code_emit(stderr, "reac_pacer", RC_E_PROMISC_FAILED,
			                "PACKET_MR_PROMISC failed — the master may not see a "
			                "box's unicast to our spoofed MAC\n");
	}

	/* Best-effort: don't echo our own 8000 fps broadcast into our RX queue. The
	 * classifier's src==ours software filter stays mandatory either way (hub and
	 * loopback echoes). */
	{
		int one = 1;
		setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof one);
	}

	p->handle = reac_handle_adopt(fd);
	if (!p->handle) {
		close(fd);
		reac_frame_ring_free(&p->ring);
		return -1;
	}

	/* THE PACING BACKEND (reac_pacer.h). Unset -> thread, and every line above and
	 * below is then byte- and timing-identical to the pacer as it was: the handle's
	 * etf fields stay zero and the loop never reads one. */
	{
		enum reac_conf_layer lay = REAC_CONF_NONE;
		int understood = 1;
		enum reac_pacer_backend be =
			reac_pacer_backend_resolve(cfg->ifname, NULL, &lay, &understood);
		if (!understood)
			fprintf(stderr, "reac-pacer: REACPW_PACER is set to a value that is "
			        "neither 'thread' nor 'etf' (%s) — running the thread backend "
			        "and saying so rather than guessing\n",
			        reac_conf_layer_name(lay));
		if (be == REAC_PACER_BACKEND_ETF) {
			enum reac_conf_layer llay = REAC_CONF_NONE;
			int lok = 1;
			unsigned lead_us = reac_pacer_lead_us_resolve(cfg->ifname, NULL,
			                                              &llay, &lok);
			if (!lok)
				reac_code_emit(stderr, "reac-pacer", RC_S_KNOB_IGNORED,
				                "REACPW_PACER_LEAD_US is out of [%u, %u] us or "
				                "unreadable (%s) — using the measured default %u us\n",
				                REAC_ETF_LEAD_US_MIN, REAC_ETF_LEAD_US_MAX,
				                reac_conf_layer_name(llay), REAC_ETF_LEAD_US_DEFAULT);
			enum reac_etf_refusal r = pacer_arm_etf(p, cfg->ifname, lead_us);
			if (r != REAC_ETF_OK && lay != REAC_CONF_NONE) {
				/* THE OPERATOR ASKED: REFUSE, never fall back. Giving them the
				 * thread backend while they believe they are measuring ETF
				 * poisons the comparison this backend exists for. */
				reac_code_emit(stderr, "reac-pacer", RC_E_ETF_REFUSED,
				                "ETF backend REFUSED (%s, asked for by %s). Fix "
				                "the precondition or set REACPW_PACER=thread.\n",
				                reac_etf_refusal_name(r), reac_conf_layer_name(lay));
				reac_handle_close(&p->handle);
				reac_frame_ring_free(&p->ring);
				return -1;
			}
			if (r != REAC_ETF_OK) {
				/* NOBODY ASKED — the default did. A desk must still carry audio
				 * on a kernel with no sch_etf, in a container with no
				 * CAP_NET_ADMIN, or on a machine whose TAI offset nothing has
				 * disciplined. ONE LOUD LINE, naming the refusal and what to do
				 * about it, and the refusal is REMEMBERED on the handle so the
				 * daemon publishes it beside the backend name: a fallback the
				 * operator cannot see is the silent no-op this whole backend
				 * exists to avoid. */
				p->handle->etf_refusal = reac_etf_refusal_name(r);
				fprintf(stderr, "reac-pacer: ETF IS THE DEFAULT AND THIS MACHINE "
				        "CANNOT RUN IT — %s. Running the thread backend, whose "
				        "egress cadence is ~10x looser (interval sd 28.5 us "
				        "against 2.7 us, measured 2026-09-14). Fix the "
				        "precondition to get launch-time pacing, or set "
				        "REACPW_PACER=thread to stop being told.\n",
				        reac_etf_refusal_name(r));
			}
		} else {
			fprintf(stderr, "reac-pacer: backend thread — clock_nanosleep on "
			        "CLOCK_MONOTONIC + sendto; the egress instant is this "
			        "thread's wake (REACPW_PACER=etf hands it to the kernel)\n");
		}
	}
	/* 0 (a zero-initialised cfg) means "the default", not "off" — a daemon that
	 * owns the clock must not lose slots because a caller forgot a field. -1 is
	 * how a caller says off, and it restores the historical re-base exactly.
	 * The default depends on the backend, so it is resolved here, below the choice. */
	p->catchup_max_slots = resolve_catchup_slots(p);
	fprintf(stderr, "reac-pacer: slot-debt catch-up %s (%u slots = %.0f us at %d fps)\n",
	        p->catchup_max_slots ? "ON" : "OFF", p->catchup_max_slots,
	        (double)p->catchup_max_slots * (double)p->period_ns / 1e3, cfg->fps);
	return 0;
}

int reac_pacer_start(struct reac_pacer *p)
{
	atomic_store_explicit(&p->running, 1, memory_order_release);
	if (pthread_create(&p->thread, NULL, pacer_loop, p) != 0) {
		atomic_store_explicit(&p->running, 0, memory_order_release);
		return -1;
	}
	return 0;
}

int reac_pacer_submit(struct reac_pacer *p, const uint8_t *frame, uint16_t n)
{
	return reac_frame_ring_push(&p->ring, frame, n);
}

void reac_pacer_stop(struct reac_pacer *p)
{
	if (!atomic_load_explicit(&p->running, memory_order_acquire))
		return;
	atomic_store_explicit(&p->running, 0, memory_order_release);
	pthread_join(p->thread, NULL);
}

void reac_pacer_close(struct reac_pacer *p)
{
	reac_handle_close(&p->handle);
	reac_frame_ring_free(&p->ring);
}
