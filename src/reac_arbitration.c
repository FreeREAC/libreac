// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
//
// reac_arbitration — see reac_arbitration.h for what this decides (nothing) and why.

#include <reac/reac_arbitration.h>
#include <reac/reac.h>   /* REAC_MAX_CHANNELS, reac_rate_snap */
#include <reac/reac_cfg.h>   /* the closed rate list */

#include <string.h>
#include <stdint.h>

const char *reac_segment_master_name(enum reac_segment_master s)
{
	switch (s) {
	case REAC_SEGMENT_US:      return "us";
	case REAC_SEGMENT_FOREIGN: return "foreign";
	case REAC_SEGMENT_NONE:
	default:                  return "none";
	}
}

const char *reac_pace_source_name(enum reac_pace_source p)
{
	switch (p) {
	case REAC_PACE_FOREIGN_MASTER: return "foreign-master";
	case REAC_PACE_PHC:            return "phc";
	case REAC_PACE_GRAPH_REF:      return "graph-ref";
	case REAC_PACE_BOX_SLOPE:      return "box-slope";
	case REAC_PACE_FREE_RUN:
	default:                       return "free-run";
	}
}

enum reac_pace_source reac_pace_from_clock(enum reac_clock_source src,
                                          enum reac_clock_state state)
{
	if (src == REAC_CLOCK_SRC_WIRE)
		return REAC_PACE_FOREIGN_MASTER;   /* the slave path; it times nothing itself */
	if (state != REAC_CLOCK_LOCKED)
		return REAC_PACE_FREE_RUN;
	switch (src) {
	case REAC_CLOCK_SRC_PHC:   return REAC_PACE_PHC;
	case REAC_CLOCK_SRC_GRAPH: return REAC_PACE_GRAPH_REF;
	case REAC_CLOCK_SRC_BOX:   return REAC_PACE_BOX_SLOPE;
	case REAC_CLOCK_SRC_FREERUN:
	default:                   return REAC_PACE_FREE_RUN;
	}
}

/**
 * The newest LIVE foreign master in the table, or NULL.
 *
 * Only `REAC_DISCO_ROLE_MASTER` counts. An UNKNOWN-role sighting is deliberately not evidence
 * either way — it does not become a master, and it does not contradict one — because the
 * catch-all bucket is exactly where a box gets misfiled, and acting on that misfile costs the
 * segment.
 *
 * Newest wins when two are somehow present: two foreign masters is already a broken segment,
 * and naming the one still talking is more use to an operator than naming whichever was
 * recorded first.
 */
static const struct reac_disco_entry *foreign_master(const struct reac_disco_table *t,
                                                     const uint8_t our_mac[6],
                                                     uint64_t now_ns)
{
	const struct reac_disco_entry *best = NULL;
	for (int i = 0; i < t->n; i++) {
		const struct reac_disco_entry *e = &t->e[i];
		if (e->role != REAC_DISCO_ROLE_MASTER)
			continue;
		if (our_mac && memcmp(e->mac, our_mac, 6) == 0)
			continue;                      /* our own echo is not a rival */
		/* A master heard once and gone is not a master. The table's own staleness bar is
		 * what decides that, so an unplugged desk stops being reported. */
		if (now_ns > e->last_seen_ns && now_ns - e->last_seen_ns > REAC_DISCO_STALE_NS)
			continue;
		if (!best || e->last_seen_ns > best->last_seen_ns)
			best = e;
	}
	return best;
}

void reac_arbitrate(const struct reac_disco_table *table,
                    const uint8_t our_mac[6],
                    enum reac_master_state fsm,
                    enum reac_pace_source own_pace,
                    uint64_t now_ns,
                    struct reac_arbitration *out)
{
	memset(out, 0, sizeof *out);
	out->pace = own_pace;

	/* GRANTING is established-in-progress: a box has joined and we are mid-handshake, so the
	 * segment is already ours. Treating it as "not established" would report the wire as
	 * foreign for the seconds a rival happened to be heard during a grant burst. */
	const int established = (fsm == REAC_M_ESTABLISHED || fsm == REAC_M_GRANTING);
	const int probing = (fsm == REAC_M_PROBING);

	const struct reac_disco_entry *rival = table ? foreign_master(table, our_mac, now_ns) : NULL;

	if (established) {
		/* WE drive: we are established with a box, whatever else is on the wire. Saying
		 * `foreign` here would tell a surface the desk had taken over when it has not —
		 * the audio is still ours. A rival that appears now is the mid-flight conflict,
		 * reported separately and acted on by nobody until Q1 is answered. */
		out->state = REAC_SEGMENT_US;
		out->conflict = rival != NULL;
		/* WHAT the rival is travels with the fact that there IS one: a surface told only
		 * "conflict" cannot tell a desk to join from a box to fix. */
		out->rival = reac_rival_kind_of(rival);
		out->rival_channels = rival ? rival->channels : 0;
		if (our_mac) {
			memcpy(out->mac, our_mac, 6);
			out->have_mac = 1;
		}
		return;
	}

	if (rival) {
		/* Not established, and something else unambiguously masters this wire. One master
		 * per segment is REAC law and we are not the second one. */
		out->state = REAC_SEGMENT_FOREIGN;
		memcpy(out->mac, rival->mac, 6);
		out->have_mac = 1;
		/* §2b: a DESK here is joined; a stagebox strapped to master claims exactly the same
		 * thing and must be refused instead. What separates them is what the peer DECLARED
		 * and how it spoke, never its width: a box may be 40 wide (ruling 2026-09-25). */
		out->rival = reac_rival_kind_of(rival);
		/* The evidence under that verdict travels with it: a box master that is JOINED
		 * sizes the segment's nodes from this number (0.5.1's ruling, DESIGN.md). */
		out->rival_channels = rival->channels;
		/* The foreign master times the stream; whatever WE would have disciplined to is
		 * not what the wire is running on. */
		out->pace = REAC_PACE_FOREIGN_MASTER;
		return;
	}

	if (probing) {
		/* Probing UNOPPOSED — no rival was found above — so the segment is ours to take. */
		out->state = REAC_SEGMENT_US;
		if (our_mac) {
			memcpy(out->mac, our_mac, 6);
			out->have_mac = 1;
		}
		return;
	}

	/* Nothing established, nothing probing, no master evidence: the wire is silent. Reported
	 * as NONE with no MAC, which is honestly different from "we drive". */
	out->state = REAC_SEGMENT_NONE;
}

/* DESK OR BOX MASTER, FROM THE WIRE (ruling 2026-10-07; reac.ksy cfea_payload).
 *
 * A box that declared itself, or spoke as only a box does, is a box. A master is told
 * apart by two captured facts, never by its record kinds (a box on M sends cfea, chanmap
 * and scene pushes just as a desk does — box-to-box-2026-09-13, s1608-master-96k):
 *
 *   - its cfea announces fewer than 40 slots: a BOX at that width (the S-1608 on M
 *     writes 0x10, the S-4000S 0x20; every desk writes 0x28, 16 867 announces);
 *   - its broadcast is narrower than 1492 B (52 + n*36, n < 40): a BOX at that width;
 *   - a 1492 B broadcast whose cfea says 0x28: a DESK — a captured fact, three consoles;
 *   - a 1492 B broadcast with no cfea heard yet: PENDING, never a desk by default.
 *
 * The S-0808 on M announces nothing (s0808-as-master-20261007-122036: 340 B broadcasts,
 * channel map and scene push, no cfea); its width alone makes it a box, with no hold.
 *
 * THE KNOWN GAP: a 40-input box on M (an S-4000S-4000) would broadcast 1492 B and may
 * announce 0x28 (read as a desk) or nothing (pending); nobody has captured one. */
enum reac_rival_kind reac_rival_kind_of(const struct reac_disco_entry *e)
{
	if (!e)
		return REAC_RIVAL_NONE;
	if (e->has_decl || e->role == REAC_DISCO_ROLE_BOX)
		return REAC_RIVAL_BOX;        /* it said what it is, or spoke as only a box does */
	if (e->announced_slots && e->announced_slots < REAC_MAX_CHANNELS)
		return REAC_RIVAL_BOX;        /* announced its own width */
	if (e->channels == 0)
		return REAC_RIVAL_UNKNOWN;    /* no stream heard yet: refused, §4 */
	if (e->channels < REAC_MAX_CHANNELS)
		return REAC_RIVAL_BOX;        /* broadcasts a box width */
	if (e->role != REAC_DISCO_ROLE_MASTER)
		return REAC_RIVAL_UNKNOWN;
	if (e->announced_slots == REAC_MAX_CHANNELS)
		return REAC_RIVAL_DESK;       /* 1492 B and cfea 0x28: what every desk does */
	return REAC_RIVAL_PENDING;        /* 1492 B, no cfea yet: wait for it */
}

uint32_t reac_master_only_cadence_frames(int fps)
{
	if (fps <= 0)
		return 0;
	switch (reac_rate_snap((double)fps)) {
	case REAC_CFG_RATE_44100: return REAC_MASTER_ONLY_CADENCE_FRAMES_44K1;
	case REAC_CFG_RATE_96000: return REAC_MASTER_ONLY_CADENCE_FRAMES_96K;
	default:                  return REAC_MASTER_ONLY_CADENCE_FRAMES_48K;
	}
}

/* frames at a pace, as nanoseconds: frames / (sample_rate / samples_per_pkt) s */
static uint64_t frames_ns(uint32_t frames, int sample_rate)
{
	return (uint64_t)frames * 1000000000ULL * REAC_SAMPLES_PER_PKT / (uint64_t)sample_rate;
}

uint64_t reac_master_only_cadence_ns(int fps)
{
	if (fps > 0) {
		const int rate = reac_rate_snap((double)fps);
		return frames_ns(reac_master_only_cadence_frames(fps), rate);
	}
	static const int rates[] = { REAC_CFG_RATE_44100, REAC_CFG_RATE_48000, REAC_CFG_RATE_96000 };
	uint64_t longest = 0;
	for (unsigned i = 0; i < sizeof rates / sizeof rates[0]; i++) {
		const uint64_t ns = frames_ns(
			reac_master_only_cadence_frames(rates[i] / REAC_SAMPLES_PER_PKT), rates[i]);
		if (ns > longest)
			longest = ns;
	}
	return longest;
}

enum reac_rival_kind reac_sender_kind(const struct reac_disco_entry *e, uint64_t now_ns,
                                      int fps)
{
	if (!e)
		return REAC_RIVAL_NONE;
	if (e->has_decl || e->role == REAC_DISCO_ROLE_BOX || e->role == REAC_DISCO_ROLE_MASTER)
		return reac_rival_kind_of(e);   /* its own frames already said what it is */
	if (e->channels == 0)
		return REAC_RIVAL_UNKNOWN;      /* nothing heard to hold on */
	/* A broadcast stream with no role-bearing frame: HOLD for one master-only cadence,
	 * then call it what the absence of any master-only op makes it. */
	if (now_ns <= e->first_seen_ns || now_ns - e->first_seen_ns < reac_master_only_cadence_ns(fps))
		return REAC_RIVAL_UNKNOWN;
	return REAC_RIVAL_BOX;
}

enum reac_rival_kind reac_rival_kind_from_channels(unsigned channels)
{
	if (channels == 0)
		return REAC_RIVAL_UNKNOWN;
	return channels >= REAC_MAX_CHANNELS ? REAC_RIVAL_DESK : REAC_RIVAL_BOX;
}

const char *reac_rival_kind_name(enum reac_rival_kind k)
{
	switch (k) {
	case REAC_RIVAL_DESK:    return "desk";
	case REAC_RIVAL_BOX:     return "box";
	case REAC_RIVAL_UNKNOWN: return "unknown";
	case REAC_RIVAL_PENDING: return "pending";
	case REAC_RIVAL_NONE:    break;
	}
	return "none";
}

const char *reac_rival_refusal(enum reac_rival_kind k)
{
	switch (k) {
	/* A desk is JOINED (§2), so it is not a refusal — only the cases we decline carry a code. */
	case REAC_RIVAL_BOX:     return "rival-master-box";
	case REAC_RIVAL_UNKNOWN: return "rival-master-unknown";
	case REAC_RIVAL_DESK:
	case REAC_RIVAL_PENDING:     /* not declined: undecided, and waited on */
	case REAC_RIVAL_NONE:    break;
	}
	return "none";
}

const char *reac_segment_refusal(enum reac_rival_kind rival, int probing,
                                 int box_present, uint64_t joins)
{
	/* A RIVAL IS THE ONLY REFUSAL. `box-present-not-joining` is retired (spec
	 * 2026-08-20-reac-master-arbitration §6 Q4): it said a box heard while we probe
	 * cold-connects only on link-up, so the operator must bounce its link. Measured
	 * false at a desk (desk-arrival-q4-2026-09-14) and at our own master (a rig,
	 * 2026-12-03: a linked, silent S-4000S enrolled twice on our completed scene push,
	 * no cable touched). A heard box not yet joined is a master still probing, and the
	 * push is what ends it. `probing`, `box_present` and `joins` stay in the signature
	 * so no caller changes; they no longer decide anything. */
	(void)probing;
	(void)box_present;
	(void)joins;
	return reac_rival_refusal(rival);
}


