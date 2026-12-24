// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
//
// reac_hunt — see reac_hunt.h for what this decides and which ruling each branch is.

#include <reac/reac_hunt.h>

#include <reac/reac.h>   /* REAC_MAX_CHANNELS, reac_frame_clean_len */

#include <string.h>

const char *reac_hunt_verdict_name(enum reac_hunt_verdict v)
{
	switch (v) {
	case REAC_HUNT_MASTER:  return "master";
	case REAC_HUNT_SLAVE:   return "slave";
	case REAC_HUNT_REFUSED: return "refused";
	case REAC_HUNT_HUNTING:
	default:                return "hunting";
	}
}

void reac_hunt_init(struct reac_hunt *h, const uint8_t our_mac[6], uint64_t now_ns)
{
	memset(h, 0, sizeof *h);
	reac_disco_table_init(&h->table);
	reac_disco_peer_lock_init(&h->lock);
	if (our_mac)
		memcpy(h->our_mac, our_mac, 6);
	h->opened_ns = now_ns;
	h->verdict = REAC_HUNT_HUNTING;
}

void reac_hunt_pin(struct reac_hunt *h, enum reac_role role)
{
	h->pinned = 1;
	h->pin = role;
}

void reac_hunt_silence_proven(struct reac_hunt *h)
{
	h->silence_proven = 1;
}

int reac_hunt_observe(struct reac_hunt *h, const uint8_t *frame, size_t len,
                      uint64_t now_ns, struct reac_disco_sighting *out)
{
	struct reac_disco_sighting s;
	/* A DOOR TAKING WIRE BYTES STRIPS THE CAPTURE PATH'S +2, and nothing behind it
	 * does: the classifier reads a peer's geometry off the frame length, and a
	 * residue length is no geometry (<reac/reac.h>, census 2026-09-21). A sniffer
	 * on a mirrored port would otherwise see every peer at width 0. */
	len = reac_frame_clean_len(len);
	if (reac_disco_classify_on_segment(&h->lock, frame, len, h->our_mac, &s) != 0)
		return -1;
	/* THE WINDOW RUNS FROM THE FIRST SIGHTING, not from the socket opening. A sniffer
	 * can sit on a quiet office NIC for a week; when a segment finally powers up, the
	 * three cadences have to be spent HEARING it, or the first box to speak would take a
	 * wire whose desk is still booting. Everything on a segment comes up together, so
	 * this is the anchor that gives a slow desk its announce before we drive. */
	if (h->table.n == 0)
		h->opened_ns = now_ns;
	/* `owned` is 0: nothing is established here — this is the wire BEFORE we decide
	 * whether to drive it. */
	int changed = reac_disco_table_observe(&h->table, &s, 0, now_ns) ? 1 : 0;

	/* ONE MAC, ONE VERDICT. The caller is answered with the TABLE's entry for
	 * this peer, not with the frame that just arrived. A box that has lost its
	 * master FLOODS BROADCAST FILLER, which is deliberately role-`unknown` (a
	 * master's downstream is byte-identical in kind), so a per-FRAME answer
	 * reports the same box as `box (8 ch)` off its declaration and
	 * `unknown (32 ch)` off its flood — which is exactly what the operator read
	 * on VLAN 13 on 2026-09-17 and could not resolve. The table is where facts
	 * CORROBORATE: a role only ever sharpens, a declaration is what the box sent or absent,
	 * and the width is the widest geometry the peer has shown. */
	if (out) {
		*out = s;
		for (int i = 0; i < h->table.n; i++) {
			const struct reac_disco_entry *e = &h->table.e[i];
			if (memcmp(e->mac, s.mac, 6) != 0)
				continue;
			out->role = e->role;
			out->has_decl = e->has_decl;
			out->decl_in = e->decl_in;
			out->decl_out = e->decl_out;
			out->family = e->family;
			out->announced_slots = e->announced_slots;
			out->channels = e->channels;
			break;
		}
	}
	return changed;
}

/* Is `e` still live, by the same staleness bar the arbitration uses? A peer heard once
 * and gone is not a peer. */
static int live(const struct reac_disco_entry *e, uint64_t now_ns)
{
	return !(now_ns > e->last_seen_ns && now_ns - e->last_seen_ns > REAC_DISCO_STALE_NS);
}

/* IS A STAGEBOX PRESENT ON THIS WIRE?
 *
 * Two kinds of evidence, and the second one is why this is not a one-line test:
 *
 *   - an unambiguous BOX sighting: a JOIN/box-ready/identity record, a box heartbeat, a
 *     box's own config announce, or a unicast FILLER feeding some master. This is the
 *     `a box JOIN/announce IS heard` case and it needs nothing else.
 *   - a BROADCAST stream from a peer whose role has not resolved. A box that has lost its
 *     master announces by FLOODING BROADCAST FILLER at wire rate on PHY-up (reac_fsm.h,
 *     byte-verified 2026-07-11), and a broadcast FILLER is deliberately classified
 *     UNKNOWN because a master's downstream audio is byte-identical in kind. Its width
 *     does not settle it either — a box may be 40 wide (operator ruling 2026-09-25).
 *     What settles it is the HOLD WITH A DECLARED LIMIT (reac_sender_kind): a desk sends
 *     a master-only op within one master-only cadence (reac-protocol's master_cadence
 *     group), so a broadcast sender that sent none for that long is a box.
 *
 * Refusing the second kind would be the founding bug of this whole area: two boxes sat
 * ungranted on 2026-09-08 while the daemon hunted, because nothing turned "a box is
 * plainly there" into "so take the wire".
 */
static int box_present(const struct reac_disco_table *t, uint64_t now_ns)
{
	for (int i = 0; i < t->n; i++) {
		const struct reac_disco_entry *e = &t->e[i];
		if (!live(e, now_ns))
			continue;
		if (e->role == REAC_DISCO_ROLE_BOX)
			return 1;
		if (e->role == REAC_DISCO_ROLE_UNKNOWN &&
		    reac_sender_kind(e, now_ns, 0 /* the hunt runs before any pace is set */) == REAC_RIVAL_BOX)
			return 1;
	}
	return 0;
}

/* Is a broadcast stream live on this wire from a peer that has NOT yet proven what it is,
 * and is still inside its window to do so? That may be a desk's downstream with its
 * announce not yet heard (or lost), and it is the one case where the window must NOT
 * expire into "vacant": taking a wire carrying a master downstream is the two-masters
 * fault the seglock exists to make impossible between processes; it is no better between
 * a desk and us. It used to be "a 40-channel stream", which a 40-wide box also is. The
 * hold is bounded: once the sender's window passes with no master-only frame it is a box
 * (box_present), and this stops holding. */
static int desk_geometry_live(const struct reac_disco_table *t, const uint8_t our_mac[6],
                              uint64_t now_ns)
{
	for (int i = 0; i < t->n; i++) {
		const struct reac_disco_entry *e = &t->e[i];
		if (!live(e, now_ns))
			continue;
		if (our_mac && memcmp(e->mac, our_mac, 6) == 0)
			continue;
		if (e->role == REAC_DISCO_ROLE_UNKNOWN && e->channels > 0 &&
		    reac_sender_kind(e, now_ns, 0 /* the hunt runs before any pace is set */) == REAC_RIVAL_UNKNOWN)
			return 1;
	}
	return 0;
}

/* What the rival the arbitration named has shown of itself (REAC_HUNT_RIVAL_*):
 * RIVAL_STREAMS once it has streamed long enough to be a master; RIVAL_WAIT while it is
 * still being heard but has not yet; RIVAL_QUIET when it is not streaming now (one frame,
 * or a few, and then nothing for REAC_HUNT_RIVAL_QUIET_NS), which is no rival at all. */
enum rival_evidence { RIVAL_QUIET, RIVAL_WAIT, RIVAL_STREAMS };

static enum rival_evidence rival_evidence(const struct reac_hunt *h, uint64_t now_ns)
{
	if (!h->arb.have_mac)
		return RIVAL_QUIET;
	for (int i = 0; i < h->table.n; i++) {
		const struct reac_disco_entry *e = &h->table.e[i];
		if (memcmp(e->mac, h->arb.mac, 6) != 0)
			continue;
		if (e->frames >= REAC_HUNT_RIVAL_FRAMES && e->last_seen_ns >= e->first_seen_ns &&
		    e->last_seen_ns - e->first_seen_ns >= REAC_HUNT_RIVAL_SPAN_NS)
			return RIVAL_STREAMS;
		return (now_ns >= e->last_seen_ns && now_ns - e->last_seen_ns <= REAC_HUNT_RIVAL_QUIET_NS)
		       ? RIVAL_WAIT : RIVAL_QUIET;
	}
	return RIVAL_QUIET;
}

static enum reac_hunt_verdict decide(const struct reac_hunt *h, uint64_t now_ns)
{
	/* A PIN IS AN ANSWER ABOUT THIS WIRE AND OUTRANKS THE HUNT, AND IT WAITS ON NOTHING.
	 * It is not an opinion the election weighs: `REAC_ROLE_<segment>` says which end of
	 * the pairing the operator wants here, and the hunt exists only for the segments
	 * nobody answered for. No window, no box evidence, no rival classification — AND NO
	 * FRAME. The caller pins on link, so this decides on link.
	 *
	 * THE FRAME USED TO BE WAITED FOR, AND THAT WAS THE 2026-09-08 22:10 OUTAGE. A REAC
	 * stagebox in slave mode transmits NOTHING until a master announces to it: the
	 * S-0808 and the S-1608 sat powered and cabled behind carrier-up NICs with
	 * rx_packets +0 in five seconds and no 0x8819 frame in eight seconds of capture, so
	 * `table.n == 0` was true forever and both pinned masters hunted for a frame that
	 * only their own announce could have produced. A pin is the evidence; requiring a
	 * second kind is what made the desk silent (DESIGN.md, "A cold stagebox is
	 * silent"). */
	if (h->pinned) {
		/* A PIN SAYS WHICH END, AND A BOX ON M ANSWERS THE QUESTION FIRST (operator
		 * ruling, 2026-09-16: "we set the daemons to enroll any box, master or slave").
		 * The operator wrote down that THIS wire is ours to drive, and a stagebox on M
		 * is already driving it. We neither out-shout it nor walk away: we JOIN it, at
		 * the width it announces, and the box's audio is on the graph. What the switch
		 * position still costs is the head-amp — a box on M has no mixer behind it and
		 * accepts no preamp control — and that is the CONSOLE's to report, beside a
		 * segment that works, rather than this module's to refuse.
		 *
		 * IT WAS A REFUSAL UNTIL 2026-09-16, and the refusal is what the rig measured:
		 * a pinned `enp131s0` with an S-1608 on M published a door and no audio, and the
		 * operator read "not detected". A pin nobody re-asserted that night cost a whole
		 * stagebox to make a point about the pin.
		 *
		 * IT STILL WAITS FOR NOTHING. This reads whatever the table ALREADY holds on the
		 * first step after link — a box on M streams at wire cadence, so it is in the
		 * table within microseconds of the sniffer opening — and a wire whose box is
		 * COLD leaves the table empty, so the pin drives exactly as it did before (the
		 * 2026-09-08 cold-start rule, untouched).
		 *
		 * AN UNREADABLE RIVAL STILL DOES NOT FLIP A PIN: §4's conservatism is that a
		 * frame kind nobody has captured must not decide a segment's topology, and
		 * turning the operator's own answer into a refusal is deciding it. A BOX's
		 * geometry is unambiguous and is what earns it the right to outrank a pin. */
		if (h->pin == REAC_ROLE_MASTER && h->arb.state == REAC_SEGMENT_FOREIGN &&
		    h->arb.rival == REAC_RIVAL_BOX)
			/* ...once it has STREAMED (REAC_HUNT_RIVAL_*): a box on M fills its slots at
			 * wire cadence, a forged announce is one frame. Until then the pin's verdict
			 * stands as it was, so one frame never turns a pinned master into a slave. */
		{
			enum rival_evidence ev = rival_evidence(h, now_ns);
			if (ev == RIVAL_STREAMS)
				return REAC_HUNT_SLAVE;
			if (ev == RIVAL_WAIT)
				return h->verdict;
		}
		return h->pin == REAC_ROLE_SLAVE ? REAC_HUNT_SLAVE : REAC_HUNT_MASTER;
	}

	/* A foreign master is unambiguous evidence, and on a wire nobody pinned it is
	 * OBEYED — a desk and a stagebox strapped to master alike (operator, 2026-09-09:
	 * "if the box wants to be master, unless we have forced the master mode, we can
	 * enslave the segment to the box's master clock"). The master sets the pace of this
	 * WIRE, never of the audio graph (a sound card drives that). The width it announces
	 * sizes the segment, and it rides the verdict in `arb.rival_channels`.
	 *
	 * An UNREADABLE rival is the exception and stays refused: no legal `52 + n*36`
	 * geometry has been heard from it, so there is nothing to size a segment from and
	 * nothing anybody has captured — §4's rule that such a frame must not flip the
	 * segment's topology applies to joining it just as it applied to driving over it.
	 *
	 * Immediate, either way: a master on the wire is not a maybe, and there is nothing
	 * a longer wait could add. */
	if (h->arb.state == REAC_SEGMENT_FOREIGN) {
		/* A 40-slot master that has not announced itself is a desk or a 40-input box
		 * on M: undecided, so nothing changes until its cfea arrives (1.7.0) — a hunt
		 * keeps hunting, and a segment already served keeps its verdict rather than
		 * being re-decided on a guess. */
		if (h->arb.rival == REAC_RIVAL_PENDING)
			return h->verdict;
		/* Nor on one that has not streamed (REAC_HUNT_RIVAL_*): wait while it is being
		 * heard, and treat it as absent once it has gone quiet. */
		enum rival_evidence ev = rival_evidence(h, now_ns);
		if (ev == RIVAL_WAIT)
			return h->verdict;
		if (ev == RIVAL_STREAMS)
			return h->arb.rival == REAC_RIVAL_UNKNOWN ? REAC_HUNT_REFUSED : REAC_HUNT_SLAVE;
	}

	/* No master evidence. Before calling the wire vacant, refuse to race a broadcast
	 * stream whose owner has not proven its role yet — for at most its declared window. */
	if (desk_geometry_live(&h->table, h->our_mac, now_ns))
		return REAC_HUNT_HUNTING;

	/* THE MASTERLESS LICENCE. A wire that carried nothing at all for the observation
	 * window has no master on it — a master fills every audio slot and cannot be present
	 * and silent — so it is DRIVEN, without first hearing a box and without sitting out
	 * the three-cadence window that exists to give a slow desk its announce. That
	 * requirement is what left two powered, cabled rig boxes mute on 2026-09-08: a cold
	 * box spends a bounded flood on PHY-up and then never speaks again, so it can never
	 * be the evidence its own waking depends on. Reached only when the branches above
	 * found no master and no desk geometry, so evidence still outranks the licence. */
	if (h->silence_proven)
		return REAC_HUNT_MASTER;

	if (now_ns - h->opened_ns < REAC_HUNT_WINDOW_NS)
		return REAC_HUNT_HUNTING;

	/* The window closed on a wire with a box on it: we drive, probe, grant, establish. A
	 * wire that was never proven masterless and has no box on it is NOT taken. */
	return box_present(&h->table, now_ns) ? REAC_HUNT_MASTER : REAC_HUNT_HUNTING;
}

int reac_hunt_step(struct reac_hunt *h, uint64_t now_ns)
{
	/* Age first: nothing here latches. A desk unplugged stops mastering the segment, a
	 * box taken out of M stops mastering it too (and a pinned master stops refusing it),
	 * and the next step says so on its own. */
	reac_disco_table_age(&h->table, now_ns);
	/* Our own FSM is IDLE by construction — this runs BEFORE any listener opens, so we
	 * are neither probing nor established — and the pace is ours-and-undisciplined
	 * until something is decided. Both are facts, not placeholders. */
	reac_arbitrate(&h->table, h->our_mac, REAC_M_IDLE, REAC_PACE_FREE_RUN, now_ns, &h->arb);

	enum reac_hunt_verdict v = decide(h, now_ns);
	int changed = (v != h->verdict);
	h->verdict = v;
	return changed;
}

enum reac_role reac_hunt_role(const struct reac_hunt *h)
{
	return h->verdict == REAC_HUNT_SLAVE ? REAC_ROLE_SLAVE : REAC_ROLE_MASTER;
}

int reac_hunt_heard_anything(const struct reac_hunt *h)
{
	return h->table.n > 0;
}
