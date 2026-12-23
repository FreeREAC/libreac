// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* Passive REAC sighting classifier + table. See reac_disco.h for the why. */
#include <reac/reac_disco.h>
#include <reac/reac.h>   /* reac_frame_channels */
#include <reac/reac_box_facts.h>
#include <reac/reac_ctrlblk.h>
#include <reac/reac_ports.h>

#include <stdio.h>
#include <stdint.h>
#include <string.h>

const char *reac_disco_role_name(enum reac_disco_role r)
{
	switch (r) {
	case REAC_DISCO_ROLE_BOX:    return "box";
	case REAC_DISCO_ROLE_MASTER: return "master";
	default:                     return "unknown";
	}
}

/* The box cold-connect JOIN and the master's grant-burst SHARE the cdea 04 03 opcode
 * (REAC-BOX-STATE-DIAGRAM.md), so the kind alone cannot tell them apart — only the
 * JOIN's full signature can. This matcher covers the FULL escalation a real box
 * walks — 0014 -> 0013 -> 0016 -> 001a, sel 00 02 — box-only in every golden
 * (S-1608 2026-07-11; S-4000S on M-200, M-5000 and coldboot: reac_s4000_golden.inc).
 * It deliberately ACCEPTS MORE than the FSM's action matcher in reac_ctrl.c, which
 * grants only on the join and box-ready tags: an IDENTITY record is evidence a box
 * is out there even while the FSM rightly refuses to treat it as the grant
 * trigger.
 *
 * The master's grant ECHO (TAG 01 00) is byte-identical to the box's join, so the record
 * says nothing about its sender; the frame around it does, and role_of asks that.
 *
 * THE MATCHER IS ON THE DT1 TAG, NOT THE LENGTH. It used to accept block[2:4] in
 * { 0x0013, 0x0014, 0x0016, 0x001a }, which is the same four containers by their
 * lengths; the tags they carry are the join grant, box-ready and the two identity
 * records. A length test is what the old two-byte "opcode" reading forced, and it
 * survives only while every container happens to be full. */
static int is_box_join(const struct reac_ctrl_parsed *p)
{
	return p->opcode == 0x00 &&           /* the DT1 container's own header byte */
	       (p->dt1_tag == REAC_DT1_TAG_JOIN ||
	        p->dt1_tag == REAC_DT1_TAG_BOX_READY ||
	        p->dt1_tag == REAC_DT1_TAG_IDENTITY);
}

static enum reac_disco_role role_of(const struct reac_ctrl_parsed *p, unsigned channels)
{
	switch (p->kind) {
	case REAC_CTRL_FILLER:
		/* Direction discipline (reac_ctrl.h): a master BROADCASTS downstream, a box
		 * UNICASTS upstream. So a unicast FILLER is a box feeding some master.
		 * A BROADCAST filler is genuinely ambiguous — a box's presence-flood and a
		 * master's downstream audio are byte-identical in kind — and stays unknown.
		 * (reac_ctrl.c:137 reads it as a box flood; that is safe only because the FSM
		 * pairs it with the grant handshake. Discovery has no such corroboration.) */
		return p->is_broadcast ? REAC_DISCO_ROLE_UNKNOWN : REAC_DISCO_ROLE_BOX;
	case REAC_CTRL_MASTER_ANNOUNCE:   /* cfea — master only */
	case REAC_CTRL_MASTER_HB:         /* cdea 01 03 0019 */
		return REAC_DISCO_ROLE_MASTER;
	case REAC_CTRL_BOX_HB:            /* cdea 01 03 0001 */
		return REAC_DISCO_ROLE_BOX;
	case REAC_CTRL_HEADAMP:           /* 04 03, TAG 01 01 — only a console emits
		                           * preamp records (m200-headamp-re/DECODE.md;
		                           * x204 in the S-4000 M-200 golden) */
		return REAC_DISCO_ROLE_MASTER;
	case REAC_CTRL_GRANT:             /* a link-4 record — BOTH directions use it */
		if (!is_box_join(p))
			return REAC_DISCO_ROLE_MASTER;
		/* A DESK THAT ENROLS A BOX BROADCASTS THE BOX'S JOIN BACK, in its own 1492 B
		 * downstream frame: the M-200, the M-300 and the M-5000 all do. A box sends its
		 * join to its master, unicast, or in a flood of its own width. So a broadcast one
		 * at the full width names nobody (a 40-wide box could flood it too), and the
		 * sender's other frames say what it is. */
		return p->is_broadcast && channels == REAC_MAX_CHANNELS
		       ? REAC_DISCO_ROLE_UNKNOWN : REAC_DISCO_ROLE_BOX;
	case REAC_CTRL_CONFIG_ANNOUNCE:
		/* The box's own declaration (link 1, opcode 0x80/0x82/0x84). It used to
		 * land in the parser's link-1 catch-all and had to be dug back out by
		 * hand, or every self-declaring box filed as a rival master. */
		return REAC_DISCO_ROLE_BOX;
	case REAC_CTRL_SCENE_TRANSFER:
		/* Link 1, opcode 0x00, in any of its four segment states — the master's
		 * enrolment push. This is what the old code saw as "the master hunt
		 * sub-state families 01 00 001a / 01 01 0018 / 01 02 000e" and named
		 * MASTER off block[1] <= 2: three segment states of one transfer read as
		 * three opcodes. Master-only, and now for the reason rather than the
		 * pattern. */
		return REAC_DISCO_ROLE_MASTER;
	default:
		/* Arbitration makes this verdict load-bearing, so only CAPTURED
		 * signatures name a role and everything else stays a visible sighting
		 * with no role. That now covers GROUP_MAP (link 1, opcode 0x10, which
		 * only the S-4000S image even handles), RECORD_FRAGMENT (half a record:
		 * its tag and checksum are not readable until the other half arrives),
		 * LINK2, SPLIT_ANNOUNCE (real gear, none captured, §14.1) and
		 * UNKNOWN_CTRL. The old code answered MASTER for anything on link 1
		 * whose block[1] was <= 2 whatever its opcode; a frame nobody has
		 * captured must not be able to flip the segment's topology
		 * (arbitration spec §4). */
		return REAC_DISCO_ROLE_UNKNOWN;
	}
}

/* Shared body for reac_disco_classify and reac_disco_classify_on_segment. `lock` is NULL for
 * the plain (unlocked) entry point — see reac_disco.h for what the lock does and why. */
static int classify_core(struct reac_disco_peer_lock *lock, const uint8_t *frame, size_t len,
                         const uint8_t our_mac[6], struct reac_disco_sighting *out)
{
	struct reac_ctrl_parsed p;
	if (reac_ctrl_parse(frame, len, &p) == REAC_CTRL_NONE)
		return -1;                       /* not a 0x8819 frame: not evidence */
	if (memcmp(p.src, our_mac, 6) == 0)
		return -1;                       /* our own echo (PACKET_IGNORE_OUTGOING is
		                                  * best-effort; hubs and loopbacks echo) */
	/* A cdea/cfea frame that fails the checksum is corrupt — not a device with a bad
	 * byte. FILLER (type 0000) is checksum-exempt: its block is the audio descriptor.
	 * This is now the PRIMARY validity signal for a non-FILLER sighting (the operator's
	 * ruling removed the Roland-OUI gate below it: discover by protocol frame only, never
	 * pin or spoof a MAC). */
	int is_filler = p.kind == REAC_CTRL_FILLER;
	if (!is_filler) {
		if (reac_ctrl_checksum_verify(frame) != 0)
			return -1;
		/* REAC is physically point-to-point: two boxes cannot collide on the same
		 * segment/NIC. The FIRST checksum-verified control frame on a segment proves a
		 * peer real; latch it, once, for the lifetime of *lock (which matches the
		 * segment's own pacer — a segment drop/reopen gets a fresh, unlocked lock along
		 * with a fresh pacer, so a genuine box swap is not stuck on the old MAC forever).
		 * A LATER checksum-verified frame from a DIFFERENT MAC is still accepted as
		 * evidence unchanged — the lock only ever narrows what a checksum-EXEMPT FILLER
		 * frame may claim, never what a verified control frame proves. */
		if (lock && !lock->locked) {
			memcpy(lock->mac, p.src, 6);
			lock->locked = 1;
		}
	} else if (lock && lock->locked && memcmp(lock->mac, p.src, 6) != 0) {
		/* A FILLER frame skips the checksum, so on its own it proves nothing about WHO
		 * sent it — only that 0x8819 was on the wire. Once this segment has a proven
		 * peer, a FILLER claiming to be someone else cannot be the box already proven
		 * real on a link that physically has only one other party. */
		return -1;
	}

	memset(out, 0, sizeof *out);
	memcpy(out->mac, p.src, 6);
	/* The geometry, straight off the length: what the peer IS, beside what it claims.
	 * `len` IS THE FRAME'S LENGTH — this classifier no longer strips a capture path's
	 * +2 on its caller's behalf. The doors that take wire bytes do that
	 * (reac_pacer_rx_ingest, reac_hunt_observe, reac_rx, reac_tap; <reac/reac.h>
	 * carries the census that put the residue outside the protocol), so a
	 * residue-carrying buffer reaching here reads as NO geometry — like every other
	 * length that is not 52 + n*36, which is what it is. */
	out->channels = reac_frame_channels(len);
	out->role = role_of(&p, out->channels);
	/* What a master announce says about its sender: the slot total at block[15]
	 * (reac.ksy cfea_payload.total_slots). */
	if (len >= REAC_CTRL_BLOCK_OFF + REAC_CTRL_BLOCK_LEN && frame[16] == 0xcf &&
	    frame[17] == 0xea) {
		const uint8_t *cb = frame + REAC_CTRL_BLOCK_OFF;
		if (cb[4] == 0x01 && cb[5] == 0x03 && cb[6] == 0x0d && cb[7] == 0x01 &&
		    cb[8] == 0x04)
			out->announced_slots = cb[15];
	}
	/* What the peer declared, when this is its config announce. */
	{
		struct reac_box_ports ports;
		if (len >= REAC_CTRL_BLOCK_OFF + REAC_CTRL_BLOCK_LEN &&
		    reac_ports_parse(frame + REAC_CTRL_BLOCK_OFF, &ports) == 0 &&
		    ports.in_ch >= 0 && ports.in_ch <= REAC_MAX_CHANNELS &&
		    ports.out_ch >= 0 && ports.out_ch <= REAC_MAX_CHANNELS) {
			out->has_decl = 1;
			out->decl_in = (uint8_t)ports.in_ch;
			out->decl_out = (uint8_t)ports.out_ch;
		}
	}
	return 0;
}

int reac_disco_classify(const uint8_t *frame, size_t len, const uint8_t our_mac[6],
                        struct reac_disco_sighting *out)
{
	return classify_core(NULL, frame, len, our_mac, out);
}

void reac_disco_peer_lock_init(struct reac_disco_peer_lock *lock)
{
	memset(lock, 0, sizeof *lock);
}

int reac_disco_classify_on_segment(struct reac_disco_peer_lock *lock, const uint8_t *frame,
                                   size_t len, const uint8_t our_mac[6],
                                   struct reac_disco_sighting *out)
{
	return classify_core(lock, frame, len, our_mac, out);
}

void reac_disco_gate_init(struct reac_disco_gate *g)
{
	memset(g, 0, sizeof *g);
}

int reac_disco_gate_should_push(struct reac_disco_gate *g,
                                const struct reac_disco_sighting *s, uint64_t now_ns)
{
	const int decl_key = s->has_decl ? (s->decl_in << 8 | s->decl_out) : -1;

	for (int i = 0; i < g->n; i++) {
		struct reac_disco_gate_entry *e = &g->e[i];
		if (memcmp(e->mac, s->mac, 6) != 0)
			continue;
		/* An EDGE: the facts about this MAC sharpened. Never gated by the refresh
		 * window — the operator should see a box identify itself immediately, not up
		 * to a second later. Facts only sharpen (unknown -> known), so an ambiguous
		 * frame arriving after a definite one is not an edge. */
		if ((s->role != REAC_DISCO_ROLE_UNKNOWN && s->role != e->role) ||
		    (decl_key >= 0 && decl_key != e->decl_key) ||
		    (s->announced_slots && s->announced_slots != e->announced_slots)) {
			if (s->role != REAC_DISCO_ROLE_UNKNOWN)
				e->role = s->role;
			if (s->announced_slots)
				e->announced_slots = s->announced_slots;
			if (decl_key >= 0)
				e->decl_key = decl_key;
			e->last_push_ns = now_ns;
			return 1;
		}
		/* Otherwise: one refresh per window, to drive main-thread aging. The guard
		 * against a non-monotonic clock keeps a backwards jump from wedging refreshes
		 * (which would age a live box out). */
		if (now_ns < e->last_push_ns ||
		    now_ns - e->last_push_ns >= REAC_DISCO_REFRESH_NS) {
			e->last_push_ns = now_ns;
			return 1;
		}
		return 0;
	}

	if (g->n >= REAC_DISCO_MAX)
		return 0;   /* saturated: the table reports overflow, the ring stays sane */

	struct reac_disco_gate_entry *e = &g->e[g->n++];
	memcpy(e->mac, s->mac, 6);
	e->role = s->role;
	e->decl_key = decl_key;
	e->announced_slots = s->announced_slots;
	e->last_push_ns = now_ns;
	return 1;   /* a MAC never seen before is always worth a slot */
}

void reac_disco_table_init(struct reac_disco_table *t)
{
	memset(t, 0, sizeof *t);
}

static struct reac_disco_entry *find(struct reac_disco_table *t, const uint8_t mac[6])
{
	for (int i = 0; i < t->n; i++)
		if (memcmp(t->e[i].mac, mac, 6) == 0)
			return &t->e[i];
	return NULL;
}

/* MAY THIS SIGHTING CHANGE THE ROLE WE HOLD FOR ITS SENDER?
 *
 * A role is replaced by any other known role, except for the frames that two kinds of
 * sender share:
 *
 *   A BOX DOES NOT UN-PROVE ITSELF. A box that gives its master up sends a BYE — link 1,
 *   SINGLE, opcode 0x00 — which is byte for byte a master's scene push (reac_ctrl.c), and
 *   this table hears every direction. So BOX becomes MASTER on the one frame only a master
 *   sends and that says what it masters: the announce (cfea) with its slot count. A box
 *   moved to M sends it too, and is a master then.
 *
 *   A DESK DOES NOT EITHER. An M-300 that is switched on sends three unicast frames of 340 B
 *   before its stream, and unicast is otherwise a box's direction. A sender that announced
 *   the whole fabric stays the master until it declares itself (a desk that joins another
 *   master does) or is unheard for REAC_DISCO_STALE_NS. */
static int role_moves(const struct reac_disco_entry *e, const struct reac_disco_sighting *s)
{
	if (s->role == REAC_DISCO_ROLE_UNKNOWN || s->role == e->role)
		return 0;
	if (e->role == REAC_DISCO_ROLE_BOX && s->role == REAC_DISCO_ROLE_MASTER)
		return s->announced_slots != 0;
	if (e->role == REAC_DISCO_ROLE_MASTER && s->role == REAC_DISCO_ROLE_BOX)
		return s->has_decl || e->announced_slots != REAC_MAX_CHANNELS;
	return 1;
}

int reac_disco_table_observe(struct reac_disco_table *t,
                             const struct reac_disco_sighting *s,
                             int owned, uint64_t now_ns)
{
	struct reac_disco_entry *e = find(t, s->mac);
	if (e) {
		e->last_seen_ns = now_ns;        /* liveness always advances… */
		if (e->frames != UINT32_MAX)
			e->frames++;
		int changed = 0;
		/* …but only a real upgrade is a CHANGE. A re-sighting that bumped seq would
		 * have a consumer re-reading an identical list at wire rate. Facts only ever
		 * sharpen: an ambiguous role or an unidentified model is replaced once it is
		 * known, never downgraded back by a later ambiguous frame (role_moves). */
		if (role_moves(e, s)) {
			e->role = s->role;
			changed = 1;
		}
		if (s->has_decl && (!e->has_decl || e->decl_in != s->decl_in ||
		                    e->decl_out != s->decl_out)) {
			e->has_decl = 1;
			e->decl_in = s->decl_in;
			e->decl_out = s->decl_out;
			changed = 1;
		}
		if (s->announced_slots && e->announced_slots != s->announced_slots) {
			e->announced_slots = s->announced_slots;
			changed = 1;
		}
		if (s->family && e->family != s->family) {
			e->family = s->family;
			changed = 1;
		}
		/* WIDEST WINS, ON ITS OWN. Control frames carry no audio geometry, so a peer's
		 * data frames are what answer, and last-wins would let one short control frame
		 * erase them. It is a SEPARATE fact from the model, and it used to be nested
		 * inside the model branch — so a peer that never declares a model never widened,
		 * which is precisely a stagebox strapped to master mode: it emits no config
		 * announce, and its width is the only thing that classifies it (2026-09-09). */
		if (s->channels > e->channels) {
			e->channels = s->channels;
			changed = 1;
		}
		if (owned && !e->owned) {
			e->owned = 1;
			changed = 1;
		}
		if (changed)
			t->seq++;
		return changed;
	}

	if (t->n >= REAC_DISCO_MAX) {
		/* Saturate rather than evict, and record that we did: a full table is a
		 * PARTIAL view, and the reader is told so instead of being handed a list that
		 * looks complete. */
		if (!t->overflowed) {
			t->overflowed = 1;
			t->seq++;
		}
		return 0;
	}

	e = &t->e[t->n++];
	memset(e, 0, sizeof *e);
	memcpy(e->mac, s->mac, 6);
	e->role = s->role;
	e->has_decl = s->has_decl;
	e->decl_in = s->decl_in;
	e->decl_out = s->decl_out;
	e->family = s->family;
	e->announced_slots = s->announced_slots;
	e->channels = s->channels;
	e->owned = owned ? 1 : 0;
	e->frames = 1;
	e->first_seen_ns = now_ns;
	e->last_seen_ns = now_ns;
	t->seq++;
	return 1;
}

int reac_disco_table_age(struct reac_disco_table *t, uint64_t now_ns)
{
	int removed = 0;
	for (int i = 0; i < t->n; ) {
		/* Guard the subtraction: a non-monotonic or replayed clock must not wrap into
		 * a colossal age and withdraw every live device. */
		if (now_ns > t->e[i].last_seen_ns &&
		    now_ns - t->e[i].last_seen_ns > REAC_DISCO_STALE_NS) {
			t->e[i] = t->e[t->n - 1];   /* order is not meaningful */
			t->n--;
			removed++;
		} else {
			i++;
		}
	}
	if (removed)
		t->seq++;
	return removed;
}

int reac_disco_table_json(const struct reac_disco_table *t, uint64_t now_ns,
                          char *buf, size_t cap)
{
	size_t off = 0;

	/* Every field is written through this: a would-be overflow aborts the WHOLE
	 * serialization (caller publishes nothing) rather than emitting a truncated array
	 * that still parses — as a shorter, wrong device list. */
#define PUT(...) do { \
		int _w = snprintf(buf + off, cap - off, __VA_ARGS__); \
		if (_w < 0 || (size_t)_w >= cap - off) return -1; \
		off += (size_t)_w; \
	} while (0)

	if (cap < 3)
		return -1;
	PUT("[");
	for (int i = 0; i < t->n; i++) {
		const struct reac_disco_entry *e = &t->e[i];
		uint64_t age_ns = now_ns > e->last_seen_ns ? now_ns - e->last_seen_ns : 0;
		PUT("%s{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"", i ? "," : "",
		    e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5]);
		PUT(",\"role\":\"%s\"", reac_disco_role_name(e->role));
		/* The model is the family and the DECLARED widths (reac_box_name); a peer
		 * that has not declared is "unknown" and claims no width. */
		char nm[REAC_BOX_NAME_MAX], tok[REAC_BOX_NAME_TOKEN_MAX],
		     disp[REAC_BOX_NAME_DISPLAY_MAX];
		if (e->has_decl &&
		    reac_box_name((enum reac_box_family)e->family, NULL, e->decl_in,
		                  e->decl_out, nm, sizeof nm, tok, sizeof tok,
		                  disp, sizeof disp) == 0) {
			PUT(",\"model\":\"%s\"", tok);
			PUT(",\"width\":\"%dx%d\"", e->decl_in, e->decl_out);
		} else {
			PUT(",\"model\":\"unknown\"");
			PUT(",\"width\":\"0x0\"");
		}
		PUT(",\"owned\":%s", e->owned ? "true" : "false");
		PUT(",\"age_ms\":%llu}", (unsigned long long)(age_ns / 1000000ULL));
	}
	PUT("]");
#undef PUT
	return (int)off;
}
