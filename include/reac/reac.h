// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
//
// libreac — shared REAC protocol facts + helpers for the FreeREAC C tools
// (reac-aes67, reac-repacer, ...). See https://github.com/FreeREAC/reac-protocol
// for the wire-format reference these constants come from.

#ifndef LIBREAC_REAC_H
#define LIBREAC_REAC_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- REAC wire constants ---- */
#define REAC_ETHERTYPE        0x8819  /* non-IP EtherType */
#define REAC_FRAME_BYTES      1492    /* fixed downstream frame: 50 hdr + 1440 audio + 2 end */
#define REAC_AUDIO_BYTES      1440    /* 40 ch x 12 samples x 3 B (rate-invariant) */
#define REAC_AUDIO_OFFSET     50      /* audio block starts here (= L2 header length) */
#define REAC_L2_HEADER_LEN    50      /* 14 eth + 2 counter + 2 type + 32 control */
#define REAC_MAX_CHANNELS     40
#define REAC_SAMPLES_PER_PKT  12      /* downstream: 12 samples/frame at every rate */
#define REAC_RESOLUTION       3       /* bytes per sample per channel (24-bit) */
#define REAC_HDR_COUNTER_OFF  14      /* u16 little-endian sequence counter */
#define REAC_END_MARKER_0     0xC2    /* last two bytes of a full frame */
#define REAC_END_MARKER_1     0xEA

/* Some captures carry 2 extra bytes AFTER the C2 EA end marker. They are NOT a
 * REAC protocol field: they are the low 16 bits of the frame's own Ethernet FCS
 * (crc32 over the preceding bytes, little-endian), left behind by the capture
 * path. Measured 2026-07-29 over the capture corpus: the identity holds for
 * 100% of frames checked, in BOTH directions and across generations —
 * 61,125/61,125 on S-4000 32-ch 1206 B returns, 54,163/54,163 on a second
 * S-4000 unit, 45/45 on S-0808 342 B returns, and every 1494 B downstream
 * sampled on M-200 (NOT OHRCA), M-5000 and S-0808 rigs. A genuine trailer
 * cannot equal the frame's own FCS 115,000 consecutive times.
 *
 * It is therefore NOT OHRCA-specific: 56 captures carry it and 20 carry none;
 * it appears on non-OHRCA M-200 rigs and is absent from OHRCA ones. The variable
 * is the capture rig — mirroring BOTH RX and TX of a port, so a transiting frame
 * is seen twice (same src MAC, same counter, identical payload), one copy clean
 * and one with the residue.
 *
 * CONFIRMED BY CENSUS, 2026-09-21 (all 104 pcaps of the corpus, VLAN tag
 * honoured): 0 residue-length frames in 592,762 frames captured off a plain
 * NIC, across 25 captures; every residue frame sits in a mirrored or trunked
 * capture. So it does not occur on a REAC network at all.
 *
 * IT IS THEREFORE INGEST'S, AND ONLY INGEST'S. The doors that take wire bytes
 * strip it with reac_frame_clean_len() — reac_rx's loop, reac_tap's survey,
 * reac_pacer_rx_ingest, reac_hunt_observe, tools/corpus_check — and every
 * parser behind them REFUSES a residue length instead of stripping it again, so
 * a reader that forgot is a red test rather than a silent two-byte tolerance.
 * reac-protocol's grammar has no vocabulary for it either (spec/reac.ksy,
 * 2026-09-21). Never model it as a protocol field and never emit it. */
#define REAC_FRAME_BYTES_OHRCA (REAC_FRAME_BYTES + 2)  /* 1494: a 1492 frame plus FCS residue */

/* UPSTREAM (stagebox -> master) frame geometry — box-width sized:
 *     frame_len = REAC_UPSTREAM_OVERHEAD + n_channels * REAC_UPSTREAM_BYTES_PER_CH
 *     S-1608 -> 16 ch -> 628 B;  S-0808 -> 8 ch -> 340 B;  S-4000 -> 32 ch -> 1204 B
 * (the downstream 1492 B broadcast is the 40-ch solution of the same formula). */
#define REAC_UPSTREAM_OVERHEAD     52  /* 50 B header + 2 B end marker */
#define REAC_UPSTREAM_BYTES_PER_CH 36  /* 12 samples x 3 B */

/* A BOX'S WIDTH, EITHER DIRECTION. Operator ruling 2026-09-25: "BOX_MAX_CHANNELS =
 * 40. We are dealing with a S-4000S-3208 (32 in, 8 out), we also have S-2416 (24 in,
 * 16 out), and we tested an 8 in / 32 out box." A box's width is EVEN PER DIRECTION,
 * REAC_BOX_MIN_CHANNELS..REAC_BOX_MAX_CHANNELS — one braid pair up to the whole
 * fabric, 2..40. So a 40-wide (1492 B) frame is NOT only the desk's, and width is
 * never what tells a desk's frame from a box's: direction, source and role do. Every
 * box door (the builders, the model table, the registry, the upstream parser) asks
 * reac_box_width_ok().
 *
 * THE LIMITS ARE PROTOCOL FACTS, NOT libreac's. They are declared once, in
 * reac-protocol spec/protocol-facts.yaml (group box_width), and read here from the
 * header generated out of it: reac_facts_box_width.h is written by
 * tools/gen-facts-header.py with reac-protocol's own emitter, committed, and held to
 * the schema by `make facts-drift-check`. */
#include <reac/reac_facts_box_width.h>

static inline int reac_box_width_ok(int n)
{
	return n >= REAC_BOX_MIN_CHANNELS && n <= REAC_BOX_MAX_CHANNELS && (n & 1) == 0;
}

/* A 40-WIDE FRAME — and ONLY that. Operator ruling 2026-09-25: a box may be 40 wide
 * too, so this is a WIDTH predicate and never a verdict on who sent the frame; the
 * paragraphs below are the rule it was written for, which that ruling overturned.
 * Classify a desk against a box by direction, source and role (a desk BROADCASTS its
 * downstream and announces itself master; a box UNICASTS its return and declares
 * itself a box model). Kept, with its name, because it is public.
 *
 * THE GEOMETRY IS THE ROLE (SUPERSEDED). A master's downstream is always the 40-channel
 * solution (1492 B); a stagebox's upstream is its own, smaller, declared width.
 * Frame length therefore decides which side of the protocol a peer is, with
 * nothing to decode and no heuristic.
 *
 * This outranks the control frames: a stagebox switched to master mode
 * broadcasts and classifies as `master` by every control-frame rule while still
 * emitting a box geometry. A master never joins another master, so such a peer
 * is a misconfigured box to report, not a master to follow.
 *
 * Pass a CLEAN length (reac_frame_clean_len() first); an FCS residue reads as
 * non-geometric. */
static inline int reac_frame_is_master_downstream(size_t len)
{
	return len == REAC_FRAME_BYTES;
}

/* The channel width a clean REAC frame carries; 0 if `len` is not a legal
 * geometry. The wire declares the width, so nothing configures or remembers it. */
static inline unsigned reac_frame_channels(size_t len)
{
	if (len < REAC_UPSTREAM_OVERHEAD)
		return 0;
	len -= REAC_UPSTREAM_OVERHEAD;
	if (len % REAC_UPSTREAM_BYTES_PER_CH)
		return 0;
	return (unsigned)(len / REAC_UPSTREAM_BYTES_PER_CH);
}

/* A sample-rate descriptor for the master's DOWNSTREAM broadcast (the program the
 * console sends out). That frame is rate-invariant: always 40 ch x 12 samples x 3 B
 * = 1440 B audio, with the sample rate carried by the PACKET RATE (pps =
 * sample_rate / samples_per_pkt: 3675 / 4000 / 8000 at 44.1 / 48 / 96 kHz).
 *
 * A stagebox's UPSTREAM return is different: it carries the box's own input count
 * (variable per box, a smaller frame) and its channel map is FPGA-scrambled. These
 * descriptors model the downstream broadcast, not the upstream return. */
struct reac_mode {
	int sample_rate;     /* 44100 / 48000 / 96000 */
	int n_channels;      /* 40 — the downstream broadcast width */
	int samples_per_pkt; /* 12 per downstream frame at every rate */
};

extern const struct reac_mode REAC_MODE_44K1; /* {44100, 40, 12} — 3675 pps */
extern const struct reac_mode REAC_MODE_48K;  /* {48000, 40, 12} — 4000 pps */
extern const struct reac_mode REAC_MODE_96K;  /* {96000, 40, 12} — 8000 pps */

/* The descriptor for a sample rate (44100 / 48000 / 96000). Unknown rates fall
 * back to 48 kHz (the safe default for the common operational rates). */
const struct reac_mode *reac_mode_for(int sample_rate);

/* THE PACE CODE a master announces and a box follows: 0 = 48 kHz, 1 = 96 kHz,
 * 2 = 44.1 kHz. `fps` is the frame rate (3675 / 4000 / 8000). Pure.
 *
 * THIS IS THE ONE DERIVATION OF THAT BYTE. It reaches the wire in three places —
 * the cfea announce byte [19], the ENROLL console byte and the scene body's
 * `revision` (REAC_SCENE_REVISION_OFF) — and they are one value, not three
 * settings: the announce proposes the class and the scene records it, so a master
 * whose scene disagrees with its announce declares one rate and records another.
 * One M-200 (c9:cc:03) writes 0x00 while mastering at 48 kHz and 0x02 at
 * 44.1 kHz on the same console; the M-5000 corpus writes 0x01 at 96 kHz. The
 * byte tracks the pace chosen, not the console model. A box obeys the BYTE,
 * not the cadence: an S-4000S driven at 3675 frames/s with this byte at 0x00
 * returned 4000 frames/s.
 *
 * It lives in the core library, beside the rate helpers, because both of its users
 * need it: the pacer stamps it into the console cfg at open and at every
 * re-establishment, and the master writes it into the three carriers. */
uint8_t reac_pace_code(int fps);

/* Snap a measured packet rate (pps) to the nearest standard REAC sample rate.
 * pps = sample_rate / 12, so 3675 -> 44100, 4000 -> 48000, 8000 -> 96000.
 * Thresholds are the midpoints (3837.5, 6000). */
int reac_rate_snap(double pps);

/* Does a raw L2 frame look like REAC? Checks length and the EtherType at
 * bytes 12..13. Returns 1 if REAC, 0 otherwise. */
int reac_frame_is_reac(const uint8_t *frame, size_t len);

/* INGEST'S STRIP OF THE CAPTURE PATH'S +2 FCS residue, and the only place the
 * residue is ever handled. Call it AT THE DOOR, on wire bytes, before anything
 * parses them. One rule covers both directions: a clean REAC frame is 52 + n*36
 * bytes (n = channel width, 40 downstream / the box width upstream), so a length
 * that is 52 + n*36 + 2 carries the residue and comes back reduced by 2
 * (1494 -> 1492, 1206 -> 1204, ...). Any other length (including every clean
 * length) is returned unchanged — the caller still validates the result as a
 * frame. */
size_t reac_frame_clean_len(size_t len);

/* The 16-bit little-endian sequence counter at bytes 14..15. The counter
 * increments once per frame and advances even across a lost frame, which makes
 * it a drop-immune rate/loss reference. Caller must ensure len >= 16. */
uint16_t reac_frame_counter(const uint8_t *frame);

/* Frames skipped between two consecutive counters (16-bit wrap-aware):
 * (cur - last - 1) & 0xFFFF. 0 = no loss. */
uint16_t reac_counter_gap(uint16_t last, uint16_t cur);

/* Measure the live packet rate on a bound AF_PACKET capture fd and snap it to a
 * standard REAC sample rate. Polls the fd for up to window_ms and measures ONE
 * stream — one source MAC, a broadcast one (the downstream) when one is heard — by
 * the advance of its own sequence counter, so a socket that hears both directions,
 * its own transmissions or a mirrored copy of every frame still reads the session's
 * pace. Returns the snapped rate (44100 / 48000 / 96000), or 0 if too little REAC
 * traffic was seen in the window. NOTE: this consumes the frames it reads during
 * the window (call it on a fresh capture before starting a pipeline). The fd
 * should be an AF_PACKET socket bound to the REAC EtherType; it is set
 * non-blocking by this call. Linux only; returns -1 on a non-Linux build. */
int reac_detect_rate_fd(int fd, int window_ms);

/* ---- THE VERSION, DEFINED ONCE ------------------------------------------
 *
 * Here, in the public header, and nowhere else. It used to be in three places
 * with two different values - src/reac.c said 0.5.0 behind an overridable
 * #ifndef, openwrt/libreac/Makefile said 0.5.0, packaging/libreac.spec said
 * 0.6.0 - and none of them was reachable from a consumer at compile time, so
 * no version floor anywhere in the estate could fail. The RPM spec and the
 * OpenWrt recipe read the three numbers below; tests/conformance-packaging.sh
 * refuses a spec or debian/ copy that disagrees with them.
 *
 * The digits appear once. The string is built from them, so the two spellings
 * cannot drift.
 *
 * THE RULE (docs/layering.md): patch bumps until the control plane lands, and
 * the minor is what the control-plane extraction takes. reac_ctrlblk.h is that
 * extraction - the library holds conversation state now, not only layout.
 *
 * 0.7.0 IS AN API BREAK. reac_ctrl_build_name_frame() and
 * reac_ctrl_build_extra_frame() are gone; the identity record is one message
 * built by the identity-first surface that replaced them. The break first
 * shipped WITHOUT moving these digits or the soname, and every mechanism that
 * should have caught it was inert as a result: reac-pw's `>= 0.6.0` floor
 * accepted both libraries, rpm saw the same NEVRA and made `rpm -U` a no-op,
 * and the installed /usr/bin/reac-pw loaded the new libreac.so.0 and died on
 * `undefined symbol`. The soname is now the version, so it cannot fail to move.
 *
 * 0.9.0: a SECOND LIBRARY, libreac-transport, lands beside this one
 * (2026-09-11-reac-transport-library) -- reac-pw's
 * sockets/pacer/RT-thread/VLAN code, depending on libreac unchanged. Not an
 * ABI break for libreac.so itself (no symbol here moves or is removed, so
 * LIBREAC_ABI stays put); the minor bump is the one middle-digit increment a
 * new build product beside the existing one deserves.
 *
 * 1.2.0 IS AN ABI BREAK, and again a measurement says so. `struct
 * reac_box_model` (reac_ctrlblk.h) is a PUBLIC struct, and the TABLE of them is
 * walked BY INDEX by every consumer that calls reac_box_catalogue() — so its
 * sizeof is part of the ABI in the strongest possible way: a consumer built
 * against the old header steps 256 bytes into rows that are now 296 and reads
 * the middle of its neighbour.
 *
 *   sizeof(struct reac_box_model)  256 -> 296
 *
 * What grew it is the 2026-09-17 ruling that a model row is its DECLARED FACTS
 * (selector, strap, tail, firmware, REAC version, name, origin) and that every
 * wire block is synthesised from them — which is what lets a model nobody has
 * captured be a row instead of code. No member MOVED and no symbol was removed;
 * the table's stride is the break, and stride is not visible in a diff.
 *
 * AND libreac-transport.so.4 BECOMES .so.5 in the same release, measured the same
 * way: `struct reac_slave` and `struct reac_slave_cfg` each gained the model row a
 * box declares (sizeof 584 -> 592 and 56 -> 64). Both are public and reac-pw
 * allocates the cfg, so a binary built against the old header would hand the new
 * engine an object eight bytes short of what it reads. The member is APPENDED in
 * both, so nothing behind it moves — the stride is the break, again.
 *
 * 1.1.0 IS AN ABI BREAK, and a measurement says so rather than the diff's
 * shape. `struct reac_identity` (reac_identity.h) is a PUBLIC struct a consumer
 * allocates, and the 0x0600 record it carries is now decoded into major/minor/
 * patch beside its raw bytes. The same offsetof program compiled against the
 * header before and after, x86-64:
 *
 *   sizeof(struct reac_identity)   30 -> 38
 *   the 0x0600 raw bytes           offset 21 -> 28
 *   its has_* flag                 offset 29 -> 36
 *
 * fw_milli, has_fw, model_name and has_model_name keep their offsets, so a
 * caller reading only those would have LOOKED fine -- and then handed
 * reac_identity_ingest() a 30-byte object to write 38 bytes of. The rename of
 * hw_block to reac_version_raw forces none of that; the eight added bytes do,
 * which is why the ABI question is settled by sizeof/offsetof and never by
 * reading the patch.
 *
 * libreac-transport's soname moves with it, for the reason .so.3 already moved
 * once: `struct reac_pacer` EMBEDS a reac_identity, so it grew too (24304 ->
 * 24312, every field after rx_identity shifted by 8) and libreac-transport.so.3
 * becomes .so.4. Same rule, one library along.
 *
 * 1.14.1: A STALL SENDS QUEUED FRAMES LATE (#155). REAC_ETF_QDISC_DELTA_NS is 1250 us and the
 *        default catch-up budget on the etf backend is the lead in slots, less one. The lead
 *        stays 2500 us. No symbol and no struct changes; a program that installs the qdisc is
 *        rebuilt to take the new value.
 *
 * 1.14.0: THE CALLER SAYS HOW LONG ITS BUFFER IS (#90). reac_downstream_build and reac_decode take
 *        out_cap, the room at `out`: a buffer that is too short, or none, gets -1 and not one
 *        byte is written.
 *        The ring holds its own door (#151): reac_ring_write and reac_ring_read_planar refuse a
 *        missing pointer and a second writer or reader, and struct reac_ring counts them in
 *        `refused` and `spsc_violations`.
 *        struct reac_ring grew from 48 to 88 bytes, struct reac_tap by 360, and their caller
 *        allocates them: a program is rebuilt. The packages refuse a reac-pw below 1.0.47 and a
 *        reac-aes67 below 0.3.1. The soname stays 1.
 *
 * 1.13.0: THE HEAD-AMP VALUES BELONG TO A BOX, NOT TO A WIRE CHANNEL (#117). A pacer keeps one
 *        table for each box it has had (reac_headamp_bank.h), and a box nobody set anything on
 *        is sent the defaults, 48 V off. So reac_pacer_headamp_set and reac_headamp_pack take
 *        the box's MAC, the packed command is 64 bits, and reac_pacer_cfg.headamps is a bank.
 *        A slave answers its master's identity poll on the next slot (#119: struct reac_slave
 *        gains ident_due; reac_ctrl_identity_request, reac_slave_step_rx_frame and
 *        reac_slave_pick_slot are new). reac_segment_refusal never says
 *        box-present-not-joining (#120).
 *        The pacer keeps its cadence when the system clock is set back (#127):
 *        reac_pacer_launch_queue_stale, _renewed and _bypass and the event
 *        REAC_PEV_LAUNCH_QUEUE are new. The box role sends fresh audio in every frame: struct
 *        reac_slave gains graph_quantum, which whoever fills tx_ring writes, and tx_trimmed.
 *        struct reac_pacer and struct reac_slave grew and their caller allocates them: a
 *        program is rebuilt, and the libreac-transport packages refuse a reac-pw below 1.0.46.
 *
 * 1.12.3: THE SONAME IS 1 AGAIN, FOR BOTH LIBRARIES (owner ruling 2026-12-03, #109):
 *        libreac.so.1 and libreac-transport.so.1, LIBREAC_SOVERSION below. No code changes.
 *
 * 1.12.0: THE COMPATIBILITY MECHANISMS ARE GONE, AND THE SONAME IS THE VERSION. Removed
 *        with the owner's ruling: the ABI promise (LIBREAC_ABI, tests/abi-layout.inc with its
 *        test and generator, and the version ranges that served it; the soname is now
 *        libreac.so.<version> and libreac-transport.so.<version>, so every release has its own
 *        and the package dependency ties a program to the libreac it was built against), the
 *        append-only enum rule, reac_decode_plain_le (the pre-0.5.0 audio decoder),
 *        reac_ctrl_build_config_announce (a box named by its channel count: reac_ctrl_build_as
 *        with a catalogue row is the one door), the REAC_ROLE_STATE_APPLIED and
 *        REAC_ROLE_STATE_REESTABLISH_PENDING aliases (REAC_CFG_ROLE_STATE_APPLIED / _PENDING),
 *        the console_field member name (now pace_code, in struct reac_console_cfg and struct
 *        reac_mixer_profile), the byte-swapped pcap reader (struct pcap_source loses `swapped`;
 *        a big-endian capture is refused by pcap_source_open) and the fallback for kernels
 *        older than 4.20. Symbols and members move, so a program is rebuilt.
 *        Also in 1.12.0 (FreeREAC/libreac#64, #65): reac_etf_qdisc_install_offload /
 *        reac_etf_qdisc_offloaded install and read back the hardware-launch form (mqprio +
 *        etf offload), all or nothing, and the ETF socket carries REAC_ETF_QDISC_PRIO;
 *        reac_pacer_launch_stamps_arm / reac_pacer_launch_stamps sample the NIC's TX hardware
 *        stamps against each frame's launch time; reac_ifscan admits only a physical NIC or a
 *        VLAN on one (reac_ifscan_is_physical; reac_ifscan_set_allow_virtual opts one in).
 * 1.11.0: AN ABI BREAK (LIBREAC_ABI 6 -> 7, libreac.so.7), AND THE BOUND BOX DECIDES.
 *        struct pcap_source gains skipped_oversized (sizeof 24 -> 32): pcap_source_next
 *        counts the records larger than the buffer it skips, and the capture tools print
 *        the total (FreeREAC/libreac#35). A consumer allocates the struct, so the soname
 *        moves. The master, the hunt and reac_rx are bound to their peer: once a box is
 *        latched only its own source moves the master, one forged announce decides no
 *        role (REAC_HUNT_RIVAL_FRAMES over REAC_HUNT_RIVAL_SPAN_NS), and a frame whose
 *        counter is not ahead of the last accepted one is not decoded. The hunt's frame
 *        count lives in reac_disco_entry's former padding, so nothing else moves.
 * 1.10.0: THE QDISC READ-BACK HAS A FUZZ WITNESS, AND WALKS NO BYTE IT DID NOT READ
 *        (FreeREAC/libreac#8, R3). fuzz_qdisc drives reac_etf_qdisc_state and
 *        reac_etf_qdisc_stats_read over a fake rtnetlink kernel; it found that the dump
 *        walker compared the remaining bytes as size_t, so an unpadded last message wrapped
 *        the remainder and the walk ran on into the stale rest of its buffer. A kernel pads
 *        every message, so no rig saw it; the walker now stops at the bytes recv() returned.
 *        What a public function returns for an input changes, so this is a minor; no struct
 *        or symbol moves or changes size, and LIBREAC_ABI stays 6.
 * 1.9.0: THE PACE AND ROLE DECLARATIONS ARE LIBREAC'S (FreeREAC/libreac#8). reac_cfg.h gains
 *        enum reac_rate_refuse, enum reac_role_refuse, their REAC_*_REFUSE_CODES_INIT tables,
 *        the REAC_RATE_BIT_* / REAC_RATE_ALL_BITS drivable masks and REAC_ROLE_STATE_APPLIED /
 *        REAC_ROLE_STATE_REESTABLISH_PENDING, and reac_pacer.h and reac_role_swap.h include
 *        it instead of two reac-pw headers. Installed-header additions only: no symbol or
 *        struct moves, and LIBREAC_ABI stays 6.
 * 1.8.0: 0 MEANS THE END OF THE FILE AND NOTHING ELSE (#23). pcap_source_next skips a
 *        record of 0 bytes, as it skips one larger than the buffer, where it returned
 *        the record's length, 0, and ended the walk on it. What a public function
 *        returns for an input it accepted before changes, so this is a minor; no struct
 *        or symbol moves or changes size, and LIBREAC_ABI stays 6.
 * 1.7.0: EVERY FACT ABOUT A CONNECTED BOX COMES FROM ITS FRAMES (operator ruling
 *        2026-10-07; FreeREAC/reac-pw#5). reac_box_facts.h is ADDED: the family off the
 *        identity page's hw block (reac_box_family_of), the model name from the family and
 *        the declared widths (reac_box_name, reac.ksy `box_model`), and the catalogue-defect
 *        check. The model table is now the MODEL CATALOGUE, for emulation and offline
 *        planning only: reac_box_model_table/_by_token/_by_channels and
 *        reac_ctrl_identify_box are RENAMED reac_box_catalogue/_by_token/_by_width and
 *        reac_box_catalogue_match; reac_box_master_model is REMOVED and
 *        reac_box_master_identity_publish no longer names a box master from its width.
 *        Discovery and the tap carry the DECLARED widths instead of a catalogue pointer
 *        (struct reac_disco_sighting/entry/gate_entry, struct reac_tap_stream);
 *        reac_disco_model_index/_by_index are REMOVED. The identity page is read from
 *        every box: reac_ctrl_identity_fragment reassembles the S-0808's name record, and
 *        the master re-polls the page once a second after the box has joined until the
 *        firmware and hw block are in (REAC_M_EMIT_IDENTITY_POLL, APPENDED;
 *        reac_master_identity_answered, ADDED) — an S-0808 polled before its JOIN never
 *        answered. A desk is told from a box on M by its cfea total_slots and its broadcast
 *        width (reac_rival_kind_of; REAC_RIVAL_PENDING, APPENDED, while a 1492 B master has
 *        not announced itself), never by its record kinds; the discovery structs carry
 *        announced_slots. struct reac_master and struct reac_pacer grow: LIBREAC_ABI 5 -> 6,
 *        libreac-transport's soname 6 -> 7.
 * 1.6.0: THE 2026-09-25 REVIEW'S FIXES (2026-09-25-libreac-review). A minor,
 *        not a patch, because reac_cfg.h's PUBLIC vocabulary moves: REAC_CFG_REFUSED_NONE is
 *        "none" (was ""), REAC_ROLE_PROP and REAC_CFG_ROLE_STATE_HUNTING are ADDED, and
 *        REAC_CFG_RATE_COUNT / REAC_CFG_RATE_LIST_INIT, which nothing read, are REMOVED. A
 *        consumer pinned to the old header (a mirror of it in another language) must move with it.
 *        Behaviour: reac_detect_rate_fd measures one stream; a new clock reference is
 *        LOCKING until measured; reac_ctrl_identity_reply requires both checksums;
 *        the plain-LE decode refuses an oversize geometry; reac_boxreg refuses an
 *        overflowing base and the zero MAC. A BOX'S WIDTH IS EVEN PER DIRECTION, 2..40
 *        (operator ruling 2026-09-25): REAC_BOX_MIN/MAX_CHANNELS (read from
 *        reac-protocol's box_width facts, via the new generated
 *        reac_facts_box_width.h) and reac_box_width_ok() are ADDED; every box door
 *        refuses odd widths and anything past 40, and a 40-wide box is legal.
 *        Desk-vs-box is decided by direction, source and role, never width:
 *        reac_rival_kind_of() is ADDED and reac_arbitrate uses it, and
 *        reac_upstream_channels() now answers 40 for a 1492 B return. A BROADCAST sender
 *        is HELD until its own frames prove desk or box, for at most ONE MASTER-ONLY
 *        CADENCE IN FRAMES AT THE CURRENT RATE (reac-protocol's master_cadence group,
 *        through the generated reac_facts_master_cadence.h, ADDED), then is a box:
 *        reac_sender_kind(), reac_master_only_cadence_frames() and _ns() are ADDED. The
 *        hunt's vacancy window reads REAC_ANNOUNCE_PERIOD_MS from the generated
 *        reac_facts_timing.h (ADDED). No struct or symbol moves or changes size, so
 *        LIBREAC_ABI stays 4 (61 structs / 578 offsets, unmoved).
 *        ONE HOME FOR WHAT reac-pw COPIES (shared-code audit lane A): reac_code.h's
 *        list gains reac-pw's seven tokens, APPENDED; reac_cfg.h's
 *        REAC_CFG_ROLE_STATE_TAP "role_tap" is ADDED; libreac-transport ADDS
 *        reac_topo_tap_read() + struct reac_topo_frame (the tap read that names the
 *        sender) and reac_etf_qdisc_stats_read() + struct reac_etf_qdisc_stats (the etf
 *        counters, over the one RTM_GETQDISC dump walker). Nothing moves: LIBREAC_ABI
 *        stays 4, and tests/abi-layout.inc now records all 68 public structs (607
 *        offsets), five of which had been added since it was last generated.
 *        AND 1.5.1's GRANT WIDTH, carried forward from release/1.5: REAC_GRANT_MAX_WIDTH
 *        is 40 (operator ruling 2026-10-06); struct reac_master's grant_burst grows
 *        from 104 to 128 rows, so LIBREAC_ABI is 5 and libreac-transport's soname 6,
 *        exactly as on 1.5.1 (a superset of it, nothing else moved).
 * 1.5.1: A BOX IS GRANTED AT ANY WIDTH IT CAN DECLARE. REAC_GRANT_MAX_WIDTH is 40, the
 *        REAC frame's channel count (operator ruling 2026-10-06), not 32; a 40 in / 0 out
 *        box was refused and never granted. struct reac_master's grant_burst grows from
 *        104 to 128 rows, which moves struct reac_master and struct reac_pacer: LIBREAC_ABI
 *        4 -> 5, libreac-transport's soname 5 -> 6, tests/abi-layout.inc regenerated.
 * 1.5.0: A TRUNK NAMES ITS VLANS BY TAGGING, AND THE TAP HEARS THEM (operator ruling
 *        2026-09-22; reac-pw's 2026-09-16-segments-and-roles-are-autodetected,
 *        amendment of that date). reac_topo's tap was BPF-filtered to 0x8819, so a VLAN
 *        whose box is cold — a stagebox is a slave and says nothing until a master speaks,
 *        and the master needs the netdev first — was invisible and reachable only by a
 *        hand-written declaration. The filter now also admits anything the kernel says
 *        ARRIVED TAGGED (SKF_AD_VLAN_TAG_PRESENT, truncated to 64 bytes), because a trunk
 *        port carries each VLAN's STP/LLDP/ARP tagged whatever the boxes are doing, and
 *        that is the switch naming its VIDs. One ADDED enum value (REAC_TOPO_TAGGED_OTHER,
 *        appended) and one ADDED function (reac_topo_heard_vids); no existing struct or
 *        symbol moves or changes size, so LIBREAC_ABI stays 4 (61 structs / 578 offsets,
 *        unmoved) and this is a minor. The trunk verdict deliberately did NOT widen with
 *        the filter: only tagged REAC feeds reac_topo_is_trunk(), because the rig's own box
 *        is heard UNTAGGED on the trunk's native VLAN and a verdict from one STP frame
 *        would unserve it.
 * 1.4.0: DECIDING WHAT A WIRE IS BELONGS HERE, NOT TO THE BINDING
 *        (2026-09-22-enrolment-decisions-belong-to-the-library).
 *        reac_knock.h (the masterless observation that licences driving a vacant wire)
 *        and reac_tapwait.h (how long a sighting the topology tap has not placed binds
 *        the hunt) arrive from reac-pw, where reac_hunt.h had been citing reac_knock.h
 *        by name at a header that was in another repo. Five ADDED functions, two NEW
 *        structs, two NEW enums; no existing struct or symbol moves or changes size, so
 *        LIBREAC_ABI stays 4 (61 structs / 578 offsets, unmoved) — the same shape as
 *        1.3.0 below, and a new public surface is a minor.
 * 1.3.2: THE SNIFFER IS DEAF UNTIL IT IS BOUND, in every socket (#19, which is #18 in the
 *        one socket that never got #18's fix). reac_capture_open, reac_tx_open,
 *        reac_slave_open and reac_pacer_open handed the protocol to socket(), which
 *        registers a receive hook on EVERY interface on the host before the bind picks
 *        one out. reac_packet_socket.h is the door they all go through now: a new header
 *        with three ADDED functions and nothing else — no existing struct or symbol moves
 *        or changes size, so LIBREAC_ABI stays 4 (61 structs / 578 offsets, unmoved). The
 *        header is internal to the two libraries; it is declared publicly only because
 *        libreac and libreac-transport are separate build products and both open packet
 *        sockets, which is why this is a patch and not the minor 1.3.0's new API was.
 * 1.3.1: the FCS residue leaves the parsers — ingest strips the capture path's +2 once, a
 *        residue-length frame is refused by reac_upstream/reac_disco; facts 46 -> 47.
 * 1.3.0: reac_tunables.h (2026-09-17-tunables-api-and-shared-refusal-codes) — new
 * public surface, no
 * existing struct/symbol moves or changes size, so this is a minor, not an ABI
 * break. `reac_master_tunables_set`, `reac_pacer_tunables_set` and
 * `reac_transport_tunables_set` are ADDED symbols only; LIBREAC_ABI stays 4. */
#define LIBREAC_VERSION_MAJOR 1
#define LIBREAC_VERSION_MINOR 14
#define LIBREAC_VERSION_PATCH 1

/* THE SONAME OF BOTH LIBRARIES IS 1 (owner ruling 2026-12-03, spec 2026-12-03-soname-1):
 * libreac.so.1 and libreac-transport.so.1, the real files keeping the full version. 1.12.0 made the
 * soname the release version, so every release broke every installed consumer (reac-pw 1.0.44 needed
 * libreac.so.7 and could not update); it does not move with a release. A consumer floors the release
 * it needs (libreac >= <version>). This is the one definition: debian/rules reads it, and the RPM
 * spec, debian/control, the OpenWrt recipe and the Python binding carry copies that
 * tests/conformance-packaging.sh and tests/conformance-python-soname.sh hold to it;
 * tests/conformance-soname.sh reads the SONAME of the built objects with readelf. */
#define LIBREAC_SOVERSION 1

#define LIBREAC__STR(x)  #x
#define LIBREAC__XSTR(x) LIBREAC__STR(x)
#define LIBREAC_VERSION                       \
	LIBREAC__XSTR(LIBREAC_VERSION_MAJOR) "."  \
	LIBREAC__XSTR(LIBREAC_VERSION_MINOR) "."  \
	LIBREAC__XSTR(LIBREAC_VERSION_PATCH)

/* Comparable, so a floor is one #if and not a strcmp nobody writes. */
#define LIBREAC_VERSION_NUM (LIBREAC_VERSION_MAJOR * 10000 + \
                             LIBREAC_VERSION_MINOR * 100 + \
                             LIBREAC_VERSION_PATCH)
#define LIBREAC_VERSION_AT_LEAST(ma, mi, pa) \
	(LIBREAC_VERSION_NUM >= ((ma) * 10000 + (mi) * 100 + (pa)))

/* The version of the library actually linked, which is the one a header floor
 * cannot check: a consumer built against this header can run against another
 * build. Compare it with LIBREAC_VERSION when that matters. */
const char *reac_version(void);

#ifdef __cplusplus
}
#endif

#endif /* LIBREAC_REAC_H */
