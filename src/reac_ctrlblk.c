// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* The 32-byte control block and the scene transfer built on it. See
 * reac/reac_ctrlblk.h for the protocol, the licence reason and the
 * kernel-portability commitments this file is bound by. */

#include <reac/reac_ctrlblk.h>
#include <reac/reac.h>          /* REAC_SAMPLES_PER_PKT, REAC_RESOLUTION */
#include <reac/reac_encode.h>   /* reac_braid_encode — the layout oracle's encode side */
#include <string.h>

/* Frame offsets, shared by the parser and the builders. A REAC frame is
 * dst[6] src[6] ethertype[2] counter[2] type[2] block[32] audio... */
#define ETH_HDR    14
#define CNT_OFF    14
#define TYPE_OFF   16
#define AUDIO_OFF  50
#define DESC_WORD_HI 0x00
#define DESC_WORD_LO 0x7a   /* per-channel descriptor byte observed on the wire */

static inline void put_hdr(uint8_t *f, const uint8_t dst[6], const uint8_t src[6],
                           uint16_t counter, uint8_t t0, uint8_t t1)
{
	memcpy(f, dst, 6);
	memcpy(f + 6, src, 6);
	f[12] = 0x88; f[13] = 0x19;
	f[CNT_OFF] = (uint8_t)(counter & 0xff);
	f[CNT_OFF + 1] = (uint8_t)(counter >> 8);
	f[TYPE_OFF] = t0; f[TYPE_OFF + 1] = t1;
}

void reac_ctrl_block_cksum_stamp(uint8_t block[REAC_CTRL_BLOCK_LEN])
{
	unsigned s = 0;
	for (int i = 0; i < REAC_CTRL_BLOCK_LEN - 1; i++)
		s += block[i];
	block[REAC_CTRL_BLOCK_LEN - 1] = (uint8_t)((256 - (s & 0xff)) & 0xff);
}

void reac_ctrl_checksum_apply(uint8_t *frame)
{
	reac_ctrl_block_cksum_stamp(frame + REAC_CTRL_BLOCK_OFF);
}

int reac_ctrl_checksum_verify(const uint8_t *frame)
{
	unsigned s = 0;
	for (int i = REAC_CTRL_BLOCK_OFF; i < REAC_CTRL_BLOCK_END; i++)
		s += frame[i];
	return (s & 0xff) == 0 ? 0 : -1;
}

/* The nested record checksum sums to 0x80, not to 0. */
/* THE ROLAND DT1 CHECKSUM IS SEVEN BITS: the byte makes TAG..CKSUM sum to 0 mod 128
 * (1.7.0). The old rule — sum to 0x80 mod 256 — gave the same byte only while the
 * record's sum before the checksum had an even number of 128s in it, which every short
 * record in the corpus has; a longer one (a name) with an odd count was stamped with a
 * byte >= 0x80, which is not a MIDI data byte, and refused when it arrived. */
void reac_ctrl_record_cksum_stamp(uint8_t *rec, size_t n)
{
	unsigned s = 0;
	for (size_t i = 0; i + 1 < n; i++)
		s += rec[i];
	rec[n - 1] = (uint8_t)((0x80 - (s & 0x7f)) & 0x7f);
}

int reac_ctrl_record_cksum_verify(const uint8_t *rec, size_t n)
{
	unsigned s = 0;
	for (size_t i = 0; i < n; i++)
		s += rec[i];
	return ((s & 0x7f) == 0) ? 0 : -1;
}

/* ---- the scene push ------------------------------------------------------
 * Every step is the same 34-byte [type|block] shape: cd ea, then the block's
 * four header fields — link, segment, length, opcode — then the payload, block
 * checksum last. The whole transfer is ONE opcode (0x00, bulk) on link 1; what
 * changes step to step is the SEGMENT byte, which is why there is no op field
 * here. The box builds it the same way, from the same four fields.
 *
 * The length a step declares is its PAYLOAD length — the one place block[2:4]
 * counts payload rather than counting from block[4] — and those lengths are
 * exactly what sum to the declared total, so the three sizes and the total are
 * one fact, not four. A body whose lengths do not sum to what the first frame
 * declares leaves the box waiting for bytes that never come.
 *
 * Offsets are into the 34-byte [type|block] template, so block[k] is at k+2. */
#define SCENE_LINK_OFF        2   /* block[0]   the link                       */
#define SCENE_SEG_OFF         3   /* block[1]   FIRST / MIDDLE / LAST          */
#define SCENE_LEN_OFF         4   /* block[2:4] BE payload length              */
#define SCENE_OPCODE_OFF      6   /* block[4]   0x00, bulk, on every step      */
#define SCENE_PAY_OFF         7   /* block[5]   payload, MIDDLE and LAST       */
#define SCENE_HEAD_TOTAL_OFF  7   /* block[5:7] the total; FIRST's payload at
                                   * block[7], two bytes further on           */

int reac_ctrl_build_scene_step(uint8_t blk[34], const uint8_t *body, size_t n,
                               int step)
{
	if (!blk || !body || n != REAC_SCENE_BYTES)
		return -1;
	if (step < 0 || step >= REAC_SCENE_STEPS)
		return -1;

	memset(blk, 0, 34);
	blk[0] = 0xcd; blk[1] = 0xea;

	if (step == 0) {
		blk[SCENE_LINK_OFF] = REAC_LINK_CTRL;
		blk[SCENE_SEG_OFF]  = REAC_SEG_FIRST;
		blk[SCENE_OPCODE_OFF] = REAC_OP_BULK;
		blk[SCENE_LEN_OFF]     = (uint8_t)(REAC_SCENE_HEAD_BYTES >> 8);
		blk[SCENE_LEN_OFF + 1] = (uint8_t)(REAC_SCENE_HEAD_BYTES & 0xff);
		blk[SCENE_HEAD_TOTAL_OFF]     = (uint8_t)(REAC_SCENE_BYTES >> 8);
		blk[SCENE_HEAD_TOTAL_OFF + 1] = (uint8_t)(REAC_SCENE_BYTES & 0xff);
		memcpy(blk + SCENE_HEAD_TOTAL_OFF + 2, body, REAC_SCENE_HEAD_BYTES);
	} else if (step <= REAC_SCENE_CHUNKS) {
		size_t off = REAC_SCENE_HEAD_BYTES +
		             (size_t)(step - 1) * REAC_SCENE_CHUNK_BYTES;
		blk[SCENE_LINK_OFF] = REAC_LINK_CTRL;
		blk[SCENE_SEG_OFF]  = REAC_SEG_MIDDLE;
		blk[SCENE_OPCODE_OFF] = REAC_OP_BULK;
		blk[SCENE_LEN_OFF]     = (uint8_t)(REAC_SCENE_CHUNK_BYTES >> 8);
		blk[SCENE_LEN_OFF + 1] = (uint8_t)(REAC_SCENE_CHUNK_BYTES & 0xff);
		memcpy(blk + SCENE_PAY_OFF, body + off, REAC_SCENE_CHUNK_BYTES);
	} else {
		/* The final chunk fills the SAME 26-byte payload slot as every other one
		 * but declares only REAC_SCENE_TAIL_BYTES of it as body — the transfer
		 * ends mid-slot. The 12 bytes behind the body are a fixed trailer, not
		 * desk state: identical in every LAST frame of both the M-200i and the M-300
		 * establish captures (3/3 each; reac_ctrlblk.h documents them), so they
		 * are reproduced rather than zeroed. Zeroing still satisfies the declared
		 * length, but this box has punished "functionally equivalent" before. */
		static const uint8_t TAIL_TRAILER[12] = {
			0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
			0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
		};
		size_t off = REAC_SCENE_BYTES - REAC_SCENE_TAIL_BYTES;
		blk[SCENE_LINK_OFF] = REAC_LINK_CTRL;
		blk[SCENE_SEG_OFF]  = REAC_SEG_LAST;
		blk[SCENE_OPCODE_OFF] = REAC_OP_BULK;
		blk[SCENE_LEN_OFF]     = (uint8_t)(REAC_SCENE_TAIL_BYTES >> 8);
		blk[SCENE_LEN_OFF + 1] = (uint8_t)(REAC_SCENE_TAIL_BYTES & 0xff);
		memcpy(blk + SCENE_PAY_OFF, body + off, REAC_SCENE_TAIL_BYTES);
		memcpy(blk + SCENE_PAY_OFF + REAC_SCENE_TAIL_BYTES,
		       TAIL_TRAILER, sizeof TAIL_TRAILER);
	}

	reac_ctrl_block_cksum_stamp(blk + 2);
	return 0;
}

int reac_ctrl_scene_set_mac(uint8_t *body, size_t n, const uint8_t mac[6])
{
	if (!body || !mac || n != REAC_SCENE_BYTES)
		return -1;
	memcpy(body + REAC_SCENE_MAC_OFF, mac, 6);
	return 0;
}

int reac_ctrl_scene_build(uint8_t *body, size_t n, const uint8_t mac[6])
{
	if (!body || !mac || n != REAC_SCENE_BYTES)
		return -1;

	memset(body, 0, REAC_SCENE_BYTES);
	memcpy(body + REAC_SCENE_TAG_ID_OFF,   "1234", 4);
	memcpy(body + REAC_SCENE_TAG_SYSP_OFF, "SYSP", 4);
	memcpy(body + REAC_SCENE_TAG_SCEN_OFF, "SCEN", 4);
	memcpy(body + REAC_SCENE_MAC_OFF,      mac,    6);
	return 0;
}

/* ---- head-amp sensitivity ------------------------------------------------
 * One decibel per step over all 56 steps, -10 dBu at 0x00 down to -65 dBu at
 * 0x37, pad off. See reac/reac_ctrlblk.h for the sweep this rests on and for
 * what it replaced — a firmware-derived 56-entry curve whose three
 * duplicate-gain steps do not exist on the metal.
 *
 * Integer hundredths, not floats: this file is written to stay kernel-portable,
 * and a gain curve is exactly the place a float would sneak in. */
#define SENS_REF_CDB   REAC_HEADAMP_SENS_REF_CDB
#define SENS_STEP_CDB  REAC_HEADAMP_SENS_STEP_CDB
#define SENS_PAD_CDB   REAC_HEADAMP_PAD_CDB

int reac_headamp_sens_cdb(uint8_t value, int pad_on)
{
	if (value > REAC_HEADAMP_SENS_MAX)
		value = REAC_HEADAMP_SENS_MAX;
	return SENS_REF_CDB - (int)value * SENS_STEP_CDB + (pad_on ? SENS_PAD_CDB : 0);
}

uint8_t reac_headamp_sens_value_cdb(int cdb, int pad_on)
{
	/* Nearest step, then clamp. `want` is the GAIN asked for above step 0, so a
	 * sensitivity hotter than the box's minimum gain gives a negative want and
	 * must land on 0x00 — C's division truncates toward zero, which would round
	 * -150 to -1 and then clamp, so the negative case is taken first rather than
	 * left to the arithmetic. */
	int want = SENS_REF_CDB + (pad_on ? SENS_PAD_CDB : 0) - cdb;
	if (want <= 0)
		return 0;
	int step = (want + SENS_STEP_CDB / 2) / SENS_STEP_CDB;
	if (step > REAC_HEADAMP_SENS_MAX)
		step = REAC_HEADAMP_SENS_MAX;
	return (uint8_t)step;
}

/* Whole-dB wrappers. Exact, because the step IS a whole dB. */
int reac_headamp_sens_db(uint8_t value, int pad_on)
{
	int c = reac_headamp_sens_cdb(value, pad_on);
	return (c >= 0) ? (c + 50) / 100 : -((-c + 50) / 100);
}

uint8_t reac_headamp_sens_value(int db, int pad_on)
{
	return reac_headamp_sens_value_cdb(db * 100, pad_on);
}

static const char *const KIND_NAME[] = {
	"none", "filler", "scene_transfer", "master_hb", "master_announce",
	"grant", "headamp", "box_hb", "split_announce", "config_announce",
	"group_map", "record_fragment", "link2", "unknown_ctrl",
};

_Static_assert(sizeof KIND_NAME / sizeof KIND_NAME[0] == REAC_CTRL_UNKNOWN_CTRL + 1,
               "one KIND_NAME per enum reac_ctrl_kind, in order");

const char *reac_ctrl_kind_name(enum reac_ctrl_kind kind)
{
	unsigned i = (unsigned)kind;
	if (i >= sizeof KIND_NAME / sizeof KIND_NAME[0])
		return "?";
	return KIND_NAME[i];
}

/* The link-1 opcodes, in one place, so the classifier reads as the box's own
 * dispatch does and a new opcode is a row rather than another else-if. */
static enum reac_ctrl_kind kind_of_link1(uint8_t opcode)
{
	switch (opcode) {
	case REAC_OP_BULK:       return REAC_CTRL_SCENE_TRANSFER;
	case REAC_OP_SLOT_MAP:   return REAC_CTRL_MASTER_HB;
	case REAC_OP_GROUP_MAP:  return REAC_CTRL_GROUP_MAP;
	case REAC_OP_BOX_HB:     return REAC_CTRL_BOX_HB;
	case REAC_OP_DECL:
	case REAC_OP_DECL_ALT:
	case REAC_OP_DECL_OTHER: return REAC_CTRL_CONFIG_ANNOUNCE;
	default:                 return REAC_CTRL_UNKNOWN_CTRL;
	}
}

enum reac_ctrl_kind reac_ctrl_parse(const uint8_t *frame, size_t len,
                                    struct reac_ctrl_parsed *out)
{
	struct reac_ctrl_parsed scratch;
	if (!out)
		out = &scratch;      /* the header promises NULL is allowed */
	memset(out, 0, sizeof *out);
	if (len < AUDIO_OFF || frame[12] != 0x88 || frame[13] != 0x19) {
		out->kind = REAC_CTRL_NONE;
		return out->kind;
	}
	memcpy(out->dst, frame, 6);
	memcpy(out->src, frame + 6, 6);
	out->is_broadcast = (memcmp(frame, "\xff\xff\xff\xff\xff\xff", 6) == 0);
	out->counter = (uint16_t)(frame[CNT_OFF] | (frame[CNT_OFF + 1] << 8));

	const uint8_t *block = frame + REAC_CTRL_BLOCK_OFF;
	out->link    = block[0];
	out->seg     = block[1];
	out->blk_len = (uint16_t)((block[2] << 8) | block[3]);
	out->opcode  = block[4];

	const uint8_t t0 = frame[TYPE_OFF], t1 = frame[TYPE_OFF + 1];
	if (t0 == 0x00 && t1 == 0x00) {
		out->kind = REAC_CTRL_FILLER;
		return out->kind;
	}
	if (t0 == 0xcf && t1 == 0xea) {
		out->kind = REAC_CTRL_MASTER_ANNOUNCE;
		return out->kind;
	}
	if (t0 == 0xce && t1 == 0xea) {
		/* A splitter's announce — the split role's own frame type, unicast to
		 * the master ~1/s, block-checksummed like every announce (reac-aes67
		 * REAC-PROTOCOL.md §6/§10.1, source-derived from reacdriver). Never
		 * yet captured on our rig (§14.1: the last unmapped type), so this
		 * names the kind and nothing more — no field decoding until a real
		 * capture grounds the layout. */
		out->kind = REAC_CTRL_SPLIT_ANNOUNCE;
		return out->kind;
	}
	if (t0 != 0xcd || t1 != 0xea) {
		out->kind = REAC_CTRL_UNKNOWN_CTRL;
		return out->kind;
	}

	switch (out->link) {
	case REAC_LINK_CTRL:
		out->kind = kind_of_link1(out->opcode);
		break;
	case REAC_LINK_SECOND:
		out->kind = REAC_CTRL_LINK2;
		break;
	case REAC_LINK_RECORD:
		if (out->seg != REAC_SEG_SINGLE) {
			/* HALF a DT1 record. Its body concatenates with the other
			 * fragment's and the SysEx checksum closes only across both, so
			 * nothing inside it is read here: a tag lifted from a first
			 * fragment is a tag read out of a truncated record. */
			out->kind = REAC_CTRL_RECORD_FRAGMENT;
			break;
		}
		/* A record container. block[14] is the DT1 model-id low byte, block[15]
		 * the command and block[16:18] the register page. TAG 0x0101 is the
		 * console's preamp command — a live M-200 emits ~628 head-amp records
		 * per 14 grants, so a joining slave must not read a knob-turn as its
		 * grant. Every other tag (the join grant, box-ready, identity, the head
		 * mark) stays GRANT. */
		out->dt1_tag = (uint16_t)((block[16] << 8) | block[17]);
		if (block[14] == REAC_DT1_MODEL_LO && block[15] == REAC_DT1_CMD_DT1 &&
		    out->dt1_tag == REAC_DT1_TAG_HEADAMP) {
			out->kind  = REAC_CTRL_HEADAMP;
			out->ch    = block[18];
			out->param = block[19];
			out->value = block[20];
		} else {
			out->kind = REAC_CTRL_GRANT;
		}
		break;
	default:
		out->kind = REAC_CTRL_UNKNOWN_CTRL;
		break;
	}
	return out->kind;
}

/* See the header. The SysEx runs block[9 .. 9+block[8]); its last two bytes are
 * the Roland checksum and 0xf7. For an identity record the command is at
 * block[15], the register page (0x0500) at block[16:18], the address low half at
 * block[18:20], and the payload from block[20] up to the checksum. */
int reac_ctrl_identity_reply(const uint8_t *frame, size_t len, uint16_t *addr_lo,
                             const uint8_t **payload, size_t *payload_len)
{
	if (!frame || !addr_lo || !payload || !payload_len)
		return -1;
	struct reac_ctrl_parsed p;
	if (reac_ctrl_parse(frame, len, &p) != REAC_CTRL_GRANT)
		return 0;                       /* not a single DT1 record container */
	if (p.dt1_tag != REAC_DT1_TAG_IDENTITY)
		return 0;
	const uint8_t *block = frame + REAC_CTRL_BLOCK_OFF;
	if (block[14] != REAC_DT1_MODEL_LO || block[15] != REAC_DT1_CMD_DT1)
		return 0;                       /* an RQ1 poll (0x11), or not a DT1 */
	unsigned sysex_len = block[8];
	/* Preamble(6)+cmd(1)+tag(2)+addr(2)+cksum(1)+f7(1) = 13 with no payload; a
	 * real reply carries at least one payload byte, and the SysEx must fit the
	 * 32-byte block starting at block[9]. */
	if (sysex_len < 14 || (unsigned)(9 + sysex_len) > REAC_CTRL_BLOCK_LEN)
		return 0;
	if (block[9] != 0xf0 || block[9 + sysex_len - 1] != 0xf7)
		return 0;
	/* BOTH CHECKSUMS, the way every other control frame is judged: a reply that
	 * fails either is corrupt, and a corrupt reply is not evidence of the box's
	 * firmware. The OUTER one closes the 32-byte block; the INNER (sum-to-0x80)
	 * runs from the TAG at block[16] to the record checksum just before the f7. */
	if (reac_ctrl_checksum_verify(frame) != 0)
		return 0;
	if (reac_ctrl_record_cksum_verify(&block[16], (size_t)sysex_len - 8) != 0)
		return 0;
	*addr_lo = (uint16_t)((block[18] << 8) | block[19]);
	*payload = &block[20];
	*payload_len = (size_t)sysex_len - 13;
	return 1;
}

/* See the header. The RQ1 is the identity reply's mirror image: the same Roland
 * header and TAG, command 0x11, the address low half at block[18:20], ONE size byte
 * at block[20], the record checksum and the f7 - a SysEx of exactly 14 bytes. */
int reac_ctrl_identity_request(const uint8_t *frame, size_t len, uint16_t *addr_lo,
                               uint8_t *size)
{
	if (!frame || !addr_lo || !size)
		return -1;
	struct reac_ctrl_parsed p;
	if (reac_ctrl_parse(frame, len, &p) != REAC_CTRL_GRANT)
		return 0;                       /* not a single link-4 record container */
	if (p.dt1_tag != REAC_DT1_TAG_IDENTITY)
		return 0;
	const uint8_t *block = frame + REAC_CTRL_BLOCK_OFF;
	if (block[14] != REAC_DT1_MODEL_LO || block[15] != REAC_DT1_CMD_RQ1)
		return 0;                       /* a DT1 (a reply or a set), not a poll */
	if (block[8] != 14 || block[9] != 0xf0 || block[9 + 14 - 1] != 0xf7)
		return 0;
	if (reac_ctrl_checksum_verify(frame) != 0)
		return 0;                       /* a corrupt poll is not a question */
	if (reac_ctrl_record_cksum_verify(&block[16], 6) != 0)
		return 0;                       /* TAG(2) addr(2) size(1) cksum(1) */
	*addr_lo = (uint16_t)((block[18] << 8) | block[19]);
	*size = block[20];
	return 1;
}

/* box-width frame length for n_ch inputs */
size_t reac_ctrl_box_frame_len(int n_ch)
{
	return (size_t)AUDIO_OFF + (size_t)n_ch * REAC_SAMPLES_PER_PKT * REAC_RESOLUTION + 2;
}

/* The braided audio region of every box->master frame that carries audio — the
 * upstream FILLER, the broadcast presence-flood AND the cold-connect, because on
 * a real box that region varies every frame (it is live input, NOT static
 * inventory). Slot placement is plain ascending; a real M-5000 expects exactly
 * this from a box's return.
 *
 * The loop itself moved to libreac on 2026-07-29 as reac_braid_encode()
 * (<reac/reac_encode.h>): it was byte-for-byte the same loop as the downstream
 * encoder's, which is the point — the braid is the REAC wire format in BOTH
 * directions, and it is the
 * exact inverse of reac_upstream_decode(). What stayed here is everything the
 * layout is not: the 32-byte control block, its two nested checksums, the
 * box-model matrix and the frame envelope, all of which are handshake state
 * owned by the role FSM. Passing n_ch as both the frame width and the plane
 * count preserves the pre-move behaviour exactly (this builder is always given
 * one plane per box input).
 */

/* ---- FIXED box-model matrix (byte-verified real announce blocks) ----
 * Role decides authority (docs/REAC-BOX-STATE-DIAGRAM.md): as a SLAVE (we ARE a
 * stagebox) this matrix is LAW — we pick a row and emit its announce verbatim. As
 * a MASTER (we ARE a mixer) the box's announce on the wire is the truth and this
 * matrix is only a default. Each row is a real box's captured config-announce
 * (selector byte = displayed model family; sum mod 256 == 0 with its trailing
 * check byte), plus, for the 0x84 family, the identity record that names the
 * exact model. All blocks byte-matched to matrix-m200/m5000-s1608 / -s0808. */
static const struct reac_box_model BOX_CATALOGUE[] = {
	{ .token = "s1608", .display = "S-1608 (16 in / 8 out)", .in_ch = 16, .out_ch = 8,
	  .selector = 0x82, .headamp_strap = 0x02, .origin = REAC_BOX_CAPTURED,
	  .identity_shape = REAC_BOX_IDENTITY_ROLAND,
	  .fw_milli = 2200, .reac_major = 2, .reac_minor = 3, .reac_patch = 2,
	  .config_block = {
		0x01, 0x03, 0x00, 0x10, 0x82, 0x00, 0x00, 0x02,
		0x02, 0x02, 0x02, 0x02, 0x01, 0x01, 0x03, 0x03,
		0x03, 0x03, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4c },
	  .has_identity_record = 0,   /* named by the declaration's constant */
	  .cc0014 = {
		0x04, 0x03, 0x00, 0x14, 0x00, 0x02, 0x00, 0xfe,
		0x0f, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x01, 0x00, 0x06, 0x00, 0x01, 0x00, 0x78, 0xf7,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
	  .cc0013 = {
		0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe,
		0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x03, 0x02, 0x00, 0x01, 0x00, 0x7a, 0xf7, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 },
	  .cc0016 = {
		0x04, 0x03, 0x00, 0x16, 0x00, 0x02, 0x00, 0xfe,
		0x11, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00,
		0x77, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc },
	  .cc001a = {
		0x04, 0x03, 0x00, 0x1a, 0x00, 0x02, 0x00, 0xfe,
		0x15, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x02,
		0x00, 0x03, 0x00, 0x02, 0x6e, 0xf7, 0x00, 0xf4 },
	},
	{ .token = "s0808", .display = "S-0808 (8 in / 8 out)", .in_ch = 8, .out_ch = 8,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_CAPTURED,
	  .identity_shape = REAC_BOX_IDENTITY_ROLAND, .name = "S-0808",
	  .fw_milli = 1003, .reac_major = 1, .reac_minor = 0, .reac_patch = 0,
	  .config_block = {
		0x01, 0x03, 0x00, 0x10, 0x84, 0x00, 0x00, 0x00,
		0x02, 0x02, 0x01, 0x01, 0x03, 0x03, 0x03, 0x03,
		0x03, 0x03, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a },
	  .has_identity_record = 1,   /* the 0x84 constant needs the name */
	  .identity_first = {
		0x04, 0x01, 0x00, 0x1b, 0x00, 0x02, 0x00, 0xfe,
		0x16, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x10, 0x00, 0x01, 0x53, 0x2d, 0x30,   /* "S-0" */
		0x38, 0x30, 0x38, 0x00, 0x00, 0x00, 0x00, 0x05 },  /* "808" */
	  .cc0014 = {         /* 0014/0013 match the S-1608's (model-generic so far) */
		0x04, 0x03, 0x00, 0x14, 0x00, 0x02, 0x00, 0xfe,
		0x0f, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x01, 0x00, 0x06, 0x00, 0x01, 0x00, 0x78, 0xf7,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
	  .cc0013 = {
		0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe,
		0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x03, 0x02, 0x00, 0x01, 0x00, 0x7a, 0xf7, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 },
	  .cc0016 = {         /* S-0808's inventory differs from S-1608's */
		0x04, 0x03, 0x00, 0x16, 0x00, 0x02, 0x00, 0xfe,
		0x11, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03,
		0x77, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc },
	  .cc001a = {
		0x04, 0x03, 0x00, 0x1a, 0x00, 0x02, 0x00, 0xfe,
		0x15, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00, 0x74, 0xf7, 0x00, 0xf4 },
	  .identity_last = {
		0x04, 0x02, 0x00, 0x0d, 0x00, 0x02, 0x00, 0xfe,
		0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1a,
		0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xd4 } },
	/* S-4000S — also 0x84 family but sends NO identity record (0x84's DEFAULT
	 * desk label IS "S-4000S"). Its config descriptor + 0016/001a
	 * inventory are distinct. Byte-verified from a real S-4000S cold boot on an
	 * M-5000 (s4000s-coldboot-m5000-2026-07-12, box c4:06:80). NOTE: captured on
	 * OHRCA (frames +2 CRC trailer); the control blocks below are generation-
	 * independent, but emulating on an OHRCA desk needs the upstream +2 (W4). */
	{ .token = "s4000s", .display = "S-4000S-3208 (32 in / 8 out)", .in_ch = 32, .out_ch = 8,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_CAPTURED,
	  .identity_shape = REAC_BOX_IDENTITY_ROLAND,
	  .fw_milli = 2500, .reac_major = 2, .reac_minor = 1, .reac_patch = 2,
	  /* The model tail this chassis carries after the port table — the one row
	   * in the corpus whose tail is not all zero, and the reason the tail is a
	   * declared field rather than an assumption. */
	  .tail = { 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00 },
	  .config_block = {
		0x01, 0x03, 0x00, 0x10, 0x84, 0x00, 0x00, 0x00,
		0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
		0x01, 0x01, 0x03, 0x03, 0x00, 0x03, 0x00, 0x00,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4c },
	  .has_identity_record = 0,   /* the 0x84 constant already reads S-4000S */
	  .cc0014 = {
		0x04, 0x03, 0x00, 0x14, 0x00, 0x02, 0x00, 0xfe,
		0x0f, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x01, 0x00, 0x06, 0x00, 0x01, 0x00, 0x78, 0xf7,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
	  .cc0013 = {
		0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe,
		0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x03, 0x02, 0x00, 0x01, 0x00, 0x7a, 0xf7, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 },
	  .cc0016 = {
		0x04, 0x03, 0x00, 0x16, 0x00, 0x02, 0x00, 0xfe,
		0x11, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x00, 0x00, 0x02, 0x05, 0x00, 0x00,
		0x74, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc },
	  .cc001a = {
		0x04, 0x03, 0x00, 0x1a, 0x00, 0x02, 0x00, 0xfe,
		0x15, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x02,
		0x00, 0x01, 0x00, 0x02, 0x70, 0xf7, 0x00, 0xf4 },
	},

	/* ---- DERIVED ROWS, UNVERIFIED — models nobody in this project has ever put
	 * on a wire (2026-09-17). The S-0816, S-2416, S-4000D and S-4000M are real
	 * Roland models taken from their spec sheets; none has been captured here.
	 * The FreeREAC rows are ours. They carry NO captured bytes, because there are none: a row
	 * is its declared facts and every block it emits is synthesised from them by
	 * reac_box_synth.c, whose licence is that the same generator reproduces the
	 * three rows above byte for byte (tests/test_box_table.c arm 1).
	 *
	 * BEING IN THIS TABLE IS NOT A CLAIM THAT A ROLAND DESK ACCEPTS THEM. The
	 * widths are what the product names say; the declaration's tail is zero
	 * because no capture says otherwise, and the S-4000S above is the proof that
	 * a tail CAN be non-zero. What a real mixer does with one of these rows is an
	 * open question with a rig step behind it (the spec's §9). ---- */

	/* ---- THE S-4000S's OTHER STRAP, LIVE ON TWO WIRES 2026-09-17 ----
	 *
	 * Its chassis is labelled S-4000H, and a real M-200 driving it displays
	 * "S-4000S, 08 in / 32 out, fw 2.500, REAC 2.102" (the operator read that off
	 * the desk the same day). Which is right: the 0x84 family's DEFAULT label IS
	 * S-4000S, this box sends no name record, and so a desk can only call it
	 * that. The token and the display follow the wire; the H on the front panel
	 * is a chassis label and not a REAC identity.
	 *
	 * THE DECLARATION IS CAPTURED, byte for byte — box 00:40:ab:c4:25:80 alone on
	 * VLAN 13 with this daemon mastering it (vlan13-0832.pcap t=+1.4579, the
	 * file's one config-announce): 8 OUTPUT groups first, then two groups marked
	 * 0x00 (its 8 inputs, reac_ports.h), then two empty. Its tail is the
	 * S-4000S-3208's byte for byte, which is what says one chassis is underneath
	 * both straps. THIS ROW WAS A 32/8-SHAPED GUESS UNTIL THAT FRAME ARRIVED.
	 *
	 * THE IDENTITY PAGE IS CAPTURED TOO, from the power-cycle on that M-200
	 * (m200-s4000h-coldboot.pcap t=+57.438, the file's only 0016/001a): firmware
	 * "2500" and REAC 0000:0002:0001:0002 = 2.102, BYTE-IDENTICAL to the
	 * S-4000S-3208's records, which is the same chassis answering. It matches
	 * what the M-200 displays for this box — S-4000S, 08 in / 32 out, fw 2.500,
	 * REAC 2.102 — and the label comes from the 0x84 selector because the box
	 * sends no name record at all. (The earlier 60 s capture of the same pair,
	 * m200-s4000h-enrol.pcap, holds none of this: it is pure steady state, and
	 * reading a session already up as an enrolment is how an absent identity
	 * page gets mistaken for a box that has none.)
	 *
	 * ITS RETURN IS 8 CHANNELS WHEN GRANTED: 217 905 frames of 340 B on that
	 * M-200, its declared inputs. The 1204 B (32-channel) frames it sent US are
	 * what an UNGRANTED box floods at — a state, not a chassis width, and reading
	 * them as one is the mistake this row exists to end. */
	{ .token = "s4000s-0832", .display = "S-4000S-0832 (8 in / 32 out)",
	  .in_ch = 8, .out_ch = 32,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_CAPTURED,
	  .identity_shape = REAC_BOX_IDENTITY_ROLAND,
	  .port_layout = REAC_BOX_PORTS_SPLIT_OUT_FIRST,
	  .fw_milli = 2500, .reac_major = 2, .reac_minor = 1, .reac_patch = 2,
	  .tail = { 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00 },
	  .config_block = {
		0x01, 0x03, 0x00, 0x10, 0x84, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
		0x00, 0x00, 0x03, 0x03, 0x00, 0x03, 0x00, 0x00,
		0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x56 },
	  .has_identity_record = 0,   /* the 0x84 constant already reads S-4000S,
	                               * which is what the M-200 displays */
	  .cc0014 = {                 /* captured from THIS box, and byte-identical to
	                               * the S-1608's: a fourth model saying the two
	                               * JOIN records are the table's constants */
		0x04, 0x03, 0x00, 0x14, 0x00, 0x02, 0x00, 0xfe,
		0x0f, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x01, 0x00, 0x06, 0x00, 0x01, 0x00, 0x78, 0xf7,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 },
	  .cc0013 = {
		0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe,
		0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x03, 0x02, 0x00, 0x01, 0x00, 0x7a, 0xf7, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02 },
	  .cc0016 = {        /* firmware "2500", coldboot t=+57.438 */
		0x04, 0x03, 0x00, 0x16, 0x00, 0x02, 0x00, 0xfe,
		0x11, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x00, 0x00, 0x02, 0x05, 0x00, 0x00,
		0x74, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc },
	  .cc001a = {        /* REAC 0000:0002:0001:0002 = 2.102, same frame */
		0x04, 0x03, 0x00, 0x1a, 0x00, 0x02, 0x00, 0xfe,
		0x15, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
		0x05, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x02,
		0x00, 0x01, 0x00, 0x02, 0x70, 0xf7, 0x00, 0xf4 },
	},

	/* The operator named these two as the models we have never seen. Their
	 * identity is OURS: a FreeREAC name, this daemon's own firmware number, and
	 * REAC major 9, which no Roland box has ever sent. */
	/* UNVERIFIED: a real Roland S-0816 (spec sheet, no capture). */
	{ .token = "s0816", .display = "S-0816 (8 in / 16 out)", .in_ch = 8, .out_ch = 16,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_DERIVED,
	  .identity_shape = REAC_BOX_IDENTITY_FREEREAC,
	  .has_identity_record = 1, .name = "FR-0816",
	  .fw_milli = 1014, .reac_major = 9, .reac_minor = 0, .reac_patch = 14 },
	{ .token = "s2416", .display = "S-2416 (24 in / 16 out)", .in_ch = 24, .out_ch = 16,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_DERIVED,
	  .identity_shape = REAC_BOX_IDENTITY_FREEREAC,
	  .has_identity_record = 1, .name = "FR-2416",
	  .fw_milli = 1014, .reac_major = 9, .reac_minor = 0, .reac_patch = 14 },

	/* The S-4000 family's other members, by what their names declare: D is
	 * outputs only, M is inputs only, H is symmetric. */
	{ .token = "s4000d", .display = "S-4000D (0 in / 32 out)", .in_ch = 0, .out_ch = 32,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_DERIVED,
	  .identity_shape = REAC_BOX_IDENTITY_FREEREAC,
	  .has_identity_record = 1, .name = "FR-4000D",
	  .fw_milli = 1014, .reac_major = 9, .reac_minor = 0, .reac_patch = 14 },
	{ .token = "s4000m", .display = "S-4000M (32 in / 0 out)", .in_ch = 32, .out_ch = 0,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_DERIVED,
	  .identity_shape = REAC_BOX_IDENTITY_FREEREAC,
	  .has_identity_record = 1, .name = "FR-4000M",
	  .fw_milli = 1014, .reac_major = 9, .reac_minor = 0, .reac_patch = 14 },
	/* ---- THE EXPERIMENT (operator, 2026-09-17: "test if we can emulate a 40
	 * channels input or output box"). No Roland model is behind these. 40 is the
	 * AUDIO FABRIC's full width and it is not 48: the port table spans twelve
	 * 4-channel slots = 48 channels, but the downstream frame carries 40 slots
	 * (REAC_AUDIO_FABRIC_SLOTS), so 40/0 and 0/40 are the widest rows the fabric
	 * can actually carry and 20/20 is the widest symmetric one. A 40-wide box is a
	 * BOX (operator ruling 2026-09-25, REAC_BOX_MAX_CHANNELS): its 1492 B return is
	 * told from a desk's downstream by direction and role, never by width. ---- */
	{ .token = "fr4000", .display = "FreeREAC 40 in / 0 out", .in_ch = 40, .out_ch = 0,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_DERIVED,
	  .identity_shape = REAC_BOX_IDENTITY_FREEREAC,
	  .has_identity_record = 1, .name = "FR-4000",
	  .fw_milli = 1014, .reac_major = 9, .reac_minor = 0, .reac_patch = 14 },
	{ .token = "fr0040", .display = "FreeREAC 0 in / 40 out", .in_ch = 0, .out_ch = 40,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_DERIVED,
	  .identity_shape = REAC_BOX_IDENTITY_FREEREAC,
	  .has_identity_record = 1, .name = "FR-0040",
	  .fw_milli = 1014, .reac_major = 9, .reac_minor = 0, .reac_patch = 14 },
	{ .token = "fr2020", .display = "FreeREAC 20 in / 20 out", .in_ch = 20, .out_ch = 20,
	  .selector = 0x84, .headamp_strap = 0x00, .origin = REAC_BOX_DERIVED,
	  .identity_shape = REAC_BOX_IDENTITY_FREEREAC,
	  .has_identity_record = 1, .name = "FR-2020",
	  .fw_milli = 1014, .reac_major = 9, .reac_minor = 0, .reac_patch = 14 },
};

const struct reac_box_model *reac_box_catalogue(size_t *count)
{
	if (count) *count = sizeof(BOX_CATALOGUE) / sizeof(BOX_CATALOGUE[0]);
	return BOX_CATALOGUE;
}

const struct reac_box_model *reac_box_catalogue_by_token(const char *token)
{
	size_t n = sizeof(BOX_CATALOGUE) / sizeof(BOX_CATALOGUE[0]);
	for (size_t i = 0; i < n; i++)
		if (token && strcmp(BOX_CATALOGUE[i].token, token) == 0)
			return &BOX_CATALOGUE[i];
	return NULL;
}

/* Map an input width to its matrix row (each verified width is one model). Falls
 * back to S-1608 for widths not in the matrix so the pure builders never fault.
 *
 * A WIDTH NAMES ONLY A CAPTURED ROW (2026-09-17). The derived rows exist so a
 * model nobody has seen can be ASKED FOR by token; letting a width reach one
 * would make an experiment row answer for a real box on a real wire, which is
 * the guess this fixed matrix exists to refuse. */
const struct reac_box_model *reac_box_catalogue_by_width(int in_ch)
{
	size_t n = sizeof(BOX_CATALOGUE) / sizeof(BOX_CATALOGUE[0]);
	for (size_t i = 0; i < n; i++)
		if (BOX_CATALOGUE[i].in_ch == in_ch &&
		    BOX_CATALOGUE[i].origin == REAC_BOX_CAPTURED)
			return &BOX_CATALOGUE[i];
	return &BOX_CATALOGUE[0];   /* default: S-1608 */
}

const struct reac_box_model *reac_box_catalogue_match(const uint8_t *frame, size_t len)
{
	/* Recognize the connected box's MODEL from its config-announce
	 * (link 1, opcode 0x82 / 0x84 / 0x80) by matching the 32-byte descriptor
	 * block against the
	 * fixed matrix. Each row's config_block is unique (selector + descriptor:
	 * S-1608 0x82; S-0808 / S-4000S both 0x84 but distinct descriptors), so an
	 * exact block match uniquely names the model. NULL = not a config-announce,
	 * or no known model -> caller falls back to the frame's own descriptor/width. */
	if (len < REAC_CTRL_BLOCK_OFF + 32)               return NULL;
	if (frame[12] != 0x88 || frame[13] != 0x19)       return NULL;   /* 0x8819 */
	if (frame[16] != 0xcd || frame[17] != 0xea)       return NULL;   /* cdea   */
	struct reac_ctrl_parsed p;
	if (reac_ctrl_parse(frame, len, &p) != REAC_CTRL_CONFIG_ANNOUNCE)
		return NULL;
	/* MATCH AGAINST THE SYNTHESISED DECLARATION, not the stored one: a DERIVED
	 * row has no stored bytes at all, and an all-zero array would match nothing
	 * while reading exactly like a row that simply never appears on a wire. The
	 * synthesis is byte-identical to the captured bytes for every captured row
	 * (tests/test_box_table.c arm 1), so this recognises the three real boxes
	 * exactly as before AND names an S-0816 the first time one is heard. */
	size_t n; const struct reac_box_model *t = reac_box_catalogue(&n);
	for (size_t i = 0; i < n; i++) {
		uint8_t blk[32];
		if (reac_box_model_block(&t[i], REAC_BOX_BLOCK_CONFIG, blk) != 1)
			continue;
		if (memcmp(frame + REAC_CTRL_BLOCK_OFF, blk, 32) == 0)
			return &t[i];
	}
	return NULL;
}

/* ---- The control-frame scaffold + descriptor table ------------------------
 *
 * Every frame reac-pw emits is the same six-step ritual: zero the frame, stamp
 * the ethernet + REAC header, lay the 32-byte control block [18:50], optionally
 * place braided audio at [50:], stamp the checksums, write the C2 EA end marker.
 * What differs between frames is only WHERE the block comes from, whether audio
 * rides along, how wide the frame is and which checksums apply — so those four
 * axes are a TABLE ROW and the ritual is one function. Adding a control frame is
 * a row in CTRL_FRAMES[], not another copied builder.
 *
 * The public builders stay exactly what they were on the wire: this is a pure
 * refactor, byte-for-byte (the goldens are the oracle). */

/* Where a row's 32-byte control block comes from. The BLOCK_* names that select
 * a box-model member are resolved by ctrl_model_block(), so a row names the
 * member and the compiler checks it — no offsets, no casts. */
enum ctrl_block {
	BLOCK_ZERO = 0,   /* left zero — the broadcast presence-flood          */
	BLOCK_DESC,       /* the 00 7a per-slot descriptor — upstream FILLER   */
	BLOCK_TMPL,       /* the row's own literal template                    */
	BLOCK_CONFIG,     /* matrix: config-announce   cdea 01 03 0010         */
	BLOCK_IDENT_FIRST,/* matrix: identity record, link 4 FIRST fragment    */
	BLOCK_CC0014,     /* matrix: cold-connect      cdea 04 03 0014         */
	BLOCK_CC0013,     /* matrix: cold-connect      cdea 04 03 0013         */
	BLOCK_CC0016,     /* matrix: cold-connect      cdea 04 03 0016         */
	BLOCK_CC001A,     /* matrix: cold-connect      cdea 04 03 001a         */
	BLOCK_IDENT_LAST, /* matrix: identity record, link 4 LAST fragment     */
};

/* Frame width. A box->master frame is 50 + 36*width + 2; a master->box frame is
 * the fixed downstream width. */
enum ctrl_len {
	LEN_ARG_WIDTH = 0,   /* the caller's n_ch (validated: even, 2..40)     */
	LEN_MODEL_WIDTH,     /* the matrix row's input width                   */
	LEN_DOWNSTREAM,      /* REAC_FRAME_BYTES (master direction)            */
};

/* Which models emit this frame at all: a row names the matrix flag and
 * ctrl_gate_ok() reads it. Both identity fragments name the SAME flag, because
 * they are one record and half of it is not a message. */
enum ctrl_gate {
	GATE_ALWAYS = 0,
	GATE_HAS_IDENTITY,
};

/* Checksum policy. CKSUM_RECORD means the block carries a Roland DT1 record,
 * whose INNER (sum-to-0x80) checksum lies INSIDE the OUTER (sum-to-0) block
 * checksum — see ctrl_finish() for why the order is the row's whole story. */
enum ctrl_cksum {
	CKSUM_NONE = 0,   /* emitted raw (byte-verified blocks, FILLER)        */
	CKSUM_BLOCK,      /* the OUTER block checksum at [49]                  */
	CKSUM_RECORD,     /* an INNER DT1 record, then the OUTER block         */
};

struct ctrl_frame {
	uint8_t type0, type1;      /* the frame type word at [16:18]            */
	uint8_t block;             /* enum ctrl_block — the block's source      */
	const uint8_t *tmpl;       /* BLOCK_TMPL: the literal block bytes       */
	uint8_t arg_off, arg_len;  /* caller-supplied bytes, block-relative     */
	uint8_t rec_off, rec_len;  /* CKSUM_RECORD: the DT1 record, block-rel.  */
	uint8_t cksum;             /* enum ctrl_cksum                           */
	uint8_t len;               /* enum ctrl_len                             */
	uint8_t gate;              /* enum ctrl_gate                            */
	uint8_t audio;             /* place braided audio at [50:]              */
};

/* The box heartbeat's control block: cdea 01 03 0001, selector 0x81 keep-alive
 * (0x00 is the explicit disconnect). Checksum byte 0x7a on the wire. */
static const uint8_t TMPL_BOX_HB[REAC_CTRL_BLOCK_LEN] = {
	0x01, 0x03, 0x00, 0x01, 0x81,
};

/* The head-amp record container, byte-truthed against a live M-200
 * (m200-headamp-re/ctl2.pcap): cdea 04 03, BE len 0x0013, the f0 41 0a Roland
 * DT1 preamble (block[8] is the preamble length echo, oplen - 5), the 12 12
 * record marker and TAG 01 01 = head-amp. The three zero bytes at block[18:21]
 * are the CH PARAM VALUE window the caller fills; block[21] is the record's
 * INNER checksum, stamped by the scaffold; block[22] is the f7 terminator. */
static const uint8_t TMPL_HEADAMP[REAC_CTRL_BLOCK_LEN] = {
	0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe,
	0x13 - 5, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x12,
	0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xf7,
};
#define HEADAMP_ARG_OFF 18   /* CH PARAM VALUE, block-relative (frame [36:39]) */
#define HEADAMP_ARG_LEN  3
#define HEADAMP_REC_OFF 16   /* TAG..CKSUM,      block-relative (frame [34:40]) */
#define HEADAMP_REC_LEN  6

/* This scaffold's block vocabulary -> the model table's own. Two enums because
 * they answer two questions: which block a TABLE ROW of this builder wants, and
 * which block a MODEL emits. -1 is "not a matrix block at all". */
static enum reac_box_block ctrl_block_to_box_block(enum ctrl_block b)
{
	switch (b) {
	case BLOCK_CONFIG:      return REAC_BOX_BLOCK_CONFIG;
	case BLOCK_IDENT_FIRST: return REAC_BOX_BLOCK_IDENT_FIRST;
	case BLOCK_CC0014:      return REAC_BOX_BLOCK_CC0014;
	case BLOCK_CC0013:      return REAC_BOX_BLOCK_CC0013;
	case BLOCK_CC0016:      return REAC_BOX_BLOCK_CC0016;
	case BLOCK_CC001A:      return REAC_BOX_BLOCK_CC001A;
	case BLOCK_IDENT_LAST:  return REAC_BOX_BLOCK_IDENT_LAST;
	default:                return (enum reac_box_block)-1;
	}
}

static int ctrl_gate_ok(const struct reac_box_model *m, enum ctrl_gate g)
{
	switch (g) {
	case GATE_HAS_IDENTITY: return m->has_identity_record;
	default:             return 1;
	}
}

/* Lay a row's 32-byte control block [18:50] over `frame`, then overwrite the
 * row's argument window with the caller's bytes. The block is zeroed first, so
 * this is safe over an already-built frame: the audio [50:], the counter and the
 * ethernet header are untouched. */
static void ctrl_lay_block(uint8_t *frame, const struct ctrl_frame *f,
                           const struct reac_box_model *m, const uint8_t *args)
{
	uint8_t *block = frame + REAC_CTRL_BLOCK_OFF;
	uint8_t gen[REAC_CTRL_BLOCK_LEN];

	memset(block, 0, REAC_CTRL_BLOCK_LEN);
	switch ((enum ctrl_block)f->block) {
	case BLOCK_ZERO:
		break;
	case BLOCK_DESC:
		for (int k = 0; k < REAC_CTRL_BLOCK_LEN / 2; k++) {
			block[2 * k]     = DESC_WORD_HI;
			block[2 * k + 1] = DESC_WORD_LO;
		}
		break;
	case BLOCK_TMPL:
		memcpy(block, f->tmpl, REAC_CTRL_BLOCK_LEN);
		break;
	default:
		/* SYNTHESISED, never the row's stored array: that array is the ORACLE
		 * the generator is tested against, and a DERIVED row has none. Reading
		 * it here would put 32 zero bytes on the wire for every model nobody
		 * has captured — a frame that looks built and declares nothing. */
		if (reac_box_model_block(m, ctrl_block_to_box_block(
		                             (enum ctrl_block)f->block), gen) == 1)
			memcpy(block, gen, REAC_CTRL_BLOCK_LEN);
		break;
	}
	if (args && f->arg_len)
		memcpy(block + f->arg_off, args, f->arg_len);
}

/* THE CHECKSUM ORDER, MADE STRUCTURAL.
 *
 * An op-0403 record carries a Roland DT1 checksum (INNER, sum-to-0x80) INSIDE
 * the REAC control block's own checksum (OUTER, sum-to-0). The inner byte is one
 * of the bytes the outer sum covers, so it MUST be stamped first — a record
 * finished with only the block helper, or with the block helper first, looks
 * perfect on the wire and the box rejects it.
 *
 * This function is the only place in reac_ctrl that stamps either checksum, and
 * CKSUM_RECORD falls through into CKSUM_BLOCK. A table row therefore cannot ask
 * for the outer checksum alone on a frame that carries a record, and cannot ask
 * for them in the wrong order: the order is not a convention a builder has to
 * remember, it is the only path through the switch. */
static void ctrl_finish(uint8_t *frame, const struct ctrl_frame *f)
{
	switch ((enum ctrl_cksum)f->cksum) {
	case CKSUM_RECORD:
		reac_ctrl_record_cksum_stamp(frame + REAC_CTRL_BLOCK_OFF + f->rec_off,
		                             f->rec_len);
		/* fall through - the outer checksum covers the byte just stamped */
	case CKSUM_BLOCK:
		reac_ctrl_block_cksum_stamp(frame + REAC_CTRL_BLOCK_OFF);
		break;
	case CKSUM_NONE:
		break;
	}
}

/* The six-step ritual, once. Returns the frame length, or 0 when the row is not
 * emitted for this model / the width is not a real box width. */
static size_t ctrl_emit_as(uint8_t *out, const struct ctrl_frame *f,
                           const struct reac_box_model *model,
                           const uint8_t dst[6], const uint8_t src[6],
                           uint16_t counter, int n_ch, const uint8_t *args,
                           float *const *planar, int ns)
{
	/* A BOX FRAME IS A BOX WIDTH: even, 2..40 (reac_box_width_ok) — the braid packs
	 * channel PAIRS, and a box may fill the whole fabric (operator ruling
	 * 2026-09-25). Rows sized from the matrix carry a verified width already; a
	 * model handed in brings its width in n_ch and is checked below. */
	if (f->len == LEN_ARG_WIDTH && !reac_box_width_ok(n_ch))
		return 0;
	if (f->len != LEN_DOWNSTREAM && (model || f->len == LEN_MODEL_WIDTH) &&
	    !reac_box_width_ok(n_ch))
		return 0;   /* a width-keyed row too: 41 must not quietly become an S-1608 */

	/* THE ROW IS THE CALLER'S WHEN THE CALLER HAS ONE. A width can only ever
	 * name a captured model (reac_box_catalogue_by_width answers for those
	 * alone), so a box-role daemon declaring a derived row passes it here; every
	 * existing caller passes NULL and keeps the width-keyed behaviour exactly. */
	const struct reac_box_model *m = model ? model
	                                       : reac_box_catalogue_by_width(n_ch);
	if (!ctrl_gate_ok(m, (enum ctrl_gate)f->gate))
		return 0;

	/* A ROW WHOSE MODEL WAS HANDED IN IS SIZED BY THE WIDTH THAT CAME WITH IT.
	 * `m->in_ch` is the DECLARED input count, which an output-only row sets to
	 * zero — a frame of that width is not a frame. The caller's n_ch is already
	 * reac_box_model_upstream_width's answer, so it is the one to use. */
	int model_w = model ? n_ch : m->in_ch;
	size_t len = (f->len == LEN_DOWNSTREAM)
	           ? (size_t)REAC_FRAME_BYTES
	           : reac_ctrl_box_frame_len(f->len == LEN_MODEL_WIDTH ? model_w : n_ch);

	memset(out, 0, len);
	put_hdr(out, dst, src, counter, f->type0, f->type1);
	ctrl_lay_block(out, f, m, args);
	if (f->audio && reac_braid_encode(out + AUDIO_OFF, len - AUDIO_OFF - 2, n_ch, planar, n_ch, ns) < 0)
		return 0;   /* the encoder refused: no frame, like every other refusal here */
	ctrl_finish(out, f);
	out[len - 2] = REAC_END_MARKER_0;
	out[len - 1] = REAC_END_MARKER_1;
	return len;
}

static size_t ctrl_emit(uint8_t *out, const struct ctrl_frame *f,
                        const uint8_t dst[6], const uint8_t src[6],
                        uint16_t counter, int n_ch, const uint8_t *args,
                        float *const *planar, int ns)
{
	return ctrl_emit_as(out, f, NULL, dst, src, counter, n_ch, args, planar, ns);
}

/* Lay a row over an ALREADY-BUILT frame: the type word [16:18] and the control
 * block [18:50] change, the audio [50:], the counter and the C2 EA tail the
 * frame already carries are preserved. Shares ctrl_lay_block + ctrl_finish with
 * ctrl_emit, so an overlaid record gets its two checksums in the same order a
 * freshly built one does — the stamp path cannot drift from the build path. */
static void ctrl_stamp(uint8_t *frame, const struct ctrl_frame *f, const uint8_t *args)
{
	frame[TYPE_OFF] = f->type0;
	frame[TYPE_OFF + 1] = f->type1;
	ctrl_lay_block(frame, f, NULL, args);
	ctrl_finish(frame, f);
}

/* The table. One row per control frame; the evidence for each block lives with
 * the bytes (TMPL_* here, or the box-model matrix above). */
enum ctrl_frame_id {
	CTRL_BOX_HB = 0,
	CTRL_UPSTREAM_FILLER,
	CTRL_FLOOD_FILLER,
	CTRL_CONFIG_ANNOUNCE,
	CTRL_IDENT_FIRST,
	CTRL_COLDCONNECT,
	CTRL_COLDCONNECT_0013,
	CTRL_COLDCONNECT_0016,
	CTRL_COLDCONNECT_001A,
	CTRL_IDENT_LAST,
	CTRL_HEADAMP,
	CTRL_FRAME_COUNT,
};

/* Rows CTRL_CONFIG_ANNOUNCE..CTRL_IDENT_LAST are the RECONSTRUCTED JOIN frames
 * (experimental, not byte-verified as a SEQUENCE): each block is byte-matched to
 * a real capture, but the order and timing a box emits them in is reconstructed
 * from REAC-CONNECTION-FSM.md, not observed end to end. */
static const struct ctrl_frame CTRL_FRAMES[CTRL_FRAME_COUNT] = {
	/* The box keep-alive, in a box-width audio slot. Checksum byte 0x7a on the
	 * wire (reac-captures/wired-reac-a-bothdirs) — the test cross-checks it. */
	[CTRL_BOX_HB] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_TMPL, .tmpl = TMPL_BOX_HB,
		.cksum = CKSUM_BLOCK, .len = LEN_ARG_WIDTH },
	/* The established unicast upstream: the 32-byte descriptor [18:50] = 00 7a per
	 * slot (16 slots), as the real box, over audio in the BRAIDED layout (resolved
	 * 2026-07-10). FILLER (type 00 00) is checksum-exempt. */
	[CTRL_UPSTREAM_FILLER] = {
		.type0 = 0x00, .type1 = 0x00, .block = BLOCK_DESC,
		.cksum = CKSUM_NONE, .len = LEN_ARG_WIDTH, .audio = 1 },
	/* The presence-flood FILLER (broadcast, unlinked): counter + type 00 00 + a
	 * ZERO control block [18:50] (no 0x7a per-slot descriptor) + LIVE audio
	 * [50:626] + end marker. Verified on the wire
	 * (m200-s1608-realbox-establish-2026-07-11.pcap): a real S-1608's cold-boot
	 * flood carries a zero control block but a LIVE audio region (it varies every
	 * frame) — it is NOT an all-zero payload. The 0x7a descriptor is what
	 * distinguishes the ESTABLISHED unicast upstream from this broadcast announce;
	 * the audio itself is present in both. */
	[CTRL_FLOOD_FILLER] = {
		.type0 = 0x00, .type1 = 0x00, .block = BLOCK_ZERO,
		.cksum = CKSUM_NONE, .len = LEN_ARG_WIDTH, .audio = 1 },
	/* The config-announce (cdea 01 03 0010) — the SETUP DECLARATION the master
	 * enrols the box from; the selector byte sets the displayed model family. The
	 * verified blocks already sum to 0, so the outer stamp is a no-op that keeps
	 * the invariant rather than a correction. */
	[CTRL_CONFIG_ANNOUNCE] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_CONFIG,
		.cksum = CKSUM_BLOCK, .len = LEN_MODEL_WIDTH },
	/* The identity record's FIRST fragment: the DT1 preamble, TAG 0x0500 and the
	 * ASCII model name, so the desk shows "S-0808" and not the family constant's
	 * default label. Whoever emits this MUST emit CTRL_IDENT_LAST after it — the
	 * SysEx checksum lives there and closes over both. Models named by the
	 * declaration's constant alone emit neither. */
	[CTRL_IDENT_FIRST] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_IDENT_FIRST,
		.cksum = CKSUM_NONE, .len = LEN_MODEL_WIDTH, .gate = GATE_HAS_IDENTITY },
	/* The cold-connect escalation a real S-1608 sends: 0014 -> 0013 -> 0016 ->
	 * 001a, each the model's 32-byte control block over LIVE audio. The block's
	 * [38:66] region is frame[52:80] and is AUDIO, not device inventory — on a
	 * real box it varies every frame (verified 2026-07-11,
	 * m200-s1608-realbox-establish). The master needs no inventory tail: it learns
	 * the box from the L2 source and echoes THIS block back verbatim as its grant,
	 * so a cold-connect is the control block over live audio, exactly like the
	 * unicast upstream but with cdea 04 03 replacing the 0x7a descriptor.
	 *
	 * 0014: the 0x41 at block[10] is descriptor DATA, not a MAC tail — the block
	 * is MAC-independent. Sum(block) mod 256 == 0 holds as captured, so the outer
	 * stamp is a no-op that keeps the invariant.
	 * 0013: the variant a real box INTERLEAVES with the 0014 (S-1608 cold boot,
	 * m200-s1608-BIDIR-reboot-2026-07-11); block[31]=0x02 trailer. It is emitted
	 * RAW, as are 0016 and 001a: the captured bytes are reproduced, not re-stamped.
	 * (This note once said the 0013 block "sums to 0xfe"; it sums to 0x00 as
	 * captured, like all four — libreac review 2026-09-25, L6. RAW is still right:
	 * a stamp over a block that already closes is a no-op.)
	 * 0016: a MODEL-specific inventory block the mixer uses to identify the box.
	 * 001a: the fullest MODEL-specific box inventory.
	 * All four byte-matched per model (matrix-m200-s1608 / -s0808, 2026-07-11;
	 * S-4000S from s4000s-coldboot-m5000-2026-07-12). */
	[CTRL_COLDCONNECT] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_CC0014,
		.cksum = CKSUM_BLOCK, .len = LEN_ARG_WIDTH, .audio = 1 },
	[CTRL_COLDCONNECT_0013] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_CC0013,
		.cksum = CKSUM_NONE, .len = LEN_ARG_WIDTH, .audio = 1 },
	[CTRL_COLDCONNECT_0016] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_CC0016,
		.cksum = CKSUM_NONE, .len = LEN_ARG_WIDTH, .audio = 1 },
	[CTRL_COLDCONNECT_001A] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_CC001A,
		.cksum = CKSUM_NONE, .len = LEN_ARG_WIDTH, .audio = 1 },
	/* The identity record's LAST fragment: the SysEx checksum that closes over
	 * both fragments, and the f7 that ends the record. Emitted raw
	 * (byte-verified, matrix-m200-s0808). */
	[CTRL_IDENT_LAST] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_IDENT_LAST,
		.cksum = CKSUM_NONE, .len = LEN_MODEL_WIDTH, .gate = GATE_HAS_IDENTITY },
	/* The console-side preamp command, master->box at the downstream width. The
	 * ONLY row that carries a DT1 record — and naming CKSUM_RECORD is all it has
	 * to do: ctrl_finish() stamps the inner checksum and then the outer one, in
	 * that order, because that is the only path through its switch. */
	[CTRL_HEADAMP] = {
		.type0 = 0xcd, .type1 = 0xea, .block = BLOCK_TMPL, .tmpl = TMPL_HEADAMP,
		.arg_off = HEADAMP_ARG_OFF, .arg_len = HEADAMP_ARG_LEN,
		.rec_off = HEADAMP_REC_OFF, .rec_len = HEADAMP_REC_LEN,
		.cksum = CKSUM_RECORD, .len = LEN_DOWNSTREAM },
};

size_t reac_ctrl_build_box_hb(uint8_t *out, const uint8_t master[6],
                              const uint8_t src[6], uint16_t counter, int n_ch)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_BOX_HB], master, src, counter,
	                 n_ch, NULL, NULL, 0);
}

size_t reac_ctrl_build_upstream_filler(uint8_t *out, const uint8_t master[6],
                                       const uint8_t src[6], uint16_t counter,
                                       int n_ch, float *const *planar, int ns)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_UPSTREAM_FILLER], master, src,
	                 counter, n_ch, NULL, planar, ns);
}

size_t reac_ctrl_build_flood_filler(uint8_t *out, const uint8_t bcast[6],
                                    const uint8_t src[6], uint16_t counter,
                                    int n_ch, float *const *planar, int ns)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_FLOOD_FILLER], bcast, src,
	                 counter, n_ch, NULL, planar, ns);
}

size_t reac_ctrl_build_identity_first(uint8_t *out, const uint8_t master[6],
                                      const uint8_t src[6], uint16_t counter, int in_ch)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_IDENT_FIRST], master, src,
	                 counter, in_ch, NULL, NULL, 0);
}

size_t reac_ctrl_build_coldconnect(uint8_t *out, const uint8_t master[6],
                                   const uint8_t src[6], uint16_t counter,
                                   int n_ch, float *const *planar, int ns)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_COLDCONNECT], master, src,
	                 counter, n_ch, NULL, planar, ns);
}

/* The declaration a box sends to a stagebox on M. See the header: a captured block, kept
 * beside the matrix it differs from rather than in a caller. */
size_t reac_ctrl_build_config_announce_box_master(uint8_t *out, const uint8_t master[6],
                                                  const uint8_t src[6], uint16_t counter,
                                                  int n_ch)
{
	/* THE DECLARER'S OWN INVENTORY, and there are two of them captured. Both boxes
	 * announce selector 0x80 with board_config_code 0 and six 0x03 entries; what differs
	 * is the port table, and each box sends ITS OWN:
	 *
	 *   8 in  (S-0808 -> S-1608, granted)   01 01 01 01 02 02
	 *   16 in (S-1608 -> S-0808, granted)   02 02 02 02 01 01
	 *
	 * The block's last byte carries the checksum that closes it, which is why the two
	 * differ there too. A width with no captured table gets the 8-in one and the caller
	 * is not told a story about it: it is the smaller claim, and it is the one a peer
	 * with eight outputs was granted for. */
	static const uint8_t BLK8[32] = {
		0x01, 0x03, 0x00, 0x10, 0x80, 0x00, 0x00, 0x00,
		0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x03, 0x03,
		0x03, 0x03, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x52,
	};
	static const uint8_t BLK16[32] = {
		0x01, 0x03, 0x00, 0x10, 0x80, 0x00, 0x00, 0x00,
		0x02, 0x02, 0x02, 0x02, 0x01, 0x01, 0x03, 0x03,
		0x03, 0x03, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50,
	};
	const uint8_t *BLK = (n_ch >= 16) ? BLK16 : BLK8;
	size_t len = ctrl_emit(out, &CTRL_FRAMES[CTRL_CONFIG_ANNOUNCE], master, src,
	                       counter, n_ch, NULL, NULL, 0);
	if (len == 0)
		return 0;
	memcpy(out + REAC_CTRL_BLOCK_OFF, BLK, 32);
	return len;
}

/* The burst's middle record: the JOIN container with TAG 0x0000 and its own data, and
 * the record checksum recomputed over it. See the header for the evidence and for why
 * this is generated rather than carried as a block. */
size_t reac_ctrl_build_coldconnect_head(uint8_t *out, const uint8_t master[6],
                                        const uint8_t src[6], uint16_t counter,
                                        int n_ch, float *const *planar, int ns)
{
	size_t len = ctrl_emit(out, &CTRL_FRAMES[CTRL_COLDCONNECT], master, src,
	                       counter, n_ch, NULL, planar, ns);
	if (len == 0)
		return 0;
	/* The record the two checksums enclose runs frame[34..39], with its own checksum at
	 * frame[40] (see REAC_DT1_* in the header). REAC_DT1_TAG_HEAD_MARK, then the data
	 * word AS CAPTURED — the tag is named by spec/reac.ksy, the data is not read by
	 * anybody. */
	static const uint8_t REC[6] = {
		(uint8_t)(REAC_DT1_TAG_HEAD_MARK >> 8), (uint8_t)(REAC_DT1_TAG_HEAD_MARK & 0xff),
		0x03, 0x00, 0x00, 0x00,
	};
	memcpy(out + REAC_CTRL_BLOCK_OFF + 16, REC, sizeof REC);
	reac_ctrl_record_cksum_stamp(out + REAC_CTRL_BLOCK_OFF + 16, sizeof REC + 1);
	reac_ctrl_checksum_apply(out);
	return len;
}

size_t reac_ctrl_build_coldconnect_0013(uint8_t *out, const uint8_t master[6],
                                        const uint8_t src[6], uint16_t counter,
                                        int n_ch, float *const *planar, int ns)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_COLDCONNECT_0013], master, src,
	                 counter, n_ch, NULL, planar, ns);
}

size_t reac_ctrl_build_coldconnect_0016(uint8_t *out, const uint8_t master[6],
                                        const uint8_t src[6], uint16_t counter,
                                        int n_ch, float *const *planar, int ns)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_COLDCONNECT_0016], master, src,
	                 counter, n_ch, NULL, planar, ns);
}

size_t reac_ctrl_build_coldconnect_001a(uint8_t *out, const uint8_t master[6],
                                        const uint8_t src[6], uint16_t counter,
                                        int n_ch, float *const *planar, int ns)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_COLDCONNECT_001A], master, src,
	                 counter, n_ch, NULL, planar, ns);
}

size_t reac_ctrl_build_identity_last(uint8_t *out, const uint8_t master[6],
                                     const uint8_t src[6], uint16_t counter, int in_ch)
{
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_IDENT_LAST], master, src,
	                 counter, in_ch, NULL, NULL, 0);
}

/* The model table's block vocabulary -> this scaffold's frame rows: the inverse
 * of ctrl_block_to_box_block, and the one place a caller's row becomes a frame. */
static int box_block_to_ctrl_frame(enum reac_box_block b)
{
	switch (b) {
	case REAC_BOX_BLOCK_CONFIG:      return CTRL_CONFIG_ANNOUNCE;
	case REAC_BOX_BLOCK_CC0014:      return CTRL_COLDCONNECT;
	case REAC_BOX_BLOCK_CC0013:      return CTRL_COLDCONNECT_0013;
	case REAC_BOX_BLOCK_CC0016:      return CTRL_COLDCONNECT_0016;
	case REAC_BOX_BLOCK_CC001A:      return CTRL_COLDCONNECT_001A;
	case REAC_BOX_BLOCK_IDENT_FIRST: return CTRL_IDENT_FIRST;
	case REAC_BOX_BLOCK_IDENT_LAST:  return CTRL_IDENT_LAST;
	default:                         return -1;
	}
}

size_t reac_ctrl_build_as(uint8_t *out, const struct reac_box_model *m,
                          enum reac_box_block b, const uint8_t master[6],
                          const uint8_t src[6], uint16_t counter,
                          float *const *planar, int ns)
{
	if (!out || !m)
		return 0;
	int row = box_block_to_ctrl_frame(b);
	if (row < 0)
		return 0;
	return ctrl_emit_as(out, &CTRL_FRAMES[row], m, master, src, counter,
	                    reac_box_model_upstream_width(m), NULL, planar, ns);
}

/* ---- Head-amp source control (link 4 SINGLE, record TAG 0x0101) ---- */

/* param/value validity for a head-amp record (phantom/pad are boolean, SENS is
 * 0x00..0x37). Shared by the fresh-frame builder and the in-place stamp. */
static int headamp_args_ok(uint8_t param, uint8_t value)
{
	switch (param) {
	case REAC_HEADAMP_PHANTOM:
	case REAC_HEADAMP_PAD:
		return value <= 0x01;
	case REAC_HEADAMP_SENS:
		return value <= REAC_HEADAMP_SENS_MAX;
	default:
		return 0;
	}
}

size_t reac_ctrl_build_headamp(uint8_t *out, const uint8_t master[6],
                               const uint8_t src[6], uint16_t counter,
                               uint8_t ch, uint8_t param, uint8_t value)
{
	/* A real console BROADCASTS these interleaved in its stream, so the caller
	 * passes the broadcast MAC like every builder's first MAC arg. */
	const uint8_t args[HEADAMP_ARG_LEN] = { ch, param, value };

	if (!headamp_args_ok(param, value))
		return 0;
	return ctrl_emit(out, &CTRL_FRAMES[CTRL_HEADAMP], master, src, counter,
	                 0, args, NULL, 0);
}

int reac_ctrl_stamp_headamp(uint8_t *frame, uint8_t ch, uint8_t param, uint8_t value)
{
	/* Overlay a head-amp record onto an already-built downstream frame (the
	 * MASTER-role emit path stamps it over a FILLER slot — see reac_headamp_tx).
	 * Only the type [16:18] + control block [18:50] change; the audio, counter and
	 * C2/EA tail the frame already carries are preserved. Returns -1 on a bad
	 * param/value, leaving the frame untouched. */
	const uint8_t args[HEADAMP_ARG_LEN] = { ch, param, value };

	if (!headamp_args_ok(param, value))
		return -1;
	ctrl_stamp(frame, &CTRL_FRAMES[CTRL_HEADAMP], args);
	return 0;
}

const char *reac_headamp_param_name(uint8_t param)
{
	switch (param) {
	case REAC_HEADAMP_PHANTOM: return "phantom";
	case REAC_HEADAMP_PAD:     return "pad";
	case REAC_HEADAMP_SENS:    return "SENS";
	default:                   return "?";
	}
}

int reac_ctrl_headamp_record_verify(const uint8_t *frame)
{
	/* The inner record is TAG(2) CH PARAM VALUE CKSUM at frame[34..39]; the
	 * console builds CKSUM so the six bytes sum to 0x80 mod 256 (byte-verified
	 * on the M-200, m200-headamp-re/DECODE.md). A frame that fails this carries a
	 * corrupted preamp record and its CH/PARAM/VALUE must not be trusted.
	 *
	 * ONLY ON A COMPLETE RECORD. A link-4 frame whose segment is not SINGLE
	 * carries HALF a record, and the SysEx checksum of a split record closes
	 * across BOTH fragments — 358 mod 128 = 102 and 128 - 102 = 0x1a, the byte
	 * that arrives in the second one. Summing six bytes of a first fragment
	 * tests an arithmetic identity that was never meant to hold there, so the
	 * answer would be a fail with no meaning. Refuse instead. */
	if (frame[REAC_CTRL_BLOCK_OFF] != REAC_LINK_RECORD ||
	    frame[REAC_CTRL_BLOCK_OFF + 1] != REAC_SEG_SINGLE)
		return -1;
	return reac_ctrl_record_cksum_verify(frame + REAC_CTRL_BLOCK_OFF + HEADAMP_REC_OFF,
	                                    HEADAMP_REC_LEN);
}

/* The sweep's two head rows, as reac_ctrlblk.h documents them: record 12 12 01 00,
 * the master's ACK of the box's join params, and record 12 12 00 00, the marker that
 * separates the first channel's group-A records from the group-B block. */
static const uint8_t GRANT_HEAD_ACK[34] = REAC_GRANT_HEAD_ACK;
static const uint8_t GRANT_HEAD_MARK[34] = REAC_GRANT_HEAD_MARK;

/* GROUP B — the fixed 6-record constant (marker 12 11, TAG 05 00), byte-identical
 * across 8/16/32-input boxes: (ch,sub,val) = (00,00,04) (06,00,08) (10,00,11)
 * (10,11,09) (11,00,11) (11,11,09). Unchanged from the tables it replaces. */
static const uint8_t GRANT_GROUPB[REAC_GRANT_GROUPB_LEN][34] = {
	{ 0xcd, 0xea, 0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe, 0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x11, 0x05, 0x00, 0x00, 0x00, 0x04, 0x77, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 },
	{ 0xcd, 0xea, 0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe, 0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x11, 0x05, 0x00, 0x06, 0x00, 0x08, 0x6d, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 },
	{ 0xcd, 0xea, 0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe, 0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x11, 0x05, 0x00, 0x10, 0x00, 0x11, 0x5a, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 },
	{ 0xcd, 0xea, 0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe, 0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x11, 0x05, 0x00, 0x10, 0x11, 0x09, 0x51, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 },
	{ 0xcd, 0xea, 0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe, 0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x11, 0x05, 0x00, 0x11, 0x00, 0x11, 0x59, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 },
	{ 0xcd, 0xea, 0x04, 0x03, 0x00, 0x13, 0x00, 0x02, 0x00, 0xfe, 0x0e, 0xf0, 0x41, 0x0a, 0x00, 0x00, 0x12, 0x11, 0x05, 0x00, 0x11, 0x11, 0x09, 0x50, 0xf7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03 },
};

int reac_ctrl_identity_poll_block(int i, uint8_t out[34])
{
	if (!out || i < 0 || i >= REAC_GRANT_GROUPB_LEN)
		return -1;
	memcpy(out, GRANT_GROUPB[i], 34);
	return 0;
}

int reac_ctrl_identity_fragment(struct reac_identity_frag *f, const uint8_t *frame,
                                size_t len, uint16_t *addr_lo,
                                const uint8_t **payload, size_t *payload_len)
{
	if (!f || !frame || !addr_lo || !payload || !payload_len)
		return -1;
	if (len < REAC_CTRL_BLOCK_OFF + REAC_CTRL_BLOCK_LEN)
		return 0;
	const uint8_t *blk = frame + REAC_CTRL_BLOCK_OFF;
	if (frame[16] != 0xcd || frame[17] != 0xea || blk[0] != 0x04 ||
	    (blk[1] != 0x01 && blk[1] != 0x02))
		return 0;
	if (blk[4] != 0x00 || blk[5] != 0x02 || blk[6] != 0x00 || blk[7] != 0xfe)
		return 0;
	unsigned n = blk[8];
	if (n == 0 || 9 + n > REAC_CTRL_BLOCK_LEN - 1)
		return 0;
	if (reac_ctrl_checksum_verify(frame) != 0)
		return 0;
	if (blk[1] == 0x01) {                      /* FIRST: keep it */
		memcpy(f->src, frame + 6, 6);
		memcpy(f->buf, blk + 9, n);
		f->len = (uint8_t)n;
		f->have_first = 1;
		return 0;
	}
	/* LAST: close the record the same box opened. */
	if (!f->have_first || memcmp(f->src, frame + 6, 6) != 0 ||
	    (size_t)f->len + n > sizeof f->buf) {
		f->have_first = 0;
		return 0;
	}
	memcpy(f->buf + f->len, blk + 9, n);
	unsigned total = f->len + n;
	f->have_first = 0;
	const uint8_t *r = f->buf;
	/* f0 41 dev 00 00 12 | 12 | 05 00 | addr(2) | payload | cksum | f7 */
	if (total < 14 || r[0] != 0xf0 || r[1] != 0x41 || r[3] != 0x00 || r[4] != 0x00 ||
	    r[5] != REAC_DT1_MODEL_LO || r[6] != REAC_DT1_CMD_DT1 ||
	    r[7] != 0x05 || r[8] != 0x00 || r[total - 1] != 0xf7)
		return 0;
	if (reac_ctrl_record_cksum_verify(&r[7], (size_t)total - 8) != 0)
		return 0;
	*addr_lo = (uint16_t)((r[9] << 8) | r[10]);
	*payload = &r[11];
	*payload_len = (size_t)total - 13;
	return 1;
}

/* Emit ONE group-A record via the proven head-amp builder. We build into a scratch
 * frame and lift its [16:50] rather than re-deriving the record bytes: that keeps
 * reac_ctrl_stamp_headamp — the function already byte-verified against a real
 * M-200, including BOTH nested checksums — as the single source of these bytes. */
static int put_groupa(uint8_t row[34], uint8_t ch, uint8_t param, uint8_t value)
{
	uint8_t scratch[REAC_FRAME_BYTES];
	memset(scratch, 0, sizeof scratch);
	if (reac_ctrl_stamp_headamp(scratch, ch, param, value) != 0)
		return -1;
	memcpy(row, scratch + 16, 34);   /* [16:50] = type[2] + control block[32] */
	return 0;
}

/* ---- the grant sweep's SHAPE ---------------------------------------------
 * The enrolment burst a master sends a box: which records, in which order, with
 * which markers. That is protocol and lives here. WHICH SLOTS a box gets, and
 * what phantom/pad/SENS each one should carry, are the daemon's decisions and
 * stay there — the caller hands the values in.
 *
 * Group A is the head-amp push: marker 12 12, TAG 01 01, one record per allocated
 * channel per parameter, sub-phase 00/01/02 = phantom/pad/SENS. Group B is the
 * fixed six-record constant, marker 12 11, TAG 05 00.
 */
int reac_ctrl_build_grant_sweep(uint8_t sweep[][34], int max, uint8_t base,
                                int width, const uint8_t *values)
{
	if (!sweep || !values || width <= 0)
		return -1;
	if ((int)base + width > REAC_HEADAMP_MAX_CH)
		return -1;
	int n = REAC_GRANT_SWEEP_LEN(width);
	if (max < n)
		return -1;

	/* THE ORDER, measured on both real M-200 goldens (deduped by frame counter):
	 *
	 *   HEAD_ACK | A[base].0 A[base].1 A[base].2 | HEAD_MARK | B x6 |
	 *   A[base+1].0..2 | A[base+2].0..2 | ... | A[base+w-1].0..2
	 *
	 * i.e. the FIRST allocated channel's three head-amp records ride up front,
	 * bracketed by the two 0014 head frames, with group B wedged between them and
	 * the rest of group A. 8 + w*3 frames: 32 for an S-0808, 56 for an S-1608 —
	 * frame-for-frame the shape of the tables this replaces.
	 *
	 * ONE-SHOT BURST, not a periodic stream (GRANT-SWEEP.md: "MEASURED SHAPE — do
	 * not 'correct' to a periodic stream"). The caller (reac_master) spaces these
	 * rows one per grant_stride slots and then goes calm.
	 *
	 * NOT x2 REPEATS. The captures show 96 group-A frames for a 16-input box, and
	 * the RE notes read that as "16 x 3 x 2 repeats". It is not: the pairs carry an
	 * IDENTICAL frame counter (bytes 14-15, which a real master increments every
	 * slot) and differ only in captured length (1494 vs 1492 = the +2 FCS). They are
	 * ONE frame seen twice by the switch mirror — the same mirror artifact this repo
	 * already documents for the "1494 B OHRCA frame" (reac_tx.h, #156). Deduped by
	 * counter, both goldens hold exactly 48 unique group-A records, one each. Emitting
	 * each record twice would be reproducing a capture artifact.
	 */
	int k = 0;
	memcpy(sweep[k++], GRANT_HEAD_ACK, 34);
	for (uint8_t p = 0; p < REAC_HEADAMP_NPARAMS; p++)
		if (put_groupa(sweep[k++], base, p, values[p]) != 0)
			return -1;
	memcpy(sweep[k++], GRANT_HEAD_MARK, 34);
	for (int i = 0; i < REAC_GRANT_GROUPB_LEN; i++)
		memcpy(sweep[k++], GRANT_GROUPB[i], 34);
	for (int c = 1; c < width; c++) {
		uint8_t ch = (uint8_t)(base + c);
		for (uint8_t p = 0; p < REAC_HEADAMP_NPARAMS; p++)
			if (put_groupa(sweep[k++], ch, p,
			               values[c * REAC_HEADAMP_NPARAMS + p]) != 0)
				return -1;
	}
	return k;
}

/* ---- head-amp granularity ------------------------------------------------
 * See reac/reac_ctrlblk.h: the wire record is per channel for all three
 * parameters, the slot map is per slot, and the per-four field is the inventory
 * cell. Phantom's shift was disputed and these two functions used to return
 * REAC_HEADAMP_GRAN_DISPUTED for it; the wire settled it at 0 on 2026-08-23.
 * They stay as predicates so no caller open-codes a shift, which is how the
 * wrong one spread in the first place. */
int reac_headamp_group_of(uint8_t ch, uint8_t param)
{
	switch (param) {
	case REAC_HEADAMP_SENS:    return ch >> REAC_HEADAMP_GRAN_SENS_SHIFT;
	case REAC_HEADAMP_PAD:     return ch >> REAC_HEADAMP_GRAN_FLAGS_SHIFT;
	case REAC_HEADAMP_PHANTOM: return ch >> REAC_HEADAMP_GRAN_PHANTOM_SHIFT;
	default:                   return -1;
	}
}

int reac_headamp_record_carries(uint8_t ch, uint8_t param)
{
	(void)ch;   /* every channel carries all three: the answer never depends on it */
	switch (param) {
	case REAC_HEADAMP_SENS:
	case REAC_HEADAMP_PAD:
	case REAC_HEADAMP_PHANTOM:
		return 1;                       /* every channel carries all three */
	default:
		return -1;
	}
}
