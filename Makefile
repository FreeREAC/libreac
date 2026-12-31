# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
#
# Native build of libreac (static lib) + unit tests. The OpenWrt package build
# is under openwrt/libreac/ (built via scripts/build-apk.sh against the SDK).
#
# libreac is the shared REAC byte-layout core: wire constants + rate detect
# (reac.c), the braided downstream decode
# (reac_decode.c), the braided box-upstream decode (reac_upstream.c) and the
# braided ENCODE + downstream frame builder (reac_encode.c), all over the
# braid/sample header oracles
# (reac_braid.h / reac_sample.h), live AF_PACKET capture (reac_capture.c), and
# the offline pcap reader (pcap_source.c). Consumed by reac-aes67 and reac-pw.
#
# reac_encode.c pulls in lrintf, so anything linking libreac's encode path needs
# -lm; the test targets below link it unconditionally.

CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra
INC     := -Iinclude

# The wire layer, and since 0.8.0 the CONTROL PLANE beside it (docs/REAC-CONTROL-PLANE.md).
# The operator's ruling: a daemon is sockets and PipeWire, it does not speak REAC control.
# Every file in the second list is PURE - no socket, no thread, no clock - which is what let
# them move here unchanged from reac-pw, where they had already been written that way.
OBJS = reac.o reac_ctrlblk.o reac_box_synth.o reac_box_facts.o reac_identity.o reac_ports.o reac_decode.o reac_upstream.o reac_encode.o reac_packet_socket.o reac_capture.o pcap_source.o \
       reac_fsm.o reac_master.o reac_master_fsm.o reac_hunt.o reac_knock.o reac_tapwait.o reac_arbitration.o \
       reac_grant.o reac_headamp_tx.o reac_headamp_bank.o reac_ctrl.o reac_scene_body.o \
       reac_link_state.o reac_disco.o reac_boxreg.o reac_clock.o reac_link.o reac_macaddr.o

# tests/reac_facts_assert.h binds libreac's own macros to reac-protocol's
# spec/protocol-facts.yaml (see the header for what it checks). Two builds:
#
#   schema reachable (a dev checkout, CI, or REAC_PROTOCOL pointed at one) —
#   generate it fresh into build/ from the yaml, every time, and require the
#   committed tests/reac_facts_assert.h to be byte-identical to that fresh
#   generation. A committed copy that has quietly fallen behind the schema
#   fails the build here, by design.
#
#   schema not reachable (an RPM/OpenWrt build from a release tarball, which
#   ships neither reac-protocol nor its Python dependency) — use the committed
#   header as-is, the same way autotools ships a generated `configure`.
#
# REAC_PROTOCOL follows the LIBREAC= convention reac-protocol's own spec/Makefile
# uses in the other direction.
REAC_PROTOCOL ?= ../reac-protocol
FACTS_SCHEMA  := $(REAC_PROTOCOL)/spec/protocol-facts.yaml
FACTS_GEN     := $(REAC_PROTOCOL)/spec/gen-facts.py
FACTS_TOOL    := tools/gen-facts-header.py
BUILD_DIR     := build

HAVE_SCHEMA := $(shell test -f "$(FACTS_SCHEMA)" -a -f "$(FACTS_GEN)" && \
                       command -v python3 >/dev/null 2>&1 && \
                       python3 -c "import yaml" >/dev/null 2>&1 && echo 1)

ifeq ($(HAVE_SCHEMA),1)
FACTS_ASSERT_H := $(BUILD_DIR)/reac_facts_assert.h
else
FACTS_ASSERT_H := tests/reac_facts_assert.h
endif

all: libreac.a

# Every test runs through tests/run-test.sh: a timeout on each (a hang is red, never a
# stall), and exit 77 reported as an explicit SKIP (a capability the environment lacks).
RUN_TEST := tests/run-test.sh
, := ,
SANITIZE ?=
SKIP_LOG := $(BUILD_DIR)/skipped.txt
export REAC_SKIP_LOG := $(abspath $(SKIP_LOG))

# -MMD -MP emits a .d per object listing the headers it included, and the include
# below feeds them back to make. WITHOUT THIS A HEADER EDIT REBUILDS NOTHING:
# `make` reported "libreac.a is up to date" after a header change, so the archive
# kept objects compiled against the OLD header and every test linked against them
# silently. Found when a deliberate sabotage — breaking a constant a test asserts
# — failed to break the test.
%.o: src/%.c
	$(CC) $(CFLAGS) -MMD -MP $(INC) -c $< -o $@

-include $(OBJS:.o=.d)

libreac.a: $(OBJS)
	$(AR) rcs $@ $(OBJS)

# Real prerequisites, not a phony rerun-always: touching the yaml (or the
# generator) is what invalidates this file, same shape as the -MMD -MP object
# rule above.
$(BUILD_DIR)/reac_facts_assert.h: $(FACTS_SCHEMA) $(FACTS_GEN) $(FACTS_TOOL)
	@mkdir -p $(BUILD_DIR)
	python3 $(FACTS_TOOL) $(FACTS_SCHEMA) $(FACTS_GEN) $@

# A FACT libreac READS INSTEAD OF DECLARING. include/reac/reac_facts_box_width.h is
# reac-protocol's generated definition of the box_width group (REAC_BOX_MIN/MAX_CHANNELS),
# included by reac.h and committed so a standalone build and an installed -devel
# have it. The gate below holds the committed copy to the schema.
$(BUILD_DIR)/reac_facts_box_width.h: $(FACTS_SCHEMA) $(FACTS_GEN) $(FACTS_TOOL)
	@mkdir -p $(BUILD_DIR)
	python3 $(FACTS_TOOL) $(FACTS_SCHEMA) $(FACTS_GEN) $@ \
	  --groups box_width --guard REAC_FACTS_BOX_WIDTH_H

# The same for the TIMING group: the periods a desk or box fixes (REAC_ANNOUNCE_PERIOD_MS
# and friends). reac_arbitration.h reads the announce period from it to size the window a
# broadcast sender is given to prove it is the desk (operator ruling 2026-09-25).
$(BUILD_DIR)/reac_facts_timing.h: $(FACTS_SCHEMA) $(FACTS_GEN) $(FACTS_TOOL)
	@mkdir -p $(BUILD_DIR)
	python3 $(FACTS_TOOL) $(FACTS_SCHEMA) $(FACTS_GEN) $@ \
	  --groups timing --guard REAC_FACTS_TIMING_H

# The MASTER-ONLY CADENCE (reac-protocol's master_cadence group): the shortest interval at
# which a desk sends a master-only op, in frames at each rate. It is the limit of the hold
# on a broadcast sender's desk-or-box verdict (operator ruling 2026-09-25).
$(BUILD_DIR)/reac_facts_master_cadence.h: $(FACTS_SCHEMA) $(FACTS_GEN) $(FACTS_TOOL)
	@mkdir -p $(BUILD_DIR)
	python3 $(FACTS_TOOL) $(FACTS_SCHEMA) $(FACTS_GEN) $@ \
	  --groups master_cadence --guard REAC_FACTS_MASTER_CADENCE_H

# The whole generated reac_facts.h, and the header that clears libreac's hand copies of its
# names first, for the tests that read the protocol's numbers (tests/reac_test_facts.h).
# Committed under tests/facts/ so a standalone build has them; the gate below holds both.
$(BUILD_DIR)/tests-facts/reac_facts.h: $(FACTS_SCHEMA) $(FACTS_GEN)
	@mkdir -p $(dir $@)
	python3 $(FACTS_GEN) --outdir $(dir $@)

$(BUILD_DIR)/tests-facts/reac_facts_undef.h: $(BUILD_DIR)/tests-facts/reac_facts.h tools/facts-undef.py
	python3 tools/facts-undef.py $< $@

# The drift gate: only meaningful when the schema is reachable (nothing to
# compare the fallback against otherwise). Regenerates and diffs against the
# committed tests/reac_facts_assert.h; a difference fails the build rather
# than passing quietly on a stale copy.
.PHONY: facts-drift-check
ifeq ($(HAVE_SCHEMA),1)
facts-drift-check: $(BUILD_DIR)/reac_facts_assert.h $(BUILD_DIR)/reac_facts_box_width.h \
                   $(BUILD_DIR)/reac_facts_timing.h $(BUILD_DIR)/reac_facts_master_cadence.h \
                   $(BUILD_DIR)/tests-facts/reac_facts.h $(BUILD_DIR)/tests-facts/reac_facts_undef.h
	@for h in reac_facts.h reac_facts_undef.h; do \
	  diff -u tests/facts/$$h $(BUILD_DIR)/tests-facts/$$h || \
	  { echo "tests/facts/$$h has drifted from $(FACTS_SCHEMA)."; \
	    echo "Refresh it: cp $(BUILD_DIR)/tests-facts/$$h tests/facts/$$h"; \
	    exit 1; }; done
	@diff -u tests/reac_facts_assert.h $(BUILD_DIR)/reac_facts_assert.h || \
	  { echo "tests/reac_facts_assert.h has drifted from $(FACTS_SCHEMA)."; \
	    echo "Refresh it: cp $(BUILD_DIR)/reac_facts_assert.h tests/reac_facts_assert.h"; \
	    exit 1; }
	@diff -u include/reac/reac_facts_box_width.h $(BUILD_DIR)/reac_facts_box_width.h || \
	  { echo "include/reac/reac_facts_box_width.h has drifted from $(FACTS_SCHEMA)."; \
	    echo "Refresh it: cp $(BUILD_DIR)/reac_facts_box_width.h include/reac/reac_facts_box_width.h"; \
	    exit 1; }
	@diff -u include/reac/reac_facts_timing.h $(BUILD_DIR)/reac_facts_timing.h || \
	  { echo "include/reac/reac_facts_timing.h has drifted from $(FACTS_SCHEMA)."; \
	    echo "Refresh it: cp $(BUILD_DIR)/reac_facts_timing.h include/reac/reac_facts_timing.h"; \
	    exit 1; }
	@diff -u include/reac/reac_facts_master_cadence.h $(BUILD_DIR)/reac_facts_master_cadence.h || \
	  { echo "include/reac/reac_facts_master_cadence.h has drifted from $(FACTS_SCHEMA)."; \
	    echo "Refresh it: cp $(BUILD_DIR)/reac_facts_master_cadence.h include/reac/reac_facts_master_cadence.h"; \
	    exit 1; }
else
# CI fetches reac-protocol and sets REAC_REQUIRE_FACTS_GATE=1: a gate that compared nothing is red there.
facts-drift-check:
ifeq ($(REAC_REQUIRE_FACTS_GATE),1)
	@echo "REAC_PROTOCOL not reachable at $(REAC_PROTOCOL), or python3 has no yaml: the facts drift gate is required here" >&2; exit 1
else
	@echo "REAC_PROTOCOL not reachable at $(REAC_PROTOCOL); skipping the facts drift gate (standalone build, using the shipped tests/reac_facts_assert.h)"
endif
endif

test: tests/test_segment_refusal.c tests/test_rx_ppm.c transport/src/reac_rx_ppm.h tests/test_reac_knock.c tests/test_reac_tapwait.c tests/test_reac_etf.c tests/test_reac_etf_qdisc.c tests/test_reac_etf_hwstamp.c transport/src/reac_etf_hwstamp.c transport/src/reac_etf_hwstamp.h transport/src/reac_etf.c transport/src/reac_etf.h transport/src/reac_etf_qdisc.c include/reac/transport/reac_etf_qdisc.h tests/test_master_capture.c tests/test_master_carriers.c tests/test_link.c tests/test_reac.c tests/test_capture.c tests/test_braid.c tests/test_upstream.c tests/test_encode.c tests/test_capacity.c tests/test_braid_width.c tests/test_decode.c tests/test_ports.c tests/test_grant_width.c tests/test_headamp_replay.c tests/test_box_table.c tests/test_box_0832.c tests/box_0832_fixtures.inc tests/test_ctrl.c tests/test_facts.c tests/test_identity.c tests/test_box_facts.c tests/test_no_getenv_conformance.c tests/test_wire_invariants.c tests/wire-invariants.inc tests/test_sniffer_binds_first.c tests/test_code.c tests/conformance-python-soname.sh tests/python-binding.sh python/test_libreac.py tests/conformance-soname.sh tests/conformance-no-compat.sh python/libreac/__init__.py libreac.a $(FACTS_ASSERT_H)
	@mkdir -p $(BUILD_DIR); rm -f $(SKIP_LOG)
	# A BOX HEARD AND NOT YET JOINED IS NO REFUSAL: our push wakes it (§6 Q4, measured 2026-12-03).
	$(CC) $(CFLAGS) $(INC) tests/test_segment_refusal.c libreac.a -lm -o test_segment_refusal
	$(RUN_TEST) ./test_segment_refusal
	$(CC) $(CFLAGS) $(INC) tests/test_reac.c libreac.a -lm -o test_reac
	$(RUN_TEST) ./test_reac
	$(CC) $(CFLAGS) $(INC) tests/test_capture.c libreac.a -lm -o test_capture
	$(RUN_TEST) ./test_capture
	# THE SNIFFER IS DEAF UNTIL IT IS BOUND (#19). A live measurement, not a claim
	# about the code: two veth pairs in a user+net namespace of its own making (no
	# root), a 0x8819 flood on one, reac_capture_open() opened 400 times on the
	# other, every queued frame's ifindex read from the kernel. It carries a
	# far-end witness and an own-link control, so a silent flooder and a deaf
	# capture are each reported as NOT A RESULT instead of a pass; an environment
	# with no `ip` or no user namespace prints SKIPPED and says nothing was tested.
	$(CC) $(CFLAGS) $(INC) tests/test_sniffer_binds_first.c libreac.a -lm -o test_sniffer_binds_first
	$(RUN_TEST) ./test_sniffer_binds_first
	$(CC) $(CFLAGS) $(INC) tests/test_braid.c libreac.a -lm -o test_braid
	$(RUN_TEST) ./test_braid
	$(CC) $(CFLAGS) $(INC) tests/test_upstream.c libreac.a -lm -o test_upstream
	$(RUN_TEST) ./test_upstream
	$(CC) $(CFLAGS) $(INC) tests/test_encode.c libreac.a -lm -o test_encode
	$(RUN_TEST) ./test_encode
	# test_braid_width: the encoder is compiled into the test, and `make test SANITIZE=1` adds ASan and
	# UBSan so a write past an exact-size heap buffer is a report, not a silent pass. The default build
	# (and the rpm/deb %check, which has no libasan) runs it unsanitized: it still asserts the refusal
	# and that every byte is untouched. CI's Ubuntu job sets SANITIZE=1.
	$(CC) $(CFLAGS) -g $(if $(SANITIZE),-fsanitize=address$(,)undefined -fno-sanitize-recover=undefined) $(INC) tests/test_braid_width.c src/reac_encode.c -lm -o test_braid_width
	$(RUN_TEST) ./test_braid_width
	# THE CALLER'S BUFFER CAPACITY IS CHECKED: a short out is refused, nothing written.
	$(CC) $(CFLAGS) $(INC) tests/test_capacity.c libreac.a -lm -o test_capacity
	$(RUN_TEST) ./test_capacity
	$(CC) $(CFLAGS) $(INC) tests/test_decode.c libreac.a -lm -o test_decode
	$(RUN_TEST) ./test_decode
	$(CC) $(CFLAGS) $(INC) tests/test_ports.c libreac.a -lm -o test_ports
	$(RUN_TEST) ./test_ports
	# A BOX IS GRANTED AT ANY WIDTH IT CAN DECLARE (operator ruling 2026-10-06): a
	# 40 in / 0 out declaration is granted 40 wide, a 24 / 16 one 24 wide.
	$(CC) $(CFLAGS) $(INC) tests/test_grant_width.c libreac.a -lm -o test_grant_width
	$(RUN_TEST) ./test_grant_width
	# A SCENE REPLAY STAYS INSIDE THE HEAD-AMP TABLE: armed at or past its end it emits
	# nothing, where the clamp used to wrap onto channels 0..47.
	$(CC) $(CFLAGS) $(INC) tests/test_headamp_replay.c libreac.a -lm -o test_headamp_replay
	$(RUN_TEST) ./test_headamp_replay
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_box_0832.c libreac.a -lm -o test_box_0832
	$(RUN_TEST) ./test_box_0832
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_ctrl.c libreac.a -lm -o test_ctrl
	$(RUN_TEST) ./test_ctrl
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_link.c libreac.a -lm -o test_link
	$(RUN_TEST) ./test_link
	$(CC) $(CFLAGS) -I$(dir $(FACTS_ASSERT_H)) $(INC) tests/test_facts.c libreac.a -lm -o test_facts
	$(RUN_TEST) ./test_facts
	$(CC) $(CFLAGS) $(INC) tests/test_identity.c libreac.a -lm -o test_identity
	$(RUN_TEST) ./test_identity
	# A CONNECTED BOX'S FACTS COME FROM ITS FRAMES (1.7.0, FreeREAC/reac-pw#5).
	$(CC) $(CFLAGS) $(INC) tests/test_box_facts.c libreac.a -lm -o test_box_facts
	$(RUN_TEST) ./test_box_facts
	# WHEN A WIRE NOBODY CONFIGURED MAY BE DRIVEN, and how long a sighting the
	# topology tap has not placed holds the hunt off it. Both are the hunt's own
	# inputs (2026-09-22-enrolment-decisions-belong-to-the-library)
	# and both used to live in reac-pw, where a libreac change could not see them
	# go red. Pure: a clock and a verdict, no socket, no frame.
	$(CC) $(CFLAGS) $(INC) tests/test_reac_knock.c libreac.a -lm -o test_reac_knock
	$(RUN_TEST) ./test_reac_knock
	$(CC) $(CFLAGS) $(INC) tests/test_reac_tapwait.c libreac.a -lm -o test_reac_tapwait
	$(RUN_TEST) ./test_reac_tapwait
	# Library reads no environment (2026-09-17-tunables-api-and-shared-refusal-codes).
	$(CC) $(CFLAGS) $(INC) tests/test_no_getenv_conformance.c -o test_no_getenv_conformance
	$(RUN_TEST) ./test_no_getenv_conformance
	# THE TABLE IS DATA. Every block synthesised from a row's declared facts, with
	# the three captured rows' real bytes as the oracle for the synthesis - which
	# is the only thing that licenses a row for a model nobody has ever seen.
	$(CC) $(CFLAGS) $(INC) tests/test_box_table.c libreac.a -lm -o test_box_table
	$(RUN_TEST) ./test_box_table
	# A BOX'S WIDTH IS EVEN PER DIRECTION, 2..40 (operator ruling 2026-09-25): every box
	# builder, the model door, the registry and the upstream parser take 40 and refuse
	# every odd width and anything wider. And width never says desk or box: a box
	# returning 40 upstream is a box, the 40-wide broadcast downstream that announces
	# master is the desk — decided by direction and role (test_desk_or_box).
	$(CC) $(CFLAGS) $(INC) tests/test_box_width.c libreac.a -lm -o test_box_width
	$(RUN_TEST) ./test_box_width
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_desk_or_box.c libreac.a -lm -o test_desk_or_box
	$(RUN_TEST) ./test_desk_or_box
	# HOLD WITH A DECLARED LIMIT (operator ruling 2026-09-25): a broadcast sender is held
	# until its own frames prove desk or box, for at most REAC_DESK_ANNOUNCES_TO_WAIT x the
	# protocol's REAC_ANNOUNCE_PERIOD_MS; then, with no master-only frame, it is a box.
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_hold.c libreac.a -lm -o test_hold
	$(RUN_TEST) ./test_hold
	# ONE FRAME DOES NOT DECIDE A SEGMENT'S ROLE: a forged cfea makes neither a pinned
	# master nor an unpinned wire a slave; a box on M that streams is still joined.
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_hunt_one_frame.c libreac.a -lm -o test_hunt_one_frame
	$(RUN_TEST) ./test_hunt_one_frame
	$(CC) $(CFLAGS) $(INC) tests/test_master_carriers.c libreac.a -lm -o test_master_carriers
	$(RUN_TEST) ./test_master_carriers
	$(CC) $(CFLAGS) $(INC) tests/test_master_capture.c libreac.a -lm -o test_master_capture
	$(RUN_TEST) ./test_master_capture
	# THE EMISSION LAW, against real traffic checked into the repo. A master emits
	# each downstream frame ONCE; the doubling reported in reac-pw #92 was the
	# mirrored capture port, and nothing asserted otherwise until this file. It
	# carries its own positive and negative controls, so it cannot pass vacuously.
	# tests/wire-invariants.inc is generated by tools/gen-wire-invariants.py from
	# the capture corpus; the gate itself needs no corpus and no network.
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_wire_invariants.c libreac.a -lm -o test_wire_invariants
	$(RUN_TEST) ./test_wire_invariants
	# The ETF pacing backend's arithmetic and preconditions. It joins `make test`
	# rather than `test-transport` because reac_etf.c reaches no libreac symbol and
	# no reac-pw header: it is pure arithmetic plus two syscalls, so it builds
	# wherever the library does.
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) -Itransport/src \
	    tests/test_reac_etf.c transport/src/reac_etf.c transport/src/reac_etf_qdisc.c -o test_reac_etf
	$(RUN_TEST) ./test_reac_etf
	# THE QDISC THE DAEMON OWNS. Byte-exact against what iproute2 puts on a netlink
	# socket (captured with strace inside `unshare -rn`; the capture is in the test's
	# header), because a wrong attribute length fails exactly like a missing module.
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) -Itransport/src \
	    tests/test_reac_etf_qdisc.c transport/src/reac_etf_qdisc.c \
	    -o test_reac_etf_qdisc
	$(RUN_TEST) ./test_reac_etf_qdisc
	# THE HARDWARE LAUNCH'S INSTRUMENT OF RECORD: a sampled frame's NIC TX stamp paired
	# with the launch time it carried, by the grid (a skipped stamp shifts nothing), and
	# the error-queue reader taking the raw hardware stamp and nothing else.
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) -Itransport/src \
	    tests/test_reac_etf_hwstamp.c transport/src/reac_etf_hwstamp.c -lm \
	    -o test_reac_etf_hwstamp
	$(RUN_TEST) ./test_reac_etf_hwstamp
	# update_ppm's ppm -> int conversion saturates and refuses non-finite (pure header,
	# no library needed; run with CFLAGS=-fsanitize=undefined,float-cast-overflow to see the cast itself).
	$(CC) $(CFLAGS) $(INC) -Itransport/src tests/test_rx_ppm.c -lm -o test_rx_ppm
	$(RUN_TEST) ./test_rx_ppm
	# A SOURCE-SHAPE ARM, not a value arm. The head-amp base must have exactly
	# one source in the code — the announced strap. A per-width table agrees
	# with the announce on every chassis we own, so no test built from our own
	# captures can catch its return; only the shape of the code can.
	$(RUN_TEST) tools/conformance-headamp-base.sh
	# ANOTHER SOURCE-SHAPE ARM, for the same reason. test_sniffer_binds_first
	# measures the sniffer that had the defect; nothing measures the NEXT socket
	# somebody opens, and #19 IS #18 written again five days later in another
	# file. This one refuses a packet socket created with a protocol anywhere in
	# the tree, and it carries a planted good/bad pair so it cannot pass (or fail)
	# vacuously.
	$(RUN_TEST) tools/conformance-packet-socket.sh
	# THE CFG VOCABULARY IS DECLARED ONCE (libreac review 2026-09-25, M7).
	# include/reac/reac_cfg.h is it; reac-pw's headers include it
	# and alias its names. The shape arm refuses a key typed twice or a macro nobody
	# reads; test_cfg pins the values the shape cannot see. The same gate refuses a
	# second REAC_CODE_LIST, a code token typed outside it, and a second RTM_GETQDISC
	# dump or topology tap read; pointed at a consumer's tree it names that tree's copies.
	# THE AUDIO FABRIC IS 40 (reac_slots.h's MUTATION-CHECKED note, #69): a 16-wide box
	# at audio slot 32 must be refused. Widening REAC_AUDIO_FABRIC_SLOTS to 48 reds this.
	$(CC) $(CFLAGS) $(INC) tests/test_boxreg.c libreac.a -lm -o test_boxreg
	$(RUN_TEST) ./test_boxreg
	# THE 2026-09-25 REVIEW'S GUARDS (2026-09-25-libreac-review), each red
	# on ee205b6 and each with a control arm that exits 2 (NOT A RESULT) if its own
	# harness is broken. Rate detection measures one stream (M1); a new clock reference
	# is acquired before it is locked (M2); an identity reply must close both checksums
	# (M3).
	$(CC) $(CFLAGS) $(INC) tests/test_rate_detect.c libreac.a -lm -lpthread -o test_rate_detect
	$(RUN_TEST) ./test_rate_detect
	$(CC) $(CFLAGS) $(INC) tests/test_clock.c libreac.a -lm -o test_clock
	$(RUN_TEST) ./test_clock
	$(CC) $(CFLAGS) $(INC) tests/test_identity_cksum.c libreac.a -lm -o test_identity_cksum
	$(RUN_TEST) ./test_identity_cksum
	# THE CODE LIST IS ONE LIST (reac_code.h): every token is its enumerator's name and
	# unique, and reac-pw's tokens are declared here, so its copy becomes an include.
	$(CC) $(CFLAGS) $(INC) tests/test_code.c -o test_code
	$(RUN_TEST) ./test_code
	$(RUN_TEST) tests/conformance-declared-once.sh
	$(CC) $(CFLAGS) $(INC) tests/test_cfg.c libreac.a -lm -o test_cfg
	$(RUN_TEST) ./test_cfg
	# THE PUBLIC TREE CARRIES AUTHORED DOCS, NOT INTERNALS. Specs, notes and audits live in
	# freereac-ops and are cited by bare slug: the public half refuses a docs path, a docs
	# tree or a build command in the README; the ops half resolves every slug in the
	# sibling checkout, and says OPS-ABSENT (SKIP) where there is none.
	# THE VERSION AND THE SONAME HAVE ONE DEFINITION EACH (reac.h); the spec and debian/ copy
	# them, and a copy that lags is refused here instead of shipping a package that loads a stale ABI.
	$(RUN_TEST) tests/conformance-packaging.sh
	# THE SONAME OF BOTH LIBRARIES IS 1, read from the built objects with readelf
	# (spec 2026-12-03-soname-1). The package builds pass LIBREAC_SHARED_DIR; a plain
	# `make test` builds no shared object and reports SKIP.
	$(RUN_TEST) tests/conformance-soname.sh
	# NO BACKWARD-COMPATIBILITY MECHANISM IS KEPT: each arm names one that is gone (the ABI promise,
	# the append-only enum rule, the pre-0.5.0 decoder, the width-keyed announce, two aliases, an old
	# option spelling, an old-kernel fallback).
	$(RUN_TEST) tests/conformance-no-compat.sh
	$(RUN_TEST) tests/conformance-public-docs.sh
	# THE PYTHON BINDING LOADS THE CURRENT ABI SONAME. This runs with only the
	# versioned shared object and the libreac.so.<ABI> link present, so an old
	# literal soname cannot pass through a system development link.
	$(RUN_TEST) tests/conformance-python-soname.sh
	# THE BINDING'S OWN TESTS. The arm that asks the grammar needs reac-protocol's generated
	# parser; without it the run ends as a SKIP, and a job of the CI makes sure it had it.
	REAC_PROTOCOL="$(REAC_PROTOCOL)" $(RUN_TEST) tests/python-binding.sh
	$(RUN_TEST) tools/ops-slugs.sh --self-test
	# THE PEER-BINDING COMPARISON REFUSES WHAT NOTHING EXPLAINS (no captures needed; the
	# whole-corpus run is `make peer-replay`).
	$(RUN_TEST) tools/peer-replay-selftest.sh
	$(RUN_TEST) tools/ops-slugs.sh
	@$(MAKE) --no-print-directory facts-drift-check
	@echo "make test: PASS — every arm above ran to the end; make stops at the first red one;" \
	  "skipped (exit 77, nothing tested): $$(if [ -s $(SKIP_LOG) ]; then tr '\n' ' ' < $(SKIP_LOG); else echo none; fi)"

# THE CAPTURE CORPUS IS A REGRESSION SUITE. The unit suite above runs on
# goldens; a change that decodes the frames in front of you better and quietly
# stops decoding a capture that used to work leaves it green. `make corpus`
# decodes every capture and diffs the result against tests/corpus-baseline.txt.
# The corpus is not in this repo, so this is a dev-only gate — see
# tools/run-corpus.sh, and run it with --self-test before believing a clean run.
corpus_check: tools/corpus_check.c libreac.a
	$(CC) $(CFLAGS) $(INC) tools/corpus_check.c libreac.a -lm -o corpus_check

conformance:
	$(RUN_TEST) tools/conformance-headamp-base.sh
	$(RUN_TEST) tools/conformance-packet-socket.sh
	# THE HARNESS IS AN INSTRUMENT, AND AN INSTRUMENT IS GATED LIKE ONE. The
	# pacer comparison (2026-09-13-reac-kernel-module-backend, lane 1) is
	# decided by a table; a table whose two columns cannot be made to differ
	# would read as "no difference" on the day. This drives pace_hist and the
	# table renderer with a clean grid and with the userspace pacer's own
	# measured miss distribution, and requires them to separate.
	$(RUN_TEST) tools/conformance-pace-harness.sh

corpus: corpus_check
	tools/run-corpus.sh

# THE WIRE TOOLS ANSWER A DIFFERENT SHAPE OF QUESTION FROM corpus_check. That
# one TALLIES — "does this build still decode the corpus". A question about
# protocol LAW needs individual records in time order, with the talker attached,
# and it usually turns on something that did NOT happen. A count cannot see an
# absence, and an absence is only a finding once the instrument has been shown
# to detect the corresponding presence, so each of these carries its own control
# and says so in its header. They are dev-only, they never open a socket, and
# they are built here rather than pasted into a session because a verdict whose
# instrument was thrown away is not reproducible.
#
#   headamp_trace   every head-amp record, in order, with src MAC and truncation
#   wire_census     who talks on a segment and in what frame shapes
#   ctrl_delta      which control-block bytes move, per talker and message kind
#   upstream_watch  every byte a box's own frames change, classed by how often
#   slotmap_watch   the sliding slot-map window unrolled into per-slot state
#   seq_gaps        per-talker frame-counter holes — the control for any
#                   "nothing was sent" claim
#   pace_hist       the inter-frame INTERVAL distribution per talker -- the
#                   external truth for a pacer comparison, with its own
#                   --self-test control (tools/pace-compare.sh runs both)
#   group_map_scan  every ENROLL group map with its talker, VLAN-tag aware, with
#                   a per-talker census as the control for a missing shape
# The pcap readers: one pattern rule serves all of them.
WIRE_TOOLS_PCAP = headamp_trace wire_census ctrl_delta upstream_watch slotmap_watch seq_gaps group_map_scan pace_hist
# fake_box is a wire tool too, but it TRANSMITS: it opens an AF_PACKET socket
# where the others only read a file, so it has its own recipe below.
WIRE_TOOLS = $(WIRE_TOOLS_PCAP) fake_box

wire-tools: $(WIRE_TOOLS)

$(WIRE_TOOLS_PCAP): %: tools/%.c libreac.a
	$(CC) $(CFLAGS) $(INC) $< libreac.a -lm -o $@

# fake_box opens an AF_PACKET socket, so it needs the GNU headers the other wire
# tools (pure pcap readers) do not. Its own rule rather than widening theirs.
# etf_probe transmits and configures nothing outside a namespace it is handed; it
# reaches libreac not at all, only transport/src/reac_etf.c. Not in $(WIRE_TOOLS):
# those are pcap readers and this one opens a socket.
etf_probe: tools/etf_probe.c transport/src/reac_etf.c
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) -Itransport/src $^ -o $@

fake_box: tools/fake_box.c libreac.a
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) $< libreac.a -lm -o $@

# topo_bind_probe answers ONE question about the topology tap: can it hear an
# interface it was never bound to (#18)? It builds against the real
# reac_topo_tap_open(), so what it measures is the library, not a re-statement of
# it. It needs a namespace before it can say anything -- tools/topo-veth-bind-probe.sh
# makes one, needs no root, and is NOT part of `make test`: a build container
# usually has neither iproute2 nor CAP_SYS_ADMIN, and it says so rather than
# passing quietly.
# libreac.a because the tap opens its socket through the shared packet-socket door
# (src/reac_packet_socket.c) since #19 — the same door reac_capture_open() now uses.
topo_bind_probe: tools/topo_bind_probe.c transport/src/reac_topo.c transport/src/reac_handle.c libreac.a
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) -Itransport/src $^ -lm -o $@

# --- libreac-transport: sockets, pacer, RT threads, VLAN/topology, ring, segment lock ---
# The pieces of reac-pw that never touch PipeWire
# (2026-09-11-reac-transport-library). A second, PARALLEL object
# family -- never folded into the OBJS glob above, or every transport file becomes part
# of libreac's own soname and the whole point of a second library is lost.
#
TRANSPORT_SRC_DIR := transport/src
TRANSPORT_OBJS := $(patsubst $(TRANSPORT_SRC_DIR)/%.c,transport/%.o,$(wildcard $(TRANSPORT_SRC_DIR)/*.c))

# -D_GNU_SOURCE: these files read IFNAMSIZ, sockaddr_ll, ETH_P_ALL and friends from
# net/if.h et al., which glibc gates behind _DEFAULT_SOURCE/_GNU_SOURCE -- absent under
# plain -std=c11. reac-pw's own meson.build sets this project-wide for the same reason
# (SPA's inline string.h needs it too); libreac's own OBJS never needed it before now.
transport/%.o: $(TRANSPORT_SRC_DIR)/%.c
	@mkdir -p transport
	$(CC) $(CFLAGS) -D_GNU_SOURCE -MMD -MP -Iinclude -I$(TRANSPORT_SRC_DIR) -c $< -o $@

-include $(TRANSPORT_OBJS:.o=.d)

libreac-transport.a: $(TRANSPORT_OBJS)
	$(AR) rcs $@ $(TRANSPORT_OBJS)

transport: libreac-transport.a

# The transport tier's own harness (spec 2026-09-11-reac-transport-library §8 leaves
# room for one; before this there was none and transport ran only under reac-pw's
# meson test). It needs libreac-transport.a, so it is NOT part of `make test`.
#
# THE CORPUS ARM IS OPT-IN AND SAYS SO. REAC_TAP_CAPTURE names a VLAN-STRIPPED pcap of
# a REAC segment (`tcprewrite --enet-vlan=del`, because nothing in libreac parses an
# 802.1Q tag). Absent, the test prints CORPUS ARM NOT RUN rather than passing quietly.
REAC_TAP_CAPTURE ?=

test-transport: tests/test_launch_vlan.c tests/test_reac_launch.c tests/test_pacer_hw_launch.c tests/test_ring_door.c tests/test_slave_audio_in_every_frame.c tests/test_pacer_clock_step.c tests/test_slave_identity_reply.c tests/slave_identity_golden.inc tests/test_frame_ring_init.c tests/test_tap.c tests/test_rx_twin.c tests/test_rx_spoof.c tests/test_peer_binding.c tests/test_headamp_per_box.c tests/test_topo_hears_vlans.c tests/test_etf_qdisc_stats.c tests/test_etf_qdisc_offload.c tests/test_ifscan_physical.c tests/test_rx_ppm_seq.c tests/test_pacer_clock_ppm.c tests/netns_veth.h libreac-transport.a libreac.a
	# THE SLAVE ANSWERS THE DESK'S IDENTITY POLL INSIDE THE BOX'S OWN BOUND (W5 on OHRCA).
	# Replayed from an M-5000 courting our slave and the same desk courting a real S-1608:
	# every identity RQ1 the box holds an answer for is answered within the real box's
	# slowest reply, on every phase of the join grid.
	$(CC) $(CFLAGS) -D_GNU_SOURCE -Itests $(INC) tests/test_slave_identity_reply.c \
	    libreac-transport.a libreac.a -lm -lpthread -o test_slave_identity_reply
	$(RUN_TEST) ./test_slave_identity_reply
	# THE BOX ROLE'S AUDIO GOES ON THROUGH ITS CONTROL FRAMES, as a real box's does.
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) -Itransport/src tests/test_slave_audio_in_every_frame.c \
	    libreac-transport.a libreac.a -Wl,--wrap=recv,--wrap=sendto -lm -lpthread \
	    -o test_slave_audio_in_every_frame
	$(RUN_TEST) ./test_slave_audio_in_every_frame
	# THE FRAME RING REFUSES A REQUEST IT CANNOT HOLD (a rounding overflow was a 0-slot ring).
	$(CC) $(CFLAGS) -D_GNU_SOURCE $(INC) tests/test_frame_ring_init.c libreac-transport.a libreac.a -lm -lpthread -o test_frame_ring_init
	$(RUN_TEST) ./test_frame_ring_init
	# THE RING'S DOOR: a NULL planar / dst / plane is refused and counted, never dereferenced
	# on the RT thread; the SPSC discipline is checked (see tests/test_ring_door.c).
	$(CC) $(CFLAGS) -D_GNU_SOURCE -DREAC_RING_CHECK_SPSC $(INC) tests/test_ring_door.c transport/src/reac_ring.c -lpthread -o test_ring_door
	$(RUN_TEST) ./test_ring_door
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_tap.c libreac-transport.a libreac.a -lm -lpthread -o test_tap
	$(RUN_TEST) ./test_tap $(REAC_TAP_CAPTURE)
	$(RUN_TEST) tools/conformance-tap-silent.sh
	# THE DOOR STRIPS THE CAPTURE'S +2, and nothing behind it tolerates one. Since
	# the parsers refuse a residue length (2026-09-21) that one line in reac_rx's
	# loop is what keeps a mirror twin a DUPLICATE instead of "not ours"; this
	# replays real captured frames plus their faithful FCS twins through reac_rx
	# and requires it, with a no-twin control so `dups` cannot pass vacuously.
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_rx_twin.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_rx_twin
	$(RUN_TEST) ./test_rx_twin
	# A FRAME SENT AS THE BOX IS DECODED ONLY IF IT CONTINUES THE BOX'S COUNT: forged
	# frames behind or equal to the box's counter, from the box's own MAC, replayed through
	# reac_rx, are dropped and never decoded; a box restarting its counter is followed; the
	# box alone drops nothing.
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_rx_spoof.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_rx_spoof
	$(RUN_TEST) ./test_rx_spoof
	# THE MASTER ANSWERS TO ITS BOX: through the real pacer ingest, another MAC's
	# config-announce, BYE, JOIN and heartbeat move nothing once a box is bound, with the
	# box's own frames and a box swap as the controls.
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_peer_binding.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_peer_binding
	$(RUN_TEST) ./test_peer_binding
	# A BOX IS SENT ITS OWN HEAD-AMP VALUES: another box of the same model in its place gets
	# none of them, read from the records in the frames; the first box back gets its own.
	$(CC) $(CFLAGS) -Itests $(INC) tests/test_headamp_per_box.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_headamp_per_box
	$(RUN_TEST) ./test_headamp_per_box
	# THE TAP AGAINST A KERNEL THAT REALLY TAGS. Every other arm on reac_topo is fed
	# buffers this repo builds, and a hand-built buffer cannot say whether the kernel
	# accelerated the tag into tp_vlan_tci or left it in the bytes — the one question
	# the classifier exists to answer. A veth trunk in a private user+net namespace,
	# VLAN netdevs on the FAR end only, so the kernel inserts every tag. Where iproute2,
	# a user namespace or veth is missing (a GitHub runner: unshare cannot write uid_map)
	# it exits 77 saying NOTHING WAS TESTED, and tests/run-test.sh reports it as SKIP —
	# never a pass, and never a hang. Exit 2 is kept for NOT A RESULT: the namespace
	# stood and an arm's own control read zero.
	$(CC) $(CFLAGS) $(INC) tests/test_topo_hears_vlans.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_topo_hears_vlans
	$(RUN_TEST) ./test_topo_hears_vlans
	# THE ETF COUNTERS AGAINST A KERNEL THAT REALLY COUNTS. Unstamped frames into an etf
	# root the library installed are every one a drop and none a launch, and the door
	# must say so: summed once, with no etf read before the install or after the removal.
	# Exits 77 (SKIP) where the namespace, veth or sch_etf is missing.
	$(CC) $(CFLAGS) $(INC) tests/test_etf_qdisc_stats.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_etf_qdisc_stats
	$(RUN_TEST) ./test_etf_qdisc_stats
	# THE HARDWARE-LAUNCH FORM ON A DEVICE THAT CANNOT LAUNCH. A four-queue veth refuses
	# `etf offload` as a NIC without a launch engine does: the install answers
	# -EOPNOTSUPP, leaves no mqprio behind, and the software form then installs and reads
	# as not offloaded. Exits 77 (SKIP) where the namespace, veth or sch_etf is missing.
	$(CC) $(CFLAGS) $(INC) tests/test_etf_qdisc_offload.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_etf_qdisc_offload
	$(RUN_TEST) ./test_etf_qdisc_offload
	# A SEGMENT IS A PHYSICAL NIC OR A VLAN ON ONE: the classifier over a scripted sysfs
	# tree (NIC, VLAN, QinQ, bridge, veth, VLAN-on-veth, tap, macvlan, absent), with a
	# control that the NIC reads as NOT physical until its device link exists.
	$(CC) $(CFLAGS) $(INC) tests/test_ifscan_physical.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_ifscan_physical
	$(RUN_TEST) ./test_ifscan_physical
	# THE CADENCE ON THE WIRE WHEN THE SYSTEM CLOCK IS SET: the real slot loop on wrapped
	# clocks and sends, in virtual time, against a model of the etf queue. No privilege.
	$(CC) $(CFLAGS) $(INC) -Itransport/src tests/test_pacer_clock_step.c libreac-transport.a libreac.a \
	    -lm -lpthread $(foreach f,clock_gettime clock_nanosleep sendto sendmsg setsockopt recv recvmsg,-Wl,--wrap=$(f)) \
	    -o test_pacer_clock_step
	$(RUN_TEST) ./test_pacer_clock_step
	# WHICH LAUNCH TIME THE PACER TAKES: the real open on a veth in a namespace, with what
	# the kernel says about the queue replaced at link time (no virtual device launches).
	$(CC) $(CFLAGS) $(INC) -Itransport/src tests/test_pacer_hw_launch.c libreac-transport.a libreac.a \
	    -lm -lpthread $(foreach f,reac_etf_qdisc_offloaded reac_etf_qdisc_state reac_etf_tai_offset,-Wl,--wrap=$(f)) \
	    -o test_pacer_hw_launch
	$(RUN_TEST) ./test_pacer_hw_launch
	$(CC) $(CFLAGS) $(INC) -Itransport/src tests/test_reac_launch.c libreac-transport.a libreac.a \
	    -lm -lpthread $(foreach f,if_nametoindex if_indextoname fopen reac_phc_read \
	    reac_pacer_lead_us_resolve reac_pacer_launch_queue_stale reac_pacer_launch_queue_renewed \
	    reac_etf_qdisc_install reac_etf_qdisc_install_offload reac_etf_qdisc_offloaded \
	    reac_etf_qdisc_state reac_etf_qdisc_remove,-Wl,--wrap=$(f)) \
	    -o test_reac_launch
	$(RUN_TEST) ./test_reac_launch
	$(CC) $(CFLAGS) $(INC) tests/test_launch_vlan.c libreac-transport.a libreac.a -lm -lpthread \
	    -Wl,--wrap=sendmsg -o test_launch_vlan
	$(RUN_TEST) ./test_launch_vlan
	# A NON-FINITE PPM ESTIMATE IS NOT PUBLISHED: update_ppm (static: the test compiles reac_rx.c
	# into itself) must not bump ppm_seq for inf/NaN; and the graph clock's ppm_milli cast
	# saturates like update_ppm's. Run with CFLAGS=-fsanitize=undefined,float-cast-overflow to see the cast.
	$(CC) $(CFLAGS) -D_GNU_SOURCE -Itests $(INC) -Itransport/src tests/test_rx_ppm_seq.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_rx_ppm_seq
	$(RUN_TEST) ./test_rx_ppm_seq
	$(CC) $(CFLAGS) $(INC) tests/test_pacer_clock_ppm.c libreac-transport.a libreac.a \
	    -lm -lpthread -o test_pacer_clock_ppm
	$(RUN_TEST) ./test_pacer_clock_ppm

# --- fuzzing: libFuzzer harnesses for every parser of wire bytes ---
# One harness per parser in fuzz/, each a plain C LLVMFuzzerTestOneInput, linked
# against a libreac.a of its own: the same sources compiled with clang, ASan, UBSan
# and libFuzzer's coverage hooks into build/fuzz/obj, so the ordinary build above is
# never touched. fuzz/README.md says what each harness feeds and how to reproduce a
# finding. None of these targets is part of `make test`, which runs the same harnesses
# without clang (test-laws, after the corpus below).
#
#   make fuzz                   build every harness
#   make fuzz-run FUZZ_TIME=60  run each for the budget; red on any crash, the
#                               crashing input left in fuzz/findings/
#   make fuzz-sabotage          plant each harness's one-line mutant, require a crash
#   make fuzz-records           make each check's recorded breakage alone, require
#                               that check to stop the named seed; red on a check
#                               with no record and no not-a-property line
#   make fuzz-cov               line coverage of each parser over its seed corpus,
#                               red below fuzz/coverage-floor.txt or on a harness
#                               check no seed reaches
#   make fuzz-checks-selftest   the floor's own guards on inputs built to break them
#   make fuzz-corpus            regenerate fuzz/corpus/ from the test fixtures
FUZZ_CC        ?= clang
FUZZ_TIME      ?= 60
FUZZ_BUILD     := $(BUILD_DIR)/fuzz
# The harnesses of libreac-transport's frame readers: the receive path, the master's ingest
# and the tap's survey. They are three of the harnesses, and link one more archive.
FUZZ_TRANSPORT_HARNESSES := rx ingest tap
FUZZ_HARNESSES := decode ctrl identity disco scene boxreg knock grant pcap qdisc \
                  $(FUZZ_TRANSPORT_HARNESSES)
FUZZ_SAN       := -fsanitize=address,undefined -fno-sanitize-recover=all
FUZZ_CFLAGS    := -O1 -g -std=c11 -Wall -Wextra -fno-omit-frame-pointer $(FUZZ_SAN)
FUZZ_BINS      := $(FUZZ_HARNESSES:%=$(FUZZ_BUILD)/fuzz_%)
FUZZ_LIB_OBJS  := $(OBJS:%.o=$(FUZZ_BUILD)/obj/%.o)
# pcap_source_open() takes a path; the pcap harness hands it the input instead
# (fuzz/fuzz_pcap.c explains the wrap).
FUZZ_LDFLAGS_pcap := -Wl,--wrap=fopen

$(FUZZ_BUILD)/obj/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=fuzzer-no-link -MMD -MP $(INC) -c $< -o $@

-include $(FUZZ_LIB_OBJS:.o=.d)

$(FUZZ_BUILD)/libreac.a: $(FUZZ_LIB_OBJS)
	$(AR) rcs $@ $(FUZZ_LIB_OBJS)

$(FUZZ_BUILD)/fuzz_%: fuzz/fuzz_%.c fuzz/fuzz.h $(FUZZ_BUILD)/libreac.a
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=fuzzer -MMD -MP -MF $@.d $(INC) $< \
	    $(FUZZ_BUILD)/libreac.a -lm $(FUZZ_LDFLAGS_$*) -o $@

-include $(FUZZ_BINS:=.d)

# fuzz_qdisc drives transport/src/reac_etf_qdisc.c, the one reader of rtnetlink replies,
# which lives in libreac-transport and talks to a socket. That one file is compiled, for
# each of the three fuzz builds, with its socket calls renamed to the fake kernel of
# fuzz/netlink.h (fuzz/fuzz_qdisc.c explains); the library is unchanged.
FUZZ_NET       := -U_FORTIFY_SOURCE -Dsocket=fuzz_socket -Dsend=fuzz_send -Dpoll=fuzz_poll \
                  -Drecv=fuzz_recv -Dclose=fuzz_close
FUZZ_QDISC_SRC := transport/src/reac_etf_qdisc.c
FUZZ_QDISC_HDR := fuzz/netlink.h include/reac/transport/reac_etf_qdisc.h

$(FUZZ_BUILD)/obj/transport/reac_etf_qdisc.o: $(FUZZ_QDISC_SRC)
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=fuzzer-no-link $(FUZZ_NET) -MMD -MP $(INC) -c $< -o $@

-include $(FUZZ_BUILD)/obj/transport/reac_etf_qdisc.d

$(FUZZ_BUILD)/fuzz_qdisc: fuzz/fuzz_qdisc.c fuzz/fuzz.h $(FUZZ_QDISC_HDR) \
                          $(FUZZ_BUILD)/obj/transport/reac_etf_qdisc.o $(FUZZ_BUILD)/libreac.a
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=fuzzer -MMD -MP -MF $@.d $(INC) $< \
	    $(FUZZ_BUILD)/obj/transport/reac_etf_qdisc.o $(FUZZ_BUILD)/libreac.a -lm -o $@

# The three transport harnesses link the transport sources as they are, in each of the
# three fuzz builds from an archive of its own: fuzz_qdisc's object of reac_etf_qdisc.c has
# its socket calls renamed and cannot be shared with them.
FUZZ_TR_FLAGS  := -D_GNU_SOURCE $(INC) -I$(TRANSPORT_SRC_DIR)
FUZZ_TR_NAMES  := $(patsubst $(TRANSPORT_SRC_DIR)/%.c,%.o,$(wildcard $(TRANSPORT_SRC_DIR)/*.c))
FUZZ_TR_OBJS   := $(FUZZ_TR_NAMES:%=$(FUZZ_BUILD)/tobj/%)
FUZZ_TR_BINS   := $(FUZZ_TRANSPORT_HARNESSES:%=$(FUZZ_BUILD)/fuzz_%)

$(FUZZ_BUILD)/tobj/%.o: $(TRANSPORT_SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=fuzzer-no-link -MMD -MP $(FUZZ_TR_FLAGS) -c $< -o $@

-include $(FUZZ_TR_OBJS:.o=.d)

$(FUZZ_BUILD)/libreac-transport.a: $(FUZZ_TR_OBJS)
	$(AR) rcs $@ $(FUZZ_TR_OBJS)

$(FUZZ_TR_BINS): $(FUZZ_BUILD)/fuzz_%: fuzz/fuzz_%.c fuzz/fuzz.h \
                 $(FUZZ_BUILD)/libreac-transport.a $(FUZZ_BUILD)/libreac.a
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=fuzzer -MMD -MP -MF $@.d $(FUZZ_TR_FLAGS) $< \
	    $(FUZZ_BUILD)/libreac-transport.a $(FUZZ_BUILD)/libreac.a -lm -lpthread -o $@

fuzz: $(FUZZ_BUILD)/libreac.a $(FUZZ_BINS)

fuzz-run: fuzz
	FUZZ_BUILD=$(FUZZ_BUILD) FUZZ_TIME=$(FUZZ_TIME) fuzz/run.sh $(FUZZ_HARNESSES)

fuzz-sabotage:
	FUZZ_BUILD=$(FUZZ_BUILD) MAKE="$(MAKE)" fuzz/sabotage.sh $(FUZZ_HARNESSES)

# The mutant records: every property check names a one-line breakage and the seed
# that catches it, and fuzz/records.sh proves each one at this commit on the plain
# harness (no sanitizer, fuzz/records-main.c as the driver, each abort() naming its
# line through fuzz/records-abort.h), against a libreac.a of its own.
REC_BUILD      := $(BUILD_DIR)/records
REC_CFLAGS     := -O1 -g -std=c11 -Wall -Wextra
REC_LIB_OBJS   := $(OBJS:%.o=$(REC_BUILD)/obj/%.o)

$(REC_BUILD)/obj/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(REC_CFLAGS) -MMD -MP $(INC) -c $< -o $@

-include $(REC_LIB_OBJS:.o=.d)

$(REC_BUILD)/libreac.a: $(REC_LIB_OBJS)
	$(AR) rcs $@ $(REC_LIB_OBJS)

$(REC_BUILD)/records-main.o: fuzz/records-main.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(REC_CFLAGS) -c $< -o $@

$(REC_BUILD)/fuzz_%: fuzz/fuzz_%.c fuzz/fuzz.h fuzz/records-abort.h $(REC_BUILD)/records-main.o \
                     $(REC_BUILD)/libreac.a
	$(FUZZ_CC) $(REC_CFLAGS) -include fuzz/records-abort.h -MMD -MP -MF $@.d $(INC) $< \
	    $(REC_BUILD)/records-main.o $(REC_BUILD)/libreac.a -lm $(FUZZ_LDFLAGS_$*) -o $@

-include $(FUZZ_HARNESSES:%=$(REC_BUILD)/fuzz_%.d)

$(REC_BUILD)/obj/transport/reac_etf_qdisc.o: $(FUZZ_QDISC_SRC)
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(REC_CFLAGS) $(FUZZ_NET) -MMD -MP $(INC) -c $< -o $@

-include $(REC_BUILD)/obj/transport/reac_etf_qdisc.d

$(REC_BUILD)/fuzz_qdisc: fuzz/fuzz_qdisc.c fuzz/fuzz.h fuzz/records-abort.h $(FUZZ_QDISC_HDR) \
                         $(REC_BUILD)/records-main.o $(REC_BUILD)/obj/transport/reac_etf_qdisc.o \
                         $(REC_BUILD)/libreac.a
	$(FUZZ_CC) $(REC_CFLAGS) -include fuzz/records-abort.h -MMD -MP -MF $@.d $(INC) $< \
	    $(REC_BUILD)/records-main.o $(REC_BUILD)/obj/transport/reac_etf_qdisc.o \
	    $(REC_BUILD)/libreac.a -lm -o $@

REC_TR_OBJS    := $(FUZZ_TR_NAMES:%=$(REC_BUILD)/tobj/%)
REC_TR_BINS    := $(FUZZ_TRANSPORT_HARNESSES:%=$(REC_BUILD)/fuzz_%)

$(REC_BUILD)/tobj/%.o: $(TRANSPORT_SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(REC_CFLAGS) -MMD -MP $(FUZZ_TR_FLAGS) -c $< -o $@

-include $(REC_TR_OBJS:.o=.d)

$(REC_BUILD)/libreac-transport.a: $(REC_TR_OBJS)
	$(AR) rcs $@ $(REC_TR_OBJS)

$(REC_TR_BINS): $(REC_BUILD)/fuzz_%: fuzz/fuzz_%.c fuzz/fuzz.h fuzz/records-abort.h \
                $(REC_BUILD)/records-main.o $(REC_BUILD)/libreac-transport.a $(REC_BUILD)/libreac.a
	$(FUZZ_CC) $(REC_CFLAGS) -include fuzz/records-abort.h -MMD -MP -MF $@.d $(FUZZ_TR_FLAGS) $< \
	    $(REC_BUILD)/records-main.o $(REC_BUILD)/libreac-transport.a $(REC_BUILD)/libreac.a \
	    -lm -lpthread -o $@

fuzz-records:
	REC_BUILD=$(REC_BUILD) MAKE="$(MAKE)" fuzz/records.sh $(FUZZ_HARNESSES)

# The coverage witness: the same harnesses without sanitizers, instrumented for
# llvm-cov, each run once over its seed corpus (-runs=0 executes the corpus and
# nothing else).
FUZZ_COV_BUILD := $(FUZZ_BUILD)/cov
FUZZ_COV_FLAGS := -O0 -g -std=c11 -fprofile-instr-generate -fcoverage-mapping
# The llvm-cov and llvm-profdata of FUZZ_CC's own LLVM (a distro may version them).
LLVM_COV       ?= llvm-cov
LLVM_PROFDATA  ?= llvm-profdata
FUZZ_COV_OBJS  := $(OBJS:%.o=$(FUZZ_COV_BUILD)/obj/%.o)

$(FUZZ_COV_BUILD)/obj/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_COV_FLAGS) -MMD -MP $(INC) -c $< -o $@

-include $(FUZZ_COV_OBJS:.o=.d)

$(FUZZ_COV_BUILD)/libreac.a: $(FUZZ_COV_OBJS)
	$(AR) rcs $@ $(FUZZ_COV_OBJS)

$(FUZZ_COV_BUILD)/fuzz_%: fuzz/fuzz_%.c fuzz/fuzz.h $(FUZZ_COV_BUILD)/libreac.a
	$(FUZZ_CC) $(FUZZ_COV_FLAGS) -fsanitize=fuzzer $(INC) $< $(FUZZ_COV_BUILD)/libreac.a -lm \
	    $(FUZZ_LDFLAGS_$*) -o $@

$(FUZZ_COV_BUILD)/obj/transport/reac_etf_qdisc.o: $(FUZZ_QDISC_SRC)
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_COV_FLAGS) $(FUZZ_NET) -MMD -MP $(INC) -c $< -o $@

-include $(FUZZ_COV_BUILD)/obj/transport/reac_etf_qdisc.d

$(FUZZ_COV_BUILD)/fuzz_qdisc: fuzz/fuzz_qdisc.c fuzz/fuzz.h $(FUZZ_QDISC_HDR) \
                              $(FUZZ_COV_BUILD)/obj/transport/reac_etf_qdisc.o $(FUZZ_COV_BUILD)/libreac.a
	$(FUZZ_CC) $(FUZZ_COV_FLAGS) -fsanitize=fuzzer $(INC) $< \
	    $(FUZZ_COV_BUILD)/obj/transport/reac_etf_qdisc.o $(FUZZ_COV_BUILD)/libreac.a -lm -o $@

FUZZ_COV_TR_OBJS := $(FUZZ_TR_NAMES:%=$(FUZZ_COV_BUILD)/tobj/%)
FUZZ_COV_TR_BINS := $(FUZZ_TRANSPORT_HARNESSES:%=$(FUZZ_COV_BUILD)/fuzz_%)

$(FUZZ_COV_BUILD)/tobj/%.o: $(TRANSPORT_SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_COV_FLAGS) -MMD -MP $(FUZZ_TR_FLAGS) -c $< -o $@

-include $(FUZZ_COV_TR_OBJS:.o=.d)

$(FUZZ_COV_BUILD)/libreac-transport.a: $(FUZZ_COV_TR_OBJS)
	$(AR) rcs $@ $(FUZZ_COV_TR_OBJS)

# fuzz_rx compiles reac_rx.c into itself, so its dependencies are read here too.
$(FUZZ_COV_TR_BINS): $(FUZZ_COV_BUILD)/fuzz_%: fuzz/fuzz_%.c fuzz/fuzz.h \
                     $(FUZZ_COV_BUILD)/libreac-transport.a $(FUZZ_COV_BUILD)/libreac.a
	$(FUZZ_CC) $(FUZZ_COV_FLAGS) -fsanitize=fuzzer -MMD -MP -MF $@.d $(FUZZ_TR_FLAGS) $< \
	    $(FUZZ_COV_BUILD)/libreac-transport.a $(FUZZ_COV_BUILD)/libreac.a -lm -lpthread -o $@

-include $(FUZZ_COV_TR_BINS:=.d)

# The floor's own guards (fuzz/checks.awk, fuzz/coverage.sh) on inputs built to break
# them; needs no clang. fuzz-cov runs it first.
fuzz-checks-selftest:
	@sh fuzz/checks-selftest.sh

fuzz-cov: fuzz-checks-selftest $(FUZZ_HARNESSES:%=$(FUZZ_COV_BUILD)/fuzz_%)
	@set -e; for h in $(FUZZ_HARNESSES); do \
	  rm -f $(FUZZ_COV_BUILD)/$$h.profraw; \
	  LLVM_PROFILE_FILE=$(FUZZ_COV_BUILD)/$$h.profraw $(FUZZ_COV_BUILD)/fuzz_$$h -runs=0 \
	      fuzz/corpus/$$h/ >$(FUZZ_COV_BUILD)/$$h.log 2>&1 || \
	    { cat $(FUZZ_COV_BUILD)/$$h.log; echo "fuzz-cov: fuzz_$$h failed on its own corpus"; exit 1; }; \
	  $(LLVM_PROFDATA) merge -sparse $(FUZZ_COV_BUILD)/$$h.profraw -o $(FUZZ_COV_BUILD)/$$h.profdata; \
	done
	@LLVM_COV=$(LLVM_COV) fuzz/coverage.sh $(FUZZ_COV_BUILD) $(FUZZ_HARNESSES)

# The seed corpus is generated from the test fixtures and the library's own
# builders, never from a network or a private capture, and committed.
FUZZ_GEN := $(BUILD_DIR)/fuzz-gen-corpus
$(FUZZ_GEN): fuzz/gen-corpus.c libreac.a
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -D_POSIX_C_SOURCE=200809L -Itests $(INC) $< libreac.a -lm -o $@

fuzz-corpus: $(FUZZ_GEN)
	$(FUZZ_GEN) fuzz/corpus

# The committed seeds are what the generator writes: neither is changed without the other. Needs no clang.
fuzz-corpus-check: $(FUZZ_GEN)
	@tmp=$$(mktemp -d -p $(BUILD_DIR)) && $(FUZZ_GEN) $$tmp >/dev/null && diff -r $$tmp fuzz/corpus || \
	  { echo "fuzz-corpus-check: fuzz/corpus is not what fuzz/gen-corpus.c writes; run make fuzz-corpus"; exit 1; }

# --- the harnesses' properties in the ordinary run ---
# Each harness over its corpus and $(LAWS) inputs made from it, with no clang and no
# sanitizer (fuzz/made-inputs.c). `make test` runs those of libreac.a, `make
# test-transport` the three that need libreac-transport.a. The input that breaks a
# property is left in build/laws/<harness>.input. Built every time, as every test is.
# gcc takes two regions the harnesses do fill for uninitialized ones.
LAWS         ?= 3000
LAW_DIR      := $(BUILD_DIR)/laws
LAW_TR_BINS  := $(FUZZ_TRANSPORT_HARNESSES:%=$(LAW_DIR)/%)
LAW_BINS     := $(filter-out $(LAW_TR_BINS),$(FUZZ_HARNESSES:%=$(LAW_DIR)/%))
# A package build turns fortify on with -Wp, which only -Wp turns off again; with it on,
# glibc's own poll() and recv() come back in place of the fake kernel's.
LAW_SRC_qdisc := $(FUZZ_NET) -Wp,-U_FORTIFY_SOURCE $(FUZZ_QDISC_SRC)
RUN_LAWS      = @set -e; for b in $^; do $(RUN_TEST) $$b fuzz/corpus/$${b\#\#*/} $(LAWS); done

.PHONY: test-laws test-laws-transport rebuild-laws
test: test-laws
test-transport: test-laws-transport
test-laws: $(LAW_BINS)
	$(RUN_LAWS)
test-laws-transport: $(LAW_TR_BINS)
	$(RUN_LAWS)

$(LAW_TR_BINS): LAW_LIB := libreac-transport.a -lpthread
$(LAW_TR_BINS): libreac-transport.a
$(LAW_DIR)/%: fuzz/fuzz_%.c fuzz/made-inputs.c libreac.a rebuild-laws
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(FUZZ_TR_FLAGS) -Wno-maybe-uninitialized $(LAW_SRC_$*) $< fuzz/made-inputs.c \
	    $(LAW_LIB) libreac.a -lm $(FUZZ_LDFLAGS_$*) -o $@

# --- the library's own tests that lived in reac-pw ---
# These programs compile no file of reac-pw: they test the control plane that moved here and
# stayed behind in the consumer's tree, where no libreac change ran them. Each is
# tests/test_reac_<name>.c and takes the protocol's numbers from tests/reac_test_facts.h.
# LIB_TESTS link libreac.a alone; ENGINE_TESTS drive the engines of libreac-transport too.
LIB_TESTS := ctrl headamp fsm master_no_enroll ohrca_chanmap master_fsm clock link_state disco hunt \
             role arbitration headamp_tx grant
LIB_TEST_BINS := $(LIB_TESTS:%=test_reac_%) test_reac_grant_dwell
ENGINE_TESTS := conf pacer_knob rt ring tx box_master_audio rx_dup carrier linkmon ifscan topo ifname \
                rx_live_iface master s1608 pacer_clock slave vboxgain courtship box_badge box_identity \
                box_master_identity mac pace_watch headamp_live role_swap conformance
ENGINE_TEST_BINS := $(ENGINE_TESTS:%=test_reac_%)
# The two programs the namespace scripts put on the ends of a veth pair.
WIRE_PROBES := courtship_probe tap_probe
LIB_TEST_DEPS := tests/reac_test_facts.h tests/facts/reac_facts.h tests/facts/reac_facts_undef.h \
                 $(wildcard tests/reac_*_golden.inc) tests/upstream_fixtures.inc
LIB_TEST_CC = $(CC) $(CFLAGS) -D_GNU_SOURCE -Itests -Itests/facts $(INC)

$(LIB_TEST_BINS) test_reac_hunt_captures: %: tests/%.c $(LIB_TEST_DEPS) libreac.a
	$(LIB_TEST_CC) $< libreac.a -lm -o $@

$(ENGINE_TEST_BINS) $(WIRE_PROBES): %: tests/%.c $(LIB_TEST_DEPS) libreac-transport.a libreac.a
	$(LIB_TEST_CC) $< libreac-transport.a libreac.a -lm -lpthread -o $@

.PHONY: test-lib test-engines hunt-captures
test: test-lib
# grant_dwell is one program under two environments: the knob is read once per process.
test-lib: $(LIB_TEST_BINS)
	@for t in $(LIB_TESTS); do $(RUN_TEST) ./test_reac_$$t || exit 1; done
	REACPW_GRANT_DWELL_MS=5000 $(RUN_TEST) ./test_reac_grant_dwell
	REACPW_GRANT_DWELL_MS=5000 REACPW_GRANT_ON_DECLARE=0 $(RUN_TEST) ./test_reac_grant_dwell

test-transport: test-engines
test-engines: $(ENGINE_TEST_BINS) $(WIRE_PROBES)
	@for t in $(ENGINE_TESTS); do $(RUN_TEST) ./test_reac_$$t || exit 1; done
	# THREE OF THEM ON A REAL WIRE, in a user and network namespace of their own: the link watch
	# sees a real carrier change; a slave that is never granted leaves the wire, read at the far
	# end of a veth; a tap transmits nothing, with that slave as its control. Each exits 77
	# (SKIP) where the namespace, iproute2 or the dummy and veth drivers are missing.
	$(RUN_TEST) tests/link-edge-observed.sh ./test_reac_linkmon
	$(RUN_TEST) tests/courtship-backs-off.sh ./courtship_probe
	$(RUN_TEST) tests/tap-sends-nothing.sh ./courtship_probe ./tap_probe

# The one of them that replays the capture corpus (not in this repo): it exits 77 (SKIP)
# without it, so like `make corpus` it is dev-only.
hunt-captures: test_reac_hunt_captures
	$(RUN_TEST) ./test_reac_hunt_captures

# THE PEER-BINDING PROOF AGAINST THE RECORDED SESSIONS. Dev-only, like `corpus`: the
# captures are not in this repo (REAC_CAPTURES, FreeREAC/reac-captures, git lfs pull).
#   peer-replay          every capture, frame by frame, through the base (BASE, default
#                        origin/main) and this tree; red on any difference
#                        tests/peer-replay-expected.txt does not explain
#   peer-attack          frames from three captures forged into findings M5, M6 and M8:
#                        the base accepts each, this tree refuses each, the box's own
#                        frames are taken by both
#   peer-sabotage        each check put back the way it was in a scratch copy, one at a
#                        time: the attack arm AND the replay comparison must go red
# See tools/peer-replay.sh for the arms, and tools/peer_replay.c for how each is driven.
BASE ?= origin/main
PEER_REPLAY = tools/peer-replay.sh --base $(BASE) $(if $(REAC_CAPTURES),--captures $(REAC_CAPTURES)) --jobs $(or $(JOBS),4)

peer-replay:
	$(PEER_REPLAY)

peer-attack:
	$(PEER_REPLAY) --attack

peer-sabotage:
	$(PEER_REPLAY) --sabotage-replay

# The comparison is an instrument too: it must refuse a difference nothing explains.
peer-replay-selftest:
	$(RUN_TEST) tools/peer-replay-selftest.sh

clean:
	rm -f $(OBJS) $(OBJS:.o=.d) libreac.a test_segment_refusal test_reac test_capture test_braid test_upstream test_encode test_braid_width test_decode test_ports test_grant_width test_headamp_replay test_box_0832 test_ctrl test_link test_facts test_identity test_box_facts test_master_carriers test_master_capture test_wire_invariants test_reac_knock test_reac_tapwait test_reac_etf test_reac_etf_qdisc test_reac_etf_hwstamp test_sniffer_binds_first test_cfg test_boxreg test_box_width test_desk_or_box test_rx_ppm test_hold test_hunt_one_frame test_rate_detect test_clock test_identity_cksum test_code etf_probe topo_bind_probe corpus_check $(WIRE_TOOLS)
	rm -f $(TRANSPORT_OBJS) $(TRANSPORT_OBJS:.o=.d) libreac-transport.a test_reac_launch test_launch_vlan test_pacer_hw_launch test_tap test_slave_audio_in_every_frame test_slave_identity_reply test_rx_twin test_rx_spoof test_peer_binding test_headamp_per_box test_topo_hears_vlans test_etf_qdisc_stats test_etf_qdisc_offload test_ifscan_physical test_rx_ppm_seq test_pacer_clock_ppm
	rm -f $(LIB_TEST_BINS) $(ENGINE_TEST_BINS) $(WIRE_PROBES) test_reac_hunt_captures
	rm -rf $(BUILD_DIR) transport/*.o transport/*.d

.PHONY: all test test-transport conformance corpus wire-tools clean transport \
        peer-replay peer-attack peer-sabotage peer-replay-selftest \
        fuzz fuzz-run fuzz-sabotage fuzz-records fuzz-cov fuzz-checks-selftest fuzz-corpus fuzz-corpus-check
