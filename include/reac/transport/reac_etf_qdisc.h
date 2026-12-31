// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* reac_etf_qdisc — install, remove and read back the ETF qdisc, over rtnetlink.
 *
 * WHOSE SETTING THIS IS. The qdisc and the pacing backend are ONE setting, and the
 * app that owns a setting owns its configuration: the daemon installs the qdisc it
 * needs on the device it binds, and takes it away again when it exits. Nothing here
 * runs `tc`; the transport already speaks rtnetlink for the interface scan, the link
 * watch and the qdisc probe, and a subprocess helper is refused by ruling.
 *
 * WHY IT IS NOT OPTIONAL, AND WHY IT IS NOT LEFT BEHIND. With skip_sock_check the etf
 * qdisc drops every frame that carries NO launch time. So:
 *
 *   - a daemon on the ETF backend under a device with no etf qdisc stamps every frame
 *     and has every stamp ignored — the silent no-op that cost the prior art months;
 *   - a daemon on the THREAD backend under a LEFTOVER etf qdisc transmits NOTHING.
 *     Measured 2026-09-14 on the rig: 0 frames in a 60 s window and the box lost its
 *     master (reac-captures/pace-compare-2026-09-14/direct-link-table.txt, hazard 1).
 *
 * Both are the same rule from the two sides: whoever chooses the backend must also
 * make the device match it, on every start and on every exit.
 *
 * ETF SUPPORTS NO CHANGE OPERATION. `tc qdisc replace` on an existing etf root fails
 * with "Change operation not supported by specified qdisc" (same evening, hazard 2),
 * so reac_etf_qdisc_install REMOVES first and then adds. Two messages, never one.
 *
 * Every door here needs CAP_NET_ADMIN. The reac-pw RPM grants it by file capability;
 * a shell does not have it, and the refusal for that says so by errno rather than by
 * a message string. */
#ifndef REAC_ETF_QDISC_H
#define REAC_ETF_QDISC_H

#include <stdint.h>
#include <stddef.h>

/* The qdisc's own `delta`: how long before a frame's launch time the qdisc releases it,
 * and so HOW LATE THAT RELEASE MAY RUN BEFORE THE FRAME IS LOST. In the kernel's
 * net/sched/sch_etf.c the timer is set to (launch - delta), and a queued frame whose
 * launch time has passed when it runs is dropped and counted in the qdisc's `dropped` and
 * `overlimits`. A frame handed down nearer than delta is NOT refused: it is released at
 * once. The qdisc refuses one whose launch time has passed, or is earlier than the last
 * one released.
 *
 * 1250 us, half of the pacer's 2500 us lead (transport/src/reac_etf.h). Delta divides that
 * lead and does not lengthen it. The release timer may run 1250 us late before a frame is
 * lost, and the thread may hand down 1250 us late before a frame leaves off the beat. A
 * stall of the machine holds up both. Measured over two hours on a desktop machine with a
 * delta of 300 us: about 1 % of the drops fell in 10 s windows whose worst wake passed
 * 1250 us.
 *
 * An application that installs the qdisc compiles this number in, and has to be rebuilt
 * to get a change made here. It leaves reac_pacer_cfg.catchup_max_slots at 0: the pacer
 * takes the budget from the lead, and one computed from (lead - delta) gives up slots that
 * can still be sent. */
#define REAC_ETF_QDISC_DELTA_NS  1250000u

/* THE HARDWARE FORM HAS ITS OWN LAUNCH TIME AND ITS OWN DELTA, AND THEY ARE ONE NUMBER.
 *
 * Without offload a frame leaves the machine one delta BEFORE its launch time. With offload
 * the card holds it until the launch time itself. So the launch time of the hardware form is
 * the lead less the SOFTWARE delta: a frame is on the wire at the same moment after the wake
 * in both forms, 1250 us by default. It is computed from REAC_ETF_QDISC_DELTA_NS and is not a
 * number of its own.
 *
 * Its delta is that whole launch time. The qdisc then releases a frame as soon as it is handed
 * down, and it waits in the card. No release timer of the kernel is left in its way, so a
 * stall of the machine after the hand-down is not heard while it is shorter than that, about
 * 1250 us. A longer one is. To cover more, frames would have to leave later.
 *
 * The launch queue of the card has to take one launch offset of frames. Its byte queue limit
 * (/sys/class/net/<nic>/queues/tx-0/byte_queue_limits/limit_min) starts at 0 and adapts to a
 * few frames; reac_launch.h says what an installer has to set. */

/* The least time before its launch that a frame is handed to the card: more than an ordinary
 * wake is late (p50 250 us). A shorter launch time is not used, and a launch grid that starts
 * again on an empty queue starts this far ahead. It does not set when a frame leaves. */
#define REAC_ETF_HW_ROOM_NS  300000u

/* The hardware form's launch time after the wake, and its delta, in ns, for a lead of
 * `lead_us`: (lead - REAC_ETF_QDISC_DELTA_NS), which is when the software form sends.
 *
 * Returns 0 when that is under REAC_ETF_HW_ROOM_NS, or the lead is outside the pacer's bounds:
 * the software form is the one to use. */
uint32_t reac_etf_hw_launch_ns(unsigned lead_us);

/* CLOCK_TAI as the qdisc reads it off the wire message. Spelled as the number the
 * golden buffer carries rather than as the <time.h> macro, because this is a
 * PROTOCOL field: a header whose CLOCK_TAI moved would silently change the bytes. */
#define REAC_ETF_QDISC_CLOCKID_TAI  11

/* TC_ETF_SKIP_SOCK_CHECK. Without it sch_etf drops every packet from a socket that
 * did not set SO_TXTIME, and the pacer's socket is not the only thing that transmits
 * on a segment. With it, an unstamped packet is not refused ON THE SOCKET CHECK — it
 * can still be dropped once the queue is non-empty, because a tstamp of 0 reads as
 * already expired. That is the hazard the two rules above exist for. */
#define REAC_ETF_QDISC_FLAG_SKIP_SOCK_CHECK  0x4u

/* ---- the hardware-launch form (docs/ETF-PACING.md, "Hardware launch") ------ *
 *
 * On a NIC that can launch by itself (an i225/i226), the etf qdisc does not sit at the
 * root: an mqprio root splits the device into two traffic classes, and etf with OFFLOAD
 * sits on class 0's one hardware queue. The pacer's socket carries REAC_ETF_QDISC_PRIO,
 * which the map sends to class 0, and every other priority goes to class 1 on the
 * remaining queues. So the launch-time queue carries only stamped frames.
 *
 * A pacer on a VLAN carries priority 0. Its frames are timed by the VLAN's own software etf,
 * and on the card below they go to class 1, past the launch-time queue. So a VLAN's frames
 * leave at the same moment whatever form the card has, and whichever of the two came first.
 *
 * Every number here is a PROTOCOL field, read off what iproute2 6.17.0 sends for
 *
 *   tc qdisc add dev X root handle 100: mqprio num_tc 2 \
 *       map 1 1 1 0 1 1 1 1 1 1 1 1 1 1 1 1 queues 1@0 3@1 hw 0
 *   tc qdisc add dev X parent 100:1 etf clockid CLOCK_TAI delta 300000 offload skip_sock_check
 *
 * (tests/test_reac_etf_qdisc.c holds both captures byte for byte). */
#define REAC_ETF_QDISC_PRIO            3u           /* the pacer socket's SO_PRIORITY on a card */
#define REAC_ETF_QDISC_MQPRIO_HANDLE   0x01000000u  /* 100: */
#define REAC_ETF_QDISC_OFFLOAD_PARENT  0x01000001u  /* 100:1, class 0's queue */
#define REAC_ETF_QDISC_FLAG_OFFLOAD    0x2u         /* TC_ETF_OFFLOAD_ON */
#define REAC_ETF_QDISC_MQPRIO_LEN      136u
#define REAC_ETF_QDISC_OFFLOAD_LEN     64u

/* ---- what is on the device ------------------------------------------------ *
 *
 * UNREADABLE IS NOT ABSENT. A dump that could not be made says so with its own value:
 * reporting "no etf" from a netlink socket that never opened is the broken-search
 * failure, and it would refuse a correctly configured rig. */
enum reac_etf_qdisc_state {
	REAC_ETF_QDISC_UNREADABLE = -1,  /* the dump failed — NOT the same as absent */
	REAC_ETF_QDISC_NONE       =  0,  /* the device has qdiscs, none of them etf */
	REAC_ETF_QDISC_PRESENT    =  1,  /* etf is attached: launch times are honoured */
};

/* Read `ifindex`'s qdisc table. `root_kind` (may be NULL) receives the name of the
 * ROOT qdisc found, so a caller can say what IS there instead of only what is not.
 * Accepts an etf qdisc ANYWHERE on the device: on a multiqueue NIC etf is attached
 * per TX queue under an `mq` root. */
enum reac_etf_qdisc_state reac_etf_qdisc_state(int ifindex, char *root_kind, size_t cap);

/* ---- what the qdisc DID, not what it is ----------------------------------- *
 *
 * Under ETF the pacer thread only has to be early: it hands the kernel a launch time
 * a lead ahead and the qdisc releases the frame at that instant. A frame whose launch
 * time is already past when it reaches the qdisc is dropped and counted, so `drops`
 * is the one number that says a frame did not leave. The thread's wake lateness is a
 * different figure, and it does not move when the wire breaks.
 *
 * This is the same RTM_GETQDISC dump reac_etf_qdisc_state reads, answering a
 * different question: the counters, every health window, for the daemon that owns
 * the qdisc. Only `etf` qdiscs are summed. On a multiqueue NIC etf sits per TX queue
 * under an `mq` root, so the sum is over all of them; an fq_codel sharing the device
 * is somebody else's ledger. TCA_STATS2 is read, and TCA_STATS where a kernel answers
 * only that, so neither shape reads as a silent zero. */
struct reac_etf_qdisc_stats {
	unsigned long long packets;     /* launched, summed over every etf qdisc */
	unsigned long long bytes;
	unsigned long long drops;       /* THE figure: frames sch_etf would not launch */
	unsigned long long overlimits;
	unsigned int       qdiscs;      /* how many etf qdiscs the sum covers (0 = none) */
};

/* Read `ifindex`'s etf qdisc counters into `out`. Returns 0 on a dump that reached its
 * end, with `qdiscs` 0 when the device carries no etf, or -errno. UNREADABLE IS NOT
 * ZERO: a dump that failed, or ended before NLMSG_DONE, leaves `out` untouched,
 * because a partial sum would under-report the drops. -EINVAL for ifindex <= 0 or a
 * NULL `out`. */
int reac_etf_qdisc_stats_read(int ifindex, struct reac_etf_qdisc_stats *out);

/* ---- the two doors -------------------------------------------------------- *
 *
 * Both return 0, or -errno — NEVER a strerror match. The errno IS the diagnosis and
 * each one has a different fix (reac_etf_qdisc_fix):
 *
 *   -EPERM        this process has no CAP_NET_ADMIN
 *   -ENOENT       the kernel has no sch_etf (add), or there was no root qdisc to
 *                 delete (remove) — both are what the kernel answers, measured
 *   -EOPNOTSUPP   the device refused an etf qdisc (an offload it cannot do)
 *   -EINVAL       the parameters were refused (delta, clockid) */

/* del-then-add an `etf clockid CLOCK_TAI delta <delta_ns> skip_sock_check` as the
 * ROOT qdisc of `ifindex`. `delta_ns` of 0 means REAC_ETF_QDISC_DELTA_NS.
 *
 * The remove half is best-effort: -ENOENT there means there was nothing to remove,
 * which is the ordinary case, and the add is what decides the return. */
int reac_etf_qdisc_install(int ifindex, uint32_t delta_ns);

/* The hardware-launch form on `ifindex`: whatever root is there removed, the mqprio
 * root added, then `etf clockid CLOCK_TAI delta <delta_ns> offload skip_sock_check` on
 * REAC_ETF_QDISC_OFFLOAD_PARENT. `delta_ns` of 0 means the hardware form's own for the
 * default lead (reac_etf_hw_launch_ns), never the software form's.
 *
 * All or nothing: when the etf half is refused (-EOPNOTSUPP from a device with no
 * launch-time engine, a veth among them), the mqprio root it added is removed again,
 * so a refused offload leaves the device at its default for the caller's software
 * install, never half-built. Returns 0, or the -errno of the half that was refused. */
int reac_etf_qdisc_install_offload(int ifindex, uint32_t delta_ns);

/* Whether an etf qdisc on `ifindex` has OFFLOAD on, as the kernel reports its own
 * TCA_ETF_PARMS flags: 1 one does, 0 the device was read and none does (no etf, or a
 * software etf), -errno when the dump could not be read. UNREADABLE IS NOT 0. This is
 * what a health line says, never what the daemon remembers having asked for. */
int reac_etf_qdisc_offloaded(int ifindex);

/* Delete `ifindex`'s ROOT qdisc, putting the device back to its default.
 *
 * NEVER CALL THIS BLIND. A delete is verified before it is issued, not after: the
 * caller checks reac_etf_qdisc_state first and removes only an etf it found, so a
 * device carrying somebody else's fq_codel is never stripped by us. */
int reac_etf_qdisc_remove(int ifindex);

/* The operator's fix for one of the errnos above, as a sentence. Never NULL. */
const char *reac_etf_qdisc_fix(int err);

/* ---- the messages --------------------------------------------------------- *
 *
 * Built into a caller's buffer so they can be asserted BYTE FOR BYTE against what
 * iproute2 puts on the same socket, which is what tests/test_reac_etf.c does with a
 * strace capture of
 *
 *   tc qdisc add dev veth0 root etf clockid CLOCK_TAI delta 300000 skip_sock_check
 *
 * taken inside `unshare -rn`. A builder proven only against itself proves nothing.
 *
 * Return the byte length written, or 0 when `cap` is too small. */
#define REAC_ETF_QDISC_ADD_LEN  64u
#define REAC_ETF_QDISC_DEL_LEN  36u

size_t reac_etf_qdisc_add_msg(void *buf, size_t cap, int ifindex,
                              uint32_t delta_ns, uint32_t seq);
size_t reac_etf_qdisc_del_msg(void *buf, size_t cap, int ifindex, uint32_t seq);

/* The hardware-launch form's two messages: the mqprio root (REAC_ETF_QDISC_MQPRIO_LEN
 * bytes) and the offloaded etf on its class-0 queue (REAC_ETF_QDISC_OFFLOAD_LEN). */
size_t reac_etf_qdisc_mqprio_msg(void *buf, size_t cap, int ifindex, uint32_t seq);
size_t reac_etf_qdisc_offload_msg(void *buf, size_t cap, int ifindex,
                                  uint32_t delta_ns, uint32_t seq);

#endif /* REAC_ETF_QDISC_H */
