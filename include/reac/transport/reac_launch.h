/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com> */

/* reac_launch — WHO SENDS THE FRAMES AT THEIR TIME: THE CARD WHERE IT CAN, THE KERNEL ELSEWHERE.
 *
 * The launch-time pacer needs an etf qdisc on the interface it sends on, and the thread
 * backend must not have one: it would drop every frame. This puts the right one there, takes
 * it away again, and removes nothing it did not find to be an etf. The pacer then reads what
 * is there (reac_pacer_open) and times itself for it.
 *
 * NOBODY CHOOSES. The hardware form is used when all of this holds, each asked of the
 * kernel, in this order:
 *
 *   1. the interface is a card, not a VLAN on one;
 *   2. the card has a clock (PHC) and stamps on transmit;
 *   3. that clock is within 1 ms of CLOCK_TAI: the card compares launch times with it;
 *   4. the lead has room for the hardware form (reac_etf_hw_launch_ns);
 *   5. the kernel takes `etf ... offload`, and then reports it as on.
 *
 * Else the software form. One line on stderr says which form runs and why.
 *
 * THE CHOICE HOLDS FOR THE LIFE OF THE PROCESS, per interface. The first arm decides. To add
 * or remove the hardware form resets an i225/i226, and the link is away for 3 s. So it is not
 * removed when a segment ends, a later arm finds it in place, and a card that was given the
 * software form is not moved to the hardware one when its clock is right later. If somebody
 * else removes the hardware form, the next arm installs the software one and stays there.
 *
 * WHAT THE INSTALLATION HAS TO DO; the library does not:
 *   - align the card's clock to CLOCK_TAI before this runs, and from then on only slew it. To
 *     step the clock of a card with launch-time offload can hang the card;
 *   - keep the launch queue able to hold one launch offset of frames: at the default lead at
 *     least 18000 bytes in /sys/class/net/<nic>/queues/tx-0/byte_queue_limits/limit_min.
 *     Below that the frames of a stall wait in the kernel, not in the card. The line on stderr
 *     says so when it is less.
 *
 * WHO: one thread, the one that opens and closes pacers, never the pacer's own. Each call
 * waits for the kernel, and needs CAP_NET_ADMIN to change anything. */
#ifndef REAC_LAUNCH_H
#define REAC_LAUNCH_H

#include <stdint.h>

struct reac_pacer;

/* What was put on one interface. All zero = nothing; the caller keeps it, one per segment. */
struct reac_launch {
	int      ifindex;     /* the interface it is on; 0 = none */
	char     ifname[16];  /* for the log, after the interface may have gone */
	int      installed;   /* 1 once the kernel took the etf and reported it */
	int      hardware;    /* 1 when that is the hardware form */
	uint32_t hold;        /* the pacer's hold that was answered last (reac_launch_follow_clock) */
};

/* Make `ifname` ready for the launch-time backend (`want_etf` 1) or for the thread backend
 * (0). Call it before reac_pacer_open, and again for each new serve of the segment.
 *
 * 1: chooses and installs as above. 0: removes an etf if one is there, ours or left over,
 * and touches nothing else.
 *
 * Returns 0 when the interface is ready, or -errno: -EINVAL without `q` or a name, -ENODEV
 * for no such interface, -EIO when the kernel's answer could not be read, or what it answered
 * (reac_etf_qdisc_fix has the cure). It has been said on stderr. A failed install is not fatal:
 * the pacer finds no etf and falls back to the thread backend.
 *
 * `q->installed` is set only by an install that was read back. When the removal of our own
 * etf fails, `q` still holds it, so that reac_launch_release tries again. */
int reac_launch_arm(struct reac_launch *q, const char *ifname, int want_etf);

/* The pacer refused launch times after the arm, and runs the thread backend: take the etf
 * away now. `refusal` is the pacer's reason, for the log; NULL is allowed. The interface then
 * keeps to the software form. Returns as reac_launch_arm(q, ifname, 0) does. */
int reac_launch_disarm(struct reac_launch *q, const char *ifname, const char *refusal);

/* After the system clock was set back the software queue refuses every frame until the clock
 * has caught up (reac_pacer_launch_queue_stale). This replaces the queue and tells the pacer.
 *
 * Call it in the main loop. It is one atomic read when there is nothing to do, and answers
 * each hold once. Returns 0; -ENOENT when the queue is not ours; -ENOTSUP for the hardware
 * form, which is not replaced because that resets the card; or the kernel's -errno. The pacer
 * goes back to launch times by itself when the clock has caught up. */
int reac_launch_follow_clock(struct reac_launch *q, struct reac_pacer *p);

/* The segment ends: remove the software form this installed, and clear `q`. The hardware form
 * stays on the card for the next serve. Safe on a zeroed `q`, twice, and on an interface that
 * has gone. */
void reac_launch_release(struct reac_launch *q);

/* The process ends: remove every hardware form this process installed and still finds there.
 * The library does not call it by itself; a daemon does on its way out, after its last
 * pacer is closed. */
void reac_launch_release_all(void);

/* Who sends at the launch time on `ifindex`, as the kernel reports it now: "hardware",
 * "software", "none" (no etf), or "unreadable". Never NULL. For a health line. */
const char *reac_launch_name(int ifindex);

#endif /* REAC_LAUNCH_H */
