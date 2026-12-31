// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* See reac/transport/reac_launch.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <reac/transport/reac_launch.h>
#include <reac/transport/reac_etf_qdisc.h>
#include <reac/transport/reac_pacer.h>
#include "reac_phc.h"

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>

#define TAG "reac-launch: "

/* THE CHOICES THIS PROCESS MADE, one row per interface it armed. A row with `hardware` set
 * is a hardware form this process installed and has not removed. Rows are never taken out:
 * an interface that goes away and comes back has a new index. When the table is full, an
 * interface that is not in it gets the software form, which needs no row to be removed. */
#define CHOICES_MAX 32
static struct choice {
	int  ifindex;
	int  hardware;
	char why[200];
} choices[CHOICES_MAX];
static int choices_n;

static struct choice *choice_of(int ifindex)
{
	for (int i = 0; i < choices_n; i++)
		if (choices[i].ifindex == ifindex)
			return &choices[i];
	return NULL;
}

/* The bytes the launch queue must be able to hand to the card: every frame of one launch
 * offset at the fastest rate (8000 a second), one more for the part of a slot, and the one
 * that is being written. */
#define SLOT_NS      125000u
#define FRAME_BYTES  1492u
static unsigned queue_bytes(uint32_t launch_ns)
{
	return ((launch_ns + SLOT_NS - 1) / SLOT_NS + 2) * FRAME_BYTES;
}

/* The kernel's floor for that queue, or -1 where the kernel has no such limit. */
static long queue_floor(const char *ifname)
{
	char path[128];
	long v = -1;
	snprintf(path, sizeof path, "/sys/class/net/%s/queues/tx-0/byte_queue_limits/limit_min",
	         ifname);
	FILE *f = fopen(path, "re");
	if (!f)
		return -1;
	if (fscanf(f, "%ld", &v) != 1)
		v = -1;
	fclose(f);
	return v;
}

/* Ask for the hardware form on an interface that has no choice yet. 1 when the kernel reports
 * it on; else 0, with the interface free of it. `why` gets the reason either way. */
static int try_hardware(int idx, const char *ifname, char *why, size_t cap)
{
	struct reac_phc_reading r;
	reac_phc_read(ifname, &r);
	if (!reac_phc_judge(&r, why, cap))
		return 0;

	/* The lead the pacer will take for this interface: the same call, the same answer. */
	unsigned lead_us = reac_pacer_lead_us_resolve(ifname, NULL, NULL, NULL);
	uint32_t launch_ns = reac_etf_hw_launch_ns(lead_us);
	if (!launch_ns) {
		snprintf(why, cap, "the lead of %u us has no room for a launch by the card", lead_us);
		return 0;
	}

	int rc = reac_etf_qdisc_install_offload(idx, launch_ns);
	if (rc != 0) {
		snprintf(why, cap, "the kernel refused `etf ... offload` (errno %d, %s)", -rc,
		         reac_etf_qdisc_fix(rc));
		return 0;
	}
	if (reac_etf_qdisc_offloaded(idx) != 1) {
		(void)reac_etf_qdisc_remove(idx);
		snprintf(why, cap, "the kernel took `etf ... offload` and does not report it on");
		return 0;
	}

	char more[200] = "";
	long floor = queue_floor(ifname);
	unsigned need = queue_bytes(launch_ns);
	if (floor >= 0 && floor < (long)need)
		snprintf(more, sizeof more, "; its launch queue's limit_min is %ld bytes and should be "
		         "%u or more, or the frames of a stall wait in the kernel", floor, need);
	fprintf(stderr, TAG "HARDWARE launch on %s: etf offload, delta %u; the card sends each frame "
	        "at its time (%s)%s\n", ifname, launch_ns, why, more);
	return 1;
}

/* The software form, with the reason why it is not the other. */
static int arm_software(struct reac_launch *q, int idx, const char *ifname, const char *why)
{
	int rc = reac_etf_qdisc_install(idx, REAC_ETF_QDISC_DELTA_NS);
	if (rc == 0 && reac_etf_qdisc_state(idx, NULL, 0) != REAC_ETF_QDISC_PRESENT)
		rc = -EIO;
	if (rc != 0) {
		fprintf(stderr, TAG "NO launch times on %s: the etf qdisc could not be installed "
		        "(errno %d, %s); no hardware launch either: %s\n", ifname, -rc,
		        reac_etf_qdisc_fix(rc), why);
		return rc;
	}
	q->ifindex = idx;
	q->installed = 1;
	fprintf(stderr, TAG "SOFTWARE launch on %s: etf, delta %u; the kernel sends each frame at its "
	        "time. Not the card: %s\n", ifname, REAC_ETF_QDISC_DELTA_NS, why);
	return 0;
}

static int arm_etf(struct reac_launch *q, int idx, const char *ifname)
{
	struct choice *c = choice_of(idx);
	if (c && c->hardware) {
		int on = reac_etf_qdisc_offloaded(idx);
		if (on < 0) {
			fprintf(stderr, TAG "the hardware launch on %s cannot be read back (errno %d); it is "
			        "left as it is\n", ifname, -on);
			return -EIO;
		}
		if (on == 1) {
			q->ifindex = idx;
			q->installed = 1;
			q->hardware = 1;
			fprintf(stderr, TAG "HARDWARE launch on %s, in place since an earlier serve\n",
			        ifname);
			return 0;
		}
		c->hardware = 0;
		snprintf(c->why, sizeof c->why, "its hardware launch was removed from outside, and to "
		         "install it again resets the card");
	}
	if (c)
		return arm_software(q, idx, ifname, c->why);
	if (choices_n == CHOICES_MAX)
		return arm_software(q, idx, ifname, "this process has chosen for 32 interfaces, the most "
		                    "it keeps");

	c = &choices[choices_n++];
	memset(c, 0, sizeof *c);
	c->ifindex = idx;
	c->hardware = try_hardware(idx, ifname, c->why, sizeof c->why);
	if (!c->hardware)
		return arm_software(q, idx, ifname, c->why);
	q->ifindex = idx;
	q->installed = 1;
	q->hardware = 1;
	return 0;
}

/* The thread backend is to run: no etf may be there, whoever left it. `ours` is what the
 * segment held; it goes back into `q` when the etf is still there afterwards. */
static int arm_thread(struct reac_launch *q, const struct reac_launch *ours, int idx,
                      const char *ifname)
{
	enum reac_etf_qdisc_state st = reac_etf_qdisc_state(idx, NULL, 0);
	struct choice *c = choice_of(idx);
	int mine = ours->installed || (c && c->hardware);
	int rc = st == REAC_ETF_QDISC_UNREADABLE ? -EIO : 0;
	if (st == REAC_ETF_QDISC_PRESENT)
		rc = reac_etf_qdisc_remove(idx);
	if (rc != 0) {
		if (ours->installed)
			*q = *ours;
		fprintf(stderr, TAG "%s etf qdisc on %s could not be %s (errno %d, %s). While one is "
		        "there, every frame without a launch time is dropped: `tc qdisc del dev %s root`\n",
		        mine ? "our" : "a leftover", ifname,
		        st == REAC_ETF_QDISC_UNREADABLE ? "looked for" : "removed", -rc,
		        reac_etf_qdisc_fix(rc), ifname);
		return rc;
	}
	if (c && c->hardware) {
		c->hardware = 0;
		snprintf(c->why, sizeof c->why, "its hardware launch was removed for the thread backend, "
		         "and to install it again resets the card");
	}
	if (st == REAC_ETF_QDISC_PRESENT)
		fprintf(stderr, TAG "removed %s etf qdisc from %s: the thread backend sends without launch "
		        "times\n", mine ? "our" : "a leftover", ifname);
	return 0;
}

int reac_launch_arm(struct reac_launch *q, const char *ifname, int want_etf)
{
	if (!q)
		return -EINVAL;
	int idx = ifname && ifname[0] ? (int)if_nametoindex(ifname) : 0;
	if (q->installed && q->ifindex != idx)
		reac_launch_release(q);   /* it held another interface, or one that has gone */
	struct reac_launch ours = *q;
	memset(q, 0, sizeof *q);
	if (!ifname || !ifname[0])
		return -EINVAL;
	if (!idx) {
		fprintf(stderr, TAG "no such interface '%s'\n", ifname);
		return -ENODEV;
	}
	snprintf(q->ifname, sizeof q->ifname, "%s", ifname);
	return want_etf ? arm_etf(q, idx, ifname) : arm_thread(q, &ours, idx, ifname);
}

int reac_launch_disarm(struct reac_launch *q, const char *ifname, const char *refusal)
{
	if (!q)
		return -EINVAL;
	fprintf(stderr, TAG "the pacer refused launch times on %s (%s)\n", ifname ? ifname : "?",
	        refusal ? refusal : "no reason given");
	return reac_launch_arm(q, ifname, 0);
}

int reac_launch_follow_clock(struct reac_launch *q, struct reac_pacer *p)
{
	uint32_t hold = reac_pacer_launch_queue_stale(p);
	if (hold == 0 || hold == q->hold)
		return 0;
	q->hold = hold;
	if (!q->installed)
		return -ENOENT;
	if (q->hardware) {
		fprintf(stderr, TAG "the system clock was set back. The hardware launch on %s is not "
		        "replaced, that resets the card: the pacer times its own frames until the clock "
		        "has caught up\n", q->ifname);
		return -ENOTSUP;
	}
	int rc = reac_etf_qdisc_install(q->ifindex, REAC_ETF_QDISC_DELTA_NS);
	if (rc != 0) {
		if (reac_etf_qdisc_state(q->ifindex, NULL, 0) == REAC_ETF_QDISC_NONE)
			q->installed = 0;
		fprintf(stderr, TAG "the system clock was set back, and the etf qdisc on %s could not be "
		        "replaced (errno %d, %s). The pacer times its own frames until the clock has "
		        "caught up%s\n", q->ifname, -rc, reac_etf_qdisc_fix(rc),
		        q->installed ? "; the frames still queued leave then" : "; no etf is left there");
		return rc;
	}
	reac_pacer_launch_queue_renewed(p, hold);
	fprintf(stderr, TAG "the system clock was set back: replaced the etf qdisc on %s, and the "
	        "frames still queued are dropped\n", q->ifname);
	return 0;
}

/* Remove what we installed on `idx`. An interface that has gone took it along. */
static int take_back(int idx, const char *ifname)
{
	int rc = reac_etf_qdisc_remove(idx);
	if (rc == 0)
		fprintf(stderr, TAG "removed our etf qdisc from %s\n", ifname);
	else if (rc != -ENODEV)
		fprintf(stderr, TAG "our etf qdisc on %s could not be removed (errno %d, %s). Remove it: "
		        "`tc qdisc del dev %s root`, or every frame sent there without a launch time is "
		        "dropped\n", ifname, -rc, reac_etf_qdisc_fix(rc), ifname);
	return rc;
}

void reac_launch_release(struct reac_launch *q)
{
	if (!q)
		return;
	if (q->installed && !q->hardware) {
		/* Only an etf that is seen there: another qdisc is not ours to remove. */
		enum reac_etf_qdisc_state st = reac_etf_qdisc_state(q->ifindex, NULL, 0);
		char name[IF_NAMESIZE];
		if (st == REAC_ETF_QDISC_PRESENT)
			(void)take_back(q->ifindex, q->ifname);
		else if (st == REAC_ETF_QDISC_UNREADABLE && if_indextoname((unsigned)q->ifindex, name))
			fprintf(stderr, TAG "the qdisc on %s cannot be read, and our etf may still be there: "
			        "`tc qdisc show dev %s`\n", name, name);
	}
	memset(q, 0, sizeof *q);
}

void reac_launch_release_all(void)
{
	for (int i = 0; i < choices_n; i++) {
		struct choice *c = &choices[i];
		if (!c->hardware)
			continue;
		int on = reac_etf_qdisc_offloaded(c->ifindex);
		char name[IF_NAMESIZE] = "?";
		(void)if_indextoname((unsigned)c->ifindex, name);
		if (on < 0)
			fprintf(stderr, TAG "the hardware launch on %s cannot be read back (errno %d) and may "
			        "still be there: `tc qdisc show dev %s`\n", name, -on, name);
		if (on == 1) {
			int rc = take_back(c->ifindex, name);
			if (rc != 0 && rc != -ENODEV)
				continue;   /* still there: a second call tries again */
		}
		if (on < 0)
			continue;
		c->hardware = 0;
		snprintf(c->why, sizeof c->why, "this process has given its hardware launches back");
	}
}

const char *reac_launch_name(int ifindex)
{
	if (ifindex <= 0)
		return "none";
	int on = reac_etf_qdisc_offloaded(ifindex);
	if (on == 1)
		return "hardware";
	enum reac_etf_qdisc_state st = reac_etf_qdisc_state(ifindex, NULL, 0);
	if (on < 0 || st == REAC_ETF_QDISC_UNREADABLE)
		return "unreadable";
	return st == REAC_ETF_QDISC_PRESENT ? "software" : "none";
}
