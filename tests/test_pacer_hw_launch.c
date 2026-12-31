// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* WHICH LAUNCH TIME THE PACER TAKES, BY WHAT THE KERNEL SAYS LAUNCHES.
 *
 * With hardware launch a frame leaves at its launch time; without, one delta before it. The
 * pacer reads the form at open and times itself for it. This is the real reac_pacer_open on
 * a veth in a namespace of its own, with the kernel's two answers about the queue replaced
 * at link time, because no virtual device has a launch engine.
 *
 *   HARDWARE     1250 us from the wake to the launch time, and a budget of 9 slots
 *   SOFTWARE     the whole lead, 2500 us, and 19 slots, as it was
 *   UNREADABLE   timed as software: an unknown form does not shorten the margin
 *   SHORT LEAD   a lead with no room for the hardware form is taken whole
 *   ONCE         the form is asked for at open and never again */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <reac/reac_master.h>
#include <reac/transport/reac_etf_qdisc.h>
#include <reac/transport/reac_pacer.h>

#include <errno.h>
#include <net/if.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "reac_etf.h"
#include "reac_handle_priv.h"
#include "netns_veth.h"

static int fails;
#define CHECK(cond, ...) do { \
	if (!(cond)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
	               printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static int kernel_says, asked;

int __wrap_reac_etf_qdisc_offloaded(int ifindex);
int __wrap_reac_etf_qdisc_offloaded(int ifindex) { (void)ifindex; asked++; return kernel_says; }

enum reac_etf_qdisc_state __wrap_reac_etf_qdisc_state(int ifindex, char *kind, size_t cap);
enum reac_etf_qdisc_state __wrap_reac_etf_qdisc_state(int ifindex, char *kind, size_t cap)
{
	(void)ifindex;
	if (kind && cap)
		snprintf(kind, cap, "mqprio");
	return REAC_ETF_QDISC_PRESENT;
}

int __wrap_reac_etf_tai_offset(void);
int __wrap_reac_etf_tai_offset(void) { return 37; }

static void open_one(const char *name, int answer, const char *lead, uint32_t want_ns,
                     uint32_t want_release, uint32_t want_slots, int runs)
{
	struct reac_pacer *p = calloc(1, sizeof *p);
	if (!p)
		exit(1);
	struct reac_pacer_cfg cfg;
	memset(&cfg, 0, sizeof cfg);
	cfg.ifname = "phlA";
	cfg.fps = 8000;
	cfg.cpu = -1;
	cfg.console = (struct reac_console_cfg)REAC_CONSOLE_CFG_IDLE;
	kernel_says = answer;
	asked = 0;
	setenv("REACPW_PACER", "etf", 1);
	setenv("REACPW_PACER_LEAD_US", lead, 1);
	int rc = reac_pacer_open(p, &cfg);
	CHECK(rc == 0, "%s: the pacer did not open (%d)", name, rc);
	if (rc) {
		free(p);
		return;
	}
	CHECK(p->handle->etf_on, "%s: launch times are not on", name);
	CHECK(p->handle->etf_lead_ns == want_ns, "%s: the launch time is %u ns after the wake, not %u",
	      name, p->handle->etf_lead_ns, want_ns);
	CHECK(p->handle->etf_release_ns == want_release, "%s: a new grid starts %u ns ahead, not %u",
	      name, p->handle->etf_release_ns, want_release);
	CHECK(p->catchup_max_slots == want_slots, "%s: the budget is %u slots, not %u", name,
	      (unsigned)p->catchup_max_slots, want_slots);
	int prio = -1;
	socklen_t len = sizeof prio;
	(void)getsockopt(reac_handle_fd(p->handle), SOL_SOCKET, SO_PRIORITY, &prio, &len);
	CHECK(prio == (int)REAC_ETF_QDISC_PRIO, "%s: on a card the priority is %d, not the launch "
	      "queue's", name, prio);
	CHECK(asked == 1, "%s: the kernel was asked %d times at open", name, asked);
	if (runs) {
		/* The queue is renamed under it: the running pacer keeps the form it opened with. */
		kernel_says = !answer;
		CHECK(reac_pacer_start(p) == 0, "%s: the pacer did not start", name);
		usleep(100000);
		reac_pacer_stop(p);
		CHECK(asked == 1 && p->handle->etf_lead_ns == want_ns,
		      "%s: the form changed while it ran (asked %d times)", name, asked);
	}
	reac_pacer_close(p);
	free(p);
}

static int measure(void)
{
	open_one("HARDWARE", 1, "2500", 1250000, REAC_ETF_HW_ROOM_NS, 9, 1);
	open_one("SOFTWARE", 0, "2500", 2500000, REAC_ETF_QDISC_DELTA_NS, 19, 1);
	open_one("UNREADABLE", -EIO, "2500", 2500000, REAC_ETF_QDISC_DELTA_NS, 19, 0);
	open_one("SHORT LEAD", 1, "1549", 1549000, REAC_ETF_QDISC_DELTA_NS, 11, 0);
	if (fails) {
		printf("test_pacer_hw_launch: %d FAILED\n", fails);
		return 1;
	}
	printf("OK: the pacer launches 1250 us after its wake where the card launches, and one whole "
	       "lead after it where the kernel does\n");
	return 0;
}

static int setup_and_measure(void)
{
	int rc = netns_veth_up("phlA", "phlB", 1);
	return rc ? rc : measure();
}

int main(void)
{
	return netns_main("test_pacer_hw_launch", setup_and_measure);
}
