// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* reac_phc — can this card send a frame at a time of its own clock, and is that clock right?
 *
 * The launch time on a frame is a CLOCK_TAI instant, and a card that launches compares it
 * with its own clock (the PHC, /dev/ptpN). So before the hardware form is asked for, the
 * card must have such a clock, must stamp on transmit, and the clock must read CLOCK_TAI.
 * The reading and the verdict are two functions, so that the verdict is tested without a
 * card, and the reading can be replaced at link time (reac_launch.c is its one caller). */
#ifndef REAC_PHC_H
#define REAC_PHC_H

#include <stddef.h>

/* How far from CLOCK_TAI the card's clock may be, either way, in ns. An aligned one is tens
 * of ns off; one that nobody aligns is seconds to years off. */
#define REAC_PHC_ALIGN_NS 1000000ll

/* What was read. Where a step failed, the fields after it hold nothing. */
struct reac_phc_reading {
	char      vlan_on[16];   /* the interface is a VLAN on this one; "" = it is not a VLAN */
	int       info_err;      /* errno of the driver's answer (ETHTOOL_GET_TS_INFO), 0 = answered */
	int       index;         /* N of /dev/ptpN; negative = the card has no clock */
	int       tx_stamps;     /* 1 when the card stamps on transmit */
	int       clock_err;     /* errno of opening or reading /dev/ptpN, 0 = read */
	long long off_ns;        /* the card's clock less CLOCK_TAI */
};

/* Is `ifname` a VLAN? 1 with the interface below it in `below`, else 0 with "". Any error is a
 * 0. Needs no privilege. */
int reac_phc_vlan_on(const char *ifname, char below[16]);

/* Read `ifname` into `r`. Changes nothing on the card, needs no privilege but read access to
 * /dev/ptpN, and always fills `r`. Not for a real-time thread: it asks the driver. */
void reac_phc_read(const char *ifname, struct reac_phc_reading *r);

/* May this card launch? 1 yes, 0 no. `why` (never NULL, `cap` > 0) gets the reason, which for
 * a yes is the clock and its offset. Pure. Exactly REAC_PHC_ALIGN_NS off is still a yes. */
int reac_phc_judge(const struct reac_phc_reading *r, char *why, size_t cap);

#endif /* REAC_PHC_H */
