// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* See reac_phc.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "reac_phc.h"

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <linux/ethtool.h>
#include <linux/if_vlan.h>
#include <linux/net_tstamp.h>
#include <linux/sockios.h>

/* A PHC's file descriptor as a clock (the kernel's FD_TO_CLOCKID, clock_gettime(2)). */
#define PHC_CLOCKID(fd) ((clockid_t)((((unsigned int)~(fd)) << 3) | 3))

static long long ns_of(const struct timespec *t)
{
	return t->tv_sec * 1000000000ll + t->tv_nsec;
}

/* TAI, the card, TAI, and the card against the middle. The narrowest of five, so that a
 * preemption between two reads is not taken for a wrong clock. */
static int phc_offset(int fd, long long *off)
{
	long long width = -1;
	for (int i = 0; i < 5; i++) {
		struct timespec a, p, b;
		if (clock_gettime(CLOCK_TAI, &a) || clock_gettime(PHC_CLOCKID(fd), &p) ||
		    clock_gettime(CLOCK_TAI, &b))
			return errno;
		long long w = ns_of(&b) - ns_of(&a);
		if (width < 0 || w < width) {
			width = w;
			*off = ns_of(&p) - (ns_of(&a) + w / 2);
		}
	}
	return 0;
}

int reac_phc_vlan_on(const char *ifname, char below[16])
{
	struct vlan_ioctl_args v;
	memset(&v, 0, sizeof v);
	v.cmd = GET_VLAN_REALDEV_NAME_CMD;
	snprintf(v.device1, sizeof v.device1, "%s", ifname);
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int yes = s >= 0 && ioctl(s, SIOCGIFVLAN, &v) == 0;
	snprintf(below, 16, "%.15s", yes ? v.u.device2 : "");
	if (s >= 0)
		close(s);
	return yes;
}

void reac_phc_read(const char *ifname, struct reac_phc_reading *r)
{
	memset(r, 0, sizeof *r);
	r->index = -1;
	/* A VLAN hands the driver's answer of the card below through, so it is asked first:
	 * it would pass for a card with a clock. */
	if (reac_phc_vlan_on(ifname, r->vlan_on))
		return;
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (s < 0) {
		r->info_err = errno;
		return;
	}
	struct ethtool_ts_info ti;
	struct ifreq ifr;
	memset(&ti, 0, sizeof ti);
	memset(&ifr, 0, sizeof ifr);
	ti.cmd = ETHTOOL_GET_TS_INFO;
	snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", ifname);
	ifr.ifr_data = (char *)&ti;
	int rc = ioctl(s, SIOCETHTOOL, &ifr);
	r->info_err = rc < 0 ? errno : 0;
	close(s);
	if (rc < 0)
		return;
	r->index = ti.phc_index;
	r->tx_stamps = !!(ti.so_timestamping & SOF_TIMESTAMPING_TX_HARDWARE);
	if (r->index < 0 || !r->tx_stamps)
		return;
	char dev[32];
	snprintf(dev, sizeof dev, "/dev/ptp%d", r->index);
	int fd = open(dev, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		r->clock_err = errno;
		return;
	}
	r->clock_err = phc_offset(fd, &r->off_ns);
	close(fd);
}

int reac_phc_judge(const struct reac_phc_reading *r, char *why, size_t cap)
{
	if (r->vlan_on[0])
		snprintf(why, cap, "it is a VLAN on %s, and only a card has a launch queue", r->vlan_on);
	else if (r->info_err)
		snprintf(why, cap, "the driver does not say whether the card has a clock (%s)",
		         strerror(r->info_err));
	else if (r->index < 0)
		snprintf(why, cap, "the card has no clock of its own");
	else if (!r->tx_stamps)
		snprintf(why, cap, "the card has a clock (/dev/ptp%d) and does not stamp what it sends",
		         r->index);
	else if (r->clock_err)
		snprintf(why, cap, "the card's clock /dev/ptp%d cannot be read (%s)", r->index,
		         strerror(r->clock_err));
	else if (r->off_ns > REAC_PHC_ALIGN_NS || r->off_ns < -REAC_PHC_ALIGN_NS)
		snprintf(why, cap, "the card's clock /dev/ptp%d is %+.6f s off TAI and nothing aligns it "
		         "(phc2sys does, or ptp4l)", r->index, (double)r->off_ns / 1e9);
	else {
		snprintf(why, cap, "the card's clock /dev/ptp%d is %+lld ns off TAI", r->index, r->off_ns);
		return 1;
	}
	return 0;
}
