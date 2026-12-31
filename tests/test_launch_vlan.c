// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* A VLAN, against the real kernel, in a private namespace.
 *
 *   THE CHOICE   reac_launch_arm on a VLAN gives the software form and says it is a VLAN; the
 *                interface below keeps what it had.
 *   WHAT PASSES  a frame sent on the VLAN reaches the interface below with its priority and
 *                its launch time: an etf queue there, for priority 3 only, holds it until then.
 *                The same frame at priority 0 takes the queue beside it and leaves at once,
 *                which is the control: the wait is that queue's.
 *
 * NOT SHOWN: a launch by a card. A veth has none, and the etf below is the software one. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <reac/transport/reac_launch.h>
#include <reac/transport/reac_etf_qdisc.h>

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/net_tstamp.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "netns_veth.h"

#define IF_A "rvlA"
#define IF_B "rvlB"
#define IF_V "rvlA.11"
#define ETYPE 0x88B5          /* a local experimental type, so that nothing else is counted */
#define DELTA_NS 1000000ll
#define AHEAD_NS 40000000ll

static int fails;
#define CHECK(cond, ...) do { \
	if (!(cond)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
	               printf(__VA_ARGS__); printf("\n"); } \
} while (0)

static long long tai(void)
{
	struct timespec t;
	clock_gettime(CLOCK_TAI, &t);
	return t.tv_sec * 1000000000ll + t.tv_nsec;
}

/* Send one frame on the VLAN at `prio`, to leave 40 ms from now. Returns how long before that
 * time it came out at the far end, in ns, or -1 when nothing came. */
static long long early_by(int rx, int vlan, int prio)
{
	int s = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	struct sock_txtime st = { .clockid = CLOCK_TAI, .flags = 0 };
	struct sockaddr_ll to = { .sll_family = AF_PACKET, .sll_protocol = htons(ETYPE),
	                          .sll_ifindex = vlan };
	uint8_t f[64] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, ETYPE >> 8, ETYPE & 255 };
	uint8_t in[256];
	union { char b[CMSG_SPACE(sizeof(uint64_t))]; struct cmsghdr h; } c;
	memset(&c, 0, sizeof c);
	struct iovec v = { f, sizeof f };
	struct msghdr m = { .msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &v, .msg_iovlen = 1,
	                    .msg_control = c.b, .msg_controllen = sizeof c.b };
	if (s < 0 || setsockopt(s, SOL_SOCKET, SO_TXTIME, &st, sizeof st) ||
	    setsockopt(s, SOL_SOCKET, SO_PRIORITY, &prio, sizeof prio))
		return -1;
	uint64_t at = (uint64_t)(tai() + AHEAD_NS);
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_TXTIME;
	h->cmsg_len = CMSG_LEN(sizeof at);
	memcpy(CMSG_DATA(h), &at, sizeof at);
	long long early = -1;
	struct pollfd p = { .fd = rx, .events = POLLIN };
	/* Only this frame counts: the kernel sends its own (IPv6) on an interface that comes up. */
	f[14] = (uint8_t)prio;
	if (sendmsg(s, &m, 0) == (ssize_t)sizeof f)
		while (early == -1 && poll(&p, 1, 500) == 1) {
			ssize_t n = recv(rx, in, sizeof in, 0);
			long long t = tai();
			if (n < 0)
				break;
			if (n >= 15 && !memcmp(in + 12, f + 12, 3))
				early = (long long)at - t;
		}
	close(s);
	return early;
}

static int measure(void)
{
	char *const add[] = { "ip", "link", "add", "link", IF_A, "name", IF_V, "type", "vlan", "id",
	                      "11", NULL };
	char *const gen[] = { "ip", "link", "set", IF_V, "addrgenmode", "none", "up", NULL };
	if (netns_run(add) != 0 || netns_run(gen) != 0)
		return netns_skip("this kernel cannot make a VLAN here");
	int low = (int)if_nametoindex(IF_A), vlan = (int)if_nametoindex(IF_V);

	/* THE CHOICE */
	FILE *t = tmpfile();
	int err = dup(2);
	char said[1024] = "";
	fflush(stderr);
	dup2(fileno(t), 2);
	struct reac_launch q = { 0 };
	int rc = reac_launch_arm(&q, IF_V, 1);
	dup2(err, 2);
	rewind(t);
	said[fread(said, 1, sizeof said - 1, t)] = '\0';
	fclose(t);
	if (rc == -ENOENT)
		return netns_skip("the kernel has no sch_etf");
	printf("%s", said);
	CHECK(rc == 0 && q.installed && !q.hardware, "the software form (rc %d)", rc);
	CHECK(strstr(said, "VLAN on " IF_A), "and why");
	CHECK(!strcmp(reac_launch_name(vlan), "software"), "the kernel says so: %s",
	      reac_launch_name(vlan));
	CHECK(!strcmp(reac_launch_name(low), "none"), "nothing is put on the interface below");
	reac_launch_release(&q);
	CHECK(!strcmp(reac_launch_name(vlan), "none"), "and it is removed at the end");

	/* WHAT PASSES: priority 3 to queue 0 with the etf, the rest to the queues beside it. */
	char *const mq[] = { "tc", "qdisc", "add", "dev", IF_A, "root", "handle", "100:", "mqprio",
	                     "num_tc", "2", "map", "1", "1", "1", "0", "1", "1", "1", "1", "1", "1",
	                     "1", "1", "1", "1", "1", "1", "queues", "1@0", "3@1", "hw", "0", NULL };
	char *const etf[] = { "tc", "qdisc", "replace", "dev", IF_A, "parent", "100:1", "etf",
	                      "clockid", "CLOCK_TAI", "delta", "1000000", NULL };
	if (netns_run(mq) != 0 || netns_run(etf) != 0)
		return netns_skip("`tc` or the kernel cannot put mqprio and etf on a veth");
	int rx = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	struct sockaddr_ll at = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL),
	                          .sll_ifindex = (int)if_nametoindex(IF_B) };
	if (rx < 0 || bind(rx, (struct sockaddr *)&at, sizeof at) != 0)
		return netns_skip("no packet socket");
	long long held = early_by(rx, vlan, 3), passed = early_by(rx, vlan, 0);
	printf("priority 3 arrives %lld us before its launch time, priority 0 %lld us\n", held / 1000,
	       passed / 1000);
	/* Never earlier than delta. How late is the machine's load, and is not judged. */
	CHECK(held != -1 && held <= DELTA_NS, "the queue below holds it until its time (%lld ns)", held);
	CHECK(passed > DELTA_NS, "beside that queue nothing holds it (%lld ns)", passed);

	if (fails) {
		printf("%d check(s) failed\n", fails);
		return 1;
	}
	printf("OK: a VLAN gets the software form, and its frames carry priority and launch time down\n");
	return 0;
}

static int setup_and_measure(void)
{
	int rc = netns_veth_up(IF_A, IF_B, 4);
	return rc ? rc : measure();
}

int main(void)
{
	return netns_main("test_launch_vlan", setup_and_measure);
}
