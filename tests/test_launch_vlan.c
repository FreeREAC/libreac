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
 *   THE MOMENT   the real pacer on the VLAN: its frames leave one software delta before their
 *                launch time, 1250 us after the wake, whatever is on the interface below. That
 *                starts, stops and starts again while the VLAN runs, and the VLAN starts and
 *                stops while it is there.
 *
 * NOT SHOWN: a launch by a card. A veth has none. In its place is a software etf with a delta of
 * 300 us, which holds a frame until almost its launch time. With 0 it would drop every one. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <reac/transport/reac_launch.h>
#include <reac/transport/reac_etf_qdisc.h>
#include <reac/transport/reac_pacer.h>
#include <reac/reac_master.h>

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/net_tstamp.h>
#include <net/if.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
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

/* THE MOMENT. Each frame of the pacer is known by its counter; its launch time is taken from
 * the message as the pacer sends it. */
#define REAC_TYPE 0x8819
static _Atomic uint64_t launch_of[65536];

static int counter_of(const uint8_t *f, size_t n)
{
	return n > 16 && f[12] == REAC_TYPE >> 8 && f[13] == (REAC_TYPE & 255) ? f[14] | f[15] << 8 : -1;
}

ssize_t __real_sendmsg(int fd, const struct msghdr *m, int flags);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *m, int flags);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *m, int flags)
{
	int n = counter_of(m->msg_iov[0].iov_base, m->msg_iov[0].iov_len);
	struct cmsghdr *c = CMSG_FIRSTHDR(m);
	uint64_t at;
	if (n >= 0 && c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TXTIME) {
		memcpy(&at, CMSG_DATA(c), sizeof at);
		atomic_store(&launch_of[n], at);
	}
	return __real_sendmsg(fd, m, flags);
}

static int by_size(const void *a, const void *b)
{
	long long x = *(const long long *)a, y = *(const long long *)b;
	return (x > y) - (x < y);
}

/* The frames that arrive in 300 ms, after 100 ms for what was still queued before. The middle
 * one of them is judged: a late reader on a loaded machine moves some, not half. */
#define FRAMES_MAX 4000
static void leaves_on_time(int rx, const char *when)
{
	static long long early[FRAMES_MAX];
	uint8_t in[2048];
	int n = 0;
	long long from = tai() + 100000000ll, to = from + 300000000ll;
	for (long long t = tai(); t < to && n < FRAMES_MAX; t = tai()) {
		struct pollfd p = { .fd = rx, .events = POLLIN };
		if (poll(&p, 1, 20) != 1)
			continue;
		ssize_t got = recv(rx, in, sizeof in, 0);
		long long now = tai();
		int c = got > 0 ? counter_of(in, (size_t)got) : -1;
		uint64_t at = c >= 0 ? atomic_load(&launch_of[c]) : 0;
		if (now >= from && at)
			early[n++] = (long long)at - now;
	}
	CHECK(n > 100, "%s: only %d frames came", when, n);
	if (n <= 100)
		return;
	qsort(early, (size_t)n, sizeof early[0], by_size);
	long long mid = early[n / 2], want = REAC_ETF_QDISC_DELTA_NS;
	printf("%s: %d frames, %lld us before the launch time\n", when, n, mid / 1000);
	CHECK(mid > want / 2 && mid <= want, "%s: a frame leaves %lld us before its launch time, not "
	      "%lld", when, mid / 1000, want / 1000);
}

static struct reac_pacer *vlan_start(struct reac_launch *q)
{
	struct reac_pacer *p = calloc(1, sizeof *p);
	struct reac_pacer_cfg cfg;
	memset(&cfg, 0, sizeof cfg);
	cfg.ifname = IF_V;
	cfg.fps = 8000;
	cfg.cpu = -1;
	cfg.console = (struct reac_console_cfg)REAC_CONSOLE_CFG_IDLE;
	if (!p || reac_launch_arm(q, IF_V, 1) != 0 || reac_pacer_open(p, &cfg) != 0 ||
	    reac_pacer_start(p) != 0) {
		printf("FAIL: the pacer on the VLAN did not start\n");
		exit(1);
	}
	return p;
}

static void vlan_stop(struct reac_launch *q, struct reac_pacer *p)
{
	reac_pacer_stop(p);
	reac_pacer_close(p);
	free(p);
	reac_launch_release(q);
}

/* The interface below gets the shape of the hardware form, or loses it. */
static int below_launches(int on)
{
	char *const del[] = { "tc", "qdisc", "del", "dev", IF_A, "root", NULL };
	char *const mq[] = { "tc", "qdisc", "add", "dev", IF_A, "root", "handle", "100:", "mqprio",
	                     "num_tc", "2", "map", "1", "1", "1", "0", "1", "1", "1", "1", "1", "1",
	                     "1", "1", "1", "1", "1", "1", "queues", "1@0", "3@1", "hw", "0", NULL };
	char *const etf[] = { "tc", "qdisc", "replace", "dev", IF_A, "parent", "100:1", "etf",
	                      "clockid", "CLOCK_TAI", "delta", "300000", "skip_sock_check", NULL };
	return on ? netns_run(mq) || netns_run(etf) : netns_run(del);
}

static void the_moment(int rx, int low)
{
	struct reac_launch q = { 0 };
	setenv("REACPW_PACER", "etf", 1);
	setenv("REACPW_PACER_LEAD_US", "2500", 1);

	struct reac_pacer *p = vlan_start(&q);
	leaves_on_time(rx, "the VLAN alone");
	CHECK(below_launches(1) == 0, "the launch queue below");
	leaves_on_time(rx, "the VLAN first, then the card launches");
	CHECK(below_launches(0) == 0, "the launch queue below goes");
	leaves_on_time(rx, "the card has stopped");
	CHECK(below_launches(1) == 0, "the launch queue below");
	leaves_on_time(rx, "the card launches again");
	vlan_stop(&q, p);

	p = vlan_start(&q);
	leaves_on_time(rx, "the card first, then the VLAN");
	vlan_stop(&q, p);
	p = vlan_start(&q);
	leaves_on_time(rx, "the VLAN has started again");
	CHECK(below_launches(0) == 0, "the launch queue below goes");
	leaves_on_time(rx, "the card has stopped under it");
	CHECK(reac_etf_qdisc_install(low, REAC_ETF_QDISC_DELTA_NS) == 0, "the software form below");
	leaves_on_time(rx, "the card has the software form");
	vlan_stop(&q, p);
	CHECK(reac_etf_qdisc_remove(low) == 0, "the software form below goes");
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

	CHECK(below_launches(0) == 0, "the queues below go");
	the_moment(rx, low);

	if (fails) {
		printf("%d check(s) failed\n", fails);
		return 1;
	}
	printf("OK: a VLAN gets the software form, and its frames leave at the same moment "
	       "whatever the interface below does\n");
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
