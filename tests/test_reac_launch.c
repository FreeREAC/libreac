// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>

/* Who sends at the launch time: the verdict on a card's clock, and the chooser over a kernel
 * that is played here (--wrap), one interface per case because a choice is for life. */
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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fails;
#define CHECK(cond, ...) do { \
	if (!(cond)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
	               printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ---- the kernel, played ----------------------------------------------------- */
enum form { NONE, SOFT, HARD, OTHER };
#define DEVS 80
static enum form dev[DEVS];           /* what each interface carries */
static uint32_t dev_delta[DEVS];
static char armed[DEVS];              /* asked for launch times once: it has a row in the table */
static int gone;                      /* this ifindex has disappeared */
static int hw_rc, sw_rc, rm_rc;       /* what the kernel answers */
static int hw_silent, sw_silent;      /* it takes the request and nothing comes of it */
static int unreadable;
static int n_hw, n_sw, n_rm, n_phc;
static unsigned lead_us;
static const char *lead_seg;
static struct reac_phc_reading card;
static const char *limit_min;         /* what the sysfs file says; NULL = no such file */
static uint32_t hold_now, renewed;

static void kernel_reset(void)
{
	gone = hw_rc = sw_rc = rm_rc = hw_silent = sw_silent = unreadable = 0;
	n_hw = n_sw = n_rm = n_phc = 0;
	lead_us = 2500;
	card = (struct reac_phc_reading){ .index = 0, .tx_stamps = 1, .off_ns = 40 };
	limit_min = "40000\n";
	hold_now = renewed = 0;
}

unsigned __wrap_if_nametoindex(const char *n)
{
	int i = strncmp(n, "nic", 3) ? 0 : atoi(n + 3);
	return i == gone ? 0 : (unsigned)i;
}
char *__wrap_if_indextoname(unsigned i, char *n)
{
	if ((int)i == gone)
		return NULL;
	snprintf(n, IF_NAMESIZE, "nic%u", i);
	return n;
}
void __real_reac_phc_read(const char *ifname, struct reac_phc_reading *r);
void __wrap_reac_phc_read(const char *ifname, struct reac_phc_reading *r)
{
	(void)ifname;
	n_phc++;
	*r = card;
}
unsigned __wrap_reac_pacer_lead_us_resolve(const char *seg, const char *home,
                                           enum reac_conf_layer *l, int *u)
{
	(void)home; (void)l; (void)u;
	lead_seg = seg;
	return lead_us;
}
int __wrap_reac_etf_qdisc_install_offload(int i, uint32_t delta)
{
	n_hw++;
	if (hw_rc)
		return hw_rc;
	dev[i] = hw_silent ? SOFT : HARD;
	dev_delta[i] = delta;
	return 0;
}
int __wrap_reac_etf_qdisc_install(int i, uint32_t delta)
{
	n_sw++;
	if (sw_rc)
		return sw_rc;
	dev[i] = sw_silent ? NONE : SOFT;
	dev_delta[i] = delta;
	return 0;
}
int __wrap_reac_etf_qdisc_offloaded(int i)
{
	return unreadable ? -EIO : dev[i] == HARD;
}
enum reac_etf_qdisc_state __wrap_reac_etf_qdisc_state(int i, char *k, size_t cap)
{
	(void)k; (void)cap;
	if (unreadable || i == gone)
		return REAC_ETF_QDISC_UNREADABLE;
	return dev[i] == SOFT || dev[i] == HARD ? REAC_ETF_QDISC_PRESENT : REAC_ETF_QDISC_NONE;
}
int __wrap_reac_etf_qdisc_remove(int i)
{
	n_rm++;
	if (rm_rc)
		return rm_rc;
	dev[i] = NONE;
	return 0;
}
FILE *__real_fopen(const char *p, const char *m);
FILE *__wrap_fopen(const char *p, const char *m)
{
	if (!strstr(p, "byte_queue_limits/limit_min"))
		return __real_fopen(p, m);
	CHECK(strstr(p, "/queues/tx-0/") != NULL, "the limit is the launch queue's: %s", p);
	return limit_min ? fmemopen((void *)limit_min, strlen(limit_min), "r") : NULL;
}
uint32_t __wrap_reac_pacer_launch_queue_stale(const struct reac_pacer *p)
{
	(void)p;
	return hold_now;
}
void __wrap_reac_pacer_launch_queue_renewed(struct reac_pacer *p, uint32_t hold)
{
	(void)p;
	renewed = hold;
}

/* ---- what is said on stderr -------------------------------------------------- */
static char said[4096];
static int err_saved = -1;
static FILE *err_tmp;
static void hear(void)
{
	fflush(stderr);
	err_saved = dup(2);
	err_tmp = tmpfile();
	dup2(fileno(err_tmp), 2);
}
static int heard(void)   /* the number of lines */
{
	fflush(stderr);
	dup2(err_saved, 2);
	close(err_saved);
	rewind(err_tmp);
	size_t n = fread(said, 1, sizeof said - 1, err_tmp);
	said[n] = 0;
	fclose(err_tmp);
	int lines = 0;
	for (char *c = said; *c; c++)
		lines += *c == '\n';
	return lines;
}
#define SAYS(s) CHECK(strstr(said, s) != NULL, "it says '%s': %s", s, said)

static int arm(struct reac_launch *q, const char *nic, int etf, int *lines)
{
	hear();
	int rc = reac_launch_arm(q, nic, etf);
	int n = heard();
	armed[atoi(nic + 3)] |= etf != 0;
	if (lines)
		*lines = n;
	return rc;
}

/* ---- the clock's verdict ------------------------------------------------------ */
static void verdict(struct reac_phc_reading r, int want, const char *word)
{
	char why[200] = "";
	int got = reac_phc_judge(&r, why, sizeof why);
	CHECK(got == want && strstr(why, word), "verdict %d with '%s', got %d: %s", want, word, got, why);
}

static void test_verdict(void)
{
	const struct reac_phc_reading ok = { .index = 3, .tx_stamps = 1 };
	struct reac_phc_reading r = ok;
	verdict(r, 1, "/dev/ptp3");
	/* The limit itself passes, 1 ns more does not, and both signs count. */
	r.off_ns = 1000000;   verdict(r, 1, "+1000000 ns");
	r.off_ns = -1000000;  verdict(r, 1, "-1000000 ns");
	r.off_ns = 1000001;   verdict(r, 0, "off TAI");
	r.off_ns = -1000001;  verdict(r, 0, "off TAI");
	/* A card on UTC: 37 s behind TAI, the ordinary way to be wrong. */
	r.off_ns = -37000000000ll; verdict(r, 0, "-37.000000 s");
	r = ok; r.clock_err = EACCES; verdict(r, 0, "cannot be read");
	r = ok; r.tx_stamps = 0;      verdict(r, 0, "does not stamp");
	r = ok; r.index = -1;         verdict(r, 0, "no clock");
	r = ok; r.info_err = EOPNOTSUPP; verdict(r, 0, "does not say");
	/* A VLAN hands the answer of the card below through, clock and all. */
	r = ok; snprintf(r.vlan_on, sizeof r.vlan_on, "nic0"); verdict(r, 0, "VLAN on nic0");
	/* A real reading: lo is no VLAN and has no clock, and nothing is left unset. */
	__real_reac_phc_read("lo", &r);
	CHECK(!r.vlan_on[0] && r.index < 0, "lo has no clock (index %d, vlan '%s')", r.index, r.vlan_on);
	__real_reac_phc_read("nosuchdev", &r);
	CHECK(r.info_err == ENODEV && r.index < 0, "an absent interface is an error (%d)", r.info_err);
}

/* ---- the chooser --------------------------------------------------------------- */
static void test_hardware(void)
{
	struct reac_launch q = { 0 };
	int lines;
	kernel_reset();
	int rc = arm(&q, "nic1", 1, &lines);
	CHECK(rc == 0 && q.installed && q.hardware && q.ifindex == 1 && n_sw == 0,
	      "a card that can, launches (rc %d hw %d sw %d)", rc, q.hardware, n_sw);
	CHECK(dev_delta[1] == 1250000, "delta is the whole launch offset, got %u", dev_delta[1]);
	CHECK(lead_seg && !strcmp(lead_seg, "nic1"), "the lead asked for is this interface's");
	CHECK(lines == 1, "one line says it, got %d: %s", lines, said);
	SAYS("HARDWARE launch on nic1");
	CHECK(!strstr(said, "limit_min"), "a wide queue is not mentioned: %s", said);
	CHECK(!strcmp(reac_launch_name(1), "hardware"), "the name is read from the kernel");

	/* The segment ends and starts again: the card is not touched. */
	reac_launch_release(&q);
	CHECK(n_rm == 0 && dev[1] == HARD && !q.installed, "a release leaves the card alone");
	card.off_ns = 5000000;   /* even with a clock that is wrong by now */
	rc = arm(&q, "nic1", 1, &lines);
	CHECK(rc == 0 && q.hardware && n_hw == 1 && n_sw == 0 && lines == 1,
	      "the next serve finds it in place (hw %d sw %d)", n_hw, n_sw);

	/* The clock is set back: not replaced, answered once. */
	hold_now = 7;
	hear();
	int a = reac_launch_follow_clock(&q, NULL), b = reac_launch_follow_clock(&q, NULL);
	CHECK(heard() == 1 && a == -ENOTSUP && b == 0 && n_hw == 1 && n_sw == 0 && !renewed,
	      "a hold is refused once (%d, %d)", a, b);

	/* It cannot be read: not claimed, not touched. */
	unreadable = 1;
	rc = arm(&q, "nic1", 1, NULL);
	CHECK(rc == -EIO && !q.installed && n_hw == 1 && n_sw == 0 && n_rm == 0,
	      "an unreadable card is left alone (rc %d)", rc);
	CHECK(!strcmp(reac_launch_name(1), "unreadable"), "and named so");
	unreadable = 0;

	/* Somebody removed it: software from here on, whatever comes. */
	dev[1] = NONE;
	card.off_ns = 40;
	rc = arm(&q, "nic1", 1, NULL);
	CHECK(rc == 0 && !q.hardware && q.installed && n_hw == 1 && n_sw == 1, "no second reset");
	SAYS("removed from outside");
	rc = arm(&q, "nic1", 1, NULL);
	CHECK(rc == 0 && !q.hardware && n_hw == 1, "and none later");
}

static void test_software(void)
{
	/* Each way to be refused, with its reason; the software form is as it always was. */
	static const struct { const char *nic; int hw_rc, silent, off, vlan; unsigned lead;
	                      int asked; const char *why; } t[] = {
		{ "nic2", 0, 0, 5000000, 0, 2500, 0, "off TAI" },
		{ "nic3", 0, 0, 0, 1, 2500, 0, "VLAN on nic0" },
		{ "nic4", 0, 0, 0, 0, 1549, 0, "1549 us has no room" },
		{ "nic5", -EOPNOTSUPP, 0, 0, 0, 2500, 1, "refused `etf ... offload`" },
		{ "nic6", 0, 1, 0, 0, 2500, 1, "does not report it on" },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		struct reac_launch q = { 0 };
		int lines, idx = atoi(t[i].nic + 3);
		kernel_reset();
		hw_rc = t[i].hw_rc;
		hw_silent = t[i].silent;
		card.off_ns = t[i].off;
		lead_us = t[i].lead;
		if (t[i].vlan)
			snprintf(card.vlan_on, sizeof card.vlan_on, "nic0");
		int rc = arm(&q, t[i].nic, 1, &lines);
		CHECK(rc == 0 && q.installed && !q.hardware && dev[idx] == SOFT && n_hw == t[i].asked,
		      "%s: software (rc %d, offload asked %d)", t[i].nic, rc, n_hw);
		CHECK(dev_delta[idx] == REAC_ETF_QDISC_DELTA_NS, "%s: its own delta, got %u", t[i].nic,
		      dev_delta[idx]);
		CHECK(n_rm == t[i].silent, "%s: a half-made offload is taken off (%d)", t[i].nic, n_rm);
		CHECK(lines == 1, "%s: one line, got %d: %s", t[i].nic, lines, said);
		SAYS("SOFTWARE launch");
		SAYS(t[i].why);
		CHECK(!strcmp(reac_launch_name(idx), "software"), "named so");

		/* The card becomes able: the choice stays, and the reason is said again. */
		kernel_reset();
		rc = arm(&q, t[i].nic, 1, NULL);
		CHECK(rc == 0 && !q.hardware && n_hw == 0 && n_phc == 0, "%s: the choice holds", t[i].nic);
		SAYS(t[i].why);
		reac_launch_release(&q);
		CHECK(n_rm == 1 && dev[idx] == NONE && !q.installed, "%s: the end removes it", t[i].nic);
		reac_launch_release(&q);
		CHECK(n_rm == 1, "%s: once", t[i].nic);
	}
}

static void test_software_faults(void)
{
	struct reac_launch q = { 0 };
	kernel_reset();
	card.index = -1;
	sw_rc = -EPERM;
	int rc = arm(&q, "nic10", 1, NULL);
	CHECK(rc == -EPERM && !q.installed, "a refused install is not claimed (rc %d)", rc);
	SAYS("NO launch times");
	sw_rc = 0;
	sw_silent = 1;
	rc = arm(&q, "nic10", 1, NULL);
	CHECK(rc == -EIO && !q.installed, "nor one that is not there afterwards (rc %d)", rc);
	sw_silent = 0;
	(void)arm(&q, "nic10", 1, NULL);
	CHECK(q.installed, "installed when it may");

	/* The clock is set back: replaced and told, once for each hold. */
	n_sw = 0;
	hold_now = 3;
	hear();
	int a = reac_launch_follow_clock(&q, NULL), b = reac_launch_follow_clock(&q, NULL);
	(void)heard();
	CHECK(a == 0 && b == 0 && n_sw == 1 && renewed == 3, "hold 3 answered once (%d)", n_sw);
	hold_now = 4;
	sw_rc = -ENOBUFS;
	hear();
	a = reac_launch_follow_clock(&q, NULL);
	(void)heard();
	CHECK(a == -ENOBUFS && renewed == 3 && q.installed, "a failed one is not told as done (%d)", a);
	sw_rc = 0;

	/* Our own etf that cannot be removed stays on record; the end tries again. */
	rm_rc = -EPERM;
	rc = arm(&q, "nic10", 0, NULL);
	CHECK(rc == -EPERM && q.installed && q.ifindex == 10, "still ours (rc %d)", rc);
	SAYS("our etf");
	unreadable = 1;
	rc = arm(&q, "nic10", 0, NULL);
	CHECK(rc == -EIO && q.installed, "unreadable is not absent (rc %d)", rc);
	unreadable = rm_rc = 0;
	hear();
	reac_launch_release(&q);
	(void)heard();
	CHECK(dev[10] == NONE, "removed at the end");

	/* Only an etf is removed, and only one that is seen. */
	(void)arm(&q, "nic10", 1, NULL);
	dev[10] = OTHER;
	n_rm = 0;
	reac_launch_release(&q);
	CHECK(n_rm == 0 && dev[10] == OTHER, "somebody else's qdisc stays");
	rc = arm(&q, "nic10", 0, NULL);
	CHECK(rc == 0 && n_rm == 0 && dev[10] == OTHER, "also for the thread backend");
	hold_now = 9;
	CHECK(reac_launch_follow_clock(&q, NULL) == -ENOENT, "nothing of ours to replace");

	/* A leftover drops every frame of the thread backend. */
	dev[10] = SOFT;
	rc = arm(&q, "nic10", 0, NULL);
	CHECK(rc == 0 && n_rm == 1 && dev[10] == NONE, "a leftover is removed");
	SAYS("a leftover");

	/* One record, moved to another interface: the first is not forgotten. */
	(void)arm(&q, "nic10", 1, NULL);
	(void)arm(&q, "nic11", 1, NULL);
	CHECK(dev[10] == NONE && dev[11] == SOFT && q.ifindex == 11, "the old one is given back");
	gone = 11;
	rc = arm(&q, "nic11", 1, NULL);
	CHECK(rc == -ENODEV && !q.installed, "an interface that has gone (rc %d)", rc);
	CHECK(reac_launch_arm(NULL, "nic11", 1) == -EINVAL && reac_launch_arm(&q, NULL, 1) == -EINVAL &&
	      reac_launch_arm(&q, "", 1) == -EINVAL && reac_launch_disarm(NULL, "nic11", NULL) == -EINVAL,
	      "bad arguments are refused");
	reac_launch_release(NULL);
	CHECK(!strcmp(reac_launch_name(0), "none") && !strcmp(reac_launch_name(12), "none"), "none");
}

static void test_disarm_hardware(void)
{
	struct reac_launch q = { 0 };
	kernel_reset();
	(void)arm(&q, "nic13", 1, NULL);
	CHECK(q.hardware, "hardware first");
	hear();
	int rc = reac_launch_disarm(&q, "nic13", "TAI offset is 0");
	(void)heard();
	SAYS("TAI offset is 0");
	CHECK(rc == 0 && dev[13] == NONE && !q.installed, "the thread backend gets a clean card (%d)", rc);
	rc = arm(&q, "nic13", 1, NULL);
	CHECK(rc == 0 && !q.hardware && n_hw == 1, "and it is not reset again");
	SAYS("for the thread backend");
}

/* limit_min against the frames of one launch offset: 12 of 1492 bytes at the default lead. */
static void test_queue_floor(void)
{
	static const struct { const char *nic, *limit; int told; } t[] = {
		{ "nic14", "0\n", 1 }, { "nic15", "17903\n", 1 }, { "nic16", "17904\n", 0 }, { "nic17", NULL, 0 },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		struct reac_launch q = { 0 };
		int lines;
		kernel_reset();
		limit_min = t[i].limit;
		(void)arm(&q, t[i].nic, 1, &lines);
		CHECK(q.hardware && lines == 1 && !!strstr(said, "should be 17904") == t[i].told,
		      "limit_min %s: %s", t[i].limit ? t[i].limit : "absent", said);
	}
}

/* Last: it fills the table and gives everything back. */
static void test_full_and_release_all(void)
{
	kernel_reset();
	int rows = 0, hard = 0, last_rc = 0;
	for (int i = 0; i < DEVS; i++)
		rows += armed[i];
	for (int i = 30; i < 62; i++) {
		struct reac_launch q = { 0 };
		char n[16];
		snprintf(n, sizeof n, "nic%d", i);
		last_rc = arm(&q, n, 1, NULL);
		hard += q.hardware;
		/* Stop at the first one: past the end of the table nothing after it can be judged. */
		CHECK(q.hardware == (rows < 32), "%s, with %d interfaces before it: hardware %d", n, rows,
		      q.hardware);
		if (q.hardware != (rows < 32))
			return;
		rows++;
	}
	CHECK(last_rc == 0 && hard > 0 && hard < 32 && dev[61] == SOFT, "past 32, software (%d hard)", hard);
	SAYS("32 interfaces");

	int held = 0;
	for (int i = 0; i < DEVS; i++)
		held += dev[i] == HARD;
	dev[14] = OTHER;   /* one was replaced by somebody */
	held--;
	n_rm = 0;
	rm_rc = -EPERM;
	hear();
	reac_launch_release_all();
	(void)heard();
	SAYS("Remove it");
	CHECK(n_rm == held && dev[30] == HARD, "all %d tried, got %d", held, n_rm);
	rm_rc = 0;
	n_rm = 0;
	hear();
	reac_launch_release_all();
	(void)heard();
	int left = 0;
	for (int i = 0; i < DEVS; i++)
		left += dev[i] == HARD;
	CHECK(n_rm == held && left == 0 && dev[14] == OTHER && dev[61] == SOFT,
	      "a second call finishes it, and only hardware (%d left)", left);
	n_rm = 0;
	reac_launch_release_all();
	CHECK(n_rm == 0, "then nothing is left to do");
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);   /* a crash does not take the FAIL lines with it */
	test_verdict();
	test_hardware();
	test_software();
	test_software_faults();
	test_disarm_hardware();
	test_queue_floor();
	test_full_and_release_all();
	if (fails) {
		printf("%d failures\n", fails);
		return 1;
	}
	printf("OK: reac_launch, the card where it can and the kernel elsewhere\n");
	return 0;
}
