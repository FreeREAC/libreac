# Launch-time pacing: `SO_TXTIME` + the ETF qdisc

**This is the default.** `REACPW_PACER=thread` opts out.

The pacer has two backends. They share one loop, one FSM, one FILLER, one depth guard and one
set of counters; what differs is **who decides the instant a frame leaves the machine**.

| | `etf` (the default) | `REACPW_PACER=thread` |
|---|---|---|
| the egress instant is | a launch time the kernel holds the frame until | this thread's wake |
| the thread must be | **early**, by one lead | **punctual** |
| syscall | `sendmsg` + `SCM_TXTIME` | `sendto` |
| the instant is counted in | `CLOCK_TAI` | `CLOCK_MONOTONIC` |
| the thread sleeps on | `CLOCK_MONOTONIC` | `CLOCK_MONOTONIC` |
| needs | an etf qdisc, `SO_TXTIME`, a disciplined TAI offset | nothing |

**The library installs the qdisc; nobody types a `tc` line on a rig, and nobody chooses its form.**
`reac_launch_arm` lets the card send at the launch time where it can, and the kernel elsewhere (*What
the library does for you*). It works over rtnetlink from C, with no `tc` subprocess. A program that
does not call it gets a pacer that finds no etf and says so. The manual commands further down are
the debugging path, not the operating procedure.

**What happens when the machine cannot run ETF depends on who asked.** With `REACPW_PACER=etf`
set at any layer, an unmet precondition FAILS the open and names the code: a run that believes
it is measuring launch-time pacing while the thread paces is worse than no run. With the knob
unset — the default — the daemon logs one loud line naming the refusal and its fix, runs the
thread backend, and **publishes the refusal** on its own node (`reac.pace.backend` and
`reac.pace.backend-refusal`), because a fallback the operator cannot see is the same silent
no-op wearing a default's clothes.

## Why

A REAC slave recovers its word clock from the master's frame inter-arrival interval, so the
cadence *is* the clock. On the thread backend every scheduling tail between the wake and the
syscall lands on the wire. This pacer's own instrumentation measures that tail: **3.6 late slots/s
and 900 ppm of transmit deficit** on a live segment, worst single slot debt 2000 µs over a 30-minute
soak (`reac_pacer.h`).

`reac_repacer`, the OpenWrt de-jitter relay, is the prior art for the cure and measured it:
switching the same mechanism on tightened a relay's egress cadence from **3.6 µs to 1.4 µs** of
jitter. Two of
its laws are carried here rather than rediscovered:

- **The grid is accumulated, never re-based on `now`.** Substituting `deadline = now + period`
  put that rig **526.7 ppm** off the master where accumulating held it to **8.7 ppm**
  (`reac-repacer/docs/internals.md`). This pacer already had that law; the ETF backend keeps it.
- **A slot is always filled.** The repacer conceals an underrun by repeating the last frame under
  the next counter; this pacer emits a silent FILLER. Same rule, same reason.

Three things the repacer did **not** do are done here, each because its absence cost that project
real time — see *Preconditions*.

## When the system clock is set

`CLOCK_TAI` follows every set of the system time, and `sch_etf` refuses a launch time that has
passed or that is earlier than the last one it released. Slewing (what `chronyd` does once it is
in step) moves neither. A set does:

| the clock is set | what the pacer does | what the wire sees |
|---|---|---|
| forward | re-bases the grid; the queued frames have expired and the queue drops them | the lead less `delta` without frames |
| back by less than a lead | waits | a gap as long as the step; nothing lost, nothing out of order |
| back by more | sends past the queue (`PACKET_QDISC_BYPASS`) and times its own frames until launch times are valid again | the cadence goes on; the counter jumps over the frames in the queue |

The queue still holds the frames of the lead less `delta` (about 10 at 8000 fps), and nothing
without `CAP_NET_ADMIN` can take them out. When the clock has caught up they leave, once and in the cadence, with the counter, the audio
and the control block they were given before the clock was set, and the launch grid goes on behind
them. That is not harmless: a head-amp record among them puts its old value back on the box, and
the master asserts a value once. So whoever put the queue on the device replaces it, which drops
those frames and makes launch times usable at once: `reac_pacer_launch_queue_stale()` says that the
queue refuses, and `reac_pacer_launch_queue_renewed()` that it was replaced.

A frame past the queue is past all of the device's egress, so a `clsact` drop that keeps a port
silent does not hold it back: with the drop on, ten of ten frames sent this way left the port, and
none of those sent through the queue. A daemon with such a drop forbids the way past the queue
before it installs the drop, with `reac_pacer_launch_queue_bypass(p, 0)`.

Measured on Linux 7.3.10 with a software etf queue (`delta` 300 µs) on a veth pair, 8000 fps, the clock set back by
3 s: without this the wire is silent for 3 s; with it no 250 ms window is short of frames, 18 old
frames leave when the clock has caught up, and none when the queue is replaced. What a stagebox
makes of those 18 is not measured, and neither is the hardware launch, where the NIC's own clock
has to follow the set as well.

## The launch grid is exact

A launch time is absolute, so a rounded period is not absorbed by the next slot the way a relative
sleep absorbs it: it accumulates.

| pace | true period | `reac_pacer_period_ns` | rounding error |
|---|---|---|---|
| 8000 fps (96 kHz) | 125 000 ns | 125 000 | none |
| 4000 fps (48 kHz) | 250 000 ns | 250 000 | none |
| 3675 fps (44.1 kHz) | 272 108.8435… ns | 272 109 | **+0.157 ns/slot** |

That 0.157 ns is 575 ns/s, 34.5 µs/min, 2.07 ms/h — **a whole slot period of phase after about
eight minutes**. So the ETF grid advances by an integer quotient plus an integer remainder
accumulator and never truncates: `launch(n) = base + floor(n · 10⁹ / fps)`, exactly, for every `n`.
`tests/test_reac_etf.c` asserts that at all three paces over 10 s of slots, with the rounded-period
grid as its control (it re-measures the 5 750 ns drift every run, so a green there is never the only
thing asserting it).

## Preconditions, and the refusal for each

All three are checked at `reac_pacer_open`, and what happens next turns on **who asked**.
`REACPW_PACER=etf` at any layer is the operator asking: the open FAILS and names the code,
because a run that believes it is measuring launch-time pacing while the thread is doing the
pacing is worse than no run at all. The knob unset is the *default* asking: the daemon logs
the refusal and its fix, runs the thread backend, and publishes `reac.pace.backend=thread`
with `reac.pace.backend-refusal` naming the reason.

| refusal | what it means | fix |
|---|---|---|
| `REAC_ETF_REFUSE_NO_QDISC` | the netdev has no etf qdisc anywhere; a launch time would be stamped on every frame and ignored | the daemon installs it — see the previous section; a refusal here means the install was refused, and that line names the errno |
| `REAC_ETF_REFUSE_NO_TXTIME` | `setsockopt(SO_TXTIME)` refused, and not for want of a capability | a kernel ≥ 4.19 with `CONFIG_NET_SCH_ETF` |
| `REAC_ETF_REFUSE_TXTIME_EPERM` | `SO_TXTIME` exists and this process may not set it | `CAP_NET_ADMIN` — see below |
| `REAC_ETF_REFUSE_TAI_UNSET` | the kernel's TAI offset reads 0, so `CLOCK_TAI` is really UTC and every launch time would be 37 s from where the qdisc reads its own clock | discipline the clock (`chronyd`/`ntpd` sets the offset; `adjtimex` reports it) |
| `REAC_ETF_REFUSE_NO_TAI_CLOCK` | `adjtimex` itself failed | — |
| `REAC_ETF_REFUSE_BAD_LEAD` | `REACPW_PACER_LEAD_US` outside [50, 50000] | — |

**`SO_TXTIME` is capability-gated, and that is a separate code on purpose.** Measured on kernel
7.1.9, uid 0 inside a container holding `NET_RAW` but not `NET_ADMIN`: `EPERM` on both an
AF_PACKET and a UDP socket. It is the *option* that needs `CAP_NET_ADMIN`, not the qdisc — so the
refusal is `REAC_ETF_REFUSE_TXTIME_EPERM`, never "this kernel has no SO_TXTIME", because the two have
different fixes and folding them together sends an operator after a kernel upgrade to cure a
capability. **reac-pw holds `CAP_NET_ADMIN`** — granted by file capability on `%{_bindir}/reac-pw` in the
RPM, for the VLAN sub-interfaces it mints and now for `SO_TXTIME` and the qdisc install. A
probe or a daemon run by hand from a shell has neither and will be refused with `EPERM`.

**The qdisc check is the one that matters most.** `reac_repacer` ran with `--etf` for months on a
port whose root qdisc was `noqueue`: `SO_TXTIME` was set, `SCM_TXTIME` was stamped on every frame,
and the kernel ignored all of it. It was found by ear, not by the daemon. The probe here is an `RTM_GETQDISC` netlink dump
filtered to one ifindex — no `tc` subprocess — and it distinguishes **unreadable** from **absent**:
an unreadable dump warns and arms anyway, because a probe that fails closed would refuse correctly
configured rigs.

`SOF_TXTIME_REPORT_ERRORS` is armed and the socket's error queue drained eight times a second, so a
frame the qdisc refuses is counted into `tx_errors` instead of vanishing. The repacer left that off
too (`flags = 0`).

**Strict mode, not deadline mode.** `SOF_TXTIME_DEADLINE_MODE` lets the qdisc release *early* — the
launch time becomes "no later than". A slave recovering its clock from the interval finds early
exactly as wrong as late, so it is deliberately not set.

## The lead

How far ahead of a frame's launch time the thread hands it down. It is applied to the **wake**, not
to the stamp: the thread sleeps to `launch − lead`, submits, and the kernel owns the instant.

    the qdisc's own `delta`        1250 µs   how late the release may run before a
                                             frame is lost
    the thread, on the beat        1250 µs   the rest (this pacer's 30-minute soak: p50 250,
                                             p90 500, p95 750, worst 2000)
                                   -------
    REACPW_PACER_LEAD_US default   2500 µs

**What `delta` bounds.** The qdisc (`net/sched/sch_etf.c`) sets its timer one `delta` before a
frame's launch time, and drops the frame if the timer runs after the launch time. So `delta` is how
late the release may run before a frame is lost; each loss is counted in the qdisc's `dropped` and
`overlimits`. It is not a limit on how near to its launch time a frame may be handed down: a frame
that arrives inside `delta` is released at once. The qdisc refuses it only when the launch time has
passed, or is earlier than the last one it released.

**It divides the lead and does not lengthen it.** Without hardware launch a frame leaves the
machine one `delta` before its launch time, so a larger `delta` in the same lead adds no latency.
It takes from the thread's half instead:

| the thread is late by | what the wire shows |
|---|---|
| up to lead − `delta` | nothing |
| more, up to one slot less than the lead | a gap, then the owed frames in a burst; none is lost |
| more than that | the launch grid is re-based and the missed slots are given up and counted |

The catch-up budget follows the same limit: by default it is the lead in slots, less one for the
hand-down itself (19 slots at 8000 fps). When the whole machine stalls, the release timer stops as
well, and a stall longer than `delta` loses the queued frames whose launch time it passes. The gap
on the wire is there either way: only a machine that does not stall removes it.

`reac_repacer`'s own default is 4 ms (`--etf-lead-ms`). **No measurement justifies that number
anywhere in that tree** — it is a round margin over expected scheduler lateness. Ours is derived
from the soak this pacer actually ran, and is spelled in microseconds because a millisecond knob
cannot express the difference the comparative run is being asked to resolve.

**With hardware launch a frame leaves at the same moment, and no later.** The card sends at the launch
time itself, not one `delta` before it. So the pacer stamps each frame one software `delta` earlier:
the launch time is lead − `REAC_ETF_QDISC_DELTA_NS`, which is when the software form releases it.
`reac_etf_hw_launch_ns` computes it from that constant, so the two cannot drift apart. The offload's
own `delta` is the whole way from the wake to that time: the kernel passes the frame to the card at
once.

| | software | hardware |
|---|---|---|
| launch time, after the wake | 2500 µs | 1250 µs |
| `delta` | 1250 µs | 1250 µs |
| the frame leaves, after the wake | 1250 µs | 1250 µs |
| default catch-up budget at 8000 fps | 19 slots | 9 slots |

The figures are for the default lead. A lead under 1550 µs leaves less than 300 µs
(`REAC_ETF_HW_ROOM_NS`) between the wake and the launch time, so it has no room for this form and
gets the software one.

**What it covers.** Once a frame is handed down, the card has it, and a stall of the machine does not
move it. That covers a stall of about 1250 µs and no more. After a longer one the launch times have
passed: the missed slots are given up and counted. To cover more, each frame would have to leave
later, and that is latency.

A lead is buffered audio: it is latency, and it must stay far inside the TX ring's ~250 ms cap.

## What the library does for you

`reac_launch_arm` (`reac/transport/reac_launch.h`) makes the device ready before the pacer opens:

| backend | what it does to the device |
|---|---|
| `etf` (default) | installs the hardware form where the card can do it (*Hardware launch*), else replaces the root qdisc by `etf clockid CLOCK_TAI delta 1250000 skip_sock_check` |
| `thread` | removes an `etf`, also one that another process left; leaves anything else alone |

`reac_launch_release` removes the software form at the end of a segment, and
`reac_launch_release_all` the hardware form at the end of the process. Both look first, and remove
only an etf. The hazards this closes:

- **The qdisc and the backend are one setting.** With `skip_sock_check`, the etf qdisc drops
  every frame that carries no launch time. A daemon running the thread backend under a
  leftover etf qdisc therefore transmits *nothing*: 0 frames in a 60 s window, and the box
  loses its master.
- **`tc qdisc replace` fails on an existing etf qdisc** ("Change operation not supported by
  specified qdisc"): the discipline supports no change operation, so the install is `del`
  then `add`.

It needs `CAP_NET_ADMIN`. A program without it has no `SO_TXTIME` either, and the ETF default falls
back to the thread backend saying `EPERM`.

`sch_etf` is a module. The kernel autoloads it when the qdisc is requested; a kernel with no
`sch_etf` at all answers `ENOENT`, and the loud line says `modprobe sch_etf`.

## The `tc` commands — the debugging path

Nothing below is part of normal operation. It is how to look at, or stand in for, what the
library did. `<dev>` is the device the daemon binds (a VLAN sub-interface on a trunk, or the
physical NIC on a direct link).

### A NIC with no ETF offload (software ETF)

    tc qdisc show dev <dev>              # a VLAN sub-interface is `noqueue` by default
    ethtool -T <nic>                     # `software-transmit` only, `PTP Hardware Clock: none`

Most onboard NICs (Realtek `r8169`, USB adapters) report only software timestamping and have no
ETF offload. There `offload` is refused and everything below is **software ETF**: the kernel's
hrtimer releases the packet, which removes the *thread's* wake jitter but not the driver's. A
hardware-launch arm needs a different NIC — see the next section. A `noqueue` device is
precisely the silent-no-op condition above: the ETF backend refuses on it, by code, until a
qdisc is attached.

Per device (`delta` is the one the daemon installs, see *The lead*):

    sudo tc qdisc replace dev <dev> root etf clockid CLOCK_TAI delta 1250000 skip_sock_check
    tc qdisc show dev <dev>              # must print `qdisc etf`, not `noqueue`

To undo, restoring the device to what it was:

    sudo tc qdisc del dev <dev> root     # back to noqueue

**Why `skip_sock_check`, and what it costs.** Without it `sch_etf` drops every packet from a socket
that did not set `SO_TXTIME` — and the pacer's socket is not the only thing that transmits on a
segment. With it, unstamped packets are not refused *on the socket check*; a packet carrying no
launch time at all can still be dropped once the queue is non-empty, because its `tstamp` of 0 reads
as already expired. **This is not yet proven on hardware.** It is the first thing the comparative
run has to check, and it is checked by a ratio the box itself produces — the S-4000's upstream frame
rate and its ESTABLISHED state — never by the absence of an error message. `iproute2` 6.17.0 accepts
`skip_sock_check` even though its usage line does not list it.

### A hardware-capable NIC (hardware launch)

Intel **i210 / i225 / i226** (`igc`/`igb`) have ETF hardware offload on a TX queue and a PTP
hardware clock. The commands are in *Hardware launch*. Do not type them while sound runs: they
reset an i225/i226, and the link is away for 3 s.

The backend's probe accepts an etf qdisc found **anywhere** on the device, not only at the root, so
this form passes the precondition unchanged.

Explicitly **not** capable, from the repacer's own survey: MediaTek mt7531/mt7986/mt7988 (hardware
offload refused with `Error: Specified device failed to setup ETF hardware offload`, and no PHC).

## The comparative run

`tools/pace-compare.sh` takes all three arms with one instrument over one window:

    make pace_hist
    tools/pace-compare.sh --iface <mirror> --fps 8000 --secs 60 \
        --arms thread,etf,kmod --out /var/tmp/pace-$(date +%F)

It never restarts the daemon and never switches the backend — on a live console that is the
operator's action. It pauses and asks for each arm to be put in place.

To put a machine on the ETF arm for its window:

    sudo modprobe sch_etf
    sudo tc qdisc replace dev <dev> root etf clockid CLOCK_TAI delta 1250000 skip_sock_check
    tc qdisc show dev <dev>                            # confirm `etf`, not `noqueue`
    REACPW_PACER=etf REACPW_PACER_LEAD_US=2500 <the daemon's usual start>

and to put it back on the thread arm:

    REACPW_PACER=thread <the daemon's usual start>
    sudo tc qdisc del dev <dev> root

The journal names the backend and the layer that chose it on every open, so which arm is running is
read off the daemon rather than remembered.

### Measured on the transmitting device

A capture on the *transmitting* device (a mirror port hides most of the difference). Same build
for both arms, one S-4000S-3208 per link, 60 s at 8000 fps, `pace_hist` at 1 µs:

| arm | interval sd µs | p99 µs | p99.9 µs | late ≥ 1.5× /s | late ≥ 4× /s | catch-up /s |
|---|---|---|---|---|---|---|
| PCI VLAN, thread | 28.5 | 134 | 595 | 37.0 | 13.4 | 96.3 |
| PCI VLAN, etf | 2.7 | 127 | 136 | 0.45 | 0.03 | 0.55 |
| USB direct, thread | 15.3 | 131 | 308 | 27.0 | 2.3 | 41.3 |
| USB direct, etf | 1.9 | 128 | 131 | 0.44 | 0.00 | 0.49 |

Both NICs are software-only (no PHC), so the etf rows measure the kernel's hrtimer release, not a
hardware launch. The daemon's own CPU did not rise (1275 vs 1612 process jiffies on the PCI pair).

## Hardware launch

Everything measured above is **software ETF**. Where the card can, it holds each frame and sends it
at the launch time. The library chooses this form by itself, and there is no option for it.

**The form.** The qdisc goes on the **physical NIC**:

    tc qdisc add dev <nic> root handle 100: mqprio num_tc 2 \
        map 1 1 1 0 1 1 1 1 1 1 1 1 1 1 1 1 queues 1@0 3@1 hw 0
    tc qdisc add dev <nic> parent 100:1 etf clockid CLOCK_TAI delta 1250000 offload skip_sock_check

The socket of a pacer on the card carries its own priority (`SO_PRIORITY` 3), which the map sends to traffic
class 0: hardware queue 0, the only queue with a launch-time qdisc. Everything else on the NIC
rides class 1 on queues 1-3. So an unstamped packet never reaches the launch-time queue, which
removes the `skip_sock_check` hazard above for this form. The library builds both messages over
rtnetlink, byte for byte as iproute2 does, and never runs `tc`.

**When it is chosen.** All of this must hold, asked in this order:

1. the device is a card, not a VLAN;
2. `ETHTOOL_GET_TS_INFO` reports a PHC (`phc_index >= 0`) and hardware transmit stamps;
3. the PHC is within 1 ms of `CLOCK_TAI`;
4. the lead has room (*The lead*);
5. the kernel takes `etf ... offload`, and its answer to a new question says that it is on.

Otherwise it is the software form. One line in the journal says which form runs and why, and
`reac_launch_name` reads the present one from the kernel for a health line.

**The choice is made once,** at the first start on that device, and holds while the process lives.
To add or remove this form resets an i225/i226. So it stays on the card between two starts of a
segment, and a card whose clock is right only later keeps the software form until the process
starts again. The pacer reads the form once, when it opens.

**What the installation has to do.** The library does none of this:

- *Align the PHC to `CLOCK_TAI` before the program starts, and after that only slew it.* `phc2sys`
  does it, or `ptp4l` where it owns the PHC. To step the PHC of an i226 with launch-time offload on
  can hang the card.
- *Give the launch queue room for one launch offset of frames*: at least 18000 bytes at the default
  lead in `/sys/class/net/<nic>/queues/tx-0/byte_queue_limits/limit_min`. The kernel's own limit
  adapts to a smooth stream and gets smaller. The frames above it wait in the kernel, and a
  stall of the machine makes those late. The journal line says so when the file has less.

**A VLAN keeps the software form.** It has no launch queue of its own, and the form on the card
below belongs to every program that sends through it: to install or remove it resets the card and
interrupts its VLANs too. The VLAN's own etf releases each frame
1250 µs after the wake. The pacer gives these frames priority 0, not 3, so on a card with the
hardware form they take the queues beside the launch queue and leave at once. A VLAN's frames
therefore leave at the same moment whatever form the card has, whichever of the two starts first,
and when either one stops or starts again (`tests/test_launch_vlan.c`, on a veth, with a software
etf that holds each frame until almost its launch time in place of the card's launch queue).

### Acceptance: hardware stamps are the instrument of record

**A capture on the transmitting device cannot judge the offload.** tcpdump stamps a sent frame
in software when it reaches the driver, and under offload that is *before* the NIC holds the
frame for its launch time. A TX-side capture would therefore read the same for the software and
the hardware arm, and prove nothing about the second.

So the two arms are judged by different instruments, and **their figures are never compared
across arms**:

- **Software-ETF arm (the baseline):** the capture on the transmitting device above, the same
  instrument as the table in *Measured on the transmitting device*, on the same ports.
- **Hardware arm:** the i226's own **TX hardware timestamps** (`SOF_TIMESTAMPING_TX_HARDWARE`).
  The launch error is the hardware stamp minus the frame's `SCM_TXTIME`. The NIC stamps only a
  few outstanding frames at a time, so this is a **sample**, and every figure states its sample
  count. The error includes phc2sys's residual between the PHC and `CLOCK_TAI`, which is read
  and stated beside it.
  The instrument runs inside the pacer, on the daemon's own frames:
  `reac_pacer_launch_stamps_arm(p, every)` (after open, before start, ETF backend only) makes
  every `every`th frame carry a `SO_TIMESTAMPING` request beside its `SCM_TXTIME`, the error-queue
  drain pairs each stamp with the sampled launch time within half a slot period of it, and
  `reac_pacer_launch_stamps()` reads paired and unpaired counts, mean, sd, min, max and
  p50/p99/p99.9 (10 ns bins over ±10 µs). Unpaired stamps are counted, not dropped: many unpaired
  and few paired is a PHC that phc2sys is not aligning to `CLOCK_TAI`.
- Each arm is read idle and under a CPU load. The hardware arm passes when its launch error is
  well under 1 µs and does not move with the load.
- A wire capture with **hardware receive stamps** on a second i226 port (`tcpdump -j
  adapter_unsynced`, the omx-wire tier) is the cross-check, when a port and a cable are free.

## What this does not prove

- **The daemon-installed qdisc is proven on a veth in a private namespace**
  (`tests/etf-qdisc-owned.sh` in reac-pw) and by the byte-exact builder test; the pacing arms in
  the table above were measured with the qdisc put there by hand.
- **The tables are software ETF.** Their NICs have no PTP hardware clock and no ETF offload, so
  every figure there is about the kernel's hrtimer release.
- **Hardware launch at 1250 µs, with the launch queue's limit raised, has not been measured on a
  card.** The tests run the choice against a played kernel, and the pacer against a played answer.
- **When the system clock is set under hardware launch**, the PHC and `CLOCK_TAI` are apart until
  the PHC follows. What the card does with the frames in between has not been measured.
- **`skip_sock_check`'s effect on the segment's other transmitters is unverified**, as above.
- **No veth arm of `tools/etf-veth-probe.sh` has run.** It submits a burst with launch times and
  requires it to ARRIVE as a grid, with an unstamped burst as its control; it needs iproute2 and
  `CAP_NET_ADMIN`.
- **The split of the 2500 µs lead has never been swept**; the comparative run is where another
  `delta` or a shorter lead gets tried.
- **How a box sounds when a stall's frames arrive late and complete** has not been listened to.
