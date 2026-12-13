# Compare — the same path at peak hours and at other times

Method version **1**.

## 1. Question

Over the path from this host to a node: is it worse at peak hours than at other
times, by how much, is the difference more than the spread every measurement has,
and does it change what a video call, an online game or a large download can
expect? `connverifier compare` answers from the results saved on this host and
sends nothing.

## 2. Out of scope

- **Where the difference arises.** One path cannot tell this host's network, the
  provider and the node's own network apart: a node whose data centre is busy in
  the evening slows the path as much as a busy provider does. Run the same schedule
  against a second node: when both paths are worse at peak hours, the shared part,
  this host's access network, is the likely place.
- **Trends over weeks or months.**
- **Scheduling.** The command compares what was saved; the README shows how to rerun
  checks at random times with cron, launchd, systemd timers or Windows Task Scheduler.
- **Open speed-test servers and external tools.** Each run may reach another server,
  so their results are not one path.

## 3. Procedure

**Runs.** Every saved result except interrupted runs and shared copies, newest 200
at most, those since `-since` when given.

**Paths.** A path is a node's host, an address family and the kind of interface this
host's route to the node left by in that run (`wired`, `wifi`, …): over Wi-Fi and
over a cable are compared separately.

**Quantities.** The components of three [uses](uses.md) — video call, online game and
large download — under each condition (idle, loaded): loss of round trips, round
trip p95, excess delay p95 and p99, bandwidth each way and the download rate. A
quantity two uses share is one measurement per run. A quantity is identified by its
condition, its component, the check and metric it is read from, the load phase left
out: the loaded condition takes each run's worst phase of either load.

**Peak hours.** A run belongs to the peak group when it started between 19:00:00 and
22:59:59, Monday to Friday, by this host's clock at the time: the result records the
offset from UTC. A result saved without one is read in this host's current time zone.
Public holidays are not known. Every other run belongs to the other group.

| Programme | Peak hours | Days |
|---|---|---|
| FCC Measuring Broadband America (US) | 19:00–23:00 | Monday to Friday |
| ACCC Measuring Broadband Australia | 19:00–23:00 | Monday to Friday |
| CAICT, Beijing broadband report 2017 | 19:00–23:00 | Monday to Friday |
| Ofcom home broadband performance (UK) | 20:00–22:00 | Monday to Friday |

**Measurements left out**, and counted in the output:

| Measurement | Why |
|---|---|
| A bandwidth known only as a lower bound | It cannot be ranked against an exact value |
| A quantity read from a load check while the node had another session at the load's start (`load_start.sessions` above 1) or end (`load_end.sessions` above 0), or said it fell behind (`load.inference.node_limited`, `udp_load.inference.sender_limited.node`, `udp_load.inference.receiver_limited.node`) | The node, not the path, may have set the value |
| A measurement by another method version than the newest one of that quantity, counting the uses' version and each basis check's | The method may have changed what the number means |

A component that was skipped, cannot be told (`INVALID`) or is an interval is not a
measurement.

## 4. Definitions

| Term | Meaning |
|---|---|
| Median | Of a group's values; the mean of the two middle ones for an even count |
| Change | Peak median less the other median: in percent of the other median for a rate (Mbit/s), in the quantity's own unit otherwise (ms, percentage points) |
| Worse, better | By the direction of the uses' lines: a rate is better higher, a delay or a loss lower. The medians decide, their means when the medians are equal |
| A use's line crossed | The two medians fall on different sides of that use's good or bad line, judged as the uses judge a value: at the good line is good, past the bad line is bad |

## 5. Validity

A group with fewer than **5** runs is not tested (Ofcom and ACCC set five valid
measurements per period as their minimum). Five runs each are not always enough:
see section 7.

## 6. Influences

- **The node's own network.** Section 2.
- **Other sessions on the node** between the start and the end of a load are not
  seen: the node reports its sessions at those two moments only.
- **This host.** A run while this host was busy carries the load checks' own
  qualifications (lower bounds are left out); a laptop that moved to another
  network keeps the same node and interface kind, so the path looks the same.
- **Changed schedules.** Runs bunched at one hour stand for that hour, not for the
  whole period; spread them at random times (README).

## 7. Statistics

- **Test.** The Mann–Whitney rank-sum test, two-sided, of the peak values against the
  other values of one quantity. Tied values share their mean rank. Up to 50 values in
  all the p-value is exact, counted over every way of splitting the pooled ranks;
  beyond that it is the normal approximation with the tie correction and a
  continuity correction of half a rank. A rank test needs no assumption about the
  shape of the values, which for bandwidth are skewed and few.
- **Many quantities at once.** Every tested quantity of a path is one hypothesis;
  Holm's method adjusts their p-values so that the chance of any difference called
  real when none exists stays at 5% for the whole path. The significance level is
  5% (Ofcom judges differences at a two-tailed 5%; RFC 2330 §11.4 sets 5% unless
  stated otherwise).
- **Too few or no difference.** Without a difference, the verdict depends on whether
  the runs could have shown one: if two groups of these sizes entirely apart would
  still not reach 5% divided by the number of tested quantities, there are too few
  runs, and the output says how many each group needs for that. Five runs each
  reach a smallest p of 2/252 ≈ 0.008; about a dozen quantities need six each.
- Values are rounded to four decimals.

## 8. Data

The command reads saved results only and writes nothing. Each result records
`utc_offset_s`, this host's offset from UTC when the run started; a shared copy
leaves it out, since a time zone narrows down where the host is.

## 9. Verification

Table tests hold the peak hours (offsets, weekends, the hour boundaries, results
without an offset), the grouping by path and interface kind, every measurement left
out, a quantity shared by two uses counted once, loaded quantities pooled from
either load, and the verdicts: an evening rate half the afternoon's is worse and
crosses no line, an evening round trip of 90 ms against 50 ms is worse and crosses
the video call's good line, equal values are the same, and five runs each among a
dozen quantities are too few. The rank-sum p-values are checked against every
possible split of 200 random samples with ties, against exact values worked by
hand (2/252 for five against five entirely apart, 2/70 for four against four,
4/70 and 48/70 for partial overlaps), and the approximation against the exact
value at 42 values.

Through the network-namespace lab (`TestCompareTimesOfDay`), eighteen real checks
ran over one path shaped two ways in turn, their start times then set to weekday
evenings or afternoons. Six runs over 40 Mbit/s with 50 ms each way against six over
200 Mbit/s with 10 ms each way: download 37.8 against 190 Mbit/s, round trip p95 104
against 23 ms, idle and loaded, each worse at a Holm-adjusted p of 0.022; the idle
excess delay p95, 3.7 against 3.1 ms, is worse too and crosses no line. Six runs of
the fast shape at evenings against the same six afternoons: no quantity differs.

## Verdict rules

For each quantity of a path, with m the number of its quantities tested:

| # | Condition | Verdict |
|---|---|---|
| 1 | Either group has fewer than 5 runs | `too_few`, with the runs each group needs if all quantities were tested |
| 2 | Else the Holm-adjusted p-value is below 0.05 and the peak median is worse | `worse` |
| 3 | Else the Holm-adjusted p-value is below 0.05 | `better` |
| 4 | Else two groups of these sizes entirely apart would reach a p-value below 0.05 / m | `same` |
| 5 | Else | `too_few`, with the runs each group needs |

A `worse` or `better` quantity lists the uses whose lines its two medians fall on
different sides of.

A new method version follows any change to the peak hours, the minimum runs, the
test, the significance level, the correction, the quantities compared or the
measurements left out.
