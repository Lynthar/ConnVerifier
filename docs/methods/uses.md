# Uses — what a video call, an online game and a large download can expect

Method version **1**.

## 1. Question

Over the path from this host to a node: would a video call, an online game and a
large download each work, work poorly, or not work — and which measured quantity
says so? One answer for each use, node and address family.

## 2. Out of scope

- **A path to anywhere else.** The round trip to the node is one of the quantities,
  so a node far away fails that line by its distance alone. An application whose
  server is elsewhere has another round trip.
- **Where on the path** loss or delay arises: this host's own network, the provider,
  or the way from there to the node. One node cannot tell them apart.
- **Cloud gaming, live streaming and watching video.** Cloud gaming asks for 15 to
  25 Mbit/s down, which the online-game lines do not include.
- **Any one product.** The lines are what a class of applications commonly asks for,
  not a vendor's acceptance test.
- **Long-lived connections**, which depend on a NAT's idle timeout: not judged.
- **An overall grade.** The uses stand side by side and are never combined.

## 3. Procedure

Nothing is sent for this. Every quantity is a metric of a check of the same run, on
the same node and family; each answer names the metrics it read.

| Quantity | Idle | Loaded: each phase of a load check |
|---|---|---|
| Loss of round trips | [udp-baseline](udp-baseline.md) `loss` | `<phase>.udp.loss` |
| Round trip, p95 | udp-baseline `rtt.p95` | `<phase>.udp.rtt.p95` |
| Excess delay: round trip above the path's minimum | udp-baseline `pdv.p95`, `pdv.p99` | `<phase>.udp.rtt.p95`, `.p99` less udp-baseline `rtt.min` |
| Bandwidth, each way | [quic-load](quic-load.md) `download.goodput`, `upload.goodput`; [tcp-load](tcp-load.md)'s when the QUIC load gave no measurement | — |
| Download rate | tcp-load `download.goodput` | — |

- **A video call and an online game** are judged twice: **idle**, with nothing else
  on the line, and **loaded**, while something else fills it. Loaded is the worst of
  the load phases that ran, of both load checks; the answer names that check and
  phase. The UDP echoes stand for the application's own packets.
- **A large download** is judged once, on the TCP download's goodput.
- The round trip counts the distance to the node; the excess delay does not. A line
  close to its node with a large variation passes the first and not the second.
- A video call reads the excess delay at p95, a game at p99: a call suffers from
  delay that is often high, a game from delay that is ever high.

## 4. Definitions

Each quantity has a **good line** and a **bad line**. At the good line or better it
is good; worse than the bad line it is bad; between them, in between.

| Use | Quantity | Good | Bad |
|---|---|---|---|
| Video call | Loss of round trips | ≤ 1% | > 3% |
| | Round trip, p95 | ≤ 70 ms | > 200 ms |
| | Excess delay, p95 | ≤ 60 ms | > 200 ms |
| | Bandwidth, down | ≥ 4 Mbit/s | < 1 Mbit/s |
| | Bandwidth, up | ≥ 4 Mbit/s | < 1 Mbit/s |
| Online game | Loss of round trips | ≤ 0.5% | > 2% |
| | Round trip, p95 | ≤ 55 ms | > 140 ms |
| | Excess delay, p99 | ≤ 30 ms | > 100 ms |
| Large download | Download rate | ≥ 100 Mbit/s | < 10 Mbit/s |

No standard gives these numbers. The structure — two sets of thresholds, the worst
quantity decides — is RFC 10084's, which leaves the thresholds to application
developers. The lines here are the stricter of the published figures that have a
source:

- **Loss.** Microsoft's target for Teams from a client to its network edge is under
  1%; ITU-T G.1010 asks under 1% for videophone and under 3% for voice; Twilio's
  WebRTC SDK asks under 3%. For games, 0.5% and 2% are the defaults of LibreQoS's
  speed test, its own choice.
- **Round trip.** 70 and 200 ms for a call, 55 and 140 ms for a game are LibreQoS's
  defaults for the p95 round trip under load; Twilio puts reasonable audio quality
  under 200 ms. Claypool and Claypool (2006) found first-person games tolerate
  about 100 ms.
- **Excess delay.** The bufferbloat grades in common use put an increase under 30 ms
  at A, under 60 ms at B and under 200 ms at C;
  draft-ietf-ippm-responsiveness-09 calls a working latency above 200 ms poor.
- **Bandwidth.** Zoom asks 3.8 Mbit/s up and 3.0 down for 1080p, Teams and Google
  Meet up to 4.0; a group call at standard quality takes about 1.
- **Download rate.** 100 Mbit/s is the FCC's fixed-broadband benchmark (2026); 10
  is the United Kingdom's universal service minimum.

These vendors measure latency to their own edge or data centre, not to a node of
the user's choice, and their figures differ severalfold: a call's round trip from
100 to 400 ms, its loss from 0.1% to 5%.

## 5. Validity

A quantity cannot be told, and has no value, when:

- the check it reads did not run (`SKIP`, `UNSUPPORTED`, or not selected);
- that check ended `ERROR` or `INVALID`;
- the metric has too few samples for its quantile;
- a goodput is only a lower bound (`at_least`) and lies short of the good line: the
  true value may be past it. A lower bound at or past the good line is good.

## 6. Influences

- **The node's distance** sets the round trip (section 2).
- **Wi-Fi or a tunnel on this host** is part of the path; the run's `host` object
  says which.
- **Other traffic on this host** raises loss and delay; the checks note it.
- **Loss is of round trips**: a probe lost either way counts, about twice the
  one-way loss the sources mean, so the loss lines are stricter than theirs.
- **Bandwidth is judged idle only.**

## 7. Statistics

- Values are the checks' own: nearest-rank quantiles under their sufficiency rule,
  loss as a point estimate. Judging loss by its confidence interval would make a
  line with 0.1% loss change its answer between runs of a thousand probes.
- There is no score and no interpolation between the lines.

## 8. Data

Nothing is collected beyond the checks' metrics. A result's `uses` hold, for each
use and condition, every quantity with its value, both lines and the metrics read.

## 9. Verification

The lines and the status rules are each a table test, row for row with the tables
here. On a controlled path between network namespaces, as for
[udp-baseline](udp-baseline.md#9-verification):

| Case | Injected | Expected |
|---|---|---|
| U1 | 200 Mbit/s each way, 20 ms of round trip, a short flow-queued queue | Every use `PASS` idle; a call and a game not `FAIL` loaded |
| U2 | U1 with 0.75% loss each way, over 100 s of probes | A call and a game `WARN` |
| U3 | U1 with 3% loss each way | A call and a game `FAIL` |
| U4 | An uplink of 20 Mbit/s with half a second of queue | A call and a game `PASS` idle, `FAIL` loaded, read from the TCP load's upload phase |
| U5 | A downlink of 50 Mbit/s, then of 5 | A large download `WARN`, then `FAIL` |
| U6 | No invite | No uses, and the note that nothing was measured against a node |
| U7 | 50 ms of delay each way, then 125 | A call and a game `WARN` on the round trip alone, then `FAIL` |

Last run 2026-12-04 (Linux 6.8, arm64), all passed. U1 read 190 Mbit/s and a
round trip p95 of 27 ms; U2 a loss of 1.54% and U3 of 5.9%; U4 a loaded round trip
p95 of 528 ms, 508 ms above the idle minimum; U5 47.2 and 4.56 Mbit/s; U7 round
trips of 108 and 258 ms, every other quantity within its good line.

## Status rules

For one use under one condition, in order:

| # | Condition | Status |
|---|---|---|
| 1 | A quantity is worse than its bad line, whatever else cannot be told | `FAIL` |
| 2 | Else none can be told, because none of the checks it reads ran | `SKIP` |
| 3 | Else a quantity cannot be told (section 5) | `INVALID` |
| 4 | Else a quantity lies between its lines | `WARN` |
| 5 | Every quantity is at its good line or better | `PASS` |
| 6 | Loaded: rules 1 to 5 on each load phase that ran; the worst phase is the answer, `FAIL` before `INVALID` before `WARN` | |
| 7 | Loaded, with no phase to read: no load check ran | `SKIP` |
| | a load check ran without a measurement | `INVALID` |

## Method version changes

The method version increases when a line, a quantity, the metric a quantity reads
or a status rule changes.

| Version | Change |
|---|---|
| 1 | First version. |
