# Uses — video calls, online games, large downloads, long-lived connections and many devices

Method version **5**.

## 1. Question

Over the path from this host to a node: would a video call, an online game and a
large download each work, work poorly, or not work — and which measured quantity
says so? Can an idle connection for push notifications, chat, SSH or a game lobby
still receive traffic from the node? Does the path hold enough connections at
once for several devices and peer-to-peer downloads? One answer for each use, node
and address family. A family without a node download measurement can still give a
large-download answer for the path to an open speed-test server.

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
- **An overall grade.** The uses stand side by side and are never combined.

## 3. Procedure

Each answer names the metrics it reads from checks on the same path and address
family in the same run. Judging a use sends no traffic.

| Quantity | Idle | Loaded: each phase of a load check |
|---|---|---|
| Loss of round trips | [udp-baseline](udp-baseline.md) `loss` | `<phase>.udp.loss` |
| Round trip, p95 | udp-baseline `rtt.p95` | `<phase>.udp.rtt.p95` |
| Excess delay: round trip above the path's minimum | udp-baseline `pdv.p95`, `pdv.p99` | `<phase>.udp.rtt.p95`, `.p99` less udp-baseline `rtt.min` |
| Bandwidth, each way | [quic-load](quic-load.md) `download.goodput`, `upload.goodput`; [tcp-load](tcp-load.md)'s when the QUIC load gave no measurement | — |
| Download rate | `download.goodput` from the check selected below | — |
| TCP idle timeout | [tcp-idle](tcp-idle.md) `idle.survived` and, when present, `idle.lost` | — |
| UDP idle timeout | [udp-idle](udp-idle.md) `idle.survived` and, when present, `idle.lost` | — |
| TCP connections at once | [tcp-capacity](tcp-capacity.md) `connections.max` | — |
| UDP mappings at once | [udp-capacity](udp-capacity.md) `mappings.max` | — |

A large download takes its rate from the first applicable row for its address
family. A usable rate is a `download.goodput` with a value and sufficient samples
from a `PASS` or `WARN` check.

| Available download measurement | Source |
|---|---|
| A node TCP load gave a usable rate, including a lower bound | The node's `tcp-load` |
| An open server gave an exact rate | First exact value in order of preference — [ndt7](ndt7.md), [Cloudflare](cloudflare.md), [LibreSpeed](librespeed.md) |
| Open servers gave only lower bounds | First usable bound in the same order |
| No usable rate | The node path follows the missing-data rules in section 5. A family with only open checks has no use to report. |

- **A video call and an online game** are judged twice: **idle**, with nothing else
  on the line, and **loaded**, while something else fills it. Loaded is the worst of
  the load phases that ran, of both load checks; the answer names that check and
  phase. The UDP echoes stand for the application's own packets.
- **A large download** is judged once per path. When only open checks ran on a
  family, the download is its only use. A custom ndt7 or LibreSpeed server has
  its check's usual priority. External tools, including Ookla and iperf3, supply
  no use verdicts.
- **Long-lived connections** are judged only with the line idle, on any node path
  with either idle check. The worse of TCP and UDP decides under the status rules
  below. The call, game and node download verdicts use paths with a UDP baseline,
  TCP load or QUIC load check.
- **Many devices and P2P** is judged only with the line idle, on any node path with
  either capacity check or the [nat](nat.md) check; the worst quantity decides.
  The TCP connections and UDP mappings come together when either capacity check
  ran, the one that did not counting as not told; the peer-to-peer step comes when
  `nat` ran.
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
| Long-lived connections | TCP idle timeout | ≥ 30 min | < 5 min |
| | UDP idle timeout | ≥ 2 min | < 30 s |
| Many devices and P2P | TCP connections at once | ≥ 3,000 | < 1,000 |
| | UDP mappings at once | ≥ 3,000 | < 1,000 |
| | Direct peer-to-peer | with any peer | mostly through a relay |

The structure — two sets of thresholds, the worst quantity decides — is
RFC 10084's, which leaves the thresholds to application developers. The call,
game and download lines use the stricter of the published figures below.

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
- **Idle timeouts.** RFC 5382 asks a NAT to keep an idle TCP connection at least
  2 h 4 min, yet about half the home gateways Hätönen et al. measured in 2010 kept
  one for less, and Wang et al. (SIGCOMM 2011) found carriers that drop one in under
  10 minutes and suggest 30 minutes as a conservative value. RFC 4787 asks a UDP
  mapping to last at least 2 minutes and recommends 5. The bad lines, 5 minutes and
  30 s, are this tool's own choice.
- **Connections at once.** RFC 6888 has carrier NATs limit the ports each
  subscriber may hold and leaves the number to the operator. NTT Communications
  measured an average of 400 sessions for an active subscriber and found that a
  limit of 1,000 affects few users (draft-nishizuka-cgn-deployment-considerations);
  NTT's operators have advised giving each customer at least 1,000 and better
  3,000 ports. Every device behind the line shares the count, so the good line
  takes the higher figure.
- **Direct peer-to-peer.** Hole punching needs this end's mapping to be
  endpoint-independent (RFC 5128 §3.3, §5.1). With that, filtering that lets
  another port in reaches even a peer whose mapping changes with the destination,
  and filtering by port does not (RFC 4787 REQ-8): direct with any peer is good,
  with peers whose NAT keeps its port too in between, a mapping that changes with
  the destination bad. It is read from the `nat` check's metrics
  (`mapping.varies_by_address`, `mapping.varies_by_port`, `filter.other_port`,
  `filter.other_address`); without the node's second address an
  endpoint-independent mapping cannot be told from an address-dependent one, and
  the step cannot be told.

These vendors measure latency to their own edge or data centre, not to a node of
the user's choice, and their figures differ severalfold: a call's round trip from
100 to 400 ms, its loss from 0.1% to 5%.

## 5. Validity

A quantity has no usable value when one of these conditions holds.

- The check it reads did not run (`SKIP`, `UNSUPPORTED`, or not selected).
- That check ended `ERROR` or `INVALID`.
- The metric is missing or has too few samples for its quantile.

A goodput or a count reported as a lower bound (`at_least`) keeps that value. At
or above the good line it passes. Below the good line the component is `INVALID`
because the true value may be higher.

For each idle timeout, `L` is the longest idle interval that survived
(`idle.survived`). The shortest interval that was lost (`idle.lost`) gives the
exclusive upper bound `U`. The timeout is in `[L, U)` when both were measured,
and is at least `L` when no interval was lost.

| Idle timeout measurement | Component status |
|---|---|
| The check did not run or was unsupported | `SKIP` |
| The check ran without a usable `L` | `INVALID` |
| `L ≥ good`, with or without an upper bound | `PASS` |
| `U ≤ bad` | `FAIL` |
| `L ≥ bad` and `U ≤ good` | `WARN` |
| Only a lower bound below good, or an interval spanning a line | `INVALID` |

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
An idle-timeout component stores `L` in `value` and, when measured, `U` in
`upper`. A lower-bound-only measurement keeps its `at_least` flag.
For an open-server download, `source_class` names the service and `node` holds
the measured server. A shared copy keeps the source class, replaces the host
name with a placeholder and omits the location from the summary.

## 9. Verification

Table tests cover the lines, the status rules and the download sources, including
separate sources for IPv4 and IPv6. The following cases use the controlled path
between network namespaces described in [udp-baseline](udp-baseline.md#9-verification).

| Case | Injected | Expected |
|---|---|---|
| U1 | 200 Mbit/s each way, 20 ms of round trip, a short flow-queued queue | Every use `PASS` idle; a call and a game not `FAIL` loaded |
| U2 | U1 with 0.75% loss each way, over 100 s of probes | A call and a game `WARN` |
| U3 | U1 with 3% loss each way | A call and a game `FAIL` |
| U4 | An uplink of 20 Mbit/s with half a second of queue | A call and a game `PASS` idle, `FAIL` loaded, read from the TCP load's upload phase |
| U5 | A downlink of 50 Mbit/s, then of 5 | A large download `WARN`, then `FAIL` |
| U6 | No invite and no open-server measurement | No uses, and the note that nothing was measured against a node |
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
| 3 | Else a quantity cannot be told, including an idle timeout whose possible values span a line (section 5) | `INVALID` |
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
| 2 | A family without a node TCP download rate can use an open server's download goodput. The verdict names the selected source. |
| 3 | Long-lived connections use the measured idle-timeout intervals for TCP and UDP, with the worse of the two deciding the verdict. |
| 4 | Many devices and P2P: the TCP connections and UDP mappings a path holds at once, the worse deciding. |
| 5 | Many devices and P2P also reads the `nat` check: whether direct peer-to-peer connections can work from this end, on three steps. A path where only `nat` ran, as after a default `check`, is judged on that step alone. |
