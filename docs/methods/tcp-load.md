# `tcp-load` — goodput and round trips with the path loaded

Method version **7**.

## 1. Question

From this host to one node, when TCP (HTTP/2 over TLS) loads the path until it is
full: how much goodput do download, upload and both directions together reach, and
how far do UDP and TCP round trips and UDP loss — measured exactly as at rest —
rise? And what is the responsiveness in the terms of
`draft-ietf-ippm-responsiveness-09`?

## 2. Out of scope

- **Link rate.** Goodput is application payload; it is below the line rate by the
  headers of every layer below (section 4).
- **Which side is the bottleneck**: this host's connection, the networks between, or
  the node's own uplink. A node that cannot keep up is detected (section 5); the
  capacity of its network is not. Several nodes tell more.
- **UDP bandwidth.** The load is TCP only; [`quic-load`](quic-load.md) runs the same
  method over QUIC right after it.
- **Other congestion control.** The load uses this host's TCP congestion control,
  which differs between Linux, macOS and Windows; the result names the platform.
- **Long-term behaviour** such as evening slowdowns: each phase lasts seconds.

## 3. Procedure

The endpoints are in [../protocol.md](../protocol.md#load-endpoints). The check
runs after the idle checks `udp-baseline` and `tcp-baseline`, never at the same
time, in a session of its own.

- **Phases:** download, then upload, then both at once. Between phases all load
  connections close and the check waits for the queue to drain: until the median
  round trip of the independent probes over the last second is within 10 ms or 20%
  of its idle value, whichever is more — at least 2 s, at most 10 s.
- **Load** (draft §7): download is a `GET` of an object the node sends until the
  session's budget is spent, with `Accept-Encoding: identity`; upload is a `POST`
  the node reads and discards; both at once opens both kinds. Each load connection
  is its own TCP connection with TLS 1.3, carrying one HTTP/2 stream of load.
- **Parameters** (draft §5.2, its defaults in brackets):

  | Parameter | Value |
  |---|---|
  | Interval (ID) | 1 s [5 s] — `-load-interval` |
  | Moving-average distance (MAD) | 4 intervals [4] |
  | Standard-deviation tolerance (SDT) | 5% [5%] |
  | Trimmed mean keeps (TMP) | best 95% [95%] |
  | Initial and added connections (INP, INC) | 1 and 1 per direction [1, 1] |
  | Load connections per direction (MNP) | 16 [16] |
  | Probe pairs per second (MPS) | 20 [100] |
  | Share of goodput for probes (PTC) | 5% [5%] |
  | Longest phase | 20 s — `-load-time` |
  | Most traffic per direction of a phase | 25 000 MB, 10 Gbit/s for the whole phase — `-load-mb`; a smaller grant from the node is shared alike among the four phase directions |

- **Algorithm** (draft §5.4): each interval one more load connection opens per
  direction, up to 16. While goodput has not settled, the moving average over the
  last four intervals is computed; goodput has settled when the standard deviation
  of the last four such averages is below 5% of the latest. From then on the
  responsiveness of each interval is computed over the probes of the last four
  intervals, and it settles by the same test. A phase ends when responsiveness
  settles, at its time or traffic limit, when the node's grant runs out, or when a
  load connection that carried its stream fails. A load connection that does not
  open — TCP and TLS handshake and the response or upload beginning, within 15 s —
  is counted and the phase goes on with the others; if none opens, the phase fails.
  Under a loaded, bloated queue a handshake can take seconds, and that is a finding
  about the path rather than a failure of the measurement.
- **Independent probes:** the STAMP stream of `udp-baseline` and the echo stream of
  `tcp-baseline` run unchanged — same packets, same Poisson sampling, same rate —
  for the whole load stage, on one socket each, and are split by phase.
- **Responsiveness probes** (draft §5.3): a *foreign* probe opens a new TCP and TLS
  connection and fetches a 1-byte object, timing the TCP handshake (`tcp_f`), the TLS
  handshake (`tls_f`, one round trip in TLS 1.3) and the request (`http_f`); a
  *self* probe fetches the same object on a randomly chosen load connection
  (`http_l`), without priority. The two alternate, evenly spaced, at most 20 pairs a
  second and at most 5% of the latest goodput (about 6000 bytes a pair). A foreign
  probe has 15 s to finish; one that does not is counted and left out.
- **Other traffic on this host:** at the start of each phase and at the end of each
  interval the check reads together the byte counters of the interface its traffic
  to the node leaves by and what its own connections and probe streams have moved
  (section 4).
- **Send buffers** (draft §6.1.1): on Linux and macOS this host's upload connections
  and the node's download connections keep at most 5 ms of their throughput unsent
  (`TCP_NOTSENT_LOWAT`), reset every interval. Windows has no such option.

## 4. Definitions

- **Goodput** is counted where the bytes arrive, per second. Download: bytes read
  from the load connections' sockets, less TLS record overhead (16384 payload bytes
  in 16406); HTTP/2 frame headers, under 0.06%, are not taken off. Upload: the body
  bytes the node reports having read, every 50 ms on each upload's response.
  Counting anywhere else is wrong: above the socket HTTP/2 holds a download before
  the application reads it, and bytes written on the sending side include what is
  still in flight, which grows with a deep queue (by 6% on a 10 Mbit/s link with a
  2 s queue). A phase's goodput, once it settled, is the mean per second over the
  intervals from the first of the moving average that settled it, the latest of the
  four that passed, to the end of the phase; the intervals behind the other three
  can still be the ramp's tail. If its last four moving averages still pass that test but the
  latest lies more than 5% from this mean, it settled again later, and the value is
  the mean over the seven intervals those four cover. If it never settled, the
  value is the latest moving average, or before four intervals have run, all that
  was delivered over the phase divided by its length — the last interval's tail
  included and, for an upload, what the node reports reading after the stop, which
  was still in flight then and may make the value slightly high on a deep queue.
  One moving average is not enough: on a deep queue a loss holds back what
  follows it on that connection until the retransmission arrives a round trip
  later, so the node reads in bursts that a four-second window can take in or miss.
- **Traffic (`bytes`):** bytes on this host's sockets in the load's direction,
  without the deduction.
- **Payload ceiling** of a link of rate *R* (for verification): Ethernet frames of
  1514 bytes carry 1448 bytes of TCP payload with timestamps, so
  `R × 1448/1514 × 16384/16406 ≈ 0.955 R`.
- **Confidence** (draft §5.4.1), for goodput and for responsiveness: `low` when
  fewer than four intervals of that stage ran, `medium` when they ran but it did not
  settle, `high` when it settled. A goodput is `high` only if it was still settled
  at the end of the phase, its last four moving averages passing the same test; one
  that settled and then swung is `medium`. Responsiveness has no intervals before
  goodput settles.
- **Lower bound (`at_least`):** a goodput that never settled is reported as "≥":
  the run stopped before it could show the path carries no more. So is one that
  this host, the node or other traffic on this host may have held (section 5): falling behind can only lower a
  goodput counted where the bytes arrive. One that settled and then swung is not, as
  its error can go either way.
- **Sender loss (`sender_loss`):** segments sent again over segments sent, summed
  over a direction's load connections as the sender's kernel counts them — data
  segments from `TCP_INFO` on Linux; on macOS bytes sent and sent again from
  `TCP_CONNECTION_INFO`, each divided by the MSS, as its packet count takes a send
  the interface splits into segments as one; not reported elsewhere. For an upload this host counts at the end of the phase;
  for a download the node counts each connection as its download ends and reports
  the sums at the end of the session. It has no interval: segments are resent in
  bursts, not as independent trials.
- **Round trips under load:** independent probes sent from the moment goodput
  settled to the end of the phase; if it never settled, from four intervals before
  the end. Defined exactly as in `udp-baseline` and `tcp-baseline`; `…increase` is
  the loaded quantile minus the idle one of the same check run just before.
- **Responsiveness (RPM)** (draft §5.3.1.1) over the probes completed in the last
  four intervals: `Foreign = 60000 / ((TM(tcp_f) + TM(tls_f) + TM(http_f)) / 3)`,
  `Loaded = 60000 / TM(http_l)`, `RPM = (Foreign + Loaded) / 2`, where TM is the mean
  of the best 95% in milliseconds. Below 300 RPM the draft calls it poor.
- **Other traffic on this host (`other_traffic`):** what crossed the interface the
  check leaves by, less the check's own, each way and never below zero, over the
  intervals a direction's goodput value covers — from the first of the moving average
  that settled it, or its last four intervals. `…received` and `…sent` are Mbit/s, received over
  the download's intervals and sent over the upload's; `…share` is the other traffic
  in a direction the phase loads over the check's own in that direction. The check's
  own is every connection and probe stream it opened, on the link: TCP payload and
  segments as the kernel counts them (`TCP_INFO` on Linux 4.19 and later, both ways,
  sent again and without payload included; `TCP_CONNECTION_INFO` on macOS counts
  only segments with payload, so each one received is taken to have been
  acknowledged on its own; `SIO_TCP_INFO` on Windows counts only bytes, so what it
  counts as sent again is added and segments are acknowledged the same way), at
  least payload ÷ MSS segments; QUIC bytes and packets
  as quic-go counts them; probe datagrams as they pass; each packet with an Ethernet
  and IP header and a TCP header with timestamps, the largest TCP header for a
  segment without payload, or a UDP header. A download adds what the node reports
  sending again (sender loss) at the largest segment or packet size: a packet lost
  after this host's interface counted it is counted again when resent. Everything
  not known exactly is counted high, so other traffic is understated, not invented.
- **Lag:** a timer set every 10 ms on this host, and another on the node, counts the
  wake-ups more than 10 ms late.
- **Connect failures (`connect_failures`):** load connections that did not open.
  **Failed foreign probes (`foreign.failed`):** foreign probes that did not finish;
  they are left out of RPM, so with any of them RPM is better than the path was.
  **Wait (`wait`):** how long the check waited before the phase for the queue to
  drain.

## 5. Validity

The result is `INVALID` when **the grant held the load**: a phase could not add
connections because of the node's grant, and its goodput did not settle.

When an end of the path may have held the result, it is reported and qualified.
Falling behind can only lower a goodput, counted where the bytes arrive, and only
raise round trips, timed at the ends:

- **this host fell behind** in a phase: more than 5% of its timer's wake-ups were
  more than 10 ms late. That phase's goodput is a lower bound, and round trips and
  responsiveness under load may include this host's delay. The timer catches a host
  throttled by a quota or by other processes, where CPU use itself stays low;
- the independent probes left **more than 1% of their packets over 10 ms late**:
  round trips and responsiveness under load may include this host's delay;
- **the node fell behind**: more than 5% of its timer's wake-ups during the session
  were more than 10 ms late. Every phase's goodput is a lower bound, and round
  trips may include the node's delay.

A phase in which the process used at least all but half a core of the CPU it may
use (`GOMAXPROCS`, which follows a container's quota, and is at least 2) adds a
note: use shows what the process got, not whether that was enough. Starved by other
processes or by a quota, it stays low; on one core it is high without holding the
goodput.

The 5% limit is set between what section 9 measured: up to 1% late wake-ups
unthrottled, 11% and more in every phase with a tenth of a core (L6).

**Other traffic on this host** above 10% of the check's own in a direction a phase
loads (section 4) makes that direction's goodput a lower bound, with `WARN`: it may
have shared the bottleneck with the load, or gone to the local network without
crossing the path. The direction a phase does not load is only recorded: there the
check sends mostly acknowledgements, and other traffic is soon a large share of
them. The limit is about what goodput varies between runs. The check's own traffic
is counted high (section 4), so other traffic reads low and the limit is in effect
higher: in verification (H5) other traffic at 15.5% of the check's own read up to
2.6 points low in a phase loading one direction, and up to 7.3 points low in the
download of both at once, where all the node sent again in the phase falls within
the goodput's intervals. A path losing more reads lower still. Windows counts a
large send before the adapter splits it and what it receives after merging, so
there the check's own headers come out about 4.5% high in a direction loaded and
its acknowledgements many times too high: other traffic reads that much lower, and
in the phase loading both directions needs about a fifth of the check's own to be
reported. Where the counters cannot be read in
every phase — over a loopback route or a macOS bridge (which counts what it sends
twice), on Linux before 4.19, when the
node's session end goes unanswered, or in a phase stopped within its first interval —
the result says other traffic was not checked, or not everywhere. Traffic of other
devices on the network is never checked; every result says so.

## 6. Influences

- **This host:** Wi-Fi rates vary with distance and interference; on Windows the
  kernel's send buffer adds to upload round trips, as no unsent limit can be set;
  TCP congestion control and receive-window tuning are the operating system's; TLS
  costs CPU, more so on a router.
- **Other traffic on this host:** traffic to the local network — file sync,
  backups, casting — is counted on the same interface without crossing the path.
  Jumbo frames and tunnel interfaces carry fewer header bytes than counted, and
  bonded, bridged or virtual interfaces may count elsewhere: either way less other
  traffic is seen. On macOS, with both directions at once on an asymmetric line, the
  acknowledgements of the download counted at one per segment can hide other
  traffic in the upload as large as the upload itself. On a router, the outward
  interface also counts what it forwards for other devices, as other traffic.
- **The node:** its uplink and network card; other services on its host.
- **Middleboxes:** transparent TCP proxies, rate limits by port or content;
  half-duplex links, where both directions together reach less than their sum —
  itself worth knowing (draft §5.1.2).

## 7. Statistics

- Goodput: one value per interval and direction; the phase value as in section 4,
  in Mbit/s to four decimals.
- Independent probes: as in `udp-baseline` and `tcp-baseline` — nearest-rank
  quantiles of raw samples, `insufficient` below the sample rule, UDP loss with a
  95% Wilson interval.
- Responsiveness probes: RPM to a whole number; p50 and p95 of `http_l` and of
  `tcp_f + tls_f + http_f`, over probes completed after goodput settled.
- Derived values are rounded to four decimals.

## 8. Data

This host sends the node load data — zeros, holding nothing of this host — and
probe requests. The node sees this host's address and traffic pattern. Before the
run the tool states how much traffic it may move — four phase directions (both at
once counts two) of at most `-load-mb` each, and as many again for `quic-load` — and
starts only once the user confirms. The result holds the parameters, per-phase values and counts,
the rate of other traffic on this host's interface (not what it was), and what the
node reported (bytes it sent and received, its timer); not the raw samples.
It is printed and not sent anywhere.

## 9. Verification

Between two Linux network namespaces as for `udp-baseline`, with `netem` adding
delay and, after it, `tbf` limiting the rate; segmentation offload is off on the
veth pair. "C" is the payload ceiling of section 4; the floor of 0.93 C leaves the
probes their share — up to 5% of goodput, and about 0.1 Mbit/s for the independent
probes. Run with the default parameters and a 10 s idle stage.

| # | Injected | Pass condition | Last result |
|---|---|---|---|
| L1 | 20 ms round trip, 20 Mbit/s each way, 40 ms queue | In each of 10 runs: download and upload goodput in [0.93 C, 1.005 C], settled; neither direction of both together above its C | 10/10: download 97.1–97.7% of C, upload 95.9–96.9% |
| L2 | As L1 at 100 Mbit/s | As L1; and never this host or the node reported as the limit (also L7) | 10/10: download 99.3–99.4%, upload 98.5–99.0%; never this host or the node as the limit |
| L3 | 100 Mbit/s down, 10 Mbit/s up | As L1, 5 runs | 5/5: download 99.4%, upload 94.9–95.5% |
| L4 | 20 Mbit/s, 200 ms FIFO queue | Independent UDP and TCP p50 under load in [170, 240] ms; RPM below 300 | 3/3: UDP 212–219 ms, TCP 209–221 ms; 168–205 RPM |
| L5 | As L4 with `fq_codel` in the queue | UDP p50 under load at most 15 ms above idle; self probes slower than foreign ones | 3/3: UDP at most idle; self 276–696 ms, foreign 64 ms |
| L6 | 1 Gbit/s; this host limited to a tenth of a CPU | `WARN` with this host the possible limit and every goodput a lower bound, 10 of 10 runs | 10/10; 21–88% of wake-ups late per phase |
| L8 | 100 Mbit/s; the node grants 50 MB | Every phase a lower bound; the node moves at most 50 MB | passed |
| L9 | 100 Mbit/s down; 10 Mbit/s up with a 2 s queue and 1% loss | In each of 3 runs: no phase aborted; upload goodput reported and at most C | 3/3: upload 9.12–9.22 Mbit/s (C 9.55) |
| L10 | As L9 without the loss | In each of 3 runs: upload goodput reported and at most C; below 0.93 C, not of `high` confidence | 3/3: upload 7.85–7.94 Mbit/s (C 9.55), `medium` |
| H1 | As L2, with UDP at 30 Mbit/s each way between the namespaces beside the checks | In each of 2 runs: other traffic on this host reported in every direction of every phase, each such goodput a lower bound; both baselines note it | 2/2: 41.7–43.3% of the check's own in the download and upload phases, 31.4–39.5% with both at once; noted |
| H2 | As L2 | In each of 3 runs: other traffic judged in every direction of every phase and reported in none; neither baseline notes it | 3/3: 0.0% everywhere |
| H3 | As L2 with 1% loss each way | As H2 | 3/3: 0.0% everywhere |
| H4 | As L3 | As H2 | 3/3: 0.0% everywhere |
| H5 | As L2, the upload shaped where it reaches the node (an `ifb` device), so this host's own queue drops nothing; UDP at 13 Mbit/s each way served ahead of the load, none of it lost, counted by `nftables` where it crossed | Recorded, not judged: the share read against the true share | 3/3, read (true): download 12.9–14.4% (15.5%), upload 15.2–15.3% (15.3–15.4%); both at once, download 8.0–10.7% (15.3–15.5%), upload 14.1–14.4% (15.0–15.2%) |

Last run: 2026-12-09, Linux 6.8 (Ubuntu 24.04, arm64 virtual machine), Go 1.27.1.
In-memory tests check the same plumbing: goodput behind a shared 32 Mbit/s token
bucket settles within 3% of it.

## Status rules

Before the run:

| # | Condition | Status |
|---|---|---|
| 0a | The node cannot be reached, presents a key other than the invite's, or refuses the session | `ERROR`, naming the cause |
| 0b | The node or the invite is at its session limit | `ERROR`, with the node's message and retry hint |
| 0c | The node offers no load, or the invite allows none | `UNSUPPORTED` |
| 0d | Another session is loading the node, or the invite has used its load traffic for the day | `ERROR`, with the retry hint |
| 0e | The node grants a session shorter than the phases need | `INVALID`; the check does not run |

After the run, rules 0–2 decide the status on their own, in order. Otherwise rule
3 makes it `WARN` with an inference per finding, and if it does not hold the status
is `PASS`.

| # | Condition | Status |
|---|---|---|
| 0 | The run was interrupted before any phase | `INVALID` |
| 1 | Every phase stopped because a load connection failed | `ERROR`, with the first error |
| 2 | The grant held the load (section 5) | `INVALID`, a warning per phase |
| 3 | A phase stopped by a failure or an interruption; load connections that did not open; goodput not settled, or no longer settled at the end of the phase; responsiveness not settled; RPM below 300; this host or the node fell behind, or the probes were sent late; other traffic on this host above 10% of the check's own in a direction loaded (section 5) | `WARN` |
| 4 | otherwise | `PASS` |

Every result notes that the bottleneck's side was not determined, and that the
traffic of other devices on the network was not checked — or any other traffic,
where this host's could not be judged in every direction of every phase. A missing independent probe, failed foreign probes, a queue that had
not drained before a phase, or a phase's CPU use at the limit of section 5 add a
note without changing the status.

## Method version changes

The method version increases when the draft version, a parameter of section 3, the
phases, a definition above, the estimators, the validity conditions or the status
rules change.

| Version | Change |
|---|---|
| 1 | First version. |
| 2 | This host or the node falling behind, and late probes, report goodput as a lower bound and qualify round trips instead of making the result `INVALID`; CPU use only adds a note. A settled goodput's value starts at the moving average that settled it. Sender loss (`sender_loss`) is reported. |
| 3 | Sender loss is reported without an interval. |
| 4 | Each direction of a phase moves at most `-load-mb`, 25 000 MB, instead of each phase 500 MB: a phase ends when its values settle, so the traffic follows the line's rate. Downloads report sender loss, as the node counts it. |
| 5 | Other traffic on this host is measured (`other_traffic`); above 10% of the check's own in a direction a phase loads, that goodput is a lower bound with `WARN`. On Windows, round trips are timed with the performance counter instead of Go's clock, which steps by about a millisecond there. |
| 6 | Before four intervals have run, a goodput that never settled is all that was delivered over the phase divided by its length, instead of the mean of the intervals that completed, which left out the last one's tail and could read zero. |
| 7 | On macOS, sender loss counts segments as bytes divided by the MSS instead of the kernel's packets, which take a send the interface splits into segments as one and overstated loss severalfold. |
