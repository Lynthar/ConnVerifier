# `udp-load` — IP-layer capacity with the path loaded over UDP

Method version **1**.

The metric and the method are those of RFC 9097, *Metrics and Methods for One-Way
IP Capacity*; the packets are those of RFC 9946, the UDP Speed Test Protocol
(UDPSTP), carried inside a node session. Where this check departs from either, the
section says so.

## 1. Question

From this host to one node and from the node to this host: how many bits of IP
packets a second does the path deliver when UDP fills it without a transport's
congestion control? Each direction and each address family is answered apart.

Read beside the [`tcp-load`](tcp-load.md) and [`quic-load`](quic-load.md) of the
same run, which say what a transport with congestion control gets out of the same
path, it is the other half of "TCP and UDP side by side".

## 2. Out of scope

- **Goodput.** The capacity counts IP and UDP headers, and nothing promises an
  application that much.
- **Delay under load as another application sees it.** The rate search holds the
  bottleneck at the edge of loss or of 30 to 90 ms of extra delay on purpose; that
  is the method's working point. This check runs no independent probes, and the
  [uses](uses.md) do not read it.
- **Which side the bottleneck is on:** this host's line, the provider, or the
  node's own uplink.
- **Why UDP is treated as it is.** Rate limits, shaping and queueing by protocol
  all show as a number; only the difference from TCP is reported.
- **Several flows together.** One flow is sent; a path that balances flows over
  several links, or queues each flow apart, gives one flow its share.
- **Exact values above about 1 Gbit/s.** Packets are at most 1250 bytes, so a
  gigabit is a hundred thousand of them a second through one socket; past what
  either end manages, the value is reported as a lower bound (section 5).
- **Fixed-rate tests.** Neither end starts one, and the node turns a request for
  one into a search (RFC 9946, sections 4.1 and 4.2, confines them to paths one
  operator runs).

## 3. Procedure

The check opens a `load` session with the `udp` transport
([../protocol.md](../protocol.md#udp-speed-tests)) and runs two tests in it, a
downstream one and then, 2 s later, an upstream one. It runs after `quic-load`,
never at the same time, and first waits 10 s for that load's queue to drain.

Each test, on a UDP socket of its own from the address the session was opened from:

1. **Setup.** A Test Setup Request to the node's UDP speed test port, answered by a
   Setup Response and a Null Request. One connection (`mcCount` 1), no jumbo and
   no 1500-byte datagrams, Status PDUs authenticated (mode 2).
2. **Activation.** A Test Activation Request for the direction, asking for a search
   from the first row of the node's rate table (`srIndexConf` at its default),
   algorithm B, one-way delay variation, loss as the only sequence error, a test of
   10 s in sub-intervals of 1 s with feedback every 50 ms. The node answers with
   the parameters the test will use; where they differ from those asked, the
   result says so.
3. **The test.** The sender sends Load PDUs at the rate's bursts. The receiver,
   from its first Load PDU on, sends a Status PDU every 50 ms with what it counted;
   in an upstream test the node's Status PDU also carries the rate this host sends
   at next.
4. **Stop.** The node stops the test 10.5 s after activating it — its time and
   half a sub-interval, so that the tenth sub-interval, counted from the first
   feedback, completes — by marking its PDUs; this end confirms with one PDU
   marked the same.

Setup and activation share 3 s. A request or answer lost is not sent again: after
3 s more, long enough for the node to let the first test go, the direction starts
over once from a new socket and the result notes it (`udp_load.note.retried`). A
second loss leaves that direction not measured. A sender that receives no valid feedback for 1 s
sends nothing; either end that hears nothing for 3 s ends the test, and this end
ends one the node has not stopped 3 s after its time.

**Rates.** The node's table has 1091 rows: 0.5 Mbit/s, then 1 to 1000 Mbit/s a
megabit apart, then 1.1 to 10 Gbit/s 100 Mbit/s apart (RFC 9097, section 8.1).
A row is a burst of full datagrams every 100 µs, a burst every millisecond, and
one shorter datagram closing that burst, so that each row is a whole number of
megabits of IP packets. A full datagram is a 1250-byte IP packet: 1222 bytes of
UDP payload over IPv4, 1202 over IPv6. Payloads are zeros.

**The search** (algorithm B; RFC 9097, section 8.1 and appendix A) runs on the node
for both directions, on each feedback:

| Feedback interval | The rate |
|---|---|
| At most 10 datagrams lost, and delay variation under 30 ms | goes up: 10 rows while congestion has not been confirmed and the rate is under 1 Gbit/s, else 1 row |
| More than 10 lost, or delay variation over 90 ms | comes down 1 row; the third such feedback in a row confirms congestion, and the first time that happens under 1 Gbit/s the rate drops 30 rows instead |
| Neither | stays |
| No feedback for 190 ms, then for each 50 ms more | as the second row |

Delay variation is each Load PDU's one-way delay above the least seen in the test,
in whole milliseconds, averaged over the feedback interval; the two clocks need
not agree, only keep their offset for the test's ten seconds. Both ends therefore
stamp their PDUs from a clock that cannot be set: the wall clock as it was when
the program started, plus the time elapsed since.

**Sending.** Go's timers are a millisecond coarse on Linux and Windows, so the
sender sleeps only when its next burst is more than 2 ms away and otherwise yields
in a loop; it occupies a processor while a test runs. Bursts it falls behind on
are sent together, at most ten; the rest are left unsent and counted.

## 4. Definitions

- **Sub-interval:** from one Status PDU to the Status PDU nearest 1 s later, timed
  by the receiver in microseconds. The first begins at the receiver's first Status
  PDU; sub-intervals after the last Load PDU of a test cut short are not counted.
- **Capacity** (`download.capacity`, `upload.capacity`): the largest, over the
  complete sub-intervals, of the IP-layer bits received — each datagram's UDP
  payload plus 8 bytes and the IP header of 20 or 40 — divided by the
  sub-interval's length: Maximum IP-Layer Capacity (RFC 9097, section 6.3).
  `capacity.at` is where that sub-interval begins, from the first feedback.
- **The performance criterion** the metric requires is one-way loss, at the
  search's threshold of 10 datagrams a feedback interval: a rate that keeps
  exceeding it is stepped down, so the sub-intervals after the search settled meet
  it. `capacity.loss`, `capacity.delay_range` and `capacity.rtt_range` are the
  loss, the largest one-way delay variation and the largest round-trip variation
  of the sub-interval the capacity is from.
- **Loss** in a sub-interval: sequence numbers that did not arrive, of those that
  did and those. A datagram that arrives after a later one is counted
  `load.reordered` and no longer lost; one that arrives twice, `load.duplicated`.
  The last 32 sequence numbers tell the two apart.
- **Round trip:** from a Status PDU's send time to the first Load PDU that echoes
  it, less the time the sender says it held it. `rtt.min` is the least over the test.
- **Congestion confirmed** (`congested.at`): the first time three feedbacks in a
  row were over a threshold, from the first feedback. This end works it out from
  the feedback itself — its own in a downstream test, the node's in an upstream
  one — by the search's rule.
- **What held** (`capacity.held`): the median capacity of the complete
  sub-intervals that began after congestion was confirmed, when there are at least
  three. After that point the search moves one row at a time, so they are the path
  under a steady load at its limit.
- **Offered and sent** (`load.offered`, `load.sent`): the IP bytes the rates asked
  the sender for until the stop, and those that left.
- **Where the numbers come from:** a downstream test's from this host's own
  receiving; an upstream test's from the sub-interval statistics the node sends in
  its Status PDUs, each repeated for a second, so a few lost ones lose nothing.

## 5. Validity

When something other than the path may have set the limit, the capacity is reported
as a **lower bound** (`at_least`) and the status is `WARN`, with an inference each:

| Condition | Rule |
|---|---|
| The search never found the limit | Congestion was never confirmed: the test ended still climbing, or at the table's top. A maximum without a sign of congestion is likely an underestimate (RFC 9097, section 6.5) |
| The sender fell behind | Over the test it sent under 95% of what the rates asked for, or its system refused or delayed more than 1% of its datagrams. On Linux that is the host's count of UDP sends that met a full send buffer or interface queue, on any socket: Linux makes the first wait and drops the second without telling the sender, so a sender held back by its own host would otherwise read as loss on the path. The sender is the node downstream and this host upstream |
| The receiving host dropped datagrams itself | Its count of UDP datagrams dropped for full receive buffers, on any socket, rose during the test by more than 0.1% of the datagrams received. Read on Linux and macOS; elsewhere not known and not judged. macOS counts only part of what it drops |
| This host could not keep up | Its 10 ms timer woke more than 10 ms late over a twentieth of the time, or its processors were within half a core of full |
| Other traffic on this host | In the test's direction, above 10% of the test's own, by the interface's counters as in [`tcp-load`](tcp-load.md) |
| The test was cut short | The session's load budget ran out and the node stopped it; the node went silent; the node never stopped it; the run was interrupted; or the node asked for a rate this check does not send |

The value stands and the status is `WARN` when:

- **The best sub-interval did not hold:** what held is under 90% of the capacity.
  A burst allowance, a boost at the start of a flow and a buffer still filling all
  read like this; both values are reported, with when the best one began (RFC
  9097, section 6.6, on capacity modes).
- **Congestion was confirmed late:** fewer than three complete sub-intervals began
  after it, so whether the capacity holds could not be judged.
- **The node changed the settings asked for.**

Both ends ask for a 7 MiB receive buffer; on Linux a process allowed past
`net.core.rmem_max` (`CAP_NET_ADMIN`, as root is) takes it regardless, others get
at most that cap, often 208 KiB. A receive buffer smaller than asked for is noted
without changing the status. A direction that ends with fewer than three complete sub-intervals has no
value. When the session's load budget ran out before it could have them, it counts
as not measured; otherwise, unless the user interrupted it, the result is `INVALID`.

## 6. Influences

- **The node and its network.** The capacity is that of the path to this node:
  its uplink, its host's limits on UDP, and any filter its provider applies to a
  burst of UDP leaving a server are in it.
- **Shapers.** A token bucket's burst allowance raises the first seconds (section
  5). Queueing each flow apart gives this one flow a share that several flows
  together would exceed.
- **Loss that does not depend on the rate** — radio, a congested interconnect.
  Up to 10 datagrams lost per feedback interval the search still climbs; steady
  loss above that holds it under the path's capacity, with congestion confirmed
  early.
- **A long path.** Feedback reaches the sender a round trip late: congestion is
  confirmed later and the rate overshoots further before it comes down.
- **Wi-Fi and mobile links** change within the ten seconds; the best second may
  not stand for the rest, and `capacity.held` says what did.
- **NAT and firewalls.** The whole test is one flow this host opens, with a
  packet each way at least every 50 ms. Upstream, a home router looks up a hundred
  thousand packets a second at a gigabit; a router that cannot is part of the path.
- **Clocks.** A wall clock set during a test would leave every later PDU reading
  that far above, or a false minimum that far below, and the search would hold or
  lower its rate for the rest of the test; the PDUs' timestamps do not follow the
  wall clock for that reason (section 3). The time in a PDU's authentication
  follows the node's clock from the session grant, so a wrong clock on this host
  does not fail the node's check of it.
- **This host.** Sending occupies a processor; the receive path of the operating
  system sets the most one socket takes in.

## 7. Statistics

The capacity is one sub-interval's count over its measured length, with no
interval: it is a maximum of ten correlated values. What held is a median of at
most ten. Loss is a share of a sub-interval's datagrams, without an interval:
under overload losses come in runs. Times are whole milliseconds as the protocol
carries them; rates are reported to four decimals of a megabit.

## 8. Data

Sent: the session request, PDUs of zeros with sequence numbers and timestamps, and
feedback with counts. The node sees this host's address, as in every check, and
counts per test what it sent or received. Stored: the metrics above, the
parameters used, and what the node reported about its own sending and receiving.

## 9. Verification

- **Packets.** Every PDU is encoded and decoded against packets the reference
  implementation (OB-UDPST 9.1.1) exchanged, digests included, and the key
  derivation against OpenSSL's.
- **The search** is tested row by row against the pseudocode of RFC 9097,
  appendix A, and the rate table against the rates its rows must send.
- **End to end,** a node and this check run in memory over a path that passes
  30 Mbit/s each way and drops the rest: both directions report between 25 and
  33 Mbit/s with congestion confirmed and the later sub-intervals holding it. A
  path that fails, a node without the port, a blocked port and a spent budget each
  end in the status of the rules below.
- **Under controlled network conditions:** two network namespaces joined by a
  link with a netem delay of 10 ms each way and a token bucket, the check run in
  one against a node in the other (Linux 6.8, four processors; last run
  2026-12-06). A token bucket meters Ethernet frames, so a path of R Mbit/s
  carries R × 1250 / 1264 of IP packets when they are full. The reference
  implementation times sub-intervals by the wall clock: its runs are made with the
  guest's clock synchronisation stopped, and three that no step of it touched count.

  | Path, the same each way unless said | Runs | Capacity, down and up (Mbit/s) | Expected |
  |---|---|---|---|
  | 100 Mbit/s | 22 | 98.87–98.89, held 98.87–98.88 | 98.89 |
  | the same path, the reference implementation | 9 a direction | 98.89–98.96 down, 98.90–98.99 up | |
  | 20 Mbit/s down, 5 up | 21 | 19.76–19.78 down, 4.90–4.91 up | 19.78, 4.94 |
  | the same path, the reference implementation | 9 a direction | 19.76–19.79 down, 4.91 up | |
  | 1 Gbit/s | 6 | 997.1–998.7, held 988.8–988.9 | 988.9; the bucket's 10 ms burst adds up to 1% to one second |
  | 100 Mbit/s, 1% of packets lost at random | 3 | 98.88–98.90 | 98.89 |
  | 100 Mbit/s, 300 ms of round trip | 3 | 98.88–99.33 | 98.89 |
  | 100 Mbit/s behind a queue of 2 s, and of 2 ms | 1 each | 98.86, 98.83 | 98.89 |
  | 300 Mbit/s until 75 MB have passed, then 100 (a peak bucket of 16 packets) | 9 | best 296.64–296.68, held 98.89, reported as not held | 296.7, then 98.89 |
  | the same path, the reference implementation | 6 a direction | best 296.66–296.70 | |
  | No limit but the two hosts | 1 | ≥ 5183 down, ≥ 5760 up | lower bounds: the sender short of its rates, the node's host dropping |
  | 1 Gbit/s, this end held to a tenth of a processor | 1 | ≥ 376 down, ≥ 102 up | lower bounds that name this host |
  | 100 Mbit/s, the path cut 6 s into the downstream test | 1 | ≥ 98.89 down, cut short; upstream not started | the node sent nothing afterwards |
  | The speed test port dropped while STAMP passes | 1 | `ERROR`, the port named | |
  | A budget for about half of one test | 1 | ≥ 98.88 down, upstream not measured | |

  In one of the six gigabit runs the upstream value was a lower bound: the node's
  host had dropped datagrams, its receive buffer then held to the system's cap.
- **On a real path** (2026-12-06): a node on a two-processor virtual server in a
  data centre, checked from a home broadband line over half an hour, its round
  trip 240 ms over IPv4 and 100 ms over IPv6. Values in Mbit/s, the best second
  and what held:

  | | IPv4 | IPv6 |
  |---|---|---|
  | `udp-load` download | 79–208, held 66–192 | ≥ 483–533 |
  | `udp-load` upload | 202–254, held 154–197 | 271–286, held 186 |
  | `tcp-load` goodput, down and up | ≥ 513–708, ≥ 17–23 | 1412–1592, 177–179 |

  The node's virtual network card sent at most about 48,000 packets a second, an
  iperf3 UDP test the same, so every IPv6 download was a lower bound naming the
  node. With its send buffer raised to 4 MiB its queue dropped 25,892 datagrams in
  one test; the node counted them as refused, and the download stayed a lower
  bound. The upload's first second over IPv6 was the line's burst allowance, then
  its rate held. Over IPv4 the path lost a fifth of ping and STAMP packets and
  1–3% of each test's datagrams, and limited UDP well below TCP, which the run's
  note on a factor of two between them reported; captures at both ends showed
  setup and activation packets lost on the way.
- **Not shown yet:** the two implementations exchanging tests with each other
  (their packets were compared instead), a real path faster than about
  500 Mbit/s, and Windows on a real path.

## Status rules

Before the run, as in [`tcp-load`](tcp-load.md) (0a–0e), and:

| # | Condition | Status |
|---|---|---|
| 0f | The node takes no UDP speed tests (its grant names no port for them) | `UNSUPPORTED` |

After the run, the two directions are judged apart and the heavier outcome is the
status:

| # | Condition | Status |
|---|---|---|
| 1 | Neither direction started: no answer to the setup or the activation at either try, the node refused, or this host gave no socket | `ERROR`. With no answer and the family's [`udp-baseline`](udp-baseline.md) answered, the result adds the inference that something may block the speed test port, or the node's firewall does not let it in |
| 2 | A direction ended with fewer than three complete sub-intervals, other than by interruption or for want of budget; or the budget left neither direction three | `INVALID` |
| 3 | One direction did not start, or had no budget left, and the other measured; a lower bound of section 5; a best sub-interval that did not hold; congestion confirmed late; settings the node changed | `WARN`, an inference each |
| 4 | otherwise | `PASS` |

A run interrupted with a direction measured is `WARN`, with nothing measured
`INVALID`. A low capacity changes no status: what is enough is for the uses to say.

## Method version changes

The method version increases when a definition, the search or its parameters, a
validity condition or a status rule changes.

| Version | Change |
|---|---|
| 1 | First version. |
