# `udp-capacity` — how many UDP mappings a path holds

Method version **3**.

## 1. Question

How many UDP mappings can this host hold at once on the path to one node — how
many sockets, each from its own source port, can still exchange datagrams with
the node — and what stopped it from holding more? As for
[`tcp-capacity`](tcp-capacity.md), each result covers one address family at the
time of the run, and other devices behind the same router or carrier NAT share
the table.

## 2. Out of scope

As for [`tcp-capacity`](tcp-capacity.md#2-out-of-scope): which device is full,
other destinations, the rate of new mappings, and holding the count for long.
How long an idle mapping lasts is [`udp-idle`](udp-idle.md).

## 3. Procedure

The wire format is in [../protocol.md](../protocol.md) (HOLD, kinds 4 and 5).

- **Session.** The client asks for a `udp-capacity` session with the number of
  mappings it aims for (20,000 by default), a pace (200 a second), an hour, and
  an echo rate of a fifth of the aim plus three times the pace a second. The node
  answers echo requests only from the address the session was opened from, from
  any of its ports. The aim and the pace are the smaller of what was asked and
  what was granted; keepalives take at most half the granted echo rate and the
  pace is lowered until new mappings fit in the rest.
- **Source ports.** As for `tcp-capacity`, from the control connection's address
  only: the node answers no other.
- **Raising.** Each new mapping is a UDP socket connected to the node's STAMP port.
  It sends an authenticated echo request and waits 2 s for the answer, up to three
  times; an answer to any of them opens the mapping. Every 10 s after the last
  exchange ended, a mapping makes another exchange the same way, its last request
  waiting 2 s more; an exchange with no answer breaks it. An answer that came after
  its own request's 2 s counts as late (`replies.late`), the mapping held.
- **Stopping, confirmation, probe.** As for
  [`tcp-capacity`](tcp-capacity.md#3-procedure), with a new mapping that got no
  answer to any of its three requests, or ICMP unreachable, as a failure on the
  path. The confirmation round lasts one interval and two whole exchanges with
  their grace (26 s);
  a mapping still held then has been answered since the round began, and the count
  is those mappings.
- **Ending.** The sockets are closed. UDP has no close: a router or carrier NAT
  keeps each mapping until its own timer ends it, two to five minutes for a
  carrier NAT. Ending the session needs a new connection to the node, which a NAT
  whose table the run filled admits only as mappings expire: the client asks again
  every 5 s for up to 150 s, past the 2 minutes RFC 4787 allows a UDP timer at
  least. If the node is still not reached, the result says so; the node ends the
  session when its grant runs out.

## 4. Definitions

- **`mappings.max`**, **`mappings.peak`**: as `connections.max` and
  `connections.peak` in `tcp-capacity`.
- **`opens`**: every attempt that ended except a skipped port; `opens.ok` were
  answered. Failures on the path are `open.timeout` (no answer to three requests),
  `open.unreachable` (ICMP) and `open.other`; `open.host_resource` failed on this
  host.
- **`evicted`**, **`rate.halvings`**, **`rate.final`**, **`ports.used`**,
  **`ports.taken`**, **`ramp_ms`**, **`host.*`**: as in `tcp-capacity`.
- **`replies.late`**: answers that came after their own request's 2 s.
- **`echo_rtt`**: from writing an answered echo request to reading its answer,
  late ones included.

## 5. Validity

- A path limit becomes the node's when the node reports, at the end of the
  session, echo requests it dropped for exceeding the granted rate.
- It is reported as at least the count when the node reports requests from
  another address: a NAT on the path put some mappings on another public address,
  which the node does not answer.
- One lost datagram does not break a mapping: three requests in a row must go
  unanswered, which random loss of 1% does about once in a million exchanges.
  Taking an answer to an earlier request of the exchange, and the grace after the
  last, keeps round trips over 2 s from reading as pushed-out mappings.

## 6. Influences

As for [`tcp-capacity`](tcp-capacity.md#6-influences). A carrier NAT may count UDP
mappings apart from TCP connections (RFC 6888 allows limits per protocol), or
together; a run measures TCP first, so TCP's leftover state is gone or ageing out
when UDP starts after the pause the `capacity` command makes between them.

## 7. Statistics

As for [`tcp-capacity`](tcp-capacity.md#7-statistics).

## 8. Data

The client sends the node its token over TLS, its requested limits and 64-byte
echo requests. The result holds the node address and label, the settings, the
counts and in the `node` object what the node reported. Nothing is sent anywhere
else.

## 9. Verification

Three Linux network namespaces — client, router, node — with the router as a NAT.

| # | Setting | Pass condition | Last result |
|---|---|---|---|
| M4 | The router drops new UDP flows past 1,500 from the client (`ct state new ct count over 1500`) | limit from the path, `mappings.max` 1,490–1,500 | 2/2: 1,500 |

Last run: 2026-12-11, Linux 6.8 (Ubuntu 24.04, arm64 virtual machine), Go 1.27.1.

The control loop, the status rules and the node interaction are also covered by
unit tests and in-memory runs against a real node, one of them losing 2% of what
the client sends.

## Status rules

Before any mapping is made, a session that cannot be opened is `ERROR` naming the
cause, and an invite without a UDP port or a node that grants no echo is
`UNSUPPORTED`. After the run, rules 1 and 2 decide alone; otherwise the first of
3–6 that holds decides.

| # | Condition | Status | `mappings.max` |
|---|---|---|---|
| 1 | No mapping answered | `ERROR`, naming this host when every attempt failed on it; `INVALID` when the run ended before any attempt did | none |
| 2 | The path broke | `INVALID` | none |
| 3 | Stopped by this host, the node (a smaller grant, echoes dropped over the rate), mappings moved to another address, the session's end or an interruption | `WARN`, naming which | at least |
| 4 | Mappings were pushed out | `WARN` | the count |
| 5 | The pace stayed refused | `WARN` | at least |
| 6 | The path's limit, or the aim reached | `PASS` | the count; at least at the aim |

## Method version changes

| Version | Change |
|---|---|
| 3 | An answer to any request of an exchange holds the mapping, and the last request waits 2 s more; one after its own request's 2 s is late, not a break. The session's end is asked again for up to 150 s when the node cannot be reached, and a session left open is reported. |
| 2 | On macOS, the run stops 128 below the system's limit on network flows per program and reports a lower bound from this host; it used to reach the limit, where new mappings go unanswered, and report it as the path's. |
| 1 | First version. |
