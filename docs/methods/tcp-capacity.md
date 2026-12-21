# `tcp-capacity` — how many TCP connections a path holds

Method version **8**.

## 1. Question

How many TCP connections can this host hold open at once on the path to one node,
and what stopped it from holding more: the path (a home router's or a carrier's
connection table), this host, the node, or the number the run aimed for? Each
result covers one address family at the time of the run; other devices behind the
same router or carrier NAT share the table, so the answer is what the path has
left for this host then.

## 2. Out of scope

- **Which device is full.** A home router, a carrier-grade NAT and a host firewall
  all keep connection tables; the check finds the first one that refuses.
- **Other destinations.** Some carrier NATs count sessions per destination; the
  result holds for this node.
- **The rate at which a path admits new connections.** A path that refuses a fast
  pace is noticed and the pace is lowered (§3), but the rate is not measured.
- **Holding the count for long.** The count is confirmed over one heartbeat round;
  how long a given number of connections stays up is [`tcp-hold`](tcp-hold.md).

## 3. Procedure

The wire format is in [../protocol.md](../protocol.md).

- **Session.** The client asks for a `tcp-capacity` session with the number of
  connections it aims for (20,000 by default), a pace of new connections (200 a
  second by default), an hour and an idle period of at least 60 s. The aim is the
  smaller of what was asked and what the node granted; so is the pace.
- **Source ports.** Each connection leaves from a source port the client picks and
  never uses twice in a run: first the ports outside this host's ephemeral range,
  in ascending order from 1024, then the ephemeral range, so other programs on the
  host keep their ports. With several source addresses (`-local-addr`) they take
  turns; by default the connections leave from the control connection's address.
  A port another socket holds is skipped.
- **Raising.** New connections open at the pace: TCP connect, then the session
  ticket and the node's ACCEPT. Each admitted connection sends a heartbeat at once
  and every 10 s after the last was answered; a heartbeat not answered within 5 s
  gets 5 s more, and an answer then counts as late (`replies.late`), the
  connection held. Unanswered after 10 s, the connection breaks.
- **Stopping.** Raising stops when the first of these happens:
  - of the last 100 opens, 20 failed on the path, or 10 in a row did (a connect
    that timed out, was answered by ICMP unreachable, refused or reset, or a
    connection that never got its ACCEPT);
  - 10 admitted connections broke while raising (pushed out);
  - the aim is held;
  - this host ran out of descriptors, ports or buffers, or holds as many
    connections as its open-file limit allows less 32, or as many as its limit
    on network flows per program (`host.flow_limit`, macOS) allows less 128: past
    that limit macOS lets a connect hang without an error, which reads as the
    path;
  - every source port has been used;
  - the node refused a connection as full (`busy`) or over the invite's allowance
    (`quota`).

  The session nearing its end (5 s before) or an interruption ends the run at once,
  without confirmation.
- **Confirmation.** No new connection is started; the ones being opened finish.
  Then the client waits one heartbeat and its reply with the grace (20 s). A connection still
  open at the end has answered a heartbeat sent during the round, or got its
  ACCEPT during it; the count is the connections open at the end.
- **Probe.** After a stop on the path or for pushed-out connections, the client
  opens 10 more at the pace:
  - five or more admitted after a path stop: the path refused the pace, not the
    count. The pace halves and raising goes on; a fourth time, the run ends as
    rate-limited;
  - five or more admitted after a push-out stop: the path makes room by dropping
    old connections; the count is what stayed up through the round;
  - fewer admitted, with fewer than nine tenths of the most connections ever open
    still up at the end of the round: the path broke;
  - otherwise the path refuses new connections and the count is its limit.

  After any other stop, fewer than nine tenths of the most ever open still up also
  means the path broke.
- **Ending.** Every connection is closed with a reset (no TIME_WAIT on this host;
  a home router drops the entry within seconds, a carrier NAT may keep it about
  four minutes), then the session ends. TCP keepalive is off throughout.

## 4. Definitions

- **`connections.max`**: the count from §3. `at_least` marks a lower bound: when
  the aim, this host or the node stopped the run, the pace stayed refused, or the
  run was cut short.
- **`connections.peak`**: the most connections open at once.
- **`dials`**: every attempt that ended, admitted or not, except a skipped port;
  `dials.ok` were admitted. Failures on the path are `dial.timeout`,
  `dial.unreachable`, `dial.reset`, `dial.other` and `handshake_errors` (connected
  but no ACCEPT); `dial.host_resource` failed on this host; `rejected.*` the node
  refused, by reason.
- **`evicted`**: admitted connections that broke while raising; after a push-out
  stop, every connection admitted before the probe and no longer up.
- **`replies.late`**: heartbeats answered after 5 s, within the grace.
- **`rate.halvings`**, **`rate.final`**: how often the pace halved, and the pace
  at the end in new connections per second.
- **`ports.used`**, **`ports.taken`**: source ports tried, and those skipped
  because another socket held them.
- **`ramp_ms`**: from the first open to the stop.
- **`echo_rtt`**: heartbeat round trips, measured in the client process.
- **`host.fd_limit`**, **`host.flow_limit`**, **`host.ephemeral_ports`**: this
  host's open-file limit, its limit on network flows per program (macOS's
  `net.necp.max_flows_per_client`) and its ephemeral port count; absent where
  the platform does not report them.

## 5. Validity

- A path limit becomes a node limit when the node reports ten or more TCP listen
  drops on its host during the session (Linux; every listener of its network
  namespace counts, so a few are other services'), or when its connections at the
  start plus the count come within 64 of its open-file limit. Fewer than ten
  dropped connections cannot by themselves have stopped the run. It also does
  when the node reports closing any of the run's connections at its cap on
  connections awaiting their ticket (`refused_unproven`; three seconds of the
  granted pace per address): a ticket seconds late on the path fills that
  allowance, and the closed connections read as failures on the path.
- A connection that breaks while raising counts as pushed out; when the probe then
  shows that new connections fail too and many old ones went, the run is a broken
  path, not a limit. A path at its limit keeps the connections it has, so the
  count after confirmation stays at the most ever open.
- Losses are seen through heartbeats: a connection dropped in silence is noticed
  up to 20 s later, which is why the count comes from the confirmation round. The
  grace keeps a path whose round trips reach several seconds from reading as
  pushing connections out.

## 6. Influences

- **Other devices** behind the same router or carrier NAT use the same table, and
  more of it at busy times.
- **This host**: its open-file limit and its firewall's own table.
- **The node**: its connection limit, the invite's limits and other services on
  its host (listen drops).
- **A transparent proxy** on the path answers the connect itself; a failure
  further on shows as connections that never get their ACCEPT.

## 7. Statistics

- Counts are exact totals over the run.
- `echo_rtt` quantiles use the histogram and sufficiency rule of
  [`tcp-hold`](tcp-hold.md#7-statistics): p50 needs 2 samples, p95 20, p99 100.

## 8. Data

The client sends the node its token over TLS, its requested limits, session
tickets and heartbeat frames. The result holds the node address and label, the
settings (the number of source addresses, not the addresses), the counts and, in
the `node` object, what the node reported: its version, the address it saw, the
grant, its load at the start and end, its open-file limit, the listen drops and
the connections it closed awaiting their ticket.
Nothing is sent anywhere else.

## 9. Verification

Three Linux network namespaces — client, router, node — with the router as a NAT.

| # | Setting | Pass condition | Last result |
|---|---|---|---|
| M1 | The router drops new connections past 1,500 from the client (`ct state new ct count over 1500`) | limit from the path, `connections.max` 1,490–1,500 | 2/2: 1,499 (the control connection is the 1,500th) |
| M2 | As M1, answering with ICMP host unreachable | as M1, failures in `dial.unreachable` | 2/2: 1,499 |
| M3 | The router's connection table holds 3,000 (`nf_conntrack_max`) | limit from the path, 2,950–3,000 | 2/2: 2,999 |
| M5 | The client's hard open-file limit is 800, no NAT limit | `WARN`, at least 740–800, from this host | 2/2: at least 768 |
| M6 | The node runs with `-max-conns 1200` | `WARN`, at least 1,190–1,200, the node full | 2/2: at least 1,200 |
| M7 | The router admits 50 new connections a second (bursts of 20) and 1,500 at once | the pace halves; limit 1,490–1,500 | 2/2: halved twice, 1,500 |
| M8 | Every client source port but 2,000 held by another process | `WARN`, at least 1,990–2,000, ports ran out | 2/2: at least 1,999 |

Last run: 2026-12-11, Linux 6.8 (Ubuntu 24.04, arm64 virtual machine), Go 1.27.1.
The control loop, the probe, the status rules and the node interaction are also
covered by unit tests and by in-memory runs against a real node.

## Status rules

Before any connection is made, a session that cannot be opened is `ERROR` naming
the cause. After the run, rules 1 and 2 decide alone; otherwise the first of 3–6
that holds decides.

| # | Condition | Status | `connections.max` |
|---|---|---|---|
| 1 | No connection admitted | `ERROR` for a refused ticket, failing dials (this host named when all failed on it) or no ACCEPT, in that order; otherwise `INVALID` when the node refused for `busy` or `quota` or the run ended first | none |
| 2 | The path broke (§3, Probe) | `INVALID` | none |
| 3 | Stopped by this host, the node, the session's end or an interruption | `WARN`, naming which | at least |
| 4 | Connections were pushed out | `WARN` | the count |
| 5 | The pace stayed refused | `WARN` | at least |
| 6 | The path's limit, or the aim reached | `PASS` | the count; at least at the aim |

The stop's reason is the first inference. A pace halved earlier, a lower pace
granted by the node and connections that never got their ACCEPT add messages
without changing the status.

## Method version changes

| Version | Change |
|---|---|
| 8 | A heartbeat unanswered after 5 s gets 5 s more and an answer then is late, not a broken connection; a path stop becomes the node's when the node closed connections awaiting their ticket at its per-address cap. |
| 7 | On macOS, the run stops 128 below the system's limit on network flows per program and reports a lower bound from this host; it used to reach the limit, where new connections hang, and report it as the path's. |
| 6 | The check now raises the number of connections until the path stops admitting new ones and reports that number; the former fixed-count check is `tcp-hold`. |
