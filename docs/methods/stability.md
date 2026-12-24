# `stability` — what happened on the path over a run

Method version **1**.

## 1. Question

Over a run of minutes to hours, did the path between this host and the node stay
usable? When was the node unreachable, when did loss or round-trip time rise, when
did a long-lived connection drop, and when did this host's public address or route
change — and for how long?

## 2. Out of scope

- **Why.** An event says what was seen on this path, not which device caused it.
- **Other paths.** A second node would tell a local fault from a remote one; the
  check watches one.
- **Time-of-day comparisons and trends across runs.** Each run stands alone.
- **The path's capacity.** About 4 MB an hour each way leaves the line idle.

## 3. Procedure

The wire format is in [../protocol.md](../protocol.md); the check runs in a
`stability` session, beside [`tcp-idle`](tcp-idle.md) and [`udp-idle`](udp-idle.md)
(`connverifier stability`), on every family at once, for `-duration`.

- **Echo.** STAMP packets, five a second at uniform-random intervals, as
  [`udp-baseline`](udp-baseline.md) sends them, each waited for 2 s.
- **Long-lived connections.** Four data-plane connections, opened a quarter of a
  heartbeat apart, each with a heartbeat every 30 s and a 5 s reply timeout, redialed after a drop with the backoff of
  [`tcp-hold`](tcp-hold.md). Each drop is an event, with its bucket as
  there.
- **Address.** Every 60 s the client asks the node, over a new HTTPS connection,
  which address it sees; a different IP is an event.
- **Route.** Every 10 s the client reads which interface and source address the
  route to the node uses; a change is an event.
- **Windows.** The run is cut into 10 s windows from its start. A window is judged
  once every probe sent in it has had its 2 s. If this host's clock is set back
  during the run, the times recorded go on from the earlier ones instead.
- **Invalid windows.** A window in which more than 5% of a 10 ms timer's wake-ups
  were late, or which spans a sleep of this host (its wall clock moving more than
  5 s further than its monotonic clock), counts for nothing: it neither starts nor
  ends an event and is left out of every share.
- **Baseline.** The median round trip of the first 2 minutes without an event and
  with at least 100 replies.
- **Events.** An interval starts when two of three consecutive valid windows meet
  its start condition, at the first of them, and ends the same way:

| Event | Starts | Ends |
|---|---|---|
| Unreachable | Probes sent, none answered | Any answered |
| Loss | 5% of probes or more lost (not while unreachable) | Under 1% lost |
| Latency | Window p95 above the baseline by more than 50 ms | Within 25 ms of it |
| Drop | A long-lived connection dropped | — |
| Address | The node saw another IP | — |
| Route | Another interface or source address | — |

  An unreachable interval within 20 s of a route change is marked as following it.
  An interval still open at the end of the run lasts to its end and is marked open.
- **Recording.** Unless `-no-save`, every window is written to a segment that is
  synced and closed every 10 minutes or 1 MiB, and every event is synced as it
  happens, beside the result; a run that does not finish can be read back from them.

## 4. Definitions

- **`windows`, `windows.invalid`, `invalid.ms`:** windows judged, those invalid, and
  their time.
- **`unreachable.count`, `unreachable.ms`:** unreachable intervals and their time.
- **`loss`:** probes lost over the valid windows, with a Wilson interval as
  `udp-baseline`'s.
- **`rtt.p50`, `rtt.p95`, `rtt.p99`, `rtt.baseline`:** over every reply of the valid
  windows; quantiles need enough samples, as in `udp-baseline`.
- **`drops`** and its five buckets: as in `tcp-hold`.
- **`address.changes`, `route.changes`, `address.queries.failed`, `events`:** counts.

## 5. Validity

An invalid window is unknown rather than good or bad. Without a STAMP grant or a UDP
port in the invite the echo does not run: unreachable, loss and latency are not
judged and the result says so.

## 6. Influences

- **This host.** A busy or sleeping host makes windows invalid rather than events.
- **Other traffic.** A download beside the run raises latency and may cause loss,
  and the check reports it as the path's.
- **The node.** A node restart ends the session: what follows is not measured.

## 7. Statistics

The baseline and the quantiles are nearest-rank on raw samples; a window's p95 needs
enough replies to be read. Two windows out of three make a run of 10–20 s the
shortest event, and keep one odd window from starting or ending one.

## 8. Data

The client sends the node its session ticket, STAMP packets and heartbeats. The
result holds the node address and label, the events with their times, and the
summary; a shared copy drops the addresses in address and route events. The windows
stay in the directory beside the result. Nothing is sent anywhere else.

## 9. Verification

As [`tcp-idle`](tcp-idle.md) section 9: client, router, node; the router changes
the path while the check runs on IPv4.

| # | Injected | Pass condition | Last result |
|---|---|---|---|
| T1 | Nothing; 20 min | `PASS`, no event | `PASS`, no event |
| T2 | The path cut for 40 s from minute 5 | One unreachable interval, start and end within 10 s; no loss interval; drops | One unreachable interval of 40 s; the four connections dropped, all by timeout |
| T3 | 10% loss each way for 2 min from minute 5 | One loss interval, start and end within 10 s; nothing unreachable | One loss interval of 120 s, at most 30% of a window lost |
| T4 | 100 ms more delay for 2 min from minute 5 | One latency interval, start and end within 10 s | One latency interval of 120 s, p95 up to 106 ms over a 0.13 ms baseline |
| T5 | The router's public address changed at minute 5 | One address event within 70 s; `PASS` | One address event at the next query; `PASS` |
| T6 | The client killed at minute 12 of 15 | The first segment and every event on disk; listed as interrupted | The first segment and the outage on disk; listed as interrupted |

Last run: 2026-12-10, Linux 6.8 (Ubuntu 24.04, arm64 virtual machine), Go 1.27.1.

## Status rules

| # | Condition | Status |
|---|---|---|
| 0 | No session | `ERROR` |
| 1 | Invalid windows over more than half the run | `INVALID` |
| 2 | Any unreachable, loss, latency or drop event | `WARN`, one inference per kind with its count and longest duration |
| 3 | Otherwise; address and route changes are listed | `PASS` |

A run read back from disk after it was cut short is `INVALID`, with what was
recorded.
