# `tcp-idle` — how long an idle TCP connection lasts

Method version **1**.

## 1. Question

How long can a TCP connection between this host and the node stay completely idle
and still carry a packet from the node to this host? The answer is the shortest such
limit anywhere on the path: a home router, a carrier-grade NAT, a firewall, this
host's own. An application that keeps a connection open without using it — push,
chat, SSH, a game lobby — needs a heartbeat shorter than that, or the connection
breaks without either end noticing until it next sends.

## 2. Out of scope

- **Which device times out.** The check sees the path as a whole.
- **Other load on the device.** A NAT under heavy load may drop state sooner; the
  result holds for this run.
- **Other destination ports.** A NAT may keep shorter timers for well-known ports;
  the node listens on a high port.
- **Connections the client keeps alive.** A packet from this host refreshes the
  state on its way out; the check measures what survives silence in both
  directions.

## 3. Procedure

The wire format is in [../protocol.md](../protocol.md); the check runs in a
`stability` session, beside [`udp-idle`](udp-idle.md) and
[`stability`](stability.md) (`connverifier stability`).

- **Rungs.** The idle intervals tried are 15 s, 30 s, 45 s, 1, 1.5, 2, 3, 4, 5, 7,
  10, 15, 20, 25, 30, 45 and 60 min: every one that leaves its 35 s reply wait inside
  the run, and is at most the node's granted idle period less 35 s. All of them start
  at once.
- **One rung.** A data-plane connection is admitted as usual. The client sends one
  IDLE frame with the rung's sequence number and interval, then sends nothing at all;
  TCP keepalive is off. When the connection has been silent that long — counted from
  the last frame the node received — the node sends PROBE; the client answers
  PROBE_ACK. The rung **survived** if PROBE arrives; it was **lost** if nothing arrives
  within the interval plus 35 s (`silent`), or the connection closes (`closed`) or
  is reset (`reset`) before.
- **Second round.** When the first rung is lost, call its interval U and the longest
  shorter rung that survived L. If the run still has room, six more rungs start at
  L + k(U − L)/7, k = 1 … 6. This happens at most once.
- **Reconciliation.** At the end the client reads the node's record of every probe.
  A rung counted lost for which the node sent no probe is **invalid**
  (`node_not_sent`); one the node saw reset is counted `reset`.
- **Invalid rungs.** A connection that could not open (`dial`), was closed by the
  node with a reason (`node_closed`), was cut by the end of the run
  (`interrupted`), or lasted across a sleep of this host (`host_slept`: its wall
  clock moved more than 5 s further than its monotonic clock) is not counted either
  way.

## 4. Definitions

- **`idle.survived`:** the longest rung that survived, in ms; a lower bound
  (`at_least`) when no rung was lost.
- **`idle.lost`:** the shortest rung that was lost, in ms; absent when none was.
  The path's idle timeout lies between the two.
- **`heartbeat.suggested`:** 0.8 of `idle.survived`, truncated to whole seconds.
- **`rungs`, `rungs.survived`, `rungs.lost`, `rungs.invalid`:** counts; the lost
  and invalid ones also by kind and reason. `rung.<s>` is 1 for a rung of that many
  seconds that survived, 0 for one that was lost.

## 5. Validity

The status rules below decide when a result is a measurement. Rungs are independent
connections, so one invalid rung costs only itself.

## 6. Influences

- **This host's firewall** keeps its own state and may time out first.
- **Power saving.** A phone or laptop that lets its radio sleep can lose the
  connection sooner than the network would.
- **The node's side.** A firewall or cloud NAT in front of the node has its own
  timer; the node should have a public address of its own.
- **Load on a NAT** can shorten its timers while the run lasts.

## 7. Statistics

Each rung is one trial; there is no sampling and no interval estimate. The timeout is
bracketed by adjacent rungs after the first round and by a seventh of that bracket
after the second. Runs on different days can differ: RFC 5780 section 4.6 calls such
measurements inherently unstable.

## 8. Data

The client sends the node its session ticket, IDLE frames and PROBE_ACKs. The result
holds the node address and label, the rungs and their outcomes, and the node's
report. Nothing is sent anywhere else.

## 9. Verification

Three Linux network namespaces — client, router, node — with the router
masquerading IPv4 as a NAT does: it forgets a TCP connection after a set idle time,
takes no connection up mid-stream and drops what it no longer tracks, whether passing
through or addressed to itself (or answers it with a TCP reset, in J4).

| # | NAT timer | Pass condition | Last result |
|---|---|---|---|
| J1 | 100 s, between rungs; 6 min run | `PASS`, the timer in [`idle.survived`, `idle.lost`), at most 30 s wide | 98.6–102.9 s |
| J2 | 11 min; 32 min run | As J1, at most 43 s wide | 642.9–685.7 s |
| J3 | 1 h; 3 min run | `PASS`, `idle.survived` at least 2 min and a lower bound | ≥ 2 min |
| J4 | As J1, the NAT resetting what it forgets | As J1, and some rung lost by `reset` | 98.6–102.9 s, resets reported |

Last run: 2026-12-10, Linux 6.8 (Ubuntu 24.04, arm64 virtual machine), Go 1.27.1.

## Status rules

| # | Condition | Status |
|---|---|---|
| 0 | No session; no rung fits in the run | `ERROR`; `INVALID` |
| 1 | More than half the rungs invalid | `INVALID`, naming the reasons |
| 2 | Every valid rung lost | `INVALID`: the path or the node failed, not an idle timeout |
| 3 | A rung survived that is longer than one that was lost | `WARN`: the results disagree |
| 4 | Otherwise | `PASS` |

## Method version changes

| Version | Change |
|---|---|
| 1 | First version. |
