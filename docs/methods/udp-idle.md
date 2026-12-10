# `udp-idle` — how long an idle UDP mapping lasts

Method version **1**.

## 1. Question

How long can a UDP flow between this host and the node stay idle and still let a
datagram from the node reach this host? It is the same question as
[`tcp-idle`](tcp-idle.md) for UDP, which NATs usually keep for far less time: QUIC,
VoIP and games that sit idle need a keepalive shorter than this.

## 2. Out of scope

As in `tcp-idle`. In addition:

- **Refresh by inbound packets.** Each mapping is probed once, so the check does
  not tell whether a NAT refreshes a mapping on packets from outside.

## 3. Procedure

The datagram format (HOLD) is in [../protocol.md](../protocol.md); the check runs in
the same `stability` session as `tcp-idle`, on the node's STAMP port.

- **Rungs** as in `tcp-idle`, with a reply wait of 13 s and at most the node's
  granted idle period less 35 s.
- **One rung.** A UDP socket of its own sends a signed HOLD request with the rung's
  sequence number and interval. Without a signed acknowledgement within 1 s the
  request is sent again, four times in all; with none at all the rung is invalid
  (`unanswered`). After the acknowledgement the socket only listens. When the
  interval has passed since the node received the last request, the node sends three
  signed probes one second apart to the address that request came from. The rung
  **survived** if any of them arrives within the interval plus 13 s of the last
  request; otherwise it was **lost**.
- **Second round, reconciliation and invalid rungs** as in `tcp-idle`. A lost rung
  for which the node sent no probe is invalid (`node_not_sent`).
- Without a UDP port in the invite, or a STAMP grant from the node, the check is
  `UNSUPPORTED`.

## 4. Definitions

As in `tcp-idle`, without the TCP kinds of loss.

## 5. Validity

As in `tcp-idle`. Three probes make a lost rung a matter of the mapping rather than of
a lost datagram: at 1% random loss all three are lost about once in a million.

## 6. Influences

As in `tcp-idle`. NATs may also keep shorter timers for a flow that saw only one
packet each way, which is what a rung is.

## 7. Statistics

As in `tcp-idle`.

## 8. Data

The client sends the node its session ticket and HOLD requests. The result holds the
node address and label, the rungs and their outcomes, and the node's report.

## 9. Verification

As in `tcp-idle` section 9; the router keeps the UDP mapping for a set time.

| # | NAT timer | Pass condition | Last result |
|---|---|---|---|
| J1 | 40 s, between rungs | `PASS`, the timer in [`idle.survived`, `idle.lost`), at most 15 s wide | 38.6–40.7 s |
| J2 | 2 min 10 s | As J1, at most 9.6 s wide | 128.6–137.1 s |
| J3 | 1 h; 3 min run | `PASS`, `idle.survived` at least 2 min and a lower bound | ≥ 2 min |

Last run: 2026-12-10, Linux 6.8 (Ubuntu 24.04, arm64 virtual machine), Go 1.27.1.

## Status rules

| # | Condition | Status |
|---|---|---|
| 0 | No session; no UDP port or STAMP grant; no rung fits in the run | `ERROR`; `UNSUPPORTED`; `INVALID` |
| 1 | More than half the rungs invalid | `INVALID`, naming the reasons |
| 2 | Every valid rung lost | `INVALID`: the path or the node failed, not an idle timeout |
| 3 | A rung survived that is longer than one that was lost | `WARN`: the results disagree |
| 4 | Otherwise | `PASS` |

## Method version changes

| Version | Change |
|---|---|
| 1 | First version. |
