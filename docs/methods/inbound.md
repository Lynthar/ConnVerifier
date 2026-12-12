# `inbound` — whether a connection from outside reaches this host

Method version **1**. Runs only when asked: `check -inbound`.

## 1. Question

Can a TCP connection, or UDP, started by someone outside reach a port of this host?
That decides whether a server on this host — a NAS, a game someone hosts, remote
desktop, incoming BitTorrent peers — can be reached directly. Over IPv6 it also
shows whether this host is open to the whole Internet, guarded only by its own
firewall.

## 2. Out of scope

- **Other ports.** The answer holds for the one port tested; a provider may block
  some ports (25, 80, 443) and not others.
- **Ports a router would forward on request.** The check never asks a router for a
  mapping (see [portmap](portmap.md)).

## 3. Procedure

The same `nat` session as [pmtu](pmtu.md).

- This host listens on one port — chosen by the system, or the one `-inbound-port`
  names to check a forwarding — on the local address the session was opened from
  (not every address), TCP and UDP alike, for at most 10 s. A connection or
  datagram from any address but the node's is closed or dropped unread; nothing is
  ever sent back.
- It asks the node, over the session's control connection, to call back. The node
  connects to the IP it sees this host at, on that port — no other IP — tries
  twice for 3 s each, and sends a 32-byte token derived from the session's key;
  it also sends the token in three UDP datagrams, 0.3 s apart, from its STAMP
  port. It answers with what its TCP connection did: connected, refused (a reset),
  no answer, unreachable (ICMP).
- A session gets one callback.

## 4. Definitions

- **Reached:** the token arrived, on TCP (`tcp.reached`) or in a datagram
  (`udp.reached`).
- **Translated:** the address the node sees differs from the local one. Behind a
  NAT, a port that is not forwarded is expected not to be reached.

## 5. Validity

The node's answer and what arrived should agree. A node that connected while no
token arrived means something else at this host's address took the connection —
a router forwarding the port elsewhere, or a device in between.

## 6. Influences

- **This host's firewall** decides as much as the router.
- **A node with several addresses** calls back from whichever its system picks;
  only the address the invite names is accepted.

## 7. Statistics

Counts are exact.

## 8. Data

The callback goes only to the IP that opened the session. The result holds the
port and the counts.

## 9. Verification

Network namespaces as for [nat](nat.md#9-verification) (`TestInboundReach`).

| # | Setting | Pass condition | Result |
|---|---|---|---|
| N7a | IPv4 behind the router's NAT | Neither gets in; the router does not forward the port | As stated |
| N7b | As N7a, the port forwarded to this host (`-inbound-port`) | Both get in | TCP once, UDP 3 of 3 |
| N7c | IPv6, the router dropping new connections from outside | Neither gets in; a firewall stops them | As stated |
| N7d | IPv6, the router letting them through | Both get in; this host is open over IPv6 | TCP once, UDP 3 of 3 |

Last run 2026-12-12 (Linux 6.8, arm64), twice, all passed.

## Status rules

| # | Condition | Status |
|---|---|---|
| 1 | The node made no callback (refused, or the session failed) | `INVALID` |
| 2 | otherwise | `PASS`, with whether each protocol got in as inferences |

Not getting in is not a fault: most home networks are meant to be closed.

## Method version changes

| Version | Change |
|---|---|
| 1 | First version. |
