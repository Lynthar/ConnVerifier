# `pmtu` — the largest packet to and from a node

Method version **2**.

## 1. Question

Over one address family's path between this host and a node, what is the largest
IP packet that gets to the node unfragmented, and the largest that comes back?
Does a packet larger than that draw an ICMP message saying it is too big, or does
it vanish? And has something on the path lowered the MSS of this host's TCP?

A path that drops large packets without saying so (a black hole) stalls
connections that send full-size packets: pages that half load, downloads that
hang, VPNs that come and go. PPPoE, DS-Lite, tunnels and some mobile networks
carry less than 1500 bytes, which is fine as long as the path says so. QUIC
needs the path to carry 1200-byte UDP payloads (RFC 9000 §14).

## 2. Out of scope

- **Packets over 1500 bytes.** The search stops there.
- **Which hop limits the size.** ICMP names the MTU, not this result.
- **Other destinations.** The answer holds for this path to this node.

## 3. Procedure

One `nat` session per family (see [protocol](../protocol.md)) carries both
directions over one UDP socket connected to the node's STAMP port.

- **To the node:** this host sends a probe of the size being tried, with DF set,
  and the node acknowledges it in a 64-byte datagram saying how large it arrived
  and, on Linux, whether it arrived in fragments (`IP_RECVFRAGSIZE`). A probe that
  arrived in fragments did not fit.
- **From the node:** this host asks, in 64 bytes, for a datagram of the size being
  tried, and the node sends one with DF set. Then one more small request reads
  what the node saw of ICMP toward this host.
- **Sending at full size:** every probe leaves with DF set whatever path MTU the
  system has learned (Linux `IP_PMTUDISC_PROBE`, macOS `IPV6_DONTFRAG`, Windows'
  `IP_MTU_DISCOVER` probe mode), so a probe too large for the path is lost or
  answered with ICMP, never refused on the host. The node's STAMP socket sends the
  same way. macOS sends IPv4 without DF whatever `IP_DONTFRAG` says (seen on
  macOS 26): a router splits a probe too large for its link, and only a node that
  tells fragments can say it did not fit. With a node that cannot, the size toward
  the node is not reported.
- **The search** (RFC 8899's packetization-layer search, for which UDP needs the
  far end to acknowledge): the smallest probe first, then the top (this host's
  interface MTU, at most 1500), then 1200 bytes, then halving the interval between
  the largest size that got through and the smallest that did not, to the byte.
  Each size is tried three times, waiting four round trips (at least 300 ms, at
  most 1 s) each time. A size is believed too large only when the largest size
  known to get through still does: if that is lost too, the step is repeated, and
  after three such repeats the search stops (RFC 8899 §4.3).
- **ICMP:** a too-big message toward this host surfaces as `EMSGSIZE` on the
  connected socket on Linux, which also keeps its MTU (`IP_RECVERR`). Elsewhere it
  cannot be seen. A Linux node keeps the too-big
  messages its probes draw and reports the least MTU they named.
- **MSS:** a Linux node reads the SYN of the connection the session was opened
  over as it arrived (`TCP_SAVE_SYN`) and reports its MSS option; this host
  advertised its interface MTU less 40 bytes (IPv4) or 60 (IPv6).

## 4. Definitions

- **`pmtu.up`, `pmtu.down`:** the largest IP packet, headers included, that got
  through to the node and from it. At the top of 1500 it is a lower bound.
- **Too big seen (`*.too_big`):** ICMP too-big messages seen for that direction;
  present only where they can be seen.
- **`pmtu.up.fragmented`:** probes the node said arrived in fragments; present
  when there were any. Something on the path split them instead of dropping them,
  so the size is known without ICMP and no black hole is judged.
- **Black hole:** a size larger than the result was lost, and in that direction,
  where ICMP can be seen, no too-big message came.
- **`mss.sent`, `mss.seen`:** the MSS this host sent and the one the node received.

## 5. Validity

The result is the path at the time of the run. A search cut short by time (one
minute per direction) or by the node's budget (64 sizes from the node) gives a
lower bound.

## 6. Influences

- **Loss** lengthens the search; it cannot make a size read as too large unless
  the known-good size is lost three times in a row, which ends the search instead.
- **A tunnel or VPN** sets its own interface MTU, which is then the top.
- **A host firewall** that drops ICMP hides too-big messages and makes a size that
  is told look like a black hole.
- **A router that clears DF** splits probes instead of dropping them; a Linux node
  tells, and the size is still right.

## 7. Statistics

Sizes and counts are exact.

## 8. Data

Probes go only to the node, at most 64 sizes from it per session. The result holds
the sizes, counts and this host's interface MTU.

## 9. Verification

Network namespaces: this host, two routers and the node, the link between the
routers narrower than the others, so a router can say a packet is too big
(`TestPMTU`, `go test -tags accuracy`, as root on Linux).

| # | Setting | Pass condition | Result |
|---|---|---|---|
| N8 | The link carries 1400 bytes; ICMP passes | Both ways 1400 on both families, too-big seen both ways, `PASS` | 1400 / 1400, ICMP naming 1400 both ways, IPv4 and IPv6 |
| N9 | As N8; the router toward the node drops its too-big messages, the other clamps the MSS of SYNs | `WARN`, a black hole toward the node; MSS lowered | Black hole to the node, the way back told; MSS 1460 → 1360 (IPv6 1440 → 1340) |
| N10 | As N8; the router back drops its too-big messages; the MSS is clamped | `WARN`, a black hole back; MSS lowered | As stated, both families |
| N11 | The link carries 1220 bytes | `WARN`: less than QUIC needs (IPv4) | 1220 both ways |
| N9c | Both routers drop their too-big messages, no clamping | No session: TLS's first message (over 1400 bytes with its post-quantum key share) never arrives, and the check is `ERROR`, not a size | `ERROR`, the node unreachable, both families |

Last run 2026-12-12 (Linux 6.8, arm64), twice, all passed. Linux sees ICMP on both
ends; what macOS (IPv6) and Windows see is still to be checked on real hosts.

## Status rules

Before probing, a session that fails or a node without NAT tests ends the check as
for the other node checks (`ERROR`, `UNSUPPORTED`).

| # | Condition | Status |
|---|---|---|
| 1 | Not even the smallest probe got to the node and back | `INVALID` |
| 2 | In a direction, the largest known-good size kept being lost | `INVALID` |
| 3 | In a direction, a black hole | `WARN` |
| 4 | In a direction, less than QUIC needs (1228 bytes over IPv4, 1248 over IPv6) | `WARN` |
| 5 | Over IPv6, less than 1280 bytes | `WARN` |
| 6 | otherwise | `PASS`; with no size toward the node when this host sends without DF and the node cannot tell fragments |

A size under 1500 is not judged by itself. A direction that got no answer, a
search cut short, or a lost size where ICMP cannot be seen is said as not proven.

## Method version changes

| Version | Change |
|---|---|
| 2 | A probe the node says arrived in fragments counts as too large. macOS sends IPv4 without DF, so its size toward the node read as 1500 through a smaller link; that size is now found from the probes that arrived whole, or not reported when the node cannot tell. |
| 1 | First version. |
