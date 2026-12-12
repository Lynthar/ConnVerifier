# `portmap` — what the router answers of UPnP, NAT-PMP and PCP

Method version **1**. Runs only when asked: `check -lan`. IPv4 only.

## 1. Question

Does the default gateway speak UPnP IGD, NAT-PMP or PCP — protocols with which a
program on this network can ask it to forward a port, often named as a risk — and
what is its own outside address? An outside address that is private or shared
(100.64.0.0/10), or other than the one a node saw, means another NAT lies beyond
the router, such as a provider's carrier-grade NAT: forwarding a port on this
router then does not make this host reachable.

## 2. Out of scope

- **Creating, changing or removing a mapping.** The check only asks.
- **Devices other than the gateway**, and these protocols over IPv6.
- **What the NAT beyond does.** That is [nat](nat.md)'s question, as a sum.

## 3. Procedure

As Tailscale's port mapper probes, without the mapping it creates afterwards:

- **NAT-PMP** (RFC 6886): the 2-byte request for the outside address (opcode 0) to
  the gateway's UDP port 5351, at 0 and 250 ms (the first two of RFC 6886's nine,
  which take two minutes); an answer with result 0 carries the address. Only
  answers from the gateway count.
- **PCP** (RFC 6887): ANNOUNCE (opcode 0, lifetime 0) to the same port at the same
  times. It tells whether a server is there without changing its state; PCP gives
  no outside address without a mapping (§11.6), so it only counts as answering.
  A NAT-PMP-only gateway saying PCP's version is not its own counts for NAT-PMP.
- **UPnP IGD:** an SSDP search for `InternetGatewayDevice:1` sent to the gateway
  alone (UDP 1900), waited on for 1 s; devices older than UDA 1.1 need not answer
  that, so a multicast search on this link (MX 1) follows, waited on for 2 s. Only
  answers from the gateway's address count, and only a description on its address
  is fetched (64 KiB at most). The check calls `GetExternalIPAddress` on the
  WANIPConnection or WANPPPConnection service, an action that changes nothing. IGD
  v2 lets a router refuse it (error 606).
- The outside address is the one NAT-PMP gave, else UPnP's, and is compared with
  this host's IPv4 address as a node saw it in this run.

## 4. Definitions

- **Answered / silent / refused** for each protocol; refused is UPnP answering the
  search but giving no address.
- **Outside address class:** as for [gateway](gateway.md#8-data).
- **Compared with the node:** the same or different; absent when no node saw an
  IPv4 address in the run.

## 5. Validity

A router that answers none of the three cannot tell; nothing is concluded about a
NAT beyond it.

## 6. Influences

- **Routers that turn these protocols off** — many do by default, and many people
  turn UPnP off on purpose.
- **Several outside addresses** (load balancing, a provider pool) make the router's
  address differ from the node's without another NAT.

## 7. Statistics

None: each protocol answers or does not.

## 8. Data

Requests go only to the gateway, and the one multicast search to this link. The
result holds which protocols answered and the class of the outside address —
never the address, nor the router's name or model.

## 9. Verification

Network namespaces as for [nat](nat.md#9-verification), the router running
miniupnpd 2.3.4 (`TestPortmap`). miniupnpd gives no outside address while its own
is private or reserved, as a router behind a carrier-grade NAT does, so the cases
where one is given are the unit tests' (a fake router on loopback speaking
NAT-PMP, PCP and UPnP).

| # | Setting | Pass condition | Result |
|---|---|---|---|
| N12 | miniupnpd with UPnP, NAT-PMP and PCP on, its outside address private | All three answer, none gives an address: `UNSUPPORTED` | NAT-PMP and PCP answer, UPnP answers without an address |
| N13 | No daemon | `UNSUPPORTED`, none answered | As stated |

Last run 2026-12-12 (Linux 6.8, arm64), twice, all passed.

## Status rules

| # | Condition | Status |
|---|---|---|
| 0a | No default IPv4 route, or one without a gateway | `SKIP` |
| 0b | The routing table cannot be read | `UNSUPPORTED` |
| 1 | No protocol gave an outside address | `UNSUPPORTED`, saying which answered |
| 2 | The outside address is not public | `WARN`: another NAT beyond |
| 3 | It is public but not the address the node saw | `WARN`: another NAT beyond, or more than one outside address |
| 4 | otherwise | `PASS` |

## Method version changes

| Version | Change |
|---|---|
| 1 | First version. |
