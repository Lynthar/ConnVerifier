# Measurement methods

Every check ConnVerifier reports has a method document here, and so have the uses
it judges from them. A result names each check `id` and `method_version`; the
document below for that id is the one that version follows.

| Check id | Method version | Document |
|---|---|---|
| `tcp-hold` | 6 | [tcp-hold.md](tcp-hold.md) |
| `tcp-capacity` | 8 | [tcp-capacity.md](tcp-capacity.md) |
| `udp-capacity` | 3 | [udp-capacity.md](udp-capacity.md) |
| `gateway` | 3 | [gateway.md](gateway.md) |
| `dns` | 2 | [dns.md](dns.md) |
| `udp-baseline` | 2 | [udp-baseline.md](udp-baseline.md) |
| `tcp-baseline` | 2 | [tcp-baseline.md](tcp-baseline.md) |
| `tcp-load` | 7 | [tcp-load.md](tcp-load.md) |
| `quic-load` | 7 | [quic-load.md](quic-load.md) |
| `udp-load` | 1 | [udp-load.md](udp-load.md) |
| `ndt7` | 2 | [ndt7.md](ndt7.md) |
| `cloudflare` | 2 | [cloudflare.md](cloudflare.md) |
| `librespeed` | 2 | [librespeed.md](librespeed.md) |
| `ookla`, `iperf3` | 1 | [external-tools.md](external-tools.md) |
| `tcp-ports` | 3 | [tcp-ports.md](tcp-ports.md) |
| `udp-ports` | 3 | [udp-ports.md](udp-ports.md) |
| `tcp-idle` | 1 | [tcp-idle.md](tcp-idle.md) |
| `udp-idle` | 1 | [udp-idle.md](udp-idle.md) |
| `stability` | 1 | [stability.md](stability.md) |
| `pmtu` | 2 | [pmtu.md](pmtu.md) |
| `nat` | 1 | [nat.md](nat.md) |
| `inbound` | 1 | [inbound.md](inbound.md) |
| `portmap` | 1 | [portmap.md](portmap.md) |
| the `uses` of a run | 5 | [uses.md](uses.md) |
| `compare`, saved runs at peak hours and at other times | 1 | [compare.md](compare.md) |

## What each method document answers

1. **Question.** What the check tries to answer.
2. **Out of scope.** What it explicitly cannot answer.
3. **Procedure.** Protocol, ports, payload sizes, timing, sample size and sampling.
4. **Definitions.** What counts as a timeout, a loss, a late, duplicate or reordered
   reply — whichever apply.
5. **Validity.** Which conditions degrade the result or make it invalid.
6. **Influences.** How the client host, the node and middleboxes can shape the result.
7. **Statistics.** Estimators, resolution, error and how confidence is expressed.
8. **Data.** What is collected, sent and stored.
9. **Verification.** How conformance to this document is shown under controlled
   network conditions, and its current state.

Each document also carries the check's **status rules** — the exact conditions for
`PASS`, `WARN`, `FAIL`, `SKIP`, `UNSUPPORTED`, `ERROR` and `INVALID`.

`ookla` and `iperf3` relay what an installed tool reports, so one shorter document
covers both.

The **method version** increases when a change alters what a value or a status means:
to a parameter of the procedure, a definition, an estimator, a validity condition or
a status rule. `quic-load` shares `tcp-load`'s version.

## Statuses

| Status | Meaning |
|---|---|
| `PASS` | The check completed validly and met its stated condition. |
| `WARN` | The check completed validly and observed something worth attention. |
| `FAIL` | The check completed validly and did not meet a stated condition. No check ends so; a [use](uses.md) does. |
| `SKIP` | Not selected, or a prerequisite is missing. |
| `UNSUPPORTED` | The platform, node or protocol cannot run this check. |
| `ERROR` | No valid measurement was obtained: the tool, protocol or node failed. |
| `INVALID` | Data exists, but conditions make it unfit for judging the network. |

A poor network is never reported as `ERROR`, and a tool failure is never reported
as a poor network.

## Address families

An invite with IPv4 and IPv6 addresses gets the selected node checks on each
family in turn, IPv4 first. The two baselines share a session and each load has
its own. Each family's results stand alone — never merged or averaged — and
each load is compared with its own family's baseline, `quic-load` also with
its own family's `tcp-load`. A family's
checks start ten seconds after the other family's last load, the longest a load
waits for its own queue to drain. A family this host has no route to the node on
(no route, or only a link-local address to send from) is `SKIP`, unless no family of
the invite has one: then the node checks are `ERROR`, as the node is out of reach.
A family with a route over which the node does not answer is `ERROR`. `-family 4`
or `-family 6` runs one family, the gateway and DNS checks included. A host name in
an invite counts in each family it resolves to, and results name the address the
checks ran on.

The public speed tests and iperf3 also honor `-family`. Ookla runs once on the
address family its CLI selects.

Verified between two network namespaces with both families on the veth pair (V1–V3,
last run 2026-11-18): with the node's IPv6 ports dropping everything, IPv4 runs and
each IPv6 check is `ERROR`, the node not answering; with no IPv6 address on this
host, each IPv6 check is `SKIP` and the exit status unchanged; on a working path
both families run, IPv4 first, each load on its own family, and `-family 4` runs
IPv4 alone.

## This host

Before the checks, a result names the kind of interface the route to the node
leaves by, once for each address family the checks ran on (`host.interfaces` in the
JSON). A family whose checks ran on no node — no invite, or none of its node checks
ran — names the interface of its default route instead, and says so (`route` is
`node` or `default`). When the run ends, the tool asks the kernel for that route
the way a connection would get it — a UDP socket connected to the node's address,
or for the default route to a documentation address (RFC 5737, RFC 3849), which
sends nothing — and classifies the interface holding the source address it chose:

| Kind | Linux | macOS | Windows |
|---|---|---|---|
| `wifi` | `phy80211` or `wireless` in sysfs, or `DEVTYPE=wlan` | functional type Wi-Fi | `IfType` 71 |
| `wired` | Ethernet backed by a device | functional type wired, not a bridge | `IfType` 6 |
| `tunnel` | tun or tap, WireGuard, SIT, IP-in-IP and GRE over IPv4 or IPv6 | `utun`, `ipsec`, `gif`, `stf` | `IfType` 131, or 53 (Wintun) |
| `ppp` | link type PPP | `ppp` | `IfType` 23 |
| `other` | anything else: bridges, veth, VLANs, loopback | anything else: bridges, loopback | anything else |
| `unknown` | the interface or its type could not be read | the same | the same |

Over Wi-Fi, the wireless hop's delay and loss are part of every result. Over a
tunnel, what is measured is the tunnel's path, not the bare connection. A PPP link
is broadband dial-up or a VPN, which the host cannot tell apart. None of this
changes a status. Interface names, addresses, MAC addresses and SSIDs are never
recorded.
