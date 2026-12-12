# `nat` — how a NAT on the path maps and filters UDP

Method version **1**.

## 1. Question

Over one address family's path to a node: is this host's address rewritten; does
the outside port stay the same when one local port sends to other destinations
(the node's other port, its other address); and does a packet from a source the
port has not sent to get in? From that, can this end make direct peer-to-peer
connections, or does it need a relay?

Results describe behaviour (RFC 4787 §4 and §5): they never use the old names
"full cone" or "symmetric", nor the Open / Moderate / Strict of game consoles.
RFC 5780 §1 is why: a test shows how a NAT behaved at that time toward that
server from those ports, which may not hold for another.

## 2. Out of scope

- **Which device on the path behaves so.** This host's firewall, the home router
  and a provider's carrier-grade NAT add up; the result is their sum.
- **TCP's mapping and filtering**, which may differ from UDP's (RFC 7857 §5–6).
  Only whether TCP keeps its port is recorded.
- **Hairpinning**, port parity, and how long a mapping lasts idle (see
  [udp-idle](udp-idle.md)).

## 3. Procedure

The same `nat` session as [pmtu](pmtu.md). The node offers its STAMP port, a
second port on the same address (its UDP speed-test port) and, when it is
started with `-listen-alt`, a second address. Every datagram is 64 bytes, signed
with a key of the session, and answered only toward the IP that opened it.

- **Mapping** (RFC 5780 §4.3): two fresh local ports each send a mapping request
  to the STAMP port, the second port and the second address, up to three times
  each, a second apart. The node answers each from the socket it arrived on with
  the source it saw.
- **Filtering** (RFC 5780 §4.4): one more fresh port sends a filter request to the
  STAMP port only, and never sends anywhere else: a datagram to the other port or
  address would open that way in. The node then sends three probes 0.3 s apart
  from each of its sockets toward the source it saw, and this host listens for 3 s.
  When none from the STAMP port arrives, the request is sent once more.
- **TCP:** the port of the connection the session was opened over, as the node saw
  it, against the local one.

## 4. Definitions

- **Translated:** the source the node saw has another address than the local port.
- **Port preserved:** the outside port equals the local one.
- **Varies by port (`mapping.varies_by_port`):** for a local port answered at both,
  the source the node saw at its second port differs from the one at its STAMP
  port; the share of ports for which that held. **Varies by address**
  (`mapping.varies_by_address`) likewise for the second address.
- **Endpoint-independent mapping:** the outside source does not change for the
  second address (RFC 5780 §4.3 test II); **address-dependent:** it changes for
  the address but not for the port; **address-and-port-dependent:** it changes for
  the port. Without a second address, a mapping that does not change for the port
  may be endpoint-independent or address-dependent: not known.
- **Filtering** from the probes that arrived (`filter.*`): from the second address,
  **endpoint-independent**; only from the second port, **address-dependent**; from
  neither, **address-and-port-dependent**. Nothing from the STAMP port leaves
  filtering not known.
- **Direct peer-to-peer**, after RFC 5128 §3.3 and RFC 4787 REQ-8: endpoint-
  independent mapping with filtering that lets another port in — direct with
  almost any peer; endpoint-independent mapping with address-and-port-dependent
  filtering — direct with peers whose mapping is endpoint-independent too;
  a mapping that changes with the destination — direct only with peers that keep
  their port and let other ports in, a relay between two such.

## 5. Validity

The two mapping ports must agree: when they do not, the NAT's behaviour is not
steady and nothing is concluded from it.

## 6. Influences

- **This host's firewall** (Windows Defender Firewall, macOS's application
  firewall, `ufw`) filters too, and its filtering reads as the path's.
- **A tunnel or proxy** carrying UDP shows its far end's NAT.
- **A transparent proxy that takes only TCP** (PassWall and the like) may make the
  TCP port a different device's than the UDP mapping.

## 7. Statistics

Counts are exact; the shares are over the two ports.

## 8. Data

Datagrams go only to the node. The result holds counts and shares, never an
outside address or port.

## 9. Verification

Network namespaces: this host, a router doing the NAT under test with nftables,
and the node with a second address (`TestNATBehaviour`).

| # | The router | Pass condition | Result |
|---|---|---|---|
| N1 | Masquerade (Linux keeps a local port when it can, and passes only replies) | Endpoint-independent mapping, address-and-port-dependent filtering, peers that keep their port | As stated; ports kept, TCP too |
| N2 | Masquerade with random ports | Mapping varies with the port and the address; a relay | As stated |
| N4 | N1, and any new UDP to the router sent to this host (a full cone) | Endpoint-independent filtering; direct with any peer | As stated |
| N5 | N1, and new UDP let in only from an address this port has sent to | Address-dependent filtering; direct with any peer | As stated |
| N6 | N1, the node without a second address | The address side not known, nor the peer-to-peer step | As stated |

Last run 2026-12-12 (Linux 6.8, arm64), twice, all passed. Address-dependent
mapping cannot be made with Linux's NAT; the table test covers its reading.

## Status rules

Before testing, as for the other node checks.

| # | Condition | Status |
|---|---|---|
| 1 | The node answered no mapping request | `INVALID` |
| 2 | The two mapping ports disagree on a side | `WARN` |
| 3 | otherwise | `PASS`, with the behaviour and the peer-to-peer step as inferences |

What the node has no second port or address for, or what got no answer, is said
as not proven; the check's status does not judge how good the NAT is — the
"many devices and P2P" use does ([uses](uses.md)).

## Method version changes

| Version | Change |
|---|---|
| 1 | First version. |
