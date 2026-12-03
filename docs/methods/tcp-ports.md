# `tcp-ports` — which TCP ports of a node are reachable

Method version **3**.

## 1. Question

From this host, over its route to the node: for each TCP port 1–65535 of the node,
or those `-ports` names, does a connection reach the node and complete one exchange
with it? Each address family separately.

## 2. Out of scope

- **How well a port works**: round trip, loss and throughput per port, and any rate
  limit per port. Only whether it is reachable.
- **The same port on another host**: a filter may depend on the destination address,
  so the result is for this node.
- **Who blocks a port, or where**: this host's firewall, the router, the provider
  and the node's cloud firewall all look alike (section 6).
- **Whether a real application works on a port**: probes are this tool's own bytes,
  and a filter that reads content may treat a real protocol differently.
- **Inbound reachability**: whether others can connect to this host.
- **Ports the node does not receive on**: its own, and those its operator excluded
  (section 3).

## 3. Procedure

- **The node** takes probes on one port, TCP and UDP (`serve -listen-ports`), and
  every other port of its host reaches that port through an nftables redirect, the
  rules `serve -print-ports-rules` prints. Behind the redirect the node reads where
  each connection was going (`SO_ORIGINAL_DST`), so this needs a Linux node. The
  ports that do not reach it — the node's own, and those `serve -ports-exclude`
  names, SSH by default — come with the session and are not probed. The probe
  port itself is the **control port**.
- **The session** (`check: "ports"`) grants a probe rate. The client asks for its
  `-rate`, 400 a second by default, plus two for the control port.
- **One attempt** on a port: connect from one of 64 fixed local ports, on the local
  address the session was opened from, waiting at most 3 s (longer on Windows over a
  long path, section 6); send a 56-byte probe naming the port; read the node's
  56-byte reply, waiting 2 s or six times the control port's round-trip p95,
  whichever is longer; then close with a reset.
  - The fixed local ports keep a carrier-grade NAT, which maps each local port
    once, from spending an external port per probe: a NAT may keep a mapping for
    4 minutes after a reset (RFC 7857 §2.2), and a customer may get as few as 1024
    external ports. Where the platform cannot share local ports, each attempt takes
    a new one, and the result says so.
  - Each of the 64 is the port the system gave the first connection that needed
    one. While that connection is out, attempts leave from the ports already
    fixed; one that fails fixes none, and the next takes another from the system.
  - The reset ends a router's state for the connection after 10 s; a normal close
    would leave it in TIME_WAIT for 2 minutes.
  - The session's local address, not one the system picks for each connection:
    the node tells probes from another address apart (section 4), and a host may
    change the address it sends from during a scan, as when an IPv6 temporary
    address is replaced. Should that address go away, the attempts after are local.
- **Warm-up**: ten attempts on the control port, 100 ms apart. Their round trips set
  the reply wait, and on Windows the connect wait; none answering is rule 0c.
- **Passes**: every port once, in random order, so that what changes over time — an
  evening peak, a rate limit — spreads over all ports instead of one range of them;
  then the ports not reached again, in a new order, at least 10 s after the previous
  attempt on each. At least two passes; the scan stops after a pass that reaches no
  new port, or after five.
- **Pacing**: at most `-rate` attempts a second, and at most `-states` (4000 by
  default) states that routers on the way may hold for them at once. A state is
  counted as Linux connection tracking keeps it: 10 s after an attempt that
  connected, none after a refusal (an entry answered only by a reset is deleted at
  once), 120 s after one with no answer (SYN_SENT), and 120 s while an attempt is in
  flight. One count serves every scan of a run, the UDP scan and the other family's
  included: their states share the same tables.
- **Control port guard**: an attempt on the control port every second, from the
  fixed local ports in turn.
  - Two failing in a row pause the scan and halve its rate and its states; three
    answering in a row resume it.
  - Every attempt sent between the first failing control attempt and the
    resumption, and not answered, is made again rather than counted: it may have
    failed because the scan filled a table, met a rate limit or tripped scan
    detection.
  - The fifth pause, or pauses adding up to more than 60 s, stop the scan (rule 1).
  - An attempt that found nothing counts only once a control attempt sent after it
    has answered, with no failed one still open before it.
- The families run one after the other, IPv4 first; in each, the TCP scan before the
  UDP one, in the same session.

## 4. Definitions

Each attempt ends as one of these:

- **Open**: the handshake completed and a reply that verifies under the session's
  key came back, naming the port the probe was sent to.
- **Rewritten**: a verified reply came, naming another port: the path rewrote the
  destination port.
- **Intercepted**: the handshake completed but no verified reply came in time:
  something other than the node completed it — a transparent proxy, a firewall, a
  captive portal.
- **Refused**: the connection attempt was answered with a reset. The node never
  resets a probe, so something on the path did, or the node's redirect is missing.
- **No answer**: neither a handshake nor a reset within the connect wait, or an ICMP
  unreachable.

A port's result is its best attempt, in that order from open down. A port whose
every attempt this host could not send — a local firewall, no resources — is
**local**; a port the scan stopped before reaching is **untested**. Neither is a
network result. **Open from another address** counts open ports whose connection
reached the node from another address than the session's, as the reply says.

## 5. Validity

- The control port guard keeps the scan from reporting its own effect on the path
  (section 3); a scan the guard stopped is `INVALID`.
- **May only be loss**: a reachable port is reported not reached only if every
  attempt on it was lost. The loss rate per attempt comes from the ports that were
  reached — each of their attempts before the one that answered was lost. With its
  95% Wilson upper bound p and k passes, at most `tested × p^k` ports
  (`false_bound`) may be such; at 1 or more the result says so.
- Almost every tested port refused while the control port answers suggests the
  node's redirect rules are missing; the result says so.

## 6. Influences

- **The node's side**: a cloud firewall or security group not opened for every port,
  or a firewall on the node's host, makes those ports look blocked, and nothing
  tells them from blocking on the path. Port checks need a node whose provider
  passes every port.
- **Filters that read content**: a port that lets only real TLS or HTTP through may
  refuse or cut the probe while a real application gets through, and the other way
  round.
- **Proxies and routing by port**: a transparent proxy on the way that connects to
  the node itself makes the port open, from another address; one that cannot
  completes the handshake and closes: intercepted.
- **Scan detection**: a router's DoS protection, the provider's intrusion detection
  or the node provider's DDoS protection may start blocking this host during the
  scan; the guard stops it.
- **This host**: a local firewall or security software may block or flag the
  probes, and the session's local address may go away during the scan (local).
- **Carrier-grade NAT**: its state lifetimes and per-customer limits cannot be seen;
  the fixed local ports keep its port allowance, the guard catches the rest.
- **Windows** answers a reset by sending the SYN again, four times, each 0.5 s
  after the reset before it, and reports the refusal at the fifth reset: 2 s plus
  five round trips. Its connect wait is that plus 0.5 s when that is longer than
  3 s, the round trip taken as half the p95 of the warm-up's attempts. One of those
  SYNs or resets lost, and Windows waits 1, 2 or 4 s more before the next: on a path
  that loses packets a refused port may still read as no answer. Under method
  version 2 the wait was 3 s, and a refused port read as no answer once the round
  trip passed 200 ms.

## 7. Statistics

- Counts of ports are exact: every port of the range is probed, not a sample, so
  they carry no interval.
- The control port's loss has a 95% Wilson interval; its round-trip p50 follows the
  sufficiency rule of [udp-baseline](udp-baseline.md#7-statistics).
- `false_bound` as in section 5.

## 8. Data

Probes go to the invite's node only, at the address the session was opened on; a
host name is resolved once, before. Each probe carries the session ID, the port and
a random nonce under an HMAC. The result lists the ports of each kind as ranges,
the counts, the control port's figures and the pacing at the end, and no address
but the node's. It is printed and not sent anywhere.

## 9. Verification

Under `-tags accuracy`, `internal/accuracy/ports_test.go` runs both port checks
across three Linux network namespaces: a client; a router that masquerades IPv4,
forwards IPv6 and holds the path's filters; and a node with the rules
`serve -print-ports-rules` prints. Ports 1–6000 unless said otherwise.

| # | Injected | Passes when |
|---|---|---|
| P1 | Nothing; every port, both families | Every port open, `PASS` |
| P2 | 2% loss each way | Every port open, `false_bound` below 1 |
| P3 | TCP 25 dropped, 445 reset, 80 answered by the router, 8080 rewritten to 8081; UDP 53 answered by the router, 1900 dropped, replies from 123 dropped, 5000–5009 leaving from another address | Exactly those ports in their classes, the rest open, `WARN` |
| P4 | P3's drops and resets, on IPv6 | As P3 |
| P5 | The router's connection table at 1500 entries | No port reported blocked, or `INVALID` |
| P6 | The router drops new flows above 50 a second | As P5 |
| P7 | The router drops flows above 1000, and keeps TCP's closing state 240 s | As P5 |
| P8 | The node without its redirect rules | The note that the rules may be missing |
| P9 | IPv6 only: 8 s in, the client's address is deprecated and another preferred, as a temporary address is replaced | Every port open, none from another address, `PASS` |

Last run 2026-12-01 (Linux 6.8, arm64), all passed. P1 took 175 s a family over
TCP and 211 s over UDP, at 400 probes a second with a 20 000-state budget. P2's UDP
scan needed three passes and bounded the false results at 0.55 ports. In P5–P7 the
guard paused two to four times, halving the pace each time, and every port ended
open; P6's UDP scan took 13 minutes at the halved rates. P7's TCP scan never paused:
Linux's limit on flows does not count those closed by a reset. A carrier-grade NAT's
limit on external ports per customer is not reproduced, as Linux NAT shares one
external port among different destinations. Under method version 1, P9 read 5643 to
5999 ports as open from another address.

## Status rules

Before scanning:

| # | Condition | Status |
|---|---|---|
| 0a | The node offers no port checks: started without `-listen-ports`, not on Linux, older, or the invite allows none | `UNSUPPORTED` |
| 0b | No route to the node on this family | `SKIP` |
| 0c | None of the ten warm-up attempts on the control port answered | `ERROR` |
| 0d | This host's open-file limit allows fewer than 50 attempts a second | `INVALID` |

After scanning, the first rule that holds decides:

| # | Condition | Status |
|---|---|---|
| 1 | The control port guard stopped the scan, or the run was interrupted before any port was tested | `INVALID` |
| 2 | A tested port is rewritten, intercepted, refused or has no answer | `WARN` |
| 3 | otherwise | `PASS` |

Local and untested ports do not count for rule 2. Most networks block a few ports —
Netalyzr found 135, 139 and 445 blocked for about half of its users and TCP 25 for
about a quarter (Kreibich et al., IMC 2010) — so `WARN` is the usual result, and the
lists of ports are the finding.

## Method version changes

The method version increases when the probe, an attempt's waits, the passes, the
pacing, the guard, any definition above or the status rules change.

| Version | Change |
|---|---|
| 1 | First version. |
| 2 | Probes leave from the local address the session was opened from, not one the system picks for each connection. |
| 3 | On Windows the connect wait covers the SYNs it sends again after a reset: over a long path a refused port read as no answer. The system picks one local port for each of the 64, not one more for every attempt that starts before the first has connected. |
