# `udp-ports` — which UDP ports of a node are reachable

Method version **3**.

## 1. Question

From this host, over its route to the node: for each UDP port 1–65535 of the node,
or those `-ports` names, does a datagram reach the node, and does the node's answer
come back? Each address family separately.

## 2. Out of scope

As for [tcp-ports](tcp-ports.md#2-out-of-scope): how well a port works, the same
port on another host, who blocks it, whether a real application works on it,
inbound reachability, and the ports the node does not receive on.

## 3. Procedure

The node, the session, the passes, the control port guard and the order of the
families are those of [tcp-ports](tcp-ports.md#3-procedure). What differs:

- **One attempt** on a port: a 56-byte probe naming the port, from one of 64 UDP
  sockets on the session's local address — fixed local ports on a fixed address,
  for the same reasons as TCP's. A reply that verifies
  under the session's key counts for the port whenever it arrives before the scan
  ends, 2 s after the last attempt; the attempt itself stops waiting after 1 s or
  three times the control port's round-trip p95, whichever is longer.
- **The node** answers a probe only when it comes from the source address of the
  session's first UDP probe and fits the granted rate, from the address the probe
  arrived at, so the redirect maps the answer back to the port it was sent to.
  Probes from another address are recorded and not answered: the node reflects to
  one address only.
- **Pacing**: a state is counted for 60 s after every attempt, answered or not —
  OpenWrt's timeout for a UDP flow, twice Linux's default — and 60 s while one is in
  flight. One request and one reply do not make an entry long-lived.
- **The node's record**: after the scan, the client fetches which ports the node
  received probes for, from the session's address and from any other, and uses it
  to split ports with no answer (section 4).

## 4. Definitions

Each attempt ends as one of these:

- **Open**: a verified reply came back from the port the probe was sent to, naming
  that port.
- **Rewritten**: a verified reply came from another port, or named another: the
  path rewrote the port.
- **Intercepted**: a datagram came from the node's address and that port but did
  not verify: something on the path answered in the node's place.
- **No answer**: nothing came. After the scan, by the node's record:
  - **lost on the way**: the node never received a probe for the port;
  - **lost on the way back**: the node received and answered, and no answer came
    back — as filters of replies from some source ports do;
  - **from another address**: the node received the probes from another source
    address than the session's other UDP probes and, by rule, did not answer:
    traffic to that port leaves by another exit.

  Without the record, no answer is not split.

An ICMP port unreachable is not seen — the sockets are not connected, and Go on
Windows turns those reports off — so it counts as no answer. A port's result is its
best attempt, in the order above from open down. **Local** and **untested** are as
for TCP.

## 5. Validity

As for [tcp-ports](tcp-ports.md#5-validity): a scan the guard stopped is `INVALID`,
and `false_bound` bounds the ports that may only have lost every probe.

## 6. Influences

Those of [tcp-ports](tcp-ports.md#6-influences), and:

- **Proxies that take over UDP**, such as DNS on port 53, answer in the node's place
  (intercepted), or send the datagram on through another exit (from another
  address).
- **Reply filters**: some networks drop or limit datagrams coming back from the
  source ports reflection attacks use, such as 123 or 1900; they show as lost on the
  way back.

## 7. Statistics

As for [tcp-ports](tcp-ports.md#7-statistics). `foreign` counts datagrams from
addresses other than the node's, which no port is credited with.

## 8. Data

As for [tcp-ports](tcp-ports.md#8-data); the node's record holds, for this session
only, which ports it received probes for.

## 9. Verification

The tests and the last run of [tcp-ports](tcp-ports.md#9-verification) cover this
check too: P1–P9 run both. The UDP rows of P3 and P4 are probes dropped on the way
(1900), replies dropped on the way back (from 123), a router answering in the node's
place (53) and probes leaving from another address (5000–5009).

## Status rules

Before scanning, rules 0a to 0c of [tcp-ports](tcp-ports.md#status-rules), and:

| # | Condition | Status |
|---|---|---|
| 0e | This host could not open its UDP sockets | `ERROR` |

After scanning, the first rule that holds decides:

| # | Condition | Status |
|---|---|---|
| 1 | The control port guard stopped the scan, or the run was interrupted before any port was tested | `INVALID` |
| 2 | A tested port is rewritten, intercepted, lost on the way, lost on the way back, from another address or has no answer | `WARN` |
| 3 | otherwise | `PASS` |

Local and untested ports do not count for rule 2.

## Method version changes

The method version increases when the probe, an attempt's wait, the passes, the
pacing, the guard, any definition above or the status rules change.

| Version | Change |
|---|---|
| 1 | First version. |
| 2 | Probes leave from the local address the session was opened from, not one the system picks for each socket. |
| 3 | No change here; the number is shared with [tcp-ports](tcp-ports.md#method-version-changes). |
