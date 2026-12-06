# Threat model

What ConnVerifier protects, against whom, and how. The wire details are in
[protocol.md](protocol.md).

## Assets

| Asset | Why it matters |
|---|---|
| Third parties | Neither a node nor a client may be turned against anyone else |
| Node availability and host resources | CPU, descriptors, bandwidth and the operator's traffic allowance |
| The node operator's address and reputation | A node used as a reflector draws abuse complaints |
| The node host's other services | Port checks redirect every port not excluded to the node |
| The user's own network | A stress check can briefly cut off other devices on it |
| Credentials | Invite tokens and the node's private key |
| Privacy | A node necessarily sees the client's public address; local results hold node and client addresses |
| Measurement integrity | A result must not be made to look better or worse than the path was |

## Adversaries

| | Adversary | Capabilities |
|---|---|---|
| A1 | Anyone on the internet | Connects to the node port, scans, holds connections open, sends malformed data |
| A2 | An invite holder | Uses the node within the invite's limits, carelessly or maliciously |
| A3 | Someone with a leaked invite | Like A2, without the operator knowing |
| A4 | An on-path party | Observes, delays, drops, injects or alters unencrypted traffic |
| A5 | A malicious node | Answers a client that was given its invite with anything at all |

## Threats and mitigations

| Threat | Adversary | Mitigation |
|---|---|---|
| The node is used to reflect or amplify traffic | A1 | The node forwards nothing, fetches nothing and never connects anywhere on a client's behalf. Its STAMP reflector answers only packets that authenticate under a live session's key, from that session's first source address and within its granted rate, and the reply is the size of the request. Its QUIC port completes handshakes only for an address holding a live HTTP/3 load grant; before an address is validated QUIC itself caps replies at three times what arrived, and above 50 handshakes a second from one address the node asks for a Retry first |
| UDP speed tests are used to flood someone | A1, A2 | The node sends test traffic only in a test whose Setup Request verifies under a live session's key and comes from the address that session was opened from over TLS, an address shown to receive what is sent to it. The rate starts at the lowest row of a fixed table and rises only on feedback that carries a digest; a second without it and the node sends nothing. A test lasts at most 10.5 seconds, a session runs one at a time and 8 in all, and every byte comes out of the load budget. A Setup Response with its Null Request is longer than the request, and goes only to that address |
| Unauthenticated connections exhaust the node | A1 | 10-second budget to finish TLS or the HELLO; per-address and total caps on such connections and on control connections from their first TLS byte; per-address request rate; hard limits on frame, body and header sizes |
| Port checks expose every port of the host | A1 | Each port completes handshakes for anyone, so the host looks open on all of them; nothing is answered before a probe verifies under a live session's key, a probe must arrive within 5 seconds, and the probe socket's caps are its own, so noise on it cannot crowd out the control plane |
| Port probes are used to reflect traffic | A1, A2 | A UDP probe is answered only when it verifies under a live session's key, comes from that session's first UDP source address and fits its rate; the reply is the size of the probe |
| Port checks swallow the host's other services | — | The rules apply only to new flows addressed to the host, so routed traffic and the host's own connections pass; the ports the node and `-ports-exclude` name are left alone, and `serve -print-ports-rules` prints rules that match the node's flags. A service started later must be added to `-ports-exclude` |
| A client is turned into a scanner of third parties | A5 | A client probes only the address its session was opened on, after TLS proved that address holds the invite's key; host names are resolved once, before the session. An invite naming someone else's address fails the pin, and no probe is sent |
| An invite holder takes more than their share | A2, A3 | Per-invite limits on sessions, live connections, dial rate and session length; a node-wide connection and session cap; refusals say which limit was hit |
| An invite holder spends the node's traffic allowance | A2, A3 | The load endpoints send only to a live session with a load grant, within a per-session byte budget and a per-invite daily one; one load session at a time by default. The daily count is kept in memory: restarting the node resets it |
| A load session's extra connections exhaust the node | A2 | The extra allowance is the session's granted load connections, only from the address that created it, and ends with the session; over HTTP/3 the same grant, plus the 8 the control plane allows, caps the QUIC connections from that address, refused before their handshake |
| An invite leaks | A3 | The operator revokes it (`invite revoke`); revocation applies to the next session. Clients never write invites into results; results carry the label only |
| A client talks to an impostor | A4 | TLS 1.3 with the invite's key pin; on mismatch the client stops before sending the token |
| A data-plane ticket is replayed | A4 | A ticket is bound to a session with limits and an expiry, so a replay spends the same session's allowance. Data-plane traffic itself is not integrity-protected: an on-path party can already drop and delay it, which is what is being measured |
| A STAMP packet is replayed | A4 | The HMAC does not prevent replay. A replayed packet from the session's address is answered and counted as a duplicate; from any other address it is dropped. An on-path party can already drop and delay the same packets |
| A UDP speed test's packets are forged or replayed | A4 | Load PDUs carry no digest, as the protocol has them: an on-path party can add or alter them and spoil that test's result, which it could also do by dropping packets. It cannot steer the node: the rate follows only Status PDUs that verify, and a Setup Request replayed within its 5 seconds gets no answer from another address, nor from the same one while its test runs |
| A node misleads or attacks its client | A5 | Every node reply is bounded in size and range; the protocol has no field that points the client at another address; node-reported numbers are kept apart from the client's measurements; the client's own limits and deadlines apply regardless of what the node claims, including its own traffic limit per load phase; all decoders are fuzz-tested |
| A node's logs expose its users | A2 | Aggregate counts only by default; per-session logging with client addresses is opt-in; tokens are never logged or stored |
| The node key leaks | A1 | On systems with Unix permissions the node refuses a state directory, key or invite file that others can read; a new key invalidates every invite |
| A node holds a client hostage | A5 | Every read and write has a deadline; the run has a time budget; cancellation releases every connection and goroutine |

## Out of scope

- A compromised client or node host.
- Hiding the client's public address from the node: impossible, and stated.
- Volumetric denial of service against the node's host.
- A node host that forwards the probed ports elsewhere: where a probe goes after
  reaching the node's host is that host's choice. The client's own rate limit
  still applies; port checks belong on nodes the user trusts.
- Results gathered while an on-path party actively tampers with the path: the
  result describes the path as it was, and cannot prove it was not tampered with.
