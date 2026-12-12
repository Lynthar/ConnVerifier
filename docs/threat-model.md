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
| Credentials | Invite tokens, the node's private key, the Cloudflare account token and the browser interface's per-start key |
| Privacy | The node, public speed-test services and servers contacted by external tools see the client's source address. Local results can hold client and server addresses, server locations, ndt7 test IDs and Ookla result links |
| Measurement integrity | A result must not be made to look better or worse than the path was |
| The released program | A user runs what this repository's source builds, not something put in its place |

## Adversaries

| | Adversary | Capabilities |
|---|---|---|
| A1 | Anyone on the internet | Connects to the node port, scans, holds connections open, sends malformed data |
| A2 | An invite holder | Uses the node within the invite's limits, carelessly or maliciously |
| A3 | Someone with a leaked invite | Like A2, without the operator knowing |
| A4 | An on-path party | Observes, delays, drops, injects or alters unencrypted traffic |
| A5 | A malicious node | Answers a client that was given its invite with anything at all |
| A6 | A speed-test service or its operator, including librespeed.org and the volunteers on its list | Sees the client's source address and can return arbitrary content. The list can point to any host |
| A7 | A locally installed Ookla CLI or iperf3 | Can read its arguments and environment and return untrusted output, including malformed data, misleading measurements or arbitrary diagnostics |
| A8 | A web page open in the user's browser, or another program or user on the same computer | Makes the browser send requests to any port of 127.0.0.1, points a name of its own at 127.0.0.1 (DNS rebinding), connects to loopback ports itself |
| A9 | Someone between the repository and a user's download | Replaces a release file in transit, on a mirror or in a copy passed along |

## Threats and mitigations

| Threat | Adversary | Mitigation |
|---|---|---|
| The node is used to reflect or amplify traffic | A1 | The node forwards nothing, fetches nothing and connects nowhere on a client's behalf but back to that client's own IP, once a session (below). Its STAMP reflector answers only packets that authenticate under a live session's key, from that session's first source address and within its granted rate, and the reply is the size of the request. Its QUIC port completes handshakes only for an address holding a live HTTP/3 load grant; before an address is validated QUIC itself caps replies at three times what arrived, and above 50 handshakes a second from one address the node asks for a Retry first |
| UDP speed tests are used to flood someone | A1, A2 | The node sends test traffic only in a test whose Setup Request verifies under a live session's key and comes from the address that session was opened from over TLS, an address shown to receive what is sent to it. The rate starts at the lowest row of a fixed table and rises only on feedback that carries a digest; a second without it and the node sends nothing. A test lasts at most 10.5 seconds, a session runs one at a time and 8 in all, and every byte comes out of the load budget. A Setup Response with its Null Request is longer than the request, and goes only to that address |
| Idle probes reflect traffic or tie up connections | A1, A2 | TCP probes use an authenticated connection within the session's connection and idle limits. For UDP the destination is the observed source of a HOLD request authenticated under a live stability session. Each acknowledgement and probe is the same 64 bytes as the request. A session allows 32 mappings, with at most four acknowledgements and three probes per mapping. The MAC authenticates the request payload. The UDP source address itself has no return-path check |
| Capacity echo requests reflect or amplify traffic | A1, A2 | Each request needs a live UDP capacity session's echo key and must come from the IP that opened the session over TLS. Any source port on that IP may receive one 64-byte reply to a 64-byte request. The node drops requests above the granted rate and keeps no per-mapping state |
| NAT tests reflect or amplify traffic | A1, A2 | Every datagram must verify under a live `nat` session's key and come from the IP that opened it over TLS, any port; replies go to that source only, within the session's rate. Map replies and acknowledgements are the size of the request. Filter probes are nine 64-byte datagrams for a 64-byte request, at most four requests a session. Size probes back are the one reply larger than the request — up to 1472 bytes for 64 — and a session gets 64 of them, all toward its own IP |
| The node's callback is aimed at someone else | A1, A2 | The node connects back only to the IP that opened the session over TLS, on the port the client names, once a session: two connection attempts of 3 seconds and three 32-byte datagrams. It sends a token derived from the session key and nothing else, and reads nothing. Behind a carrier-grade NAT that IP is shared, so the port may belong to another customer's mapping; they receive one connection attempt with a token they cannot use |
| Checking inbound reach exposes this host | A1 | `inbound` runs only when asked, after a confirmation. It listens on one port of the session's local address, not every address, for at most 10 seconds; a connection or datagram from any address but the node's is closed or dropped unread, and nothing is ever sent back |
| Asking the router reaches other devices or changes it | — | `portmap` runs only when asked. It sends only requests that read: NAT-PMP's outside-address request, PCP's ANNOUNCE, an SSDP search and UPnP's `GetExternalIPAddress`; it never creates or removes a mapping. Searches go to the gateway first; one multicast search reaches this link only when the gateway does not answer that, and only answers from the gateway's address are taken and followed |
| Unauthenticated connections exhaust the node | A1 | 10-second budget to finish TLS or the HELLO; per-address and total caps on such connections and on control connections from their first TLS byte; per-address request rate; hard limits on frame, body and header sizes |
| Port checks expose every port of the host | A1 | Each port completes handshakes for anyone, so the host looks open on all of them; nothing is answered before a probe verifies under a live session's key, a probe must arrive within 5 seconds, and the probe socket's caps are its own, so noise on it cannot crowd out the control plane |
| Port probes are used to reflect traffic | A1, A2 | A UDP probe is answered only when it verifies under a live session's key, comes from that session's first UDP source address and fits its rate; the reply is the size of the probe |
| Port checks swallow the host's other services | — | The rules apply only to new flows addressed to the host, so routed traffic and the host's own connections pass; the ports the node and `-ports-exclude` name are left alone, and `serve -print-ports-rules` prints rules that match the node's flags. A service started later must be added to `-ports-exclude` |
| A client is turned into a scanner of third parties | A5 | A client probes only the address its session was opened on, after TLS proved that address holds the invite's key; host names are resolved once, before the session. An invite naming someone else's address fails the pin, and no probe is sent |
| An invite holder takes more than their share | A2, A3 | Per-invite limits on sessions, live connections, dial rate and session length; a node-wide connection and session cap; refusals say which limit was hit |
| An invite holder spends the node's traffic allowance | A2, A3 | The load endpoints send only to a live session with a load grant, within a per-session byte budget and a per-invite daily one; one load session at a time by default. The daily count is kept in the node's state directory, so restarting the node does not reset it |
| A load session's extra connections exhaust the node | A2 | The extra allowance is the session's granted load connections, only from the address that created it, and ends with the session; over HTTP/3 the same grant, plus the 8 the control plane allows, caps the QUIC connections from that address, refused before their handshake |
| A TCP capacity session holds extra unproven connections | A2, A3 | Only the IP that opened a live session gets the extra allowance. Each session adds three seconds of its granted dial rate, bounded by the invite's dial rate. HTTPS retains its own connection cap |
| An invite leaks | A3 | The operator revokes it (`invite revoke`); revocation applies to the next session. Clients never write invites into results; results carry the label only |
| A client talks to an impostor | A4 | TLS 1.3 with the invite's key pin; on mismatch the client stops before sending the token |
| A data-plane ticket is replayed | A4 | A ticket is bound to a session with limits and an expiry, so a replay spends the same session's allowance. Data-plane traffic itself is not integrity-protected: an on-path party can already drop and delay it, which is what is being measured |
| A STAMP packet is replayed | A4 | The HMAC does not prevent replay. A replayed packet from the session's address is answered and counted as a duplicate; from any other address it is dropped. An on-path party can already drop and delay the same packets |
| A UDP speed test's packets are forged or replayed | A4 | Load PDUs carry no digest, as the protocol has them: an on-path party can add or alter them and spoil that test's result, which it could also do by dropping packets. It cannot steer the node: the rate follows only Status PDUs that verify, and a Setup Request replayed within its 5 seconds gets no answer from another address, nor from the same one while its test runs |
| A node misleads or attacks its client | A5 | Every node reply is bounded in size and range; the protocol has no field that points the client at another address; node-reported numbers are kept apart from the client's measurements; the client's own limits and deadlines apply regardless of what the node claims, including its own traffic limit per load phase; all decoders are fuzz-tested |
| A node's logs expose its users | A2 | Aggregate counts only by default; per-session logging with client addresses is opt-in; tokens are never logged or stored |
| The node key leaks | A1 | On systems with Unix permissions the node refuses a state directory, key or invite file that others can read; a new key invalidates every invite |
| A node holds a client hostage | A5 | Every read and write has a deadline; the run has a time budget; cancellation releases every connection and goroutine |
| A check contacts an external service without the user's agreement | A6, A7 | A default terminal check without an invite asks separately before contacting M-Lab, even with `-yes`. Explicitly selected services and tools share the load confirmation. Unattended runs require both selection and `-yes`. The client contacts Locate, fetches the LibreSpeed list, probes test endpoints and starts external tools only after confirmation. Planning can resolve a user-supplied hostname before the prompt |
| A server supplies malformed JSON, HTTP headers or WebSocket messages | A6 | Locate and LibreSpeed lists and ndt7 measurement JSON are limited to 64 KiB each. The client streams ndt7 binary payload with a 16 MiB limit per message. Cloudflare and LibreSpeed response headers are limited to 64 KiB. The ndt7 measurement, LibreSpeed list and Cloudflare timing-header parsers have fuzz targets |
| A stalled ndt7 server ties up the client | A6 | Each Locate request, including redirects, and each WebSocket upgrade, including TCP and TLS, has a 10 s timeout. The client tries at most four download candidates |
| The Cloudflare token leaks | A4, A6, A7 | Only the fixed Cloudflare HTTPS endpoints receive the bearer header, and the client does not follow redirects. It keeps no token file, leaves request headers out of results and logs, and removes the token from child environments. If a server echoes a secret in a recorded response field, that field can still reach the local report |
| A tampered LibreSpeed list directs traffic to a third party | A6 | After explicit selection and load confirmation, each candidate receives up to three GETs with empty bodies per family. Only the selected server gets the load, with six download connections and three upload connections for 10 s each way and up to 5 s more for uploads in flight. An unattended run checks the four-test limit against the past 24 hours of saved results, counting each family once. Concurrent runs can see the same remaining allowance. The list can still name a host whose operator never agreed to receive probes or test traffic |
| An external tool interprets a server name as an option or inherits credentials | A7 | Tools receive an argument list without a shell. The iperf3 host and port are separate arguments. The client rejects a leading dash in the hostname, whitespace or control characters in the address, and a port outside 1–65535. The child environment omits `CONNVERIFIER_NODE` and `CONNVERIFIER_CLOUDFLARE_TOKEN` |
| A web page drives the local interface: starts a stress check, reads results or the invite | A8 | `connverifier ui` listens on 127.0.0.1 only. Every request must name `127.0.0.1` or `localhost` with the interface's port as its host, which a rebound name cannot. Requests carrying another origin, or marked cross-site or same-site by the browser, are refused, and no CORS header is ever sent. Every API request needs a key that is random on each start, in an `Authorization` header that another origin cannot set without a preflight that is refused; there are no cookies, which browsers share across the ports of a host. The page sends `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'` |
| The interface's key is read by someone else | A8 | The key reaches the browser in the address's fragment, which is not sent to the server, and the page moves it out of the address bar. The browser is opened on a redirect file that only the user can read, so the key appears in no process's command line. It changes on every start. A program running as the same user can still read it, as it could run the checks itself |
| The interface reveals an invite | A8 | An invite goes to the interface and never back: the page sees the node's label and whether the invite is remembered, nothing else |
| A node's label or a result injects markup into the page | A5 | The page sets every text from the server as text, never as markup, and the policy above forbids inline scripts |
| External tool output exhausts resources or distorts a verdict | A7 | Each process is stopped above 4 MiB of stdout or 64 KiB of stderr. Ookla has 120 s in total and each iperf3 direction has 40 s. Both JSON parsers have fuzz targets. The report attributes the measurements to the tool and version and excludes them from use verdicts |
| A user runs a program other than the one released | A9 | `SHA256SUMS` lists every archive. The release workflow attests the archives with a Sigstore certificate naming the repository, the workflow file, the commit and the tag, recorded in a public transparency log; `gh attestation verify` checks a download against it. A published release cannot be changed. The build is reproducible: anyone can rebuild the archives from the tag and compare. Actions in the workflows are pinned by commit |

## Out of scope

- A compromised client or node host.
- Malicious source in the repository itself, or a maintainer's account used to tag
  it: an attestation proves where a file was built from, not that the source is benign.
- Hiding the client's public address from the node: impossible, and stated.
- Volumetric denial of service against the node's host.
- A node host that forwards the probed ports elsewhere: where a probe goes after
  reaching the node's host is that host's choice. The client's own rate limit
  still applies; port checks belong on nodes the user trusts.
- Results gathered while an on-path party actively tampers with the path: the
  result describes the path as it was, and cannot prove it was not tampered with.
- How public services, server operators and external tools handle data once
  they receive it is governed by their own policies. [Privacy policy](../PRIVACY.md).
