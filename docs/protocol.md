# Node protocol, version 2

A node serves clients on **one TCP port**, answers STAMP and HOLD on a UDP port — by
default the same number — serves load over HTTP/3 on another UDP port, by
default the TCP port + 1, and takes [UDP speed tests](#udp-speed-tests) on a
third, by default the TCP port + 2. With port checks on, it also takes
[port probes](#port-probes) on one more port, TCP and UDP, that every other port
of its host is redirected to. The first byte a client sends on TCP decides what the
connection is:

| First byte | Connection |
|---|---|
| `0x16` (TLS handshake record) | HTTPS control plane: TLS 1.3, ALPN `h2` or `http/1.1` |
| `0x43` (`C`, start of the magic `CVD2`) | Data plane: one long-lived measured connection |
| anything else | closed without a reply |

The TLS handshake or the data-plane HELLO must finish within 10 seconds of the
connection being accepted. Neither side enables TCP keepalive.

Public speed tests use M-Lab's
[ndt7 v0.11.0 protocol](https://github.com/m-lab/ndt-server/blob/main/spec/ndt7-protocol.md)
and [Locate v2](https://www.measurementlab.net/develop/locate-v2/), the
[Cloudflare Network Quality measurement endpoints](https://developers.cloudflare.com/network-quality/),
and the [LibreSpeed `garbage` and `empty` endpoints](https://github.com/librespeed/speedtest/blob/master/doc.md).

## Node identity

A node has an Ed25519 key and a self-signed certificate for it. Its identity is
the SHA-256 of the certificate's SubjectPublicKeyInfo — the **pin**. A client
completes a TLS handshake only with the certificate whose key matches the pin in
its invite; CA chains and host names are not used.

## Invite

```text
cvi1_<base64url without padding of the JSON below>
{"l": "<label>", "a": ["<host:port>", …], "p": "<pin>", "t": "<token>", "u": <port>}
```

| Field | Content |
|---|---|
| `l` | Label chosen by the node operator, 1–64 bytes of printable UTF-8 |
| `a` | 1–4 addresses, `host:port`, host an IP literal or a DNS name |
| `p` | Pin, 32 bytes, base64url |
| `t` | Access token, 32 random bytes, base64url |
| `u` | Optional. UDP port of the node's STAMP reflector, on the hosts of `a`; absent when the node offers none |

An invite is at most 2048 characters. Unknown JSON fields are ignored. The node
stores only the SHA-256 of each token, with the invite's label and limits.

## Control plane

Every request carries `Authorization: Bearer <token>`. JSON bodies are limited to
4096 bytes, except for the 16 KiB idle results response. Headers are limited to 8 KiB.

### `POST /v2/sessions`

```json
{
  "client": {"name": "connverifier", "version": "…"},
  "check": "tcp-capacity",
  "want": {"connections": 10000, "dial_rate": 500, "duration_s": 3600, "idle_timeout_s": 120}
}
```

Every session has a connection count, dial rate, duration and idle timeout.
The fixed-count [`tcp-hold`](methods/tcp-hold.md) check uses the `tcp-capacity` session.

| `check` | Additional grants |
|---|---|
| `tcp-capacity` | None |
| `udp-capacity` | UDP mappings in `connections`, echo requests per second in `stamp_rate`, and an SSID for echo |
| `baseline` | STAMP |
| `load` | STAMP and load traffic (`load_bytes` in both directions together, up to `load_connections` connections) |
| `ports` | `port_rate` probes per second over TCP and UDP together |
| `stability` | TCP IDLE measurements and STAMP. The STAMP grant also enables UDP HOLD measurements |
| `nat` | NAT datagrams per second in `stamp_rate`, at most 50, with an SSID for them, and the `nat` grant below |

Sessions that use STAMP can request `stamp_rate` packets per second. For
`udp-capacity`, the node grants the smallest of the requested echo rate,
`floor(granted.connections / 5) + 3 × granted.dial_rate`, and 10 000 packets
per second. The invite's connection and dial limits bound this rate independently
of its STAMP limit. The node omits the SSID and grants zero when the client
requests zero or the node has no UDP reflector.

A `load` session can set `"transport": "quic"` for HTTP/3 or `"udp"` for UDP
speed tests. With `"tcp"` or the field absent, load uses the TLS port.

`duration_s` 0 asks for as long as the invite allows. The node grants each value
up to the invite's limit: `connections`, `dial_rate` and `idle_timeout_s` are the
smaller of asked and allowed; `duration_s` is the smaller of asked and allowed, or
the allowed maximum when 0 was asked.

`201 Created`:

```json
{
  "session_id": "<16 bytes, base64url>",
  "secret": "<32 bytes, base64url>",
  "expires_at": "2026-01-01T00:00:00Z",
  "observed_addr": "198.51.100.7:51234",
  "granted": {"connections": 5000, "dial_rate": 500, "duration_s": 3600, "idle_timeout_s": 120},
  "node": {"version": "…", "fd_limit": 65536, "load": {"sessions": 1, "connections": 0, "max_connections": 20000, "uptime_s": 86400}}
}
```

`observed_addr` is the client's address as the node saw it on this request, or
empty when unknown. `node.fd_limit` is the node process's open-file limit. A
missing or zero value means unknown or unlimited. A positive STAMP or echo rate
comes with `"stamp": {"ssid": N}`. This nonzero identifier is used in echo
datagrams for `udp-capacity` and in STAMP packets for sessions granted STAMP.
Connection limits count **live** connections.

A `load` session's response carries `"load": {"bytes": N, "connections": N}`, each
the smaller of asked and allowed, `bytes` also no more than what is left of the
invite's daily load traffic. A grant over HTTP/3 adds `"quic": {"port": N}`, the
node's QUIC port on the host the session was opened on; a node without HTTP/3
ignores the asked transport and grants TCP, without `quic`. A grant for UDP speed
tests adds `"udp": {"port": N, "key_id": N, "time": N}`: the node's port for them
on that host, the key ID the session's PDUs name, and the node's clock in Unix
seconds at the grant; a node that takes none grants TCP, without `udp`. A grant may add
`"tcp_congestion": "<name>"`, the node's TCP congestion control where it can tell. When the node offers load but cannot grant it now, the
session is still created and `load` holds only `{"refused": "busy" | "quota",
"retry_after_s": N}`: `busy` when another session holds the node's load slots,
`quota` when the invite has used its daily traffic, retrying after the next UTC
midnight. A node or invite that offers no load omits `load`.

A `ports` session granted a `port_rate` also carries
`"ports": {"port": N, "exclude_tcp": [[lo, hi], …], "exclude_udp": [[lo, hi], …]}`:
the port that takes probes, on the host the session was opened on, and for each
protocol at most 64 ranges of ports that do not reach it — the node's own ports and
those its operator excluded. Every other port of that protocol does. A node or
invite that offers no port checks omits `ports` and grants `port_rate` 0.

A `nat` session granted a rate also carries
`"nat": {"port": N, "alt": "ip:port", "mss": N, "downs": 64, "filters": 4}`: `port`
is a second UDP port on the host the session was opened on (the node's UDP speed
test port), `alt` the node's alternate address of the session's family, both
omitted when the node has none; `mss` is the MSS option of the SYN of the
connection this request came over, as it reached the node, omitted when unknown;
`downs` and `filters` are how many size probes back and filter requests the node
will answer ([NAT tests](#nat-tests-udp)).

### `POST /v2/sessions/{session_id}/callback`

The token that opened a live `nat` session asks the node, once, to call back to
the IP the session was opened from:

```json
{"port": 40001}
```

The request must come from that IP (`403 auth` otherwise), and a session gets one
(`429 quota` after). The node connects to that IP and port over TCP, trying twice
for 3 s each, and on connecting writes the 32-byte token (HKDF-SHA256 of the
session secret, empty salt, info `CVN1 callback`) and closes; it also sends the
token in three UDP datagrams, 0.3 s apart, from its STAMP port. `200 OK` once it has
done both:

```json
{"tcp": "connected", "udp": 3}
```

`tcp` is `connected`, `refused` (a reset), `timeout`, `unreachable` (ICMP) or
`failed`; `udp` is how many datagrams went out.

### `GET /v2/sessions/{session_id}/idle`

The token that opened a live `stability` session can read its idle measurements.
A different session type returns `400 bad_request`. A successful response looks like this.

```json
{
  "client": "203.0.113.7:51234",
  "tcp": [{"seq": 3, "idle_ms": 60000, "probe_sent_ms": 1765000000000, "outcome": "acked"}],
  "udp": [{"seq": 5, "idle_ms": 30000, "requests": 1, "probes_sent": 3,
           "first_sent_ms": 1765000000000, "last_sent_ms": 1765000002000}]
}
```

`client` is the source address and port of this GET. Each array is sorted by
`seq` and is empty until the node accepts a measurement. Send times are Unix
milliseconds on the node's clock, zero until a probe has been sent. TCP outcomes
are `pending`, `acked`, `reset` (while sending the probe or waiting for its ACK),
`silent` (the ACK wait expired) or `closed`. UDP counts accepted requests and
probes sent. The records last until the session ends.

### `DELETE /v2/sessions/{session_id}`

Ends a session created with the same token. Its data-plane connections receive
`CLOSE(session_ended)`. `200 OK` returns `{"node": {…}}` with the load afterwards,
and for a session that had a STAMP or echo grant,
`"stamp": {"received": N, "over_rate": N, "other_addr": N}`: the authenticated
packets the reflector answered, and those it dropped for exceeding the granted
rate or for coming from another source address. For echo, `other_addr` counts
requests from an IP other than the one that opened the session, and so it does
for NAT datagrams. For
`tcp-capacity`, `listen_drops` is the increase in the Linux TCP listen drop
counter between session creation and DELETE. It counts drop events across all
listeners in the node's network namespace.
A value of zero means the counter held steady. The node omits the field if
either reading is unavailable. A `tcp-capacity` session also gets
`refused_unproven`: the connections from the session's IP that the node closed
on arrival because that IP already held its allowance of connections awaiting a
HELLO (three seconds of the session's dial rate on top of the per-address limit).

A session that had a load grant also gets
`"load": {"sent": N, "received": N, "lag_ticks": N, "lag_over": N}`: the
body bytes the load endpoints sent and received, and how often the node's 10 ms
timer woke during the session and woke more than 10 ms late; once a download
named its phase, `"download": {"<phase>": {"sent": N, "resent": N}}` (below); and
for UDP speed tests `"udp": [...]`, one object a test in the order they ran
([below](#udp-speed-tests)). A
session granted port probes gets
`"ports": {"tcp_replies": N, "udp_replies": N, "over_rate": N, "other_addr": N}`:
the probes answered over each protocol, those refused for exceeding the granted
rate, and UDP ones dropped for coming from another source address.

### Load endpoints

Under `/v2/sessions/{session_id}`, on the same TLS port. Each request carries the
token of the invite that created the session, which must hold a live load grant;
anything else is `404` with `bad_request`. These requests are not subject to the
control plane's per-address request limit; failed ones are.

| Request | Answer |
|---|---|
| `GET …/load/small` | `200`, one byte, `application/octet-stream`; at most 200 a second per session |
| `GET …/load/large` | `200`, `application/octet-stream`, sent until the session's load budget is spent, then ended normally. With `?phase=<name>` (1 to 16 lowercase letters), what the request's connection sent and sent again is added to that phase's counts when the response ends: TCP data segments as Linux counts them or packets as macOS does, nothing elsewhere; QUIC packets sent and declared lost. A session's first 4 names are counted |
| `POST …/load/upload` | `200` at once; the body is read and discarded, and the response carries 8-byte big-endian totals of body bytes read so far — one at once, then one at least every 50 ms while reading, and a last one when the body ends. Once the budget is spent the node stops reading and the response ends before the body does |

Every body byte in either direction counts against `load_bytes`. The node serves
no `/.well-known/nq` configuration (draft-ietf-ippm-responsiveness §8.1): its
endpoints belong to invited sessions. So that load does not delay the probes
that share its connections, the node's HTTP/2 interleaves streams instead of
serving them one after another, advertises the smallest frame size (16 KiB),
writes downloads one frame at a time, and on Linux and macOS keeps at most 5 ms of
a download's throughput unsent in the kernel. Its receive window is 16 MiB per
stream and per connection.

### HTTP/3

The node's QUIC port serves only the three load endpoints above, over HTTP/3 (QUIC
version 1, ALPN `h3`, TLS 1.3 with the same certificate and pin). It completes a
handshake only for a source address holding a live load session granted over
HTTP/3, and holds at most that address's granted `load_connections` plus 8
connections from it at once — counted from the first Initial until the connection
closes, the 8 leaving room for closes still queued behind the load. A connection
beyond that is refused before its handshake completes. Above 50 new handshakes a second from one address it
asks for a Retry first. Its handshake timeout is 15 s; its receive window is
16 MiB per stream and per connection. It offers no 0-RTT, no datagrams and sends
no keepalive. Requests carry no `Priority` header, and streams of one connection
are served interleaved.

### Refusals

Every refusal is `{"reason": "…", "retry_after_s": N, "message": "…"}`; `message` is
at most 256 bytes and only explains.

| Status | `reason` | Meaning |
|---|---|---|
| 400 | `bad_request` | Body malformed or out of range, or unsupported check |
| 401 | `auth` | Token unknown or revoked |
| 404 | `bad_request` | No such session for this token |
| 429 | `quota` | The invite has its maximum number of sessions, or too many requests from this address |
| 503 | `busy` | The node has its maximum number of sessions, or is shutting down |

## Data plane

Each live `tcp-capacity` session adds three seconds of its granted dial rate
to the allowance for unproven connections from the IP that opened it. These
connections occupy that allowance until TLS or HELLO completes. HTTPS also has
a separate cap checked at the first TLS byte.

All integers are big-endian. The client opens with a fixed 56-byte HELLO:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `CVD2` |
| 4 | 1 | Version, `1` |
| 5 | 1 | Type `0x01` |
| 6 | 2 | Reserved, `0` |
| 8 | 16 | Session ID |
| 24 | 16 | Nonce, random per connection |
| 40 | 16 | First 16 bytes of HMAC-SHA256(secret, `"CVD2 hello"` ‖ version ‖ session ID ‖ nonce) |

After the HELLO both sides send frames: type (1 byte), payload length (2 bytes),
payload. Each type has exactly one payload length; any other type or length closes
the connection.

| Type | Direction | Payload | Meaning |
|---|---|---|---|
| `0x02` ACCEPT | node → client | idle timeout ms (4) | Admitted |
| `0x03` REJECT | node → client | reason (1), retry after s (2) | Refused; the node closes |
| `0x10` PING | client → node | sequence (8) | Heartbeat |
| `0x11` PONG | node → client | sequence (8) | Echo of the PING's sequence |
| `0x20` PROBE | node → client | sequence (8) | Sent after the silence requested by IDLE, with its sequence |
| `0x21` PROBE_ACK | client → node | sequence (8) | Acknowledges the matching PROBE within 30 s |
| `0x22` IDLE | client → node | sequence (8), idle ms (4) | Requests one idle probe on this connection |
| `0x30` CLOSE | either | reason (1), retry after s (2) | Closing, with the reason |

| Reason | Name | Sent when |
|---|---|---|
| 1 | `busy` | The node has its maximum of live connections |
| 2 | `quota` | The session has no connection available for admission or replacement, exceeds its dial rate, or the IDLE request exceeds its limits |
| 3 | `auth` | Unknown or expired session, or a HELLO whose MAC does not verify |
| 4 | `version` | The HELLO's version is not supported |
| 5 | `idle_timeout` | Nothing arrived for the granted idle period |
| 6 | `session_ended` | The session expired or was ended |
| 7 | `shutting_down` | The node is stopping |
| 8 | `replaced` | The session had its granted live connections and a new one took this one's place |

A session at its granted live connections still admits a new connection: it takes
the place of the session's connection the node heard from longest ago, which gets
`CLOSE(replaced)`. A connection a middlebox dropped without a word looks live to the
node until its idle timeout, and would otherwise hold its place until then.
An unfinished IDLE measurement is exempt from replacement, including while
waiting for PROBE_ACK. If every place is protected, a new HELLO gets `REJECT(quota)`.

After ACCEPT a client in a `stability` session may send IDLE once on a connection.
The node waits the requested time from the last complete frame it received,
sends PROBE, then waits up to 30 s for the matching PROBE_ACK. After the ACK the
connection resumes ordinary operation. A second IDLE closes the connection.
The interval must be at least 1000 ms and leave 30 s within the granted idle
timeout. An interval outside those bounds or a 65th measurement in a session
gets `CLOSE(quota)`.

A client must not count a REJECT or a CLOSE as a network failure: the node said
why. The node sends nothing before the HELLO and nothing unprompted afterwards
except CLOSE and PROBE.

## STAMP (UDP)

The node is a stateful STAMP reflector (RFC 8762) in authenticated mode with the
session-sender identifier of RFC 8972. Sender and reflector packets are both 112
bytes and carry no TLVs:

| Offset | Size | Sender packet | Reflector packet |
|---|---|---|---|
| 0 | 4 | Sequence number, from 0 | The reflector's own sequence number, from 0 per session |
| 16 | 8 | Timestamp T1 | Timestamp T3, just before sending |
| 24 | 2 | Error estimate | Error estimate |
| 26 | 2 | SSID | SSID |
| 32 | 8 | — | Receive timestamp T2 |
| 48 | 4 | — | The sender's sequence number |
| 64 | 8 | — | The sender's timestamp |
| 72 | 2 | — | The sender's error estimate |
| 80 | 1 | — | The sender's TTL, `0` (not read) |
| 96 | 16 | HMAC | HMAC |

All other bytes are zero. Timestamps are NTPv4 64-bit; the error estimate is
unsynchronized, NTP format, one second. The HMAC is HMAC-SHA-256 over bytes 0–95,
truncated to 16 bytes, keyed with HKDF-SHA256 of the session secret with info
`connverifier stamp v1` (32 bytes).

The reflector answers a packet only when its SSID names a live session, its HMAC
verifies, it comes from the source address of that session's first authenticated
packet, and it fits the granted rate (a token bucket holding one second's worth).
Everything else is dropped without an answer. The reply has the length of the
request.

## HOLD (UDP)

A `stability` session with a STAMP grant uses the same UDP port and SSID to
measure idle mappings. A `udp-capacity` session uses its SSID on that port for
immediate echo replies. Every HOLD datagram is 64 bytes, with big-endian integers.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `CVH1` |
| 4 | 1 | Kind 1 idle request, 2 acknowledgement, 3 probe, 4 echo request, 5 echo reply |
| 5 | 1 | Reserved, zero |
| 6 | 2 | Session's granted SSID |
| 8 | 4 | Mapping sequence assigned by the client |
| 12 | 4 | Idle interval in milliseconds. Must be zero for both echo kinds |
| 16 | 16 | Source IP seen by the node, IPv4 in IPv4-mapped IPv6 form. Zero in requests |
| 32 | 2 | Source port seen by the node. Zero in requests |
| 34 | 14 | Reserved, zero |
| 48 | 16 | First 16 bytes of HMAC-SHA256 over bytes 0–47 |

Both keys are 32 bytes from HKDF-SHA256 of the session secret with an empty
salt. Kinds 1–3 use info `CVH1 hold`. Kinds 4–5 use `CVH1 echo` (`EchoKey`).
For idle measurements the node accepts up to 32 distinct sequences per session
and up to four authenticated requests per sequence, including the first. The
interval must be at least 1000 ms and leave 10 s within the granted idle timeout. Invalid or
excess requests are dropped silently. HOLD has its own limits and counters.

Each accepted request gets an acknowledgement of the same size at its observed
source address and port. A retry updates that destination and restarts the
interval from receipt. When it elapses, the node sends three probes one second
apart to the most recent authenticated request's source. The acknowledgement
and probes echo the sequence and interval and report that source. A retry
reschedules only the probes still due. Ending the session cancels them.

For echo, the node authenticates kind 4 with the live session's echo key and
checks the source IP against the control connection. Any source port on that IP
is allowed. A token bucket holds one second of the granted echo rate. Each
accepted request gets one immediate kind 5 reply with the same SSID and sequence
and the observed source IP and port. The node sends the reply to that address
and port. All mappings share the session's rate bucket and counters. Only echo
requests are answered under this SSID.

## NAT tests (UDP)

A `nat` session uses its SSID for NAT datagrams on three node sockets: the STAMP
port, the UDP speed-test port (`nat.port`) and, when the node has one, its
alternate address (`nat.alt`). Every datagram is a 64-byte header, big-endian,
followed only in kinds 5 and 8 by zero bytes up to its `size`.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `CVN1` |
| 4 | 1 | Kind (below) |
| 5 | 1 | Via: the node socket a reply or probe left from — 0 STAMP port, 1 second port, 2 alternate address. Zero otherwise |
| 6 | 2 | Session's granted SSID |
| 8 | 4 | Sequence assigned by the client |
| 12 | 2 | Size in bytes of UDP payload, kinds 5–8. Zero otherwise |
| 14 | 2 | MTU, kind 8: the least next-hop MTU of the ICMP too-big messages the node has seen toward the session, 0 for none, 65535 when it cannot see them. Kind 6: the size with IP header of the probe's largest fragment when it arrived in fragments, 0 when it arrived whole, 65535 when the node cannot tell. Zero otherwise |
| 16 | 16 | Source IP seen by the node, IPv4 in IPv4-mapped IPv6 form, kind 2 only |
| 32 | 2 | Source port seen by the node, kind 2 only |
| 34 | 14 | Reserved, zero |
| 48 | 16 | First 16 bytes of HMAC-SHA256 over bytes 0–47 |

The key is 32 bytes from HKDF-SHA256 of the session secret, empty salt, info
`CVN1 nat`. A datagram whose unused fields, reserved bytes or padding are not zero
is dropped.

| Kind | Direction | Meaning |
|---|---|---|
| 1 map request | client → any of the three sockets | |
| 2 map reply | node → the request's source, from the socket it arrived on | Via and the source the node saw |
| 3 filter request | client → STAMP port | The node sends three rounds of kind 4, 0.3 s apart, from each of its sockets to the request's source |
| 4 filter probe | node → the request's source | Via: the socket it left from |
| 5 size probe | client → STAMP port, `size` bytes, DF | |
| 6 size acknowledgement | node → the probe's source | `size`: the payload the probe arrived with; `mtu` as above |
| 7 size request | client → STAMP port | Asks for kind 8 of `size` bytes |
| 8 size probe back | node → the request's source, `size` bytes, DF | `mtu` as above |

The node answers only datagrams from the IP that opened the session, from any
port; others count in `other_addr`. A token bucket of one second of the granted
rate (`stamp_rate`, at most 50 a second for `nat`) covers all three sockets; what
exceeds it counts in `over_rate`. Kinds 3, 5 and 7 are answered only on the STAMP
port. A session gets at most 64 of kind 8 (`nat.downs`) and 4 filter requests
(`nat.filters`). Only kind 8 is larger than its request: at most 1472 bytes for
64, toward the session's own IP.

The node sends from its STAMP socket with DF at full size whatever path MTU its
host has learned (Linux `IP_PMTUDISC_PROBE`), so kind 8 measures the path; on
Linux it keeps the ICMP too-big messages those draw (`IP_RECVERR`) for the `mtu`
field, and has the kernel report the largest fragment of each datagram it
reassembles (`IP_RECVFRAGSIZE`, Linux 4.10) for kind 6's.

## UDP speed tests

A session granted `udp` runs UDP speed tests against the node's port for them: the
UDP Speed Test Protocol of RFC 9946, protocol version 20, with its PDUs, key
derivation and digests unchanged. The shared key (the RFC's key-derivation key) is
HKDF-SHA256 of the session secret with info `connverifier udpstp v1`, 32 bytes;
the key ID is the grant's.

The node answers a Test Setup Request only when its key ID names a live session
with a `udp` grant, its digest verifies under that session's key, and it comes
from the address the session was opened from. A request that passes these but
cannot be served gets a Setup Response saying why, as the RFC lists them; every
other datagram is dropped unanswered. Beyond the RFC, the node requires and does
the following:

| | |
|---|---|
| Test port | The Setup Response's `testPort` is this same port: a test stays on it, told apart by the client's address and port, instead of moving to an ephemeral one. The Null Request is still sent |
| Authentication | Mode 2 only: Status PDUs carry a digest too. A PDU's time must be within 5 s of the node's clock; a client stamps its PDUs with the grant's `time` plus the seconds since |
| Datagrams | Neither jumbo nor 1500-byte sizes: a request with either modifier is refused. IP packets are at most 1250 bytes; a rate's sizes are IPv4's, and over IPv6 the sender takes 20 bytes off each datagram |
| Connections | One (`mcCount` 1, `mcIndex` 0), and one test at a time per session: a Setup Request during a test gets no answer. A session runs at most 8 tests |
| Activation | The direction is the client's. A feedback interval of 20 to 250 ms, a sub-interval from twice that to 10 s and a test of 1 to 10 s are granted as asked, anything else replaced by 50 ms, 1 s and 10 s. The search always uses algorithm B with RFC 9097's defaults, one-way delay variation, and loss as the only sequence error; it starts at the first row, and a fixed rate is never granted |
| Duration | The node stops a test half a sub-interval after its time, repeats the stop in every PDU until the client confirms, and ends it 3 s later regardless |
| Silence | A set-up test not activated within 3 s is dropped. A sending node that gets no valid Status PDU for 1 s sends nothing, and steps its rate down when feedback is overdue (RFC 9097, section 8.1); a test whose client is silent for 3 s ends |
| Budget | Every Load PDU's UDP payload, in either direction, counts against the session's `load_bytes`. When it is spent the node stops the test; the PDUs that say so are not counted |

Each object of a `DELETE` answer's `udp` list is one test: `"upstream": true` when
the client sent; for a test the node sent, `offered` and `sent`, the IP bytes its
rates asked for and those that left, `refused`, the datagrams its system would not
take or made it wait for (on Linux, the host's UDP send errors meanwhile, on any
socket), and `late`, the bursts that left more than a millisecond late; for one it
received, `received`, the IP bytes, and `dropped`, the UDP datagrams its host
dropped for full receive buffers meanwhile on any socket, with `dropped_known`
true where the host can count them. `ended` is absent for a test that ran its
time, else `budget`, `timeout` (the client went silent) or `session` (the session
ended first).

## Port probes

A port probe and its reply are 56 bytes each, over TCP or in one UDP datagram:

| Offset | Size | Probe | Reply |
|---|---|---|---|
| 0 | 4 | Magic `CVP1` | Magic `CVP1` |
| 4 | 1 | Version, `1` | Version, `1` |
| 5 | 1 | Type `0x01` | Type `0x02` (answered) or `0x03` (over the granted rate) |
| 6 | 2 | The port the client sent it to | The destination port the node saw: for TCP the connection's original one, for UDP the probe's own |
| 8 | 16 | Session ID | Byte 8: flags, bit `0x01` set when the probe came from the address the session was opened from; the rest `0` |
| 24 | 16 | Nonce, random per probe | The probe's nonce |
| 40 | 16 | First 16 bytes of HMAC-SHA256 over bytes 0–39 | The same, over the reply |

The key is HKDF-SHA256 of the session secret with info `connverifier ports v1`
(32 bytes).

Over TCP the client connects to a port, sends a probe and reads the reply; the
node reads the probe within 5 seconds of accepting, answers once, and closes
5 seconds later if the client has not. A probe that does not name a live session
with a ports grant, or does not verify, gets no reply. The node answers a UDP
probe only when it names a live session, verifies, comes from the source address
of that session's first verified UDP probe and fits the granted rate; it replies
from the address the probe arrived at, with the length of the probe. Probes over
the rate get a `0x03` reply over TCP and none over UDP.

`GET /v2/sessions/{session_id}/ports/udp`, with the token that created the session,
answers `200` with 16384 bytes of `application/octet-stream`: the verified UDP
probes the node received, by the port they name, first from the session's UDP
source address, then from any other — two bitmaps of 65536 bits, port `p` being
bit `0x80 >> (p % 8)` of byte `p / 8`.

The node takes probes only on Linux, where it can read the original destination of
a redirected TCP connection. `serve -print-ports-rules` prints the nftables rules
that redirect every other TCP and UDP port of the host's own addresses to the
probe socket; only new flows addressed to the host match.

## Limits

| Limit | Default | Set by |
|---|---|---|
| Live data-plane connections on the node | 20 000 (macOS: at most its network flows per program less 1 664) | `serve -max-conns` |
| Sessions on the node | 64 | `serve -max-sessions` |
| Sessions per invite | 2 | `invite create -max-sessions` |
| Live connections per session | 20 000 | `invite create -max-connections` |
| New connections per second per session | 1 000 | `invite create -max-dial-rate` |
| Session length | 24 h | `invite create -max-duration` |
| Idle period a session may ask for | 1 h | `invite create -max-idle` |
| STAMP packets per second per session | 100 | `invite create -max-stamp-rate` |
| Sessions with load at once on the node | 1 (0: no load offered) | `serve -max-load-sessions` |
| Load traffic per session | 10 000 MB (0: no load) | `invite create -max-load-mb` |
| Load traffic per invite per UTC day, kept across restarts of the node | 100 000 MB | `invite create -max-load-mb-per-day` |
| Load connections per session, TCP or QUIC | 48 | `invite create -max-load-connections` |
| Port probes per second per session, TCP and UDP together | 500 (0: no port checks) | `invite create -max-port-rate` |
| Port probe socket, TCP and UDP | off | `serve -listen-ports`; `serve -ports-exclude` (`22`) names the host's other services |
| HTTP/3 port | the TCP port + 1 (`off`: none) | `serve -listen-quic`; `serve -quic-port` sets the port granted, behind a port mapping |
| UDP speed test port | the TCP port + 2 (`off`: none) | `serve -listen-udpstp`; `serve -udpstp-port` sets the port granted, behind a port mapping |
| UDP speed tests per session | 8, one at a time, each at most 10 s | fixed |
| NAT datagrams per second per `nat` session, all three sockets | 50 | fixed, within `invite create -max-stamp-rate` |
| Size probes back, filter requests and callbacks per `nat` session | 64, 4 and 1 | fixed |
| Alternate address for NAT tests | none | `serve -listen-alt`, one per family, on the `-listen` port + 3 unless it names one |
| Connections not yet past TLS or HELLO | 32 per address, 1 024 in total, plus the load connections of the address's live load sessions and three seconds of dial rate per live `tcp-capacity` session from that address | fixed |
| Control-plane connections, counted from their first TLS byte; one beyond is closed before its handshake completes | 8 per address, 512 in total, plus the load connections of the address's live load sessions | fixed |
| Control-plane requests | 10 per second per address; load requests of a live load session are not counted | fixed |
| Port probe connections not yet past their probe | 32 per address, 1 024 in total, plus 3 seconds of the granted rate for an address a live session's probes came from; apart from the counts above | fixed |
