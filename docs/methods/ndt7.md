# `ndt7` — single-connection TCP goodput

Method version **2**.

## 1. Question

How much application payload can one TCP connection deliver from this server to
this host, and how much can a second connection deliver on the way back? Each
address family has its own result.

## 2. Out of scope

This measures the path to the selected server. Aggregate capacity across
parallel flows, the location of a bottleneck and the delay another application
experiences under load are outside its scope.

## 3. Procedure

### When the test runs

Select M-Lab with `-mlab` or by including `ndt7` in `-only`. Select a custom
server with `-ndt7-server URL`. Either server flag adds ndt7 even when `-only`
lists other checks. The traffic estimate and, for M-Lab, the privacy notice
appear before the shared load confirmation. A non-interactive run requires
explicit selection and `-yes`.

In a terminal, a default check without a node invite offers M-Lab separately,
including when started with no command. It asks before any measurement, even
with `-yes`. Answer yes to run ndt7 or decline to continue with the local checks.
The answer applies to this run only.

For non-interactive M-Lab tests, each address family counts once toward a
limit of four tests in a rolling 24 hours. The count uses the start times of
locally saved runs and includes failed tests. Skipped checks and custom servers
do not count. Saving is required when a non-interactive M-Lab test will run, so
omit `-no-save`. Randomize the start time when scheduling tests with cron.

### Measurement

Run after the node checks, IPv4 before IPv6 unless `-family` selects one.
Wait for the previous load to drain before starting the next family.

For an M-Lab test, request the nearest ndt7 servers from Locate v2 just before
testing a family. Allow 10 s per Locate request, including redirects and reading
the response body. If the TCP dial fails, ask once more over
either family. Try up to four candidates in order, using their signed download
and upload URLs. Locate tokens last 60 s. Refresh the list before trying another
candidate if the list is over 55 s old. A custom `ws://` or `wss://` origin
supplies both endpoints directly.

Every test connection uses the requested family. Upgrade an HTTP/1.1 connection
to WebSocket with the ndt7 subprotocol `net.measurementlab.ndt.v7`. Each
upgrade has a 10 s deadline covering TCP, TLS and the HTTP response. After the
first successful upgrade, receive binary payload, then open one upload connection
to the same server. The upload sends random payload starting at 8 KiB per message
and grows the message size as data is sent, up to 16 MiB. Each transfer ends on
server close, a local limit of 13 s from upgrade or 3 GB of payload, whichever
comes first. The client answers pings and requests a normal close at either limit.

## 4. Definitions

Download goodput uses all binary payload bytes received divided by the time
from the first payload byte to the last. Upload goodput uses
`TCPInfo.BytesReceived` divided by `TCPInfo.ElapsedTime` (microseconds) in the
last accepted upload measurement. The TCP byte count includes WebSocket framing
and, on encrypted connections, TLS overhead. A message is accepted when its
`Test` is absent or matches the direction and its `Origin` is absent or `server`.

A missing counter, zero elapsed time, or a count above 101% of the locally
written payload plus 64 KiB leaves upload goodput, byte count and duration
unavailable. Transfer duration is measured separately from upgrade until payload
transfer stops at a local limit, on interruption or failure, or when the client
reads the server's close.

## 5. Validity

Sample the host timer, process CPU and interface traffic separately during each
transfer. The timer wakes every 10 ms. Other traffic is the interface byte count
less the check's own counted TCP traffic, in the loaded direction. The socket
estimate includes headers and acknowledgements. Missing counters or a zero
own-traffic delta leave this comparison unknown and add a note. Traffic on other
devices sharing the link is outside these counters. CPU use within half a core
of all the process can use adds a note.

For the download, divide `RWndLimited`, `SndBufLimited` and `BusyTime` by
`TCPInfo.ElapsedTime` from the same server message. Only the first two can
qualify the rate. A missing field or a zero elapsed time leaves its fraction
unknown. Compare the shortest local TCP handshake of the two connections with
the lower of the two server minimum RTTs: one handshake alone can carry an ARP
lookup or a lost SYN.

## 6. Influences

TCP startup is part of the measured interval. On a long path one short-lived
flow may still be accelerating when the server ends the test. The receive
window, the server's send buffer and other transfers can all limit the rate.
A proxy that terminates TCP can make the measurement describe the segment from
the proxy to the server. A proxy on this network that answers the handshake itself, such as one on the
router, can hide behind the server's own minimum RTT when its exit is near the
server. When the run measured the gateway on the same family, a shortest handshake
of at most 2 ms and at most twice the gateway's shortest round trip is taken as
answered on this network.

## 7. Statistics

Goodput is a whole-transfer average in decimal Mbit/s, rounded to four decimal
places in JSON. The result includes the shortest local TCP handshake and, where
reported, each connection's latest and minimum server RTT. The download
retransmission share is `BytesRetrans / BytesSent`. Retransmissions cluster,
so the share carries no confidence interval. Each direction carries its own
`at_least` flag when a lower bound applies.

## 8. Data

M-Lab sees the tester's public IP address and permanently publishes it with the
test time and measurements under CC0. A custom test contacts the supplied server
directly. [M-Lab privacy policy](https://www.measurementlab.net/privacy/).

The local result keeps the server hostname, reported city and country, and each
connection's test UUID and reported counters. Signed URLs and the client's public
IP address are excluded. The shared copy replaces the hostname, removes the
location and UUIDs, and preserves the source (`mlab` or `custom`).

## 9. Verification

In-memory Locate and ndt7 servers exercise discovery, the WebSocket protocol,
directional accounting, fallback, errors and cancellation. Synthetic checks
exercise the status thresholds.

Between Linux network namespaces, against M-Lab's `ndt-server` v0.26.1 with a
100 Mbit/s downlink, a 20 Mbit/s uplink and a 20 ms round trip, both directions
came within 2.5% of M-Lab's reference client `ndt7-client` on the same path and
above 90% of the shaped rate, `PASS`. With 1% random loss each way the download
stayed within 2% of the reference client; the upload, sent by this host's TCP,
varied from run to run by up to a quarter for both clients, so only its status
was compared. A 64 KiB receive buffer at 50 ms put the server's
`RWndLimited` at 28% of the transfer (0% on the clean path) and gave the
receive-window inference. A TCP-terminating relay with 40 ms behind it gave the
split-TCP inference (local handshake 0.13 ms, server minimum 40 ms); on the
clean path the two were 22.3 and 22.2 ms. Another transfer from this host gave
the other-traffic inference, and killing the server 3 s into the upload gave a
cut-short lower bound for the upload with the download intact. Measurements on
real paths are pending.

## Status rules

The `SKIP` rules apply before measurement. Every interruption during the check
adds a warning. Apply the `INVALID` rule first, then the
`ERROR` rules, then the `WARN` rules. Each lower bound applies to its own
direction. An unavailable rate is omitted.

| Condition | Check status | Effect on goodput |
|---|---|---|
| ndt7 was not selected, or the separate M-Lab offer was declined | `SKIP` | No test on this family |
| A non-interactive M-Lab test would exceed four tests in 24 hours, counting earlier families in this run | `SKIP` | Report the local limit |
| This host has no outbound route on the family, or the custom server has no address on it | `SKIP` | Report the missing route or address |
| Interrupted before download goodput is available, including during discovery | `INVALID` | Report the interruption |
| Interrupted after download goodput is available | `WARN` | Keep the available rates and report the interruption |
| Locate returns HTTP 204 | `ERROR` | Report unavailable capacity or an exhausted daily allowance |
| Locate fails to connect, returns another unsuccessful response or supplies no usable list | `ERROR` | Give the discovery error |
| Every candidate refuses the download upgrade | `ERROR` | Give the refusal, including the first error when several were tried |
| Neither direction yields a rate | `ERROR` | Give the first transfer error if one occurred |
| A connection fails after yielding a rate, or only one direction yields a rate | `WARN` | Keep the available rates |
| The server provides no usable upload receive count or elapsed time | `WARN` if download yielded a rate | Omit upload goodput and its two inputs |
| More than 5% of the host timer's wake-ups are over 10 ms late | `WARN` | Affected direction is a lower bound |
| Other host traffic exceeds 10% of the check's own traffic in the loaded direction | `WARN` | Affected direction is a lower bound |
| The payload byte limit is reached | `WARN` | Affected direction is a lower bound |
| A direction yields a rate but fails or is interrupted before 5 s of transfer | `WARN` | That direction's goodput is a lower bound |
| Download receive-window-limited time exceeds 20% of server TCP elapsed time | `WARN` | Download lower bound |
| Download send-buffer-limited time exceeds 20% of server TCP elapsed time | `WARN` | Download lower bound |
| Of the shortest local handshake and the lowest server minimum RTT, one is at least twice the other and the gap exceeds 10 ms | `WARN` | Note possible TCP termination along the path |
| The run measured the gateway on this family, and the shortest local handshake took at most 2 ms and at most twice the gateway's shortest round trip | `WARN` | Note that a device on this network answered the handshake. Keep the rates |
| Both directions yield a rate and no warning condition applies | `PASS` | CPU saturation alone adds a note |

## Method version changes

Changes to the estimator, transfer limits, validity thresholds or status rules
increase the method version.

| Version | Change |
|---|---|
| 2 | A handshake about as fast as the gateway, measured in the same run, notes that a device on this network answered it, such as a proxy on the router whose exit is near the server, which the server's RTT does not show. |
| 1 | First version. |
