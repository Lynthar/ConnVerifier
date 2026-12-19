# `cloudflare` — TCP goodput to Cloudflare

Method version **2**.

## 1. Question

How much HTTP payload can four parallel connections deliver between this host
and Cloudflare, downstream and upstream, on one address family?

## 2. Out of scope

The result describes the path to Cloudflare's anycast service. It does not
locate a bottleneck or measure another application's latency under load.

## 3. Procedure

### When the test runs

Select the test with `-cloudflare` or by including `cloudflare` in `-only`.
The flag also selects it when `-only` lists other checks. Set
`CONNVERIFIER_CLOUDFLARE_TOKEN` to your Cloudflare Network Quality account
token. Selecting the test without a token exits with status 2 before any checks run.

The shared load confirmation gives the traffic estimate and explains which
account records the test. Confirm in the terminal or supply `-yes`, which is
required for a non-interactive run. Cloudflare runs after the node checks and
ndt7, IPv4 before IPv6 unless `-family` selects one. Each test waits for the
preceding load to drain.

### Measurement

Resolve `t0` through `t3.speed.cloudflare.com` on the requested address family.
Use one HTTP/1.1 connection per hostname and send the account token as an HTTPS
bearer credential on every request. Redirects end the request.

For 10 s, each connection repeatedly requests `/__down?bytes=25000000`.
At the deadline, stop reading and cancel outstanding downloads. Then open four
upload connections. Each posts random binary data to `/__up?bytes=N`, starting
at 1 MB. A request completed in less than 0.5 s doubles that connection's next
body, up to 25 MB. Stop starting requests at 10 s. An outstanding upload may
finish until 15 s from the start of the upload phase.

## 4. Definitions

Download goodput divides all response-body bytes read by the interval between
the first and last payload reads across the flows. Upload goodput divides
completed request-body bytes by the interval from the first request sent to
the last completion. Completion requires the full body write and a 2xx response.
An unfinished upload contributes zero bytes. An opened flow has received HTTP
response headers.

## 5. Validity

Sample the host timer, process CPU and interface counters separately for each
direction. Subtract the check's own TCP traffic from interface traffic in the
loaded direction. Missing counters or zero own traffic leave that comparison
unknown. CPU use within half a core of the available cores adds a note.

## 6. Influences

TCP startup contributes to the average. Anycast routing, the selected data
center and a terminating proxy can affect the observed rate. Cloudflare's
reported RTT describes the test connection. A proxy on this network that answers the handshake itself, such as one on the
router, can hide behind the server's own minimum RTT when its exit is near the
server. When the run measured the gateway on the same family, a shortest handshake
of at most 2 ms and at most twice the gateway's shortest round trip is taken as
answered on this network.

## 7. Statistics

Report whole-transfer averages in decimal Mbit/s and the shortest local TCP
handshake. From each flow's last response, take the `cfL4` minimum RTT and the
packet counters in `Server-Timing`. Report the smallest available server RTT
and the sum of retransmissions divided by the sum sent, using only complete
counter pairs with a positive denominator. Retransmissions cluster, so their
share has no confidence interval. Compare the shortest local handshake with the
smallest reported server RTT across all download and upload connections.

## 8. Data

Cloudflare sees the source IP and records the test under the token's account.
The local result can include its data center code, city and country. Sharing
removes these and the hostname while retaining the Cloudflare source and
numeric measurements. The result omits the Authorization and client-IP headers.
[Cloudflare Network Quality](https://developers.cloudflare.com/network-quality/).

## 9. Verification

In-memory HTTPS servers exercised request sizes, timing, cancellation, error
responses and missing or partial timing headers. Between Linux network
namespaces, a stand-in for the four endpoints behind a 100 Mbit/s downlink and a
20 Mbit/s uplink gave both directions above 90% of the shaped rate and an upload
no higher than it, `PASS`; its 401 and 429 answers gave their errors.
Measurements against Cloudflare's service are pending.

## Status rules

| Condition | Status | Effect |
|---|---|---|
| Cloudflare was not selected | `SKIP` | No test on this family |
| This host has no outbound route on the family | `SKIP` | Report the missing route |
| Interrupted before download goodput is available, including during discovery | `INVALID` | Report interruption |
| Interrupted after download goodput is available | `WARN` | Keep measured rates |
| A test hostname has no usable address on this family | `ERROR` | Report discovery failure |
| HTTP 401, 403, 408, 413 or 429 in either direction | `ERROR` | Stop both directions and identify the token, source-IP, expiry, body-size or byte-budget error respectively |
| Neither direction yields a rate | `ERROR` | Give the first transfer failure when available |
| A request fails, or only one direction yields a rate | `WARN` | Keep available rates and omit an unavailable rate |
| A measured direction fails or is interrupted before 5 s | `WARN` | Lower bound for that direction |
| Fewer than four flows receive a response | `WARN` | Lower bound for the affected direction if measured |
| Over 5% of host timer wake-ups are more than 10 ms late | `WARN` | Lower bound for that direction |
| Other host traffic exceeds 10% of the check's own in the loaded direction | `WARN` | Lower bound for that direction |
| One positive RTT is at least twice the other and the difference exceeds 10 ms | `WARN` | Note possible TCP termination at a proxy. Keep the rate |
| The run measured the gateway on this family, and the shortest local handshake took at most 2 ms and at most twice the gateway's shortest round trip | `WARN` | Note that a device on this network answered the handshake. Keep the rates |
| Both rates are available and no warning condition applies | `PASS` | Report both rates |

## Method version changes

| Version | Change |
|---|---|
| 2 | A handshake about as fast as the gateway, measured in the same run, notes that a device on this network answered it, such as a proxy on the router whose exit is near the server, which the server's RTT does not show. |
| 1 | First version. |
