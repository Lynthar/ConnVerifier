# `librespeed` — TCP goodput to a LibreSpeed server

Method version **2**.

## 1. Question

How much HTTP payload reaches this host over six download connections, and the
selected LibreSpeed server over three upload connections, on one address family?

## 2. Out of scope

The measurement covers this server and route. It does not locate a bottleneck
or characterize latency under load.

## 3. Procedure

### When the test runs

Select the public list with `-librespeed` or by including `librespeed` in
`-only`. Use `-librespeed-server URL` to select a custom backend, including
when both flags are given. Either flag adds the test when `-only` lists other
checks. Confirm at the shared load prompt or supply `-yes`, which is required
for a non-interactive run. Public server selection starts after confirmation.

For non-interactive use of the public list, this host allows four tests in
any 24-hour window. Each address family counts once. The count uses the start
times of locally saved runs, including failed public tests, and excludes
skipped checks and custom servers. Omit `-no-save` when a non-interactive
public test will run.

LibreSpeed follows the node checks, ndt7 and Cloudflare. Each test waits for
the preceding load to drain and runs on IPv4 before IPv6 unless `-family`
selects one.

### Measurement

Read the [public server list](https://librespeed.org/backend-servers/servers.php)
over either family as a JSON array of up to 64 KiB. Resolve each candidate on
the requested family.
Send three consecutive GET requests to its ping endpoint with a 2 s deadline
each. Time each request until its response headers arrive. Select the server
with the shortest successful round trip. Resolve the listed paths relative to
the server's backend directory.

A custom HTTP or HTTPS backend bypasses the list. Probe `garbage.php?ckSize=4`
and close the response after its headers. HTTP 404 selects a second probe at
`garbage?ckSize=4` and the corresponding `empty` upload endpoint.

Use separate HTTP/1.1 connections on the requested family. Six connections
repeatedly GET the download endpoint with `ckSize=100` for 10 s, then cancel
outstanding downloads. Three connections POST random binary bodies to the
upload endpoint. Each starts at 1 MB and doubles its next request after a
completion in less than 0.5 s, up to 20 MB. Start requests for 10 s and allow
outstanding uploads to finish until 15 s from the start of the upload phase.

## 4. Definitions

Download goodput divides all response-body bytes read by the span from first
to last payload across the flows. Upload goodput divides completed request-body
bytes by the span from the first upload request sent to the last completion.
Count the body only after a full write and a 2xx response. A flow counts as
opened once it receives response headers.

## 5. Validity

Sample the host timer, process CPU and interface counters per direction.
Subtract the check's own TCP traffic from the interface total in the loaded
direction. Unavailable counters or zero own traffic leave the comparison
unknown. CPU use within half a core of all available cores adds a note.

## 6. Influences

TCP startup, the server's capacity and its upload-size limit can influence
the average. A short ping selects for response time and says little about the
capacity of the selected server. A proxy on this network that answers the handshake itself, such as one on the
router, can hide behind the server's own minimum RTT when its exit is near the
server. When the run measured the gateway on the same family, a shortest handshake
of at most 2 ms and at most twice the gateway's shortest round trip is taken as
answered on this network.

## 7. Statistics

Report a whole-transfer average in decimal Mbit/s without an overhead correction.
Each direction carries its own lower bound where applicable. The shortest local
TCP handshake is reported separately.

## 8. Data

Public servers are run by volunteers. Each contacted server sees the source IP
and its logging practices are unknown. The client uses the list, ping and load
endpoints. It sends no telemetry and makes no client-IP lookup. The local result
can name the server and sponsor. Sharing removes both names and the hostname,
and preserves whether the source was public or custom.

## 9. Verification

In-memory HTTP and HTTPS backends exercised selection, directory resolution,
the PHP and Go endpoints, upload completion, deadlines and failures. Between
Linux network namespaces, a stand-in backend behind a 100 Mbit/s downlink and a
20 Mbit/s uplink gave both directions above 90% of the shaped rate and an upload
no higher than it, `PASS`; a public list that is not JSON gave its error, and a
backend whose `garbage.php` answers 404 was measured through `garbage`.
Measurements against live servers are pending.

## Status rules

| Condition | Status | Effect |
|---|---|---|
| LibreSpeed was not selected | `SKIP` | No test on this family |
| This host has no outbound route on the family, or the custom server has no address on it | `SKIP` | Report the missing route or address |
| A non-interactive public test would exceed four in 24 hours, counting earlier families in this run | `SKIP` | Report the local limit |
| Interrupted before download goodput is available, including during discovery | `INVALID` | Report interruption |
| Interrupted after download goodput is available | `WARN` | Keep measured rates |
| The list request fails, exceeds 64 KiB or supplies invalid JSON | `ERROR` | Identify the discovery error |
| No listed candidate has an address on this family, none that has one answers, or the custom backend probe fails | `ERROR` | Say which of the three |
| Neither direction yields a rate | `ERROR` | Give the first transfer failure when available |
| A request fails, or only one direction yields a rate | `WARN` | Keep available rates. An upload HTTP 413 identifies the server's body-size limit |
| No upload completes | `WARN` if download yielded a rate | Omit upload goodput |
| A measured direction fails or is interrupted before 5 s | `WARN` | Lower bound for that direction |
| Fewer than six download flows or three upload flows receive a response | `WARN` | Lower bound for the affected direction if measured |
| Over 5% of host timer wake-ups are more than 10 ms late | `WARN` | Lower bound for that direction |
| Other host traffic exceeds 10% of the check's own in the loaded direction | `WARN` | Lower bound for that direction |
| The run measured the gateway on this family, and the shortest local handshake took at most 2 ms and at most twice the gateway's shortest round trip | `WARN` | Note that a device on this network answered the handshake. Keep the rates |
| Both rates are available and no warning condition applies | `PASS` | Report both rates |

## Method version changes

| Version | Change |
|---|---|
| 2 | A handshake about as fast as the gateway, measured in the same run, notes that a device on this network answered it, such as a proxy on the router whose exit is near the server, which the server's RTT does not show. The public list is read over either family, as its host has no IPv6 address. |
| 1 | First version. |
