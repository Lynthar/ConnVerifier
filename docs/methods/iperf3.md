# `iperf3` — TCP throughput to a specified server

Method version **1**.

## 1. Question

What TCP rate does the receiver report when the installed iperf3 client uploads
to, then downloads from, the specified server on one address family?

## 2. Out of scope

ConnVerifier relays iperf3's measurements. It does not verify iperf3's method
or use the values to judge calls, games or downloads.

## 3. Procedure

Select `-iperf3 HOST[:PORT]`. The default port is 5201. Put an IPv6 literal
in brackets when specifying a port. Including `iperf3` in `-only` also requires
the server flag. Confirm the load interactively or supply `-yes`. Each family
uses about 2500 MB on a 1 Gbit/s line, with no byte cap or daily limit.

ConnVerifier neither downloads nor bundles iperf3 or accepts terms for the user.
It finds `iperf3` on PATH and reads its version with `--version`. On each
available family, IPv4 first unless `-family` selects one, it runs
`iperf3 -c HOST [-p PORT] -J -4|-6` for upload and adds `-R` for download.
Both tests use iperf3's defaults of one TCP stream and 10 s. The host and port
are separate arguments. Each child receives empty stdin.

## 4. Definitions

Both rates come from `end.sum_received.bits_per_second`. The receiver is the
server during upload and the client during download. Retransmissions come from
the sender's `end.sum_sent.retransmits` in each direction.

## 5. Validity

Each direction must finish within 40 s and return a valid final JSON result.
Stdout is limited to 4 MiB and stderr to 64 KiB per process. Missing measurements
stay absent. Numeric measurements must be finite and nonnegative. The first
failed direction ends the check.

## 6. Influences

Each family runs after the preceding load has drained, including an Ookla test
if selected. The external process runs alone. ConnVerifier cannot count the
child's traffic or estimate other host traffic during the test. Client and server
CPU percentages describe utilization during each direction.

## 7. Statistics

Divide the receiver's bits per second by one million for decimal Mbit/s.
Retransmissions are counts. CPU totals come from `host_total` and `remote_total`
in `end.cpu_utilization_percent`. None of these values changes the status.

## 8. Data

Test traffic goes only to the specified server. The local result retains that
host and port, the tool name and version, and the measurements. Local endpoint
addresses and ports from the JSON are discarded. Sharing replaces the server
address with a placeholder and keeps the tool identity. The child inherits
neither the node invite nor the Cloudflare token.

## 9. Verification

The parser was checked against iperf 3.22 JSON captured on loopback in both
directions, and against its connection-refused and server-busy output. A
stand-in executable exercises argument passing, limits and interruption.
Between Linux network namespaces, behind a 100 Mbit/s downlink and a 20 Mbit/s
uplink, the reported rates came within 1% of a separate `iperf3 -J` run straight
after (within 6% in one of two runs), and a server busy with another client gave
the busy error.

## Status rules

| Condition | Status | Effect |
|---|---|---|
| Not selected | `SKIP` | Leave the tool idle |
| Server has no address on this family | `SKIP` | Report the unavailable family |
| iperf3 missing or version signature unrecognized | `SKIP` | Suggest installing it with the package manager |
| User interrupts | `INVALID` | Stop the process |
| Time or output limit exceeded | `ERROR` | Stop the process |
| Server reports it is busy | `ERROR` | Identify the busy server |
| Either process fails, reports another error or returns invalid JSON or an invalid result | `ERROR` | Report the failure, including iperf3's diagnostic when available |
| Both processes succeed with valid results | `PASS` | Report the available measurements |

## Method version changes

| Version | Change |
|---|---|
| 1 | First version. |
