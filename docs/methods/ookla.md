# `ookla` — Ookla Speedtest CLI

Method version **1**.

## 1. Question

What download rate, upload rate and latency does the installed Ookla CLI report
to the server it selects?

## 2. Out of scope

ConnVerifier relays Ookla's measurements. It does not verify Ookla's method or
use these values to judge calls, games or downloads.

## 3. Procedure

Select `-ookla` or include `ookla` in `-only`. The load confirmation explains
where the data goes. Confirm interactively or supply `-yes`. Ookla determines
the traffic volume, typically 1–2 GB on a 1 Gbit/s line, with no byte cap.
The test runs once after the selected open-service checks, regardless of `-family`.

Install the official CLI yourself. ConnVerifier neither downloads nor bundles it.
Ookla's license covers personal, noncommercial use on one computer you own.
Review and accept the terms yourself by running `speedtest` before the first
test. ConnVerifier looks up `speedtest` on PATH and checks its `--version` output
for “Speedtest by Ookla” and the version number. It then runs
`speedtest --format=json --progress=no` with empty stdin and no acceptance flags.

## 4. Definitions

Each bandwidth value is in bytes per second. Divide by 125,000 to report decimal
Mbit/s. Idle latency and jitter come from `ping`. Loaded latency is the
interquartile mean (`latency.iqm`) in each direction, in milliseconds.
`packetLoss` is a percentage.

## 5. Validity

A successful exit and a JSON record of type `result` are required. Log records
can accompany it. Missing quantities stay absent. Present measurements must be
finite and nonnegative. The whole check has 120 s, and each process may return
up to 4 MiB on stdout and 64 KiB on stderr.

## 6. Influences

Ookla chooses the server, address family and load. ConnVerifier waits for the
preceding load to drain and runs the CLI alone. It cannot count the child's
traffic or estimate other host traffic during the test.

## 7. Statistics

Rates and delay statistics are the CLI's own. ConnVerifier adds no confidence
intervals or thresholds.

## 8. Data

Ookla collects the test data under its [privacy policy](https://www.speedtest.net/about/privacy).
The local result keeps the tool name and version, server name, location, country
and result link. The external IP supplies the address family and is discarded.
The result omits interface details, ISP, server IP and server hostname. Sharing
removes the server identity, location and result link. The child inherits
neither the node invite nor the Cloudflare token.

## 9. Verification

The parser was checked against a public CLI 1.0 JSON sample. A stand-in executable
exercises the invocation and error paths. The 1.2.0 loaded-latency fields and
the output before license acceptance have not been verified with the real CLI.
The license check looks for “license”, case-insensitively, in either output
stream when the process ends without a result record.

## Status rules

| Condition | Status | Effect |
|---|---|---|
| Not selected | `SKIP` | Leave the tool idle |
| Official CLI missing or version signature unrecognized | `SKIP` | Give the installation link |
| License prompt without a result | `SKIP` | Ask the user to run the CLI first |
| User interrupts | `INVALID` | Stop the process |
| Time or output limit exceeded | `ERROR` | Stop the process |
| Process fails, reports an error or returns an invalid result | `ERROR` | Report the failure |
| CLI succeeds with a valid result | `PASS` | Report the available measurements |

## Method version changes

| Version | Change |
|---|---|
| 1 | First version. |
