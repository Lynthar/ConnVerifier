# `ookla`, `iperf3` — results of installed tools

Method version **1**.

Each check runs a tool already installed on this host and relays what it reports:
`ookla` the download rate, upload rate and latency of the Ookla Speedtest CLI to the
server it selects, `iperf3` the TCP rate at the receiver, to and then from the server
given. ConnVerifier does not verify the tools' methods and adds no thresholds or
confidence intervals, and no [use](uses.md) reads their values. It neither downloads
nor bundles the tools, and never accepts their terms.

## Procedure

| | `ookla` | `iperf3` |
|---|---|---|
| Selected by | `-ookla`, or `ookla` in `-only` | `-iperf3 HOST[:PORT]` (port 5201 by default, an IPv6 literal in brackets); `iperf3` in `-only` also needs the flag |
| Command | `speedtest --format=json --progress=no` | `iperf3 -c HOST [-p PORT] -J` with `-4` or `-6`, then again with `-R` |
| Family | the CLI's choice, once per run whatever `-family` says | each available family, IPv4 first, or the one `-family` selects |
| Traffic at 1 Gbit/s | Ookla's choice, typically 1–2 GB | about 2500 MB per family: one TCP stream, 10 s each way |
| Time limit | 120 s | 40 s per direction; the first that fails ends the check |

Both go through the load confirmation, run alone and after the preceding load has
drained. Neither has a byte cap. The program is looked up on PATH and recognized by
its `--version` output. It gets empty stdin and neither the node invite nor the
Cloudflare token, and may return 4 MiB on stdout and 64 KiB on stderr.

Ookla's license covers personal, noncommercial use on one computer you own. Accept
its terms yourself by running `speedtest` once before the first test.

## Definitions

- **`ookla`:** bandwidths are in bytes per second, divided by 125,000 for Mbit/s.
  Idle latency and jitter come from `ping`; loaded latency is the interquartile mean
  (`latency.iqm`) in each direction; `packetLoss` is a percentage.
- **`iperf3`:** both rates are `end.sum_received.bits_per_second`, so the server's
  count for upload and the client's for download. Retransmissions are the sender's
  `end.sum_sent.retransmits`; CPU totals come from `end.cpu_utilization_percent`.
- A measurement the tool leaves out stays absent; one present must be finite and
  nonnegative.
- Other traffic on this host is not estimated, as the child's own cannot be counted.

## Data

Ookla collects the test data under its [privacy policy](https://www.speedtest.net/about/privacy);
iperf3's traffic goes only to the server given. The local result keeps the tool and
its version, the server (for Ookla its name, location, country and the result link;
for iperf3 host and port) and the measurements. This host's addresses, interface
details and provider are discarded. A shared copy removes the server and the link.

## Verification

- **`ookla`:** the parser was checked against a public CLI 1.0 sample, and CLI 1.2.0
  gave every value, loaded latency included, on a real run (macOS, 2026-12-20). The
  license prompt is recognized by the word “license” in either stream when the
  process ends without a result; the real CLI's output before acceptance has not been
  seen.
- **`iperf3`:** the parser was checked against iperf 3.22 output in both directions
  and against its connection-refused and server-busy output. Between Linux network
  namespaces, behind 100 Mbit/s down and 20 up, the rates came within 1% of a separate
  `iperf3 -J` run straight after (within 6% in one of two runs).
- Stand-in executables exercise arguments, limits, errors and interruption.

## Status rules

| Condition | Status |
|---|---|
| Not selected; the tool missing or not recognized | `SKIP` |
| `ookla`: the license prompt instead of a result | `SKIP`, asking the user to run the CLI first |
| `iperf3`: the server has no address on this family | `SKIP` |
| The user interrupts | `INVALID` |
| The time or output limit exceeded; the tool fails, reports an error (`iperf3`: a busy server is named) or returns an invalid result | `ERROR` |
| A valid result | `PASS` |
