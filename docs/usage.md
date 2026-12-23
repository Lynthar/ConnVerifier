# Usage

English | [简体中文](usage.zh-CN.md)

This is the detailed guide; the [README](../README.md) covers installation and the
commands most runs need. `connverifier <command> -h` lists every flag of a command
with its default. How each check measures, and when its value is not reliable, is in
[methods](methods/README.md).

## Node and invites

Starting a node and creating invites is described in the
[README](../README.md#usage).

On macOS, a node holds fewer connections than `-max-conns` asks for: at most the
system's limit of network flows per program minus 1664, which is 8336 by default.

The NAT tests can use a second address of the node's host per family
(`-listen-alt`), on the `-listen` port + 3 unless a port is given. Configure an IPv6
address for it with `preferred_lft 0`, so that the host continues to send from its
main address.

Run without a command in a terminal, `connverifier` runs `check` (when
double-clicked on Windows, it opens the [browser interface](#browser-interface)
instead). When no invite is available (none in `CONNVERIFIER_NODE` and none
saved), it prompts for one to be pasted and offers to save it in a file readable
only by the current user; `connverifier forget` removes that file. For every
command, `-node` and the environment variable take precedence over a saved
invite.

## `check`

`check` first sends 100 probes to the default gateway of each family over five
seconds (ICMP echo, or TCP handshakes on port 53, 80 or 443 when ICMP receives no
reply) and 20 queries to each resolver over two seconds. It then sends 50 small
packets per second over UDP and over TCP for 20 seconds (`-rate`, `-duration`),
loads the path over TCP (download, upload and both directions at once) in three
phases of at most 20 seconds each (`-load-time`) and in the same three phases over
QUIC, and finally sends UDP alone for ten seconds in each direction while the node
searches for the highest rate the path delivers. A phase ends once its values
stabilize, so the traffic increases with the line rate. The node checks transfer
about 1–2 GB at 100 Mbit/s and 10–20 GB at 1 Gbit/s, with at most 25,000 MB per
direction of a phase (`-load-mb`); of that, the UDP load accounts for about 2 GB
at 1 Gbit/s on each address family. Before starting, it states how much traffic
the run may use and asks for confirmation, as `capacity` does. An invite created
before UDP probes were introduced has no UDP port; the UDP baseline then reports
`UNSUPPORTED`. With an older node or invite that does not support load, the load
checks report `UNSUPPORTED`; with a node that does not offer QUIC, the QUIC load
does; and with a node that has no UDP speed test port, `udp-load` does. `-only`
runs only the listed checks (`-only udp-baseline` runs the 20-second idle
measurement alone) and reports the others as `SKIP`; the two baselines are a
single concurrent measurement, so selecting either runs both. Without an invite,
`check` runs the gateway and DNS checks and reports the checks that require a node
as `SKIP`. The public speed tests and the external tools run only when requested
([below](#public-speed-tests-and-external-tools)); the summary omits those not
requested and lists their flags on a single line instead.

Between the baselines and the loads, the NAT tests of each family take a few
seconds and a few dozen small packets: `pmtu` searches for the largest packet in
each direction, and `nat` sends from new local ports to the node's UDP ports and
waits for probes from the node. Determining how a NAT treats a different
destination address requires a second address on the node (`serve -listen-alt`);
without one, that part is reported as not known. Two further checks run only when
requested, after the confirmation: `-inbound` listens on one port for at most 10 s
and has the node connect back to it, to determine whether a connection from
outside can reach this host (`-inbound-port N` tests a port forwarding); `-lan`
queries the router for UPnP, NAT-PMP or PCP support and for its external address,
which shows whether another NAT, such as a provider's carrier-grade NAT, lies
beyond it. It only queries and never creates or removes a port mapping.

With an invite that has both IPv4 and IPv6 addresses, every check runs on each
family in turn, IPv4 first, with a result line for each family; results are never
merged. A full check therefore takes twice as long and transfers twice the
traffic, which the confirmation includes. `-family 4` or `-family 6` runs one
family only. A family in which this host has no route to the node is reported as
`SKIP`, unless no family has a route; the node checks are then `ERROR`. A family
that has a route but over which the node cannot be reached is reported as
`ERROR`, and the other family still runs.

### Assessments

For each address family, a `check` against a node assesses whether a video call,
an online game and a large download are suitable over the path to that node (the
first two both with the line idle and with the line loaded) and names the
quantities that decided each assessment: a suitable assessment shows its loss and
RTT, and an assessment under load is labelled by the load phase that decided it,
as a concurrent download, upload or both on the line. The RTT to the node is one
of the quantities, so a distant node fails that quantity on its distance alone
([thresholds and their sources](methods/uses.md)).

If an address family has no usable TCP download rate from the node, the large
download assessment uses the first exact download rate from ndt7, Cloudflare and
LibreSpeed, in that order. If all usable rates are lower bounds, it uses the first
in the same order. A lower bound of at least 100 Mbit/s is sufficient for a large
download; a smaller lower bound leaves the assessment undetermined. The assessment
applies only to the path to that server. Video calls and online games still
require a node.

## `capacity`

Carriers and home routers keep a table of the connections that pass through them
and silently drop entries that do not fit or that stay idle too long. `capacity`
opens an increasing number of connections, and then UDP mappings, to the node until
the path admits no more, confirms how many remain established, and reports what set
the limit: the path, this host or the node.

On each address family in the invite, IPv4 first, it determines how many TCP
connections and then how many UDP mappings the path holds (up to 20,000 each),
with four minutes between checks so that the router can expire the entries of the
previous check; two families take about twenty minutes. Before starting, it
describes what it will do and asks for confirmation, because filling the
connection table can disconnect other devices on the same network, both during the
run and for a few minutes afterwards; `-yes` skips the confirmation and is
required when stdin is not a terminal:

```bash
ulimit -n 20480
./bin/connverifier capacity -node @alice.invite
./bin/connverifier capacity -node @alice.invite -only tcp-capacity -family 4 -max 5000 -yes
./bin/connverifier capacity -node @alice.invite -hold 10000 -rate 500 -heartbeat 30s
./bin/connverifier capacity -node @alice.invite -hold 1000 -duration 1h -yes
```

With `-hold N`, it instead holds N connections open with a small heartbeat and
reports how many survived and for how long, attributing each disconnection to a
silent timeout, a close, a reset, or a close by the node with a stated reason.

Neither side enables TCP keepalive: keepalive probes would refresh the NAT
mapping, and every result would then silently indicate that the NAT keeps idle
connections.

An excerpt of one check from `capacity -detail`:

```
TCP connection limit: pass (PASS)
Node: 192.0.2.10:7443 · IPv4 · TCP
Reported by the node
  Name: tokyo-test
  Granted: connections 20000 · new per second 200 · duration 60 min · idle 1 min
Observed
  Maximum concurrent: 640
  Connection attempts: 663
  Admitted: 640
  Connection timeouts: 16
  Unreachable: 5
  Reset or refused: 2
  Ramp-up time: 12 s
  Echo RTT p95: 36.3 ms (n = 1920)
Inferred
  - At 640 connections the path stopped admitting new connections while established
    ones remained up. This is the number currently available to this host on this
    path (in a home router's or the carrier's connection table).
```

## `ports`

`ports` probes every TCP and UDP port of the node, or the ports listed in
`-ports`, and reports which ports a probe reaches and receives a reply from, and
how the others fail: refused, filtered, answered by a device on the path, or, for
UDP, lost on the path to the node or on the return path. It runs on each family in
turn, TCP before UDP, and reports only whether a port is reachable, not how well it
performs. Every probe occupies a connection state in the router, so `ports` is a
stress check: it limits its own pace (`-rate`, 400 per second; `-states`, 4000
concurrent states), pauses when a control port on the node stops responding, and
asks for confirmation as `capacity` does. Probing all ports takes about twenty
minutes per family when most are open, and longer when most are dropped. Some
providers' terms restrict port scanning; `ports` probes only the node in the
invite.

It requires a node configured for it, on Linux: nftables rules printed by
`serve -print-ports-rules` redirect every other port of the host to the node's
port-probe socket. List the host's other services in `-ports-exclude` (`22` by
default); a service not listed stops responding while the rules are loaded. Open
every TCP and UDP port in the provider's firewall, or those ports are reported as
blocked:

```bash
./bin/connverifier serve -listen-ports :7447 -ports-exclude 22 -print-ports-rules > ports.nft
sudo nft -f ports.nft        # remove: sudo nft delete table inet connverifier_ports
./bin/connverifier serve -listen-ports :7447 -ports-exclude 22
./bin/connverifier ports -node @alice.invite
```

## `stability`

`connverifier stability` monitors the path to the node over a period of time
(32 minutes by default; `-duration`, up to 24 hours), using about 4 MB per hour in
each direction per family, so it starts without confirmation. It measures two
things. The first is how long an idle TCP connection and an idle UDP mapping
survive: connections and mappings that send nothing wait for a packet from the
node after silences from 15 s up to an hour; the result places the timeout between
the longest silence that survived and the shortest that did not, and recommends a
heartbeat interval of 0.8 times the former. The second is what happened on the
path during the run: from five STAMP packets per second, four connections kept
alive with a heartbeat, and a query every minute for the address the node sees, it
reports for each 10 s window when the node could not be reached, loss or latency
increased, a connection dropped, or the public address or route changed. From the
idle timeouts, it assesses long-lived connections in the same way that `check`
assesses video calls and online games. It writes to disk as the run progresses, so
a run cut short by a crash can still be read back:

```bash
./bin/connverifier stability -node @alice.invite -duration 2h
```

## Results

`check`, `capacity`, `ports` and `stability` report progress on stderr: in a
terminal as one line updated in place, and when redirected as one line for each
start and finish. When a command ends, the result is written to stdout: a
plain-language summary, every metric with `-detail`, or JSON with
`-format json`.

An excerpt of `check -detail` output:

```
UDP RTT and packet loss: warning (WARN)
Node: 192.0.2.10:7443 · IPv4 · UDP
Observed
  Probes sent: 1000
  Lost (no reply in time): 21
  Loss: 2.1% (95% confidence interval 1.38–3.19%, n = 1000)
  Lost on the path to the node: 10
  Lost on the return path: 11
  RTT p50: 34 ms (n = 979)
Inferred
  - Probes without a reply within the timeout: 21, of which replies received late: 1.
```

The result records the type of interface by which the route to the node leaves
(Wi-Fi, wired, tunnel, PPP or other), with a note when Wi-Fi, a tunnel or PPP is part
of what is measured ([how it is determined](methods/README.md#this-host)).

The text is in Chinese or English, following `LC_ALL`, `LC_MESSAGES` or `LANG`,
or, when none of them is set, the preferred language in the macOS or Windows
settings; the `C` and `POSIX` locales select English, any other language selects
Chinese, and `-lang en` or `-lang zh-CN` overrides the selection.

### Saved results

Each `check`, `capacity`, `ports` and `stability` run also saves its full result
(the same JSON) in a file readable only by its owner: under
`~/.local/state/connverifier/results` on Linux (under `$XDG_STATE_HOME` when it is
set), `~/Library/Application Support/connverifier/results` on macOS, and
`%LocalAppData%\connverifier\results` on Windows. The newest 200 results are kept.
`-no-save` saves nothing, except that a run without a terminal that uses M-Lab or
the public LibreSpeed list rejects it (exit status 2), because their daily limits
are counted from these files. A result contains the node's address and this host's
public address as seen by the node. `connverifier report` prints the latest result
again and `report FILE` prints any other, as the summary, with `-detail`, or with
`-format json`; `report -list` lists the saved results. A `stability` run also
saves a directory of the same name containing its windows and events, written as
the run progresses; a run that did not finish is listed as interrupted, and
`report` replays the part that was written to disk.

`connverifier share` prints a saved result (the latest, or the named file) in a
form suitable for giving to someone else: the node's address and name are replaced
with `node-1`, this host's address as seen by the node is removed, and IP
addresses, hardware addresses and the user name in a home directory path are
removed from error messages, as are speed test server names and locations, ndt7
test IDs, LibreSpeed sponsors and Ookla result links. It prints the summary by
default; `-format json` and `-o FILE` produce the copy as a file. Times and all
measured values are kept; the UTC offset at which each run started is removed,
because a time zone narrows down the location of this host.

### Exit status and JSON

- **The exit code does not reflect network quality** unless requested. `0` means
  the run completed, regardless of the statuses. `1` means a check obtained no
  valid measurement (status `ERROR`, for example when the node was unreachable) or
  the tool failed. `2` means nothing ran: invalid flags, or the confirmation was
  declined or missing. `-fail-on WARN,FAIL,INVALID`, with any of the three, makes
  a completed run exit with `3` when a check or a use assessment ended in one of
  the named statuses.
- **The JSON schema is `v0`.** It may still change between builds; when parsing
  it, pin a build. Do not parse the text output.

## Peak hours versus other times

`connverifier compare` compares the results saved on this host: for each path to a
node, it sets the runs that started between 19:00 and 23:00 local time, Monday to
Friday (the peak hours of the US, Australian and Chinese broadband measurement
programmes), against all other runs. For each quantity that the use assessment
reads (loss, RTT, delay above the minimum and bandwidth in each direction, with the
line idle and loaded), it reports the median and range of both groups, the
difference between them, whether that difference exceeds the variation every
measurement has, and the uses whose thresholds the difference crosses. Each group
requires at least five runs, and about six when a dozen quantities are compared
together. Runs over Wi-Fi and over a wired connection are compared separately, and
a bandwidth known only as a lower bound is excluded. It sends no traffic; the
method is described in [methods/compare.md](methods/compare.md).

ConnVerifier does not schedule runs. Run the check at a random time within each
period, so that each run is representative of the whole period rather than of one
minute of it. The baselines alone (`-only udp-baseline`) transfer a few hundred
kilobytes; a full check transfers gigabytes and counts against the invite's daily
load allowance, so run a full check a few times a week. Without a terminal,
`-yes` confirms the loads. The following script, saved here as `~/bin/recheck`,
waits a random time of up to the given number of seconds and then runs the check:

```sh
#!/bin/sh
sleep $(( $(od -An -N2 -tu2 /dev/urandom) % ${1:-3300} ))
exec connverifier check -node @"$HOME/alice.invite" -only udp-baseline -yes >/dev/null
```

From cron, twice each evening from Monday to Friday and twice during the day all
week, each run starting at a random point within the hour after the scheduled time:

```cron
0 19,21 * * 1-5  $HOME/bin/recheck 3300
0 10,15 * * *    $HOME/bin/recheck 3300
```

launchd runs the same script from `StartCalendarInterval` entries. A systemd user
timer requires no script: `OnCalendar=Mon..Fri 19:00` with
`RandomizedDelaySec=3h50m` starts the check at a random time between 19:00 and
22:50. In Windows Task Scheduler, set a random delay on the trigger ("Delay task
for up to") and run
`connverifier.exe check -node @%USERPROFILE%\alice.invite -only udp-baseline -yes`.

## Browser interface

`connverifier ui` serves the checks as a page on this host and opens it in the
browser; on Windows, double-clicking `connverifier.exe` does the same. The page
plans `check`, and, on separate pages, `capacity`, `ports` and `stability`, with the same
notices and confirmation as the command line. While a check runs, the page shows
each step and the current rate; it then opens the result: first the assessments
for video calls, online games and large downloads, then one line per check that
expands to show every metric, and the shareable version, which can be copied or
downloaded. Results are saved in the same location as those of the command line,
and each interface lists the results saved by the other.

The page is served only on 127.0.0.1, and only while the program runs. Its address
contains an access token that changes on every start, so open the address the
program prints (`-no-browser` prints it without opening the browser). Closing the
program's window or pressing Ctrl+C stops the program; a check still running at
that point may not be saved.

## Public speed tests and external tools

In a terminal, `check` with no invite and no `-only`, including a start with no
command, asks whether to measure the line against M-Lab, after stating what M-Lab
publishes. `y` runs the test for this run only; any other answer skips it, and
the other checks continue. `-yes` does not answer this question. With an invite,
M-Lab runs only when selected. Cloudflare, LibreSpeed, Ookla and iperf3 must
always be selected, by their flag or in `-only`. A selected test goes through the
same confirmation as the loads, so without a terminal it also requires `-yes`.

M-Lab publishes your public IP address, the test time and the measurements,
permanently and under CC0. Cloudflare records the test under the account that
owns the token, and every server tested against sees your address. The
[privacy policy](../PRIVACY.md) describes what each service and tool receives.

The traffic figures below cover both directions on one address family. These tests
run after the node checks, IPv4 first; `-family` selects one family. Ookla runs
once, on the family that the CLI selects.

| `check` flag | What it measures | Traffic at 1 Gbit/s |
|---|---|---|
| `-mlab` | ndt7 to a nearby M-Lab server selected by Locate: one TCP connection, up to 13 s in each direction | about 3250 MB, at most 6000 MB |
| `-ndt7-server URL` | the same test against your own `ws://` or `wss://` server, instead of M-Lab | same as `-mlab` |
| `-cloudflare` | Cloudflare's Network Quality endpoints, four connections, with the account token in `CONNVERIFIER_CLOUDFLARE_TOKEN` | about 3125 MB |
| `-librespeed` | the public LibreSpeed server with the shortest RTT; six connections for download and three for upload | about 3125 MB |
| `-librespeed-server URL` | the same test against the given `http://` or `https://` backend directory, without the public list | same as `-librespeed` |
| `-ookla` | the Ookla Speedtest CLI installed on this host; accept its terms once beforehand by running `speedtest` | determined by Ookla, usually 1–2 GB |
| `-iperf3 HOST[:PORT]` | the installed iperf3 client against your server (port 5201 by default): 10 s upload, then 10 s download | about 2500 MB |

Cloudflare and LibreSpeed run for 10 s in each direction, and an upload still in
flight at that point is allowed up to 5 s more. Neither has a byte limit, and
neither do the external tools; the byte budget of a Cloudflare token can end a test
early. The LibreSpeed server is selected after the confirmation, so its name and
sponsor appear in the result but not in the notice.

These flags add their test even when `-only` lists other checks, and `-only` also
accepts `ndt7`, `cloudflare`, `librespeed`, `ookla` and `iperf3` as check names.
Cloudflare still requires the token, and iperf3 a server.

Without a terminal, M-Lab and the public LibreSpeed list each allow four tests from
this host in 24 hours, counted from the saved results: each family tested counts
once, including interactive and failed tests but excluding skipped tests and tests
against your own servers. Such a run rejects `-no-save` (exit status 2). In a
terminal there is no local limit; M-Lab's own limit is 40 tests a day.

M-Lab asks automated clients to distribute their tests over the day. The following
crontab entry runs once a day at a random time between 03:00 and 04:00, with
`connverifier` on cron's `PATH`:

```cron
SHELL=/bin/bash
0 3 * * * sleep $((RANDOM * 3600 / 32768)) && connverifier check -only ndt7 -yes
```

## On an OpenWrt router

Running on the router excludes Wi-Fi from the measurement. The program is about
14 MB, more than the free flash space of a small router, so run it from `/tmp`,
which resides in memory, and delete it afterwards; a check requires about 30 MB
more while it runs. A router with 128 MB of RAM has room for both; one with 64 MB
may not. Select the archive according to `DISTRIB_ARCH` in `/etc/openwrt_release`:

| `DISTRIB_ARCH` | Archive |
|---|---|
| `x86_64` | `linux_amd64` |
| `aarch64_…` | `linux_arm64` |
| `arm_…` naming `vfpv3`, `vfpv4` or `neon` | `linux_armv7` |
| other `arm_…` | `linux_armv5` |
| `mips_…` | `linux_mips` |
| `mipsel_…` | `linux_mipsle` |

```sh
cd /tmp
wget https://github.com/Lynthar/ConnVerifier/releases/download/<version>/SHA256SUMS
wget https://github.com/Lynthar/ConnVerifier/releases/download/<version>/connverifier_<version>_linux_mipsle.tar.gz
grep _linux_mipsle SHA256SUMS | sha256sum -c
tar -xzf connverifier_<version>_linux_mipsle.tar.gz connverifier
./connverifier check -node @alice.invite
rm connverifier connverifier_<version>_linux_mipsle.tar.gz SHA256SUMS
```

## Reproduce a release

The release archives depend only on the commit: when rebuilt from the tag, they
are identical byte for byte. `go run ./scripts/release` builds with the Go version
it pins (the `go` command downloads that version if needed) and refuses to run in
a checkout with modified or untracked files.

```bash
git clone https://github.com/Lynthar/ConnVerifier.git
cd ConnVerifier
git checkout <version>
go run ./scripts/release
diff dist/SHA256SUMS /path/to/the/release/SHA256SUMS
```

## Limits of single checks

The limits that apply to every result are in the [README](../README.md#limitations).

- **Public speed tests measure the path to the selected server.** The three
  services use different connection counts and test durations, so their rates
  cannot be compared directly. A single ndt7 connection may leave capacity unused.
- **Ookla and iperf3 report their own measurements.** ConnVerifier does not
  verify their methods or use their values to assess video calls, online games or
  large downloads. Ookla selects its own address family even when `-family` is
  given.
- **NAT behaviour is the combined result of the whole path.** This host's firewall,
  the router and a carrier-grade NAT all contribute, and RFC 5780 cautions that a
  test shows how a NAT behaved at that time, toward that server. TCP mappings may
  differ from UDP mappings; only whether TCP preserves the port is recorded. No STUN
  server is used.
- **ICMP "too big" messages are visible only on some systems.** They are visible
  on Linux, but not yet on macOS or Windows. Where they are not visible, a lost
  large packet is reported as not proven rather than as a black hole.
- **A path that silently drops large packets in both directions also breaks
  TCP.** Unless a device on the path lowers the TCP MSS, the TLS connection to the
  node never completes, and the node checks report `ERROR` instead of a size.
- **UDP capacity is measured with one flow to one node.** `udp-load` sends a
  single flow of packets of at most 1250 bytes; above about 1 Gbit/s, either end
  may become the limit, and the value is then a lower bound. Its values have been
  verified on controlled paths up to 1 Gbit/s, alongside the reference
  implementation, and on one real path below 500 Mbit/s. The goodput of
  `quic-load` reflects QUIC's own congestion control, and its gap to TCP does not
  prove that the network limits UDP.
- **A node's hosting provider may treat a UDP speed test as an attack.** In the
  downstream test, the node sends UDP at up to the line rate for ten seconds; some
  providers filter or flag such a burst leaving a server.
  `serve -listen-udpstp off` disables the tests, and `udp-load` then reports
  `UNSUPPORTED`.
- **A small node may itself be the limit that `udp-load` measures.** The network
  interface of a virtual server may send only some tens of thousands of packets per
  second (one 2-vCPU server measured sent about 48,000, about 460 Mbit/s of the
  test's packets), and the download is then reported as a lower bound. In the
  upstream test, the node requests a 7 MiB receive buffer: run as root (or with
  `CAP_NET_ADMIN`), it obtains it; otherwise Linux caps it at
  `net.core.rmem_max`, often 208 KiB, and an upload above about 200 Mbit/s may be
  reported as a lower bound. `sysctl -w net.core.rmem_max=8388608` raises the cap.
- **On macOS, the Mac itself limits QUIC.** macOS delivers received UDP to
  sockets one packet at a time, and with one socket per QUIC connection the kernel
  caps `quic-load` and queues the excess: near 1.4 Gbit/s on the Mac measured,
  lower on slower ones. On faster paths, the QUIC goodput is the Mac's limit, and
  its RTTs under load include tens of milliseconds of that queue; `quic-load` adds
  a note when it detects this by comparison with `tcp-load` in the same check.
  `tcp-load` is not affected.
- **Port checks determine reachability, not performance.** A port is reported as
  reachable or not; its delay, loss and any rate limit on it are not measured. A
  port blocked on the node's side, by a cloud firewall that was not opened, is
  indistinguishable from one blocked on the path, and a filter that inspects
  content may treat a real application differently from the probe.
- **Silent drops are detected by the heartbeat.** Closes and resets are detected
  as soon as they arrive, but a connection that a NAT silently discards is
  detected only when a heartbeat goes unanswered, so the lifetimes of such
  connections are upper bounds.
- **Host limits bound the result.** Each connection uses one file descriptor, and
  one source address has about 28,000 ephemeral ports (16,000 on macOS and
  Windows) per destination. macOS also limits the number of network flows one
  program can hold (10,000 by default, the sysctl
  `net.necp.max_flows_per_client`), so a Mac counts connections or UDP mappings
  only up to about 9,870. When `capacity` stops at one of these limits, the result is
  a lower bound with `WARN` that names this host, not a network limit; with `-hold`,
  a client limit below the target, or connection attempts that fail for lack of
  either resource, mark the result `INVALID`.
