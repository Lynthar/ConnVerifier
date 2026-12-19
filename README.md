# ConnVerifier

[![license](https://img.shields.io/github/license/Lynthar/ConnVerifier)](LICENSE)

A Go tool that holds thousands of idle TCP connections to find where NAT drops them, with RTT percentiles

English | [简体中文](README.zh-CN.md)

> **Under construction.** It does what's described below and the tests pass, but
> there's no release yet — you build it from source.

Carriers and home routers keep a table of the connections through them and
quietly drop what does not fit or sits idle too long. This finds out how much
fits and how long idle lasts. You run a **node** on a server you control and hand
out **invites** to it; `connverifier capacity` opens more and more TCP connections
and then UDP mappings to the node until the path admits no more, confirms how many
stay up, and says what stopped it — the path, this host or the node. With
`-hold N` it instead holds N connections with a small heartbeat and reports how
many survived and for how long, each disconnect attributed to a silent timeout, a
close, a reset, or the node closing it with a stated reason. When the node is
full it says so, and the result says the node, not your network, set the limit.

`connverifier check` first times the round trip to this host's default gateway,
for IPv4 and IPv6, and to each DNS resolver it uses — no node needed. With an
invite it also measures the path's round-trip time and its variation
over UDP and TCP side by side, and UDP loss — split into the way to the node and
the way back, without synchronized clocks. Then it loads the path with TCP —
download, upload, both — and again with QUIC (HTTP/3), and reports each load's
goodput and how far the same round trips rise while the path is full, with
responsiveness in the terms of the IETF draft `draft-ietf-ippm-responsiveness`.
Last it fills the path with UDP alone, one direction at a time, and reports the
IP-layer capacity of RFC 9097, searched with the packets of RFC 9946.
On each family it also finds the largest packet that gets to the node and back,
and whether a larger one is reported too big or silently lost, and how a NAT on
the way rewrites and filters UDP, and from that whether direct peer-to-peer
connections can work from here.

Without a node, a default terminal check offers a bandwidth test to M-Lab.
You can also select Cloudflare or LibreSpeed, or include results from a locally
installed Ookla Speedtest CLI or iperf3 in the same report
([flags and traffic estimates](#public-speed-tests-and-external-tools)).

`connverifier ui` opens the same checks as a page in this computer's browser;
on Windows, double-clicking the program does that ([in a browser](#in-a-browser)).

One binary. Its dependencies are the Go project's `golang.org/x/term`,
`golang.org/x/sys`, `golang.org/x/crypto` and `golang.org/x/net`,
[quic-go](https://github.com/quic-go/quic-go) for QUIC and
[`github.com/coder/websocket`](https://github.com/coder/websocket) for ndt7.

## Install

There's no release yet; until there is, [build from source](#from-source).

A release holds one archive per platform, `connverifier_<version>_<platform>`:
a `.zip` for Windows, a `.tar.gz` for the rest. Each has the program, its
license and the licenses of the code built into it. Beside them are
`SHA256SUMS`, an SBOM, and `connverifier_<version>_attestations.jsonl`, which
proves each archive was built from the tagged commit by this repository's
release workflow.

| Platform | Archive |
|---|---|
| Linux on x86-64 | `linux_amd64` |
| Linux on 64-bit ARM | `linux_arm64` |
| Linux on 32-bit ARM with VFPv3 or later (most since Cortex-A7) | `linux_armv7` |
| Linux on older 32-bit ARM | `linux_armv5` |
| Linux on big-endian MIPS | `linux_mips` |
| Linux on little-endian MIPS | `linux_mipsle` |
| Windows 10 or later | `windows_amd64`, `windows_arm64` |
| macOS 13 or later | `macos_amd64` (Intel), `macos_arm64` (Apple silicon) |

The MIPS builds and `linux_armv5` need no floating-point unit. If
`linux_armv7` stops at once saying the CPU has no VFPv3, take `linux_armv5`.

### Check what you downloaded

Download `SHA256SUMS` and the attestations with the archive, then:

```bash
sha256sum -c --ignore-missing SHA256SUMS            # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify connverifier_<version>_linux_amd64.tar.gz \
  --repo Lynthar/ConnVerifier --bundle connverifier_<version>_attestations.jsonl
```

The second command needs the [GitHub CLI](https://cli.github.com/) and no
GitHub account; it checks a signature recorded in the public Sigstore
transparency log. Releases cannot be changed once published.

### First run on macOS and Windows

The programs are not signed by Apple or Microsoft.

- **macOS**: a file downloaded with `curl` runs from Terminal as it is. One
  downloaded in a browser is stopped by Gatekeeper: allow it under System
  Settings › Privacy & Security › Open Anyway, or run
  `xattr -d com.apple.quarantine connverifier`.

  ```bash
  curl -LO https://github.com/Lynthar/ConnVerifier/releases/download/<version>/connverifier_<version>_macos_arm64.tar.gz
  tar -xzf connverifier_<version>_macos_arm64.tar.gz
  ./connverifier
  ```

- **Windows**: started from PowerShell or Command Prompt it runs as it is.
  Double-clicked after a browser download and extracted with Windows' own Extract
  All, SmartScreen says "Windows protected your PC": choose More info › Run
  anyway. Extracted with a tool that does not pass on the download mark, such as
  7-Zip by default, it starts without asking. With Smart App Control on,
  Windows 11 refuses it; build from source instead.

### On an OpenWrt router

Running on the router keeps Wi-Fi out of the measurement. The program is about
14 MB, more than a small router's flash has free, so run it from `/tmp`, which
is in memory, and delete it afterwards; a check needs about 30 MB more while it
runs. A router with 128 MB of RAM has room for both; one with 64 MB may not.
Pick the archive from `DISTRIB_ARCH` in `/etc/openwrt_release`:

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

### Reproduce a release

The release archives depend only on the commit: rebuild them from the tag and
they match byte for byte. `go run ./scripts/release` builds with the Go version
it pins (the `go` command downloads it if needed) and refuses a checkout with
changes or untracked files.

```bash
git clone https://github.com/Lynthar/ConnVerifier.git
cd ConnVerifier
git checkout <version>
go run ./scripts/release
diff dist/SHA256SUMS /path/to/the/release/SHA256SUMS
```

### From source

With Go 1.26 or newer:

```bash
go install github.com/Lynthar/ConnVerifier/cmd/connverifier@latest
```

Or clone and build:

```bash
git clone https://github.com/Lynthar/ConnVerifier.git
cd ConnVerifier
go build -o bin/connverifier ./cmd/connverifier
```

## Usage

On the server, start a node and create an invite for each person who will test
against it. The node listens on one TCP port (7443 by default) for everything,
answers UDP probes on the same port number, serves QUIC on the next UDP port
(7444) and takes UDP speed tests on the one after (7445) — open all four in the
firewall:

```bash
ulimit -n 20480
./bin/connverifier serve -max-conns 20000
./bin/connverifier invite create -label alice -addr <server-ip>:7443 > alice.invite
```

The first `serve` or `invite` creates the node's key under the user's config
directory (`-state-dir` to change it). `invite list` shows the invites and
`invite revoke -label alice` withdraws one.

On the machine whose network you want to test, give `capacity` the invite — from a
file or the `CONNVERIFIER_NODE` variable keeps it out of your shell history. On
each address family the invite has, IPv4 first, it finds how many TCP connections
and then how many UDP mappings the path holds (up to 20,000 each), four minutes
apart so the router can forget the last check's entries; about twenty minutes for
two families. It first says what it will do and asks for confirmation, because
filling the connection table can cut off other devices on the same network, and
for a few minutes after the run too; `-yes` skips the question and is required
when stdin is not a terminal:

```bash
ulimit -n 20480
./bin/connverifier capacity -node @alice.invite
./bin/connverifier capacity -node @alice.invite -only tcp-capacity -family 4 -max 5000 -yes
./bin/connverifier capacity -node @alice.invite -hold 10000 -rate 500 -heartbeat 30s
./bin/connverifier capacity -node @alice.invite -hold 1000 -duration 1h -yes
```

`check` first sends 100 probes to each family's default gateway over five seconds —
ICMP echo, or TCP handshakes on port 53, 80 or 443 when ICMP gets no answer — and
20 queries to each resolver over two seconds, then 50 small packets a second over UDP and over TCP for 20 seconds
(`-rate`, `-duration`), then loads the path in three phases of at most 20 seconds
(`-load-time`) over TCP, and the same three over QUIC, then sends UDP alone for ten
seconds each way while the node searches for the most the path delivers. A phase
ends once its values settle, so the traffic grows with the line's rate. The node
checks use about 1–2 GB at 100 Mbit/s, 10–20 GB at 1 Gbit/s, up to 25 000 MB per
direction of a phase (`-load-mb`); the UDP load is about 2 GB of that at 1 Gbit/s
on each address family. It says how much that may be and asks for confirmation before it
starts, as `capacity` does. An invite made before UDP probes existed
has no UDP port; the UDP half then reports `UNSUPPORTED`. An older node or invite
without load reports the load checks `UNSUPPORTED`, a node without QUIC the
QUIC one, and a node without the UDP speed test port `udp-load`. `-only` runs just the checks it lists — `-only udp-baseline` is the
20-second idle part alone — and reports the others `SKIP`; the two baselines are one
measurement side by side, so either runs both. Without an invite, `check` runs the
gateway and DNS checks and reports the checks that need a node `SKIP`. The public
speed tests and the external tools run only when asked for
([below](#public-speed-tests-and-external-tools)); the summary leaves out the
ones nobody asked for and names their flags in one line instead.

Between the baselines and the loads, each family's NAT tests take a few seconds
and a few dozen small packets: `pmtu` searches the largest packet each way, `nat`
sends from fresh ports to the node's UDP ports and waits for probes back. Telling
how a NAT treats another destination address needs a second address on the node
(`serve -listen-alt`); without one, that half is reported as not known. Two more
run only when asked, after the confirmation: `-inbound` listens on one port for at
most 10 s and has the node connect back to it, to show whether a connection from
outside gets in (`-inbound-port N` to check a forwarding); `-lan` asks the router
whether it speaks UPnP, NAT-PMP or PCP and for its outside address, which tells
whether another NAT, such as a provider's carrier-grade NAT, lies beyond it. It
only asks and never creates or removes a port mapping.

An invite with IPv4 and IPv6 addresses gets every check on each family, one family
after the other, IPv4 first — a result line each, never merged — so a whole check
takes twice as long and moves twice the traffic, which the confirmation counts.
`-family 4` or `-family 6` runs one. A family this host has no route to the node on
is `SKIP`, unless no family has one: then the node checks are `ERROR`. A family with
a route over which the node cannot be reached is `ERROR`, and the other family still
runs.

```bash
./bin/connverifier check -node @alice.invite
./bin/connverifier                 # in a terminal: the same check
```

Without a command, in a terminal, `connverifier` runs `check` (double-clicked on
Windows, it opens the [browser interface](#in-a-browser) instead). When it knows no
invite — none in `CONNVERIFIER_NODE`, none remembered — it asks you to paste one and
offers to remember it, in a file only you can read; `connverifier forget` removes
that file. `-node` and the variable come before a remembered invite, for every
command.

`check -detail`, shortened:

```
UDP round trip and loss: attention (WARN)
Node: 192.0.2.10:7443 · IPv4 · UDP
Observed
  Probes sent: 1000
  Lost (no reply in time): 21
  Loss: 2.1% (95% interval 1.38–3.19%, samples: 1000)
  Lost on the way to the node: 10
  Lost on the way back: 11
  Round trip p50: 34 ms (979 samples)
Inferred
  - Probes without a reply in time: 21, of which replies that came late: 1.
```

`ports` probes every TCP and every UDP port of the node, or those `-ports` lists,
and reports which a probe reaches and comes back from, and how the others fail:
refused, filtered, answered by something on the way, or for UDP lost on the way
there or back. It runs on each family in turn, TCP before UDP, and only says whether
a port is reachable, not how well. Every probe takes a connection state in your
router, so it is a stress check: it paces itself (`-rate`, 400 a second; `-states`,
4000 states at once), pauses when a control port on the node stops answering, and
asks for confirmation as `capacity` does. All ports take about twenty minutes a
family when most are open, longer where most are dropped. Some providers' terms
restrict port scanning; `ports` probes only the node of the invite.

It needs a node set up for it, on Linux: every other port of the host is redirected
to the node's ports socket by nftables rules that `serve -print-ports-rules` prints.
List the host's other services in `-ports-exclude` (`22` by default) — a service
left out stops answering while the rules are loaded — and open every TCP and UDP
port in the provider's firewall, or those ports show as blocked:

```bash
./bin/connverifier serve -listen-ports :7445 -ports-exclude 22 -print-ports-rules > ports.nft
sudo nft -f ports.nft        # remove: sudo nft delete table inet connverifier_ports
./bin/connverifier serve -listen-ports :7445 -ports-exclude 22
./bin/connverifier ports -node @alice.invite
```

`connverifier stability` watches the path to the node for a while — 32 minutes by
default, `-duration` up to 24 hours — at about 4 MB an hour each way per family, so
it starts without asking. It answers two questions. How long do an idle TCP
connection and an idle UDP mapping last? Connections and mappings that send nothing
wait for a packet from the node after 15 s up to an hour of silence; the result
brackets the timeout between the longest silence that survived and the shortest
that did not, and suggests a heartbeat of 0.8 of the first. And what happened along
the way? Five STAMP packets a second, four connections kept alive with a heartbeat
and a look every minute at the address the node sees give, for every 10 s, the
times the node could not be reached, loss or latency rose, a connection dropped or
the public address or route changed. From the idle timeouts it judges long-lived
connections as `check` judges calls and games. It writes as it goes, so a run cut
short by a crash can still be read back:

```bash
./bin/connverifier stability -node @alice.invite -duration 2h
```

`check`, `capacity`, `ports` and `stability` show progress on stderr, updating one line in a
terminal or printing a line for each start and finish when redirected. When a command
stops, the result goes to stdout: a summary in plain words, every metric with
`-detail`, or JSON with `-format json`. The summary of a `check`:

```
ConnVerifier · 2026-01-02 03:04 · took 4 min 12 s · node example

IPv4, to node example
  Video call: marginal (loss 2.1%)
    While someone downloads: marginal (round trip p95 190 ms, delay 160 ms above the minimum)
  Online game: does not work (loss 2.1%)
    While someone downloads: does not work (round trip p95 190 ms, delay 160 ms above the minimum)
  Large download: marginal (down 93.5 Mbit/s)

Checks
  Default gateway (IPv4): attention, round trip 1.61 ms, loss 4%
  UDP round trip and loss (IPv4): attention, round trip 34 ms, loss 2.1%
  TCP load (IPv4): attention, down 93.5 Mbit/s, up ≥ 19.9 Mbit/s; other traffic on this computer while uploading
  ...

To keep in mind
  - Traffic leaving by Wi-Fi carries the wireless hop's delay and loss into every result.
  - Answers based on node checks apply only to the path to that node. ...
```

For each address family a `check` against a node says whether a video call, an online
game and a large download would work over the path to that node — the first two with
the line idle and with it loaded — and which quantities decided: a good answer shows its loss and round trip, and an answer
under load names the phase that decided it as what someone else on the line was doing. The round trip to the
node is one of the quantities, so a distant node fails it by its distance alone
([the lines and where they come from](docs/methods/uses.md)).

If an address family has no usable node TCP download rate, the large-download
verdict uses the first exact download rate from ndt7, Cloudflare, then LibreSpeed.
If all usable rates are lower bounds, it takes the first in the same order. A
bound of at least 100 Mbit/s is good enough for a large download. A smaller
bound leaves the verdict unknown. The answer applies only to the path to that
server. Calls and games still need a node.

`capacity -detail`, one check of it, shortened:

```
TCP connection limit: pass (PASS)
Node: 192.0.2.10:7443 · IPv4 · TCP
Reported by the node
  Name: tokyo-test
  Granted: connections 20000 · new per second 200 · length 60 min · idle 1 min
Observed
  Most at once: 640
  Dials: 663
  Admitted: 640
  Connect timeouts: 16
  Unreachable: 5
  Reset or refused: 2
  Ramp time: 12 s
  Echo round trip p95: 36.3 ms (1920 samples)
Inferred
  - At 640 connections the path stopped admitting new ones while the established
    ones stayed up: that is what this path has left for this host now (a home
    router's or the carrier's connection table).
```

The result names the kind of interface the route to the node leaves by — Wi-Fi,
wired, a tunnel, PPP or other — with a note when Wi-Fi or a tunnel is part of what is
measured ([how it is found](docs/methods/README.md#this-host)).

The text is in Chinese or English, following `LC_ALL`, `LC_MESSAGES` or `LANG`, or,
when none is set, the preferred language in the macOS or Windows settings;
the `C` and `POSIX` locales get English, any other language Chinese, and `-lang en`
or `-lang zh-CN` overrides it.
What each status and number means, and when not to trust it, is in
[docs/methods](docs/methods/README.md); the node protocol is in
[docs/protocol.md](docs/protocol.md).

Each `check`, `capacity`, `ports` and `stability` run also keeps its full result — the same JSON —
in a file only its owner can read: under `~/.local/state/connverifier/results` on
Linux (`$XDG_STATE_HOME` when set), `~/Library/Application Support/connverifier/results`
on macOS, `%LocalAppData%\connverifier\results` on Windows. The newest 200 stay;
`-no-save` keeps none, except that a run without a terminal that uses M-Lab or the
public LibreSpeed list refuses it (exit status 2): their daily limit is counted
from these files. A result holds the node's address and the public address the
node saw this host at. `connverifier report` prints the latest again and
`report FILE` any other, as the summary, with `-detail` or as `-format json`;
`report -list` lists what is kept. A `stability` run also keeps a directory of the
same name with its windows and events, written as it goes; one that never finished
is listed as interrupted, and `report` replays what reached the disk.

`connverifier share` prints a saved result — the latest, or the file named — in a
form to hand to someone else: the node's address and name become `node-1`, the
address the node saw this host at is gone, and addresses, hardware addresses and the
user name in a home path are taken out of error texts, as are speed-test server
names and places, ndt7 test IDs, LibreSpeed sponsors and Ookla result links. It
prints the summary by default; `-format json` and `-o FILE` give the copy as a
file. Times and every measured value stay; the offset from UTC each run started at
does not, since a time zone narrows down where this host is.

Everything is a flag. `check`: `-node`, `-only`, `-family` (both), `-rate` (50), `-duration` (20s),
`-dial-timeout` (5s), `-load-interval` (1s), `-load-time` (20s), `-load-mb` (25000),
`-mlab`, `-ndt7-server`, `-cloudflare`, `-librespeed`, `-librespeed-server`, `-ookla`, `-iperf3`,
`-inbound`, `-inbound-port`, `-lan`,
`-format`, `-detail`, `-no-save`, `-fail-on`, `-lang`, `-yes`. `capacity`: `-node`, `-only` (both), `-family` (both), `-max` (20000),
`-rate` (200), `-local-addr`, `-dial-timeout` (5s), `-hold` (0 = find the limit) and, only with it,
`-heartbeat` (30s), `-io-timeout` (5s), `-min-backoff`
(500ms), `-max-backoff` (1m), `-duration` (0 = until interrupted), `-log-drops`;
`-format` (text), `-detail`, `-no-save`, `-fail-on`, `-lang`, `-yes`. `ports`: `-node`, `-only` (both), `-family` (both),
`-ports` (all), `-rate` (400), `-states` (4000), `-dial-timeout` (5s), `-format`,
`-detail`, `-no-save`, `-fail-on`, `-lang`, `-yes`. `stability`: `-node`, `-only` (all three), `-family` (both),
`-duration` (32m), `-dial-timeout` (5s), `-format`, `-detail`, `-no-save`, `-fail-on`, `-lang`. `report`: `-list`, `-detail`, `-format`, `-lang`. `share`: `-o`, `-detail`, `-format`, `-lang`. `compare`: `-node`, `-family` (both), `-days` (0 = every saved result), `-format`, `-lang`.
`serve`: `-listen` (:7443), `-listen-udp` (the
`-listen` address), `-listen-quic` (the `-listen` port + 1; `off`), `-quic-port`
(behind a port mapping), `-listen-udpstp` (the `-listen` port + 2; `off`),
`-udpstp-port` (behind a port mapping), `-state-dir`, `-max-conns` (20000; on macOS
at most its limit of network flows per program less 1664, 8336 by default),
`-max-sessions` (64),
`-max-load-sessions` (1), `-log-connections`, `-listen-ports` (off), `-ports-exclude`
(22), `-print-ports-rules`, `-listen-alt` (none: another address of this host per
family for the NAT tests, on the `-listen` port + 3 unless given; add an IPv6 one
with `preferred_lft 0`, so the host keeps sending from its main address). `invite create`: `-label`, `-addr` (repeatable),
`-udp-port` (the first `-addr`'s port), `-max-sessions` (2), `-max-connections`
(20000), `-max-dial-rate` (1000), `-max-stamp-rate` (100), `-max-duration` (24h),
`-max-idle` (1h), `-max-load-mb` (10000), `-max-load-mb-per-day` (100000),
`-max-load-connections` (48), `-max-port-rate` (500).

Neither side enables TCP keepalive: keepalive probes would refresh the NAT
mapping and quietly turn every result into "the NAT is fine".

### Peak hours against other times

`connverifier compare` sets the results kept on this host side by side: for each
path to a node, the runs that started between 19:00 and 23:00 local time, Monday
to Friday (the peak hours of the US, Australian and Chinese broadband measurement
programmes), against all the others. For each quantity the uses read (loss,
round trip, delay above the minimum and bandwidth each way, idle and loaded) it
gives both medians and their range, how far apart they are, whether that is more
than the spread every measurement has, and the uses whose lines the difference
crosses. Each group needs at least five runs, about six once a dozen quantities are
compared together. Runs over Wi-Fi and over a cable are compared apart, and a
bandwidth known only as a lower bound is left out. It sends nothing; the method is in
[docs/methods/compare.md](docs/methods/compare.md).

Nothing is scheduled for you. Rerun the check at a random time within each period,
so that a run stands for the period and not for one minute of it. The baselines
alone (`-only udp-baseline`) move a few hundred kilobytes; a full check moves
gigabytes and counts against the invite's daily load allowance, so run that a few
times a week. Without a terminal, `-yes` confirms the loads. A script, `~/bin/recheck`
here, that waits up to the number of seconds it is given, then checks:

```sh
#!/bin/sh
sleep $(( $(od -An -N2 -tu2 /dev/urandom) % ${1:-3300} ))
exec connverifier check -node @"$HOME/alice.invite" -only udp-baseline -yes >/dev/null
```

From cron, twice each weekday evening and twice in the day, each start somewhere in
the hour after the time given:

```cron
0 19,21 * * 1-5  $HOME/bin/recheck 3300
0 10,15 * * *    $HOME/bin/recheck 3300
```

launchd runs the same script from `StartCalendarInterval` entries. A systemd user
timer needs no script: `OnCalendar=Mon..Fri 19:00` with `RandomizedDelaySec=3h50m`
starts the check anywhere from 19:00 to 22:50. In Windows Task Scheduler, give the
trigger a random delay ("Delay task for up to") and run
`connverifier.exe check -node @%USERPROFILE%\alice.invite -only udp-baseline -yes`.

### In a browser

`connverifier ui` serves the checks as a page on this computer and opens it in
the browser; on Windows, double-clicking `connverifier.exe` does the same. The
page plans `check`, and on a page of its own `capacity` and `ports`, with the
same notices and confirmation as the command line. While a check runs it shows
each step and the live rate; then it opens the result: the answers for video
calls, online games and large downloads first, a line per check that expands to
every metric, and the shareable version to copy or download. Results are saved
where the command line saves them, and both list each other's.

The page is served on 127.0.0.1 only, for as long as the program runs. Its
address carries a key that changes on every start, so open the address the
program prints (`-no-browser` only prints it). Closing the program's window, or
Ctrl+C, stops it; a check still running then may not be saved.

### Public speed tests and external tools

In a terminal, `check` with no invite and no `-only` — including a start with no
command at all — asks whether to measure the line against M-Lab, after saying
what M-Lab publishes. `y` runs it for this run only; anything else skips it and
the other checks go on. `-yes` does not answer this question. With an invite,
M-Lab runs only when named. Cloudflare, LibreSpeed, Ookla and iperf3 always need
naming, by their flag or in `-only`. A named test goes through the same
confirmation as the loads, so without a terminal it also needs `-yes`.

M-Lab publishes your public IP address, the test time and the measurements,
permanently and under CC0. Cloudflare records the test under the account the
token belongs to, and every server tested against sees your address. What each
service and tool receives is in the [privacy policy](PRIVACY.md).

The traffic below is both directions on one address family. These run after the
node checks, IPv4 first, `-family` choosing one; Ookla runs once, on whichever
family the CLI picks.

| `check` flag | What it measures | Traffic at 1 Gbit/s |
|---|---|---|
| `-mlab` | ndt7 to the nearby M-Lab server Locate picks: one TCP connection, up to 13 s each way | about 3250 MB, at most 6000 MB |
| `-ndt7-server URL` | the same against your own `ws://` or `wss://` server, instead of M-Lab | as `-mlab` |
| `-cloudflare` | Cloudflare's Network Quality endpoints, four connections, with the account token in `CONNVERIFIER_CLOUDFLARE_TOKEN` | about 3125 MB |
| `-librespeed` | the public LibreSpeed server with the shortest round trip, six connections down and three up | about 3125 MB |
| `-librespeed-server URL` | the same against this `http://` or `https://` backend directory, without the public list | as `-librespeed` |
| `-ookla` | the Ookla Speedtest CLI installed on this host; accept its terms once yourself by running `speedtest` | set by Ookla, usually 1–2 GB |
| `-iperf3 HOST[:PORT]` | the installed iperf3 client against your server (port 5201 by default), 10 s up then 10 s down | about 2500 MB |

Cloudflare and LibreSpeed run 10 s each way, and an upload still in flight then
gets up to 5 s more. Neither has a byte cap, nor do the external tools; a
Cloudflare token's byte budget can end a test early. The LibreSpeed server is
picked after the confirmation, so its name and sponsor appear in the result, not
in the notice.

The flags add their test even when `-only` lists other checks, and `-only`
accepts `ndt7`, `cloudflare`, `librespeed`, `ookla` and `iperf3` as names of its
own. Cloudflare still needs the token, and iperf3 a server.

Without a terminal, M-Lab and the public LibreSpeed list each allow four tests in
24 hours from this host, counted from the saved results: each family tested
counts once, interactive and failed tests included, skipped ones and your own
servers not. Such a run refuses `-no-save` (exit status 2). In a terminal there
is no local limit; M-Lab's own limit is 40 tests a day.

M-Lab asks automated clients to spread their tests over the day. This crontab
line runs once a day at a random time between 03:00 and 04:00, with
`connverifier` on cron's `PATH`:

```cron
SHELL=/bin/bash
0 3 * * * sleep $((RANDOM * 3600 / 32768)) && connverifier check -only ndt7 -yes
```

## Limitations

- **Public speed tests measure the path to the selected server.** The three
  services use different connection counts and test durations, so their rates
  cannot be compared directly. A single ndt7 connection may leave capacity unused.
- **Ookla and iperf3 report their own measurements.** ConnVerifier does not
  verify their methods or use their numbers to judge calls, games or downloads.
  Ookla selects its own address family even when you pass `-family`.
- **NAT behaviour is what the whole path adds up to.** This host's firewall, the
  router and a carrier-grade NAT all count, and RFC 5780 warns that a test shows how
  a NAT behaved then, toward that server. TCP's mapping may differ from UDP's;
  only whether TCP keeps its port is recorded.
- **An ICMP "too big" can be seen only on some systems.** Linux sees it; macOS
  and Windows do not yet. Where it cannot be seen, a lost large packet
  is reported as not proven rather than as a black hole.
- **A path that silently drops large packets both ways breaks TCP too.** Unless
  something on it lowers the TCP MSS, the node's TLS connection never completes, and
  the node checks read `ERROR` rather than a size.
- **UDP capacity is one flow to one node.** `udp-load` sends a single flow of
  packets of at most 1250 bytes; above about 1 Gbit/s either end may be what
  gives out, and the value is then a lower bound. Its values have been checked
  on controlled paths up to 1 Gbit/s, beside the reference implementation, and
  on one real path below 500 Mbit/s. `quic-load`'s goodput is QUIC's own congestion
  control at work, and its gap to TCP is not proof that the network limits UDP.
  No STUN, no DNS; delay is round trip only, never one way. Capacity and goodput
  are to one node: whether the limit is your connection or the node's own uplink
  is not determined.
- **A node's host may take a UDP speed test for an attack.** Downstream, the node
  sends UDP at up to the line's rate for ten seconds; some providers filter or
  flag a burst like that leaving a server. `serve -listen-udpstp off` turns the
  tests off, and `udp-load` then reports `UNSUPPORTED`.
- **A small node may be what `udp-load` measures.** A virtual server's network
  card may send only some tens of thousands of packets a second — one 2-vCPU
  server measured sent about 48,000, some 460 Mbit/s of the test's packets — and
  the download then reads as a lower bound. Upstream, the node asks for a 7 MiB
  receive buffer: run as root (or with `CAP_NET_ADMIN`) it gets it, otherwise Linux
  caps it at `net.core.rmem_max`, often 208 KiB, and an upload above about
  200 Mbit/s may read as a lower bound. `sysctl -w net.core.rmem_max=8388608`
  lifts the cap.
- **On macOS, QUIC tops out on the Mac itself.** macOS hands received UDP to the
  sockets one packet at a time, and with a socket per QUIC connection the kernel
  caps `quic-load` and queues the rest: near 1.4 Gbit/s on the Mac measured,
  lower on slower ones. On faster paths
  the QUIC goodput is the Mac's limit and its round trips under load include tens
  of milliseconds of that queue; `quic-load` adds a note when it sees this against
  `tcp-load` in the same check. `tcp-load` is not affected.
- **Port checks say whether, not how well.** A port is reachable or not; its delay,
  loss and any rate limit on it are not measured. A port blocked on the node's side,
  by a cloud firewall left closed, looks like one blocked on the way, and a filter
  that reads content may treat a real application differently from the probe.
- **The JSON schema is `v0`.** It can still change between builds; pin a build
  if you parse it, and don't parse the text.
- **The exit code doesn't judge your network** unless you ask. `0` means the run
  completed, whatever the statuses. `1` means a check obtained no valid measurement
  (status `ERROR` — for example, the node was unreachable) or the tool failed. `2`
  means nothing ran: invalid flags, or the confirmation was declined or missing.
  `-fail-on WARN,FAIL,INVALID`, any of the three, makes a completed run exit `3`
  when a check or a use ended in a status named.
- **Silent drops are found on the heartbeat.** Closes and resets are seen the
  moment they arrive, but a connection a NAT forgets silently is only noticed when
  a heartbeat goes unanswered, so those lifetimes are upper bounds.
- **Host limits bound the result.** One connection is one file descriptor, and one
  source address has about 28,000 ephemeral ports (16,000 on macOS and Windows)
  per destination. macOS also lets one program hold only so many network flows
  (10,000 by default, the sysctl `net.necp.max_flows_per_client`), so a Mac counts
  connections or UDP mappings only up to about 9,870. If the client's limit is
  below the target, or dials fail for lack of either, the result is marked
  `INVALID` rather than reported as a network limit.
- **Other traffic on this machine is counted; other devices' is not.** On Linux,
  macOS and Windows the checks read the byte counters of the interface they leave
  by and report what else crossed it. A load direction where that was more than a
  tenth of the check's own traffic reports its goodput as a lower bound. The check
  counts its own traffic high, so up to about a sixth can go unreported (a fifth on
  Windows), most with both directions at once. Traffic of other devices on your
  network can't be seen from here.

## Differences from upstream

This is a fork of [codeberg.org/woq/ConnVerifier](https://codeberg.org/woq/ConnVerifier).
What I added: a single `connverifier` binary with tests, an authenticated node
protocol with invites and per-invite limits, RTT percentiles, drop attribution,
reconnect with exponential backoff and jitter, and `-duration` for unattended
soak runs.

## Security

- **An invite works like a password.** Anyone holding it can use the node within
  that invite's limits. Send it privately; revoke it with `invite revoke`.
- **The node only accepts invite holders.** Connections that don't finish TLS or a
  valid ticket within 10 seconds are dropped, and each address may hold only a few
  of those at once. The node never connects anywhere on a client's behalf, and
  answers only UDP probes signed with a live session's key, no larger than they
  came.
- **Port checks open every port of the node's host.** With the rules loaded, every
  port completes a handshake for anyone; only probes signed with a live session's
  key get an answer. Load them only on a host whose other services are all in
  `-ports-exclude`.
- **Clients check the node's key.** An invite pins the node's public key; a node
  presenting any other key is refused before the token is sent.
- **The node sees your public address** — any server you connect to does. Results
  record it locally; they never contain the invite.

The full threat model is in [docs/threat-model.md](docs/threat-model.md).
For what each service receives and what a shared copy retains, see the
[privacy policy](PRIVACY.md).

## License

MIT — see [LICENSE](LICENSE). The copyright line reads "2025 woq", the upstream
author.
