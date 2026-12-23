# ConnVerifier

[![license](https://img.shields.io/github/license/Lynthar/ConnVerifier)](LICENSE)

A single-binary broadband quality checker: latency, loss, behaviour under load, NAT connection capacity and port reachability, and whether the limit is this host, the path or the node

English | [简体中文](README.zh-CN.md)

> **Under development.** The functionality described below is implemented and the
> tests pass, but no release has been published yet; build it from source.

ConnVerifier measures the path from this host to a **node**: the same program
running on a server, yours or that of someone who gives you an **invite** to it. It
determines:

- **Latency and loss**: RTT and its variation over UDP and TCP, and UDP loss
  separated, without synchronized clocks, into loss on the way to the node and on
  the way back.
- **Behaviour under load**: the goodput of TCP and QUIC, the IP-layer capacity over
  UDP (RFC 9097), and how much the same RTTs rise while the path is saturated.
- **NAT and packet size**: how a NAT on the path translates and filters UDP, whether
  direct peer-to-peer connections can work, and the largest packet in each direction.
- **Connection capacity**: how many TCP connections and UDP mappings the path holds
  at once.
- **Ports**: which TCP and UDP ports of the node this network can reach.
- **Stability**: outages, loss and latency changes over a longer run, and how long an
  idle connection or mapping survives.

From these it assesses whether a video call, an online game or a large download is
suitable over that path. When a limit was set by this host or the
node rather than by the path, the result says so. Without a node, it still measures
the default gateway and the DNS resolvers, and can run
[public speed tests](docs/usage.md#public-speed-tests-and-external-tools).

A summary looks like this:

```
ConnVerifier · 2026-01-02 03:04 · duration 4 min 12 s · node example

IPv4, to node example
  Video call: marginal (loss 2.1%)
    During a concurrent download: marginal (RTT p95 190 ms, delay 160 ms above the minimum)
  Online game: unsuitable (loss 2.1%)
    During a concurrent download: unsuitable (RTT p95 190 ms, delay 160 ms above the minimum)
  Large download: marginal (download 93.5 Mbit/s)

Checks
  Default gateway (IPv4): warning, RTT 1.61 ms, loss 4%
  UDP RTT and packet loss (IPv4): warning, RTT 34 ms, loss 2.1%
  TCP load (IPv4): warning, download 93.5 Mbit/s, upload ≥ 19.9 Mbit/s; other traffic on this host while uploading
  ...

Notes
  - Traffic leaves this host over Wi-Fi, so every result includes the latency and loss of the wireless hop.
  - Assessments based on node checks apply only to the path to that node. ...
```

## Install

No release has been published yet; until one is, [build from source](#from-source).

A release contains one archive per platform, named
`connverifier_<version>_<platform>`: a `.zip` for Windows and a `.tar.gz` for the
other platforms. Each archive contains the program, its license and the licenses
of the code compiled into it. The release also includes `SHA256SUMS`, an SBOM and
`connverifier_<version>_attestations.jsonl`, which proves that each archive was
built from the tagged commit by this repository's release workflow.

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

The MIPS builds and `linux_armv5` do not require a floating-point unit. If
`linux_armv7` exits immediately and reports that the CPU has no VFPv3, use
`linux_armv5`.

### Verify the download

Download `SHA256SUMS` and the attestations together with the archive, then run:

```bash
sha256sum -c --ignore-missing SHA256SUMS            # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
gh attestation verify connverifier_<version>_linux_amd64.tar.gz \
  --repo Lynthar/ConnVerifier --bundle connverifier_<version>_attestations.jsonl
```

The second command requires the [GitHub CLI](https://cli.github.com/) but no
GitHub account; it verifies a signature recorded in the public Sigstore
transparency log. Releases cannot be changed once published.

### First run on macOS and Windows

The programs are not signed by Apple or Microsoft.

- **macOS**: a file downloaded with `curl` runs from Terminal without further
  steps. A file downloaded in a browser is blocked by Gatekeeper: allow it under
  System Settings › Privacy & Security › Open Anyway, or run
  `xattr -d com.apple.quarantine connverifier`.

  ```bash
  curl -LO https://github.com/Lynthar/ConnVerifier/releases/download/<version>/connverifier_<version>_macos_arm64.tar.gz
  tar -xzf connverifier_<version>_macos_arm64.tar.gz
  ./connverifier
  ```

- **Windows**: started from PowerShell or Command Prompt, the program runs without
  further steps. When it is downloaded in a browser, extracted with the built-in
  Extract All command and then double-clicked, SmartScreen displays "Windows
  protected your PC": choose More info › Run anyway. When it is extracted with a
  tool that does not preserve the download mark, such as 7-Zip with default
  settings, it starts without a prompt. With Smart App Control turned on,
  Windows 11 blocks it; build from source instead.

[Running on an OpenWrt router](docs/usage.md#on-an-openwrt-router) and
[reproducing a release](docs/usage.md#reproduce-a-release) are described in the
usage guide.

### From source

Requires Go 1.26 or later:

```bash
go install github.com/Lynthar/ConnVerifier/cmd/connverifier@latest
```

Alternatively, clone the repository and build:

```bash
git clone https://github.com/Lynthar/ConnVerifier.git
cd ConnVerifier
go build -o bin/connverifier ./cmd/connverifier
```

## Usage

On the server, start a node and create an invite for each person who will run
tests against it. The node listens on one TCP port (7443 by default) for all TCP
traffic, answers UDP probes on the same port number, serves QUIC on the next UDP
port (7444) and accepts UDP speed tests on the port after that (7445). Open all
four ports in the firewall:

```bash
ulimit -n 20480
./bin/connverifier serve -max-conns 20000
./bin/connverifier invite create -label alice -addr <server-ip>:7443 > alice.invite
```

The first `serve` or `invite` command creates the node's key in the user's
configuration directory (`-state-dir` changes the location). `invite list` lists
the invites, and `invite revoke -label alice` revokes one.

On the machine whose network is to be tested, pass the invite with `-node`; reading
it from a file or from the `CONNVERIFIER_NODE` environment variable keeps it out of
the shell history:

```bash
./bin/connverifier check -node @alice.invite
```

| Command | What it does | Time and traffic |
|---|---|---|
| `check` | latency, loss, NAT, packet size, and the path loaded over TCP, QUIC and UDP | minutes; about 1–2 GB at 100 Mbit/s, 10–20 GB at 1 Gbit/s |
| `capacity` | how many TCP connections and UDP mappings the path holds; can briefly disconnect other devices on the network | about 20 minutes for two address families |
| `ports` | which ports of the node are reachable; the node must be [set up for it](docs/usage.md#ports) | about 20 minutes per family |
| `stability` | outages, loss and idle timeouts over time | 32 minutes; about 4 MB per hour in each direction per family |
| `compare` | saved results at peak hours against other times | sends nothing |
| `report`, `share` | prints a saved result again, or a copy without addresses and names | sends nothing |
| `ui` | the same checks as a page in the browser on this host | |

`check`, `capacity` and `ports` state what they will do and ask for confirmation
first. In a terminal, `connverifier` without a command runs `check`; on Windows,
double-clicking the program opens the browser interface.

The [usage guide](docs/usage.md) describes each command, the output, scheduled runs
and the public speed tests. [docs/methods](docs/methods/README.md) describes how each
value is measured and when it is not reliable, and
[docs/protocol.md](docs/protocol.md) the node protocol.

## Limitations

- **Every result applies to the path to one node.** A distant node has a long RTT
  whatever the quality of your line, so use a node close to you to judge the line
  itself. Whether a limit on the path lies in your router, at your provider or on
  the node's own uplink is not determined.
- **Delay is measured as a round trip only**, never one way.
- **Other traffic on this host is counted; traffic from other devices is not.** On
  Linux, macOS and Windows, the checks read the byte counters of the interface by
  which they leave and report what else crossed it. In a load direction where that
  traffic exceeded a tenth of the check's own traffic, the goodput is reported as
  a lower bound. The check overestimates its own traffic, so up to about a sixth
  can go unreported (a fifth on Windows), mostly when both directions are loaded
  at once. Traffic from other devices on the network cannot be seen from this
  host.

Limits of single checks are listed in the
[usage guide](docs/usage.md#limits-of-single-checks).

## Differences from upstream

This repository is a fork of [codeberg.org/woq/ConnVerifier](https://codeberg.org/woq/ConnVerifier).
It adds a single `connverifier` binary with tests, an authenticated node protocol
with invites and per-invite limits, RTT percentiles, drop attribution, reconnection
with exponential backoff and jitter, and `-duration` for unattended soak runs.

## Security

- **An invite is equivalent to a password.** Anyone who holds it can use the node
  within that invite's limits. Send it privately; revoke it with `invite revoke`.
- **The node accepts only invite holders.** Connections that do not complete TLS
  or present a valid ticket within 10 seconds are closed, and each address may
  hold only a few such connections at once. The node forwards nothing and connects
  nowhere on a client's behalf except back to that client's own IP address, once a
  session. It answers only UDP datagrams signed with the key of a live session, and
  only toward the IP address that opened the session; the reply sizes are listed in
  the [threat model](docs/threat-model.md).
- **Port checks open every port of the node's host.** With the rules loaded, every
  port completes a handshake with anyone; only probes signed with the key of a live
  session receive an answer. Load the rules only on a host whose other services are
  all listed in `-ports-exclude`.
- **Clients verify the node's key.** An invite pins the node's public key; a node
  that presents any other key is refused before the token is sent.
- **The node sees your public address**, as does any server you connect to.
  Results record it locally; they never contain the invite.

The full threat model is described in [docs/threat-model.md](docs/threat-model.md).
For what each service receives and what a shared copy retains, see the
[privacy policy](PRIVACY.md).

## License

MIT; see [LICENSE](LICENSE). The copyright line reads "2025 woq", the upstream
author.
