# Privacy policy

Effective 2026-12-07

The ConnVerifier project collects no telemetry and receives no test results.
ConnVerifier keeps its report on the computer that ran the test. The checks you
run determine who receives measurement traffic.

None of the services or tools below is contacted unless you ask for it. In a
terminal, `check` without an invite asks before it uses M-Lab; otherwise M-Lab,
Cloudflare, LibreSpeed, Ookla and iperf3 run only when you name them with their
flag or in `-only`, and a run without a terminal also needs `-yes`.

## Who receives test traffic

**Default gateway and DNS.** The gateway check sends probes only to this host's
default gateways. The DNS check asks only its configured resolvers for the root
name servers.

**A node in your invite.** The node operator sees the address you connect from,
normally your public IP for a node on the internet. By default the node logs
aggregate counts. An operator who enables `-log-connections` also logs the
client address and invite label for each session.

**Measurement Lab (M-Lab).** If you choose M-Lab, its Locate service uses your
public IP address to find a nearby ndt7 server. M-Lab permanently publishes
your public IP address, test time and measurements under CC0. In the local
JSON result, the ndt7 check keeps the UUIDs the server returns in
`node.ndt7.download.uuid` and `node.ndt7.upload.uuid`. Use them to find your
measurements in the public data or identify them to M-Lab.

M-Lab is the data controller for those records. To exercise your GDPR rights,
contact M-Lab at <privacy@measurementlab.net>. You can request a copy,
correction, deletion or restriction of processing. M-Lab needs to verify that
the IP address was yours at the time of the test. It handles deletion requests
by anonymizing the data. Copies already published cannot be recalled.
[M-Lab privacy policy](https://www.measurementlab.net/privacy/).

**Cloudflare.** Cloudflare sees your IP address and records the test under the
account that owns the Network Quality token. ConnVerifier reads the token from
`CONNVERIFIER_CLOUDFLARE_TOKEN` and sends it only to Cloudflare, over HTTPS. It
never writes the token to disk, results or logs, and does not pass it to the
external tools it runs. The local result can include the city and data center
code Cloudflare reports.
[Cloudflare privacy policy](https://www.cloudflare.com/privacypolicy/).

**LibreSpeed public servers.** ConnVerifier fetches the list from librespeed.org.
The list service and each candidate contacted to time a round trip see your
source IP. Only the selected server receives the download and upload test. The
local result can name that server and its sponsor. Volunteers operate the
servers and their logging practices are unknown.
ConnVerifier uses only the listed ping, download and upload endpoints. It
does not call the client-IP lookup or telemetry endpoints.

**A custom ndt7 or LibreSpeed server.** With `-ndt7-server` or
`-librespeed-server`, test traffic goes directly to the server you supply.
That operator sees your source IP. The check bypasses public server discovery.

**Ookla Speedtest CLI.** With `-ookla`, ConnVerifier runs the CLI you installed.
You must accept Ookla's terms yourself. Ookla collects test data under its own
policy. ConnVerifier uses the external IP in the CLI output to identify the
address family, then discards it. It omits other interface details, including
local IP and MAC addresses, and the ISP. The local result can include the
selected server's name and location and Ookla's result link.
[Ookla privacy policy](https://www.speedtest.net/about/privacy).

**iperf3.** The installed client exchanges test traffic only with the server you
give to `-iperf3`. The server sees your source IP. ConnVerifier keeps the server
address and port in the result and omits the client's endpoint addresses and ports.

## Local results and shared copies

`check`, `capacity` and `ports` save their JSON results in your user account.
The newest 200 are kept.

| System | Results directory |
|---|---|
| Linux | `$XDG_STATE_HOME/connverifier/results` if the variable is an absolute path, otherwise `~/.local/state/connverifier/results` |
| macOS | `~/Library/Application Support/connverifier/results` |
| Windows | `%LocalAppData%\connverifier\results` |

On Linux and macOS the results directory and files have owner-only permissions.
On Windows access follows the permissions on your profile directory. You can
delete a saved file yourself or use `-no-save` to skip saving. A run without a
terminal that uses M-Lab or the public LibreSpeed list must save its result:
the limit of four such tests in 24 hours is counted from saved results.

`connverifier share` prints a local copy for you to give to someone else. It
replaces node and server addresses and node labels with names such as `node-1`.
It removes the address the node saw you at, server names and locations, ndt7
UUIDs, LibreSpeed sponsor names and Ookla result links. In error text it scrubs
known endpoint addresses, IP and MAC addresses, and usernames in home-directory
paths. The copy retains ConnVerifier's run ID, times, measurements, service
identifiers and external tool names and versions.

For questions about ConnVerifier's own handling of data, use the
[project issue tracker](https://github.com/Lynthar/ConnVerifier/issues).
