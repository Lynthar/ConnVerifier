//go:build accuracy && linux

package accuracy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// The port checks run across three namespaces: a client, a router that
// masquerades IPv4 and forwards IPv6 and holds the path's filters, and a node
// with the redirect rules it prints.
const (
	pClientNS, pRouterNS, pNodeNS = "cvacc-pc", "cvacc-pr", "cvacc-pn"
	pClient4, pRouter4c           = "10.78.1.2", "10.78.1.1"
	pRouter4n, pNode4, pOther4    = "10.78.2.1", "10.78.2.2", "10.78.2.3"
	pClient6, pRouter6c           = "fd78:1::2", "fd78:1::1"
	pClient6b                     = "fd78:1::3"
	pRouter6n, pNode6             = "fd78:2::1", "fd78:2::2"
)

type portsLab struct {
	t      *testing.T
	invite string
	stderr string
}

// newPortsLab builds the three namespaces and starts the node; redirect loads
// the node's printed rules.
func newPortsLab(t *testing.T, redirect bool) *portsLab {
	t.Helper()
	for _, ns := range []string{pClientNS, pRouterNS, pNodeNS} {
		exec.Command("ip", "netns", "del", ns).Run()
		sh(t, "ip", "netns", "add", ns)
		sh(t, "ip", "-n", ns, "link", "set", "lo", "up")
	}
	t.Cleanup(func() {
		for _, ns := range []string{pClientNS, pRouterNS, pNodeNS} {
			exec.Command("ip", "netns", "del", ns).Run()
		}
	})
	sh(t, "ip", "link", "add", "cvp-c", "netns", pClientNS, "type", "veth", "peer", "name", "cvp-rc", "netns", pRouterNS)
	sh(t, "ip", "link", "add", "cvp-n", "netns", pNodeNS, "type", "veth", "peer", "name", "cvp-rn", "netns", pRouterNS)
	for _, x := range []struct{ ns, ifc, ip4, ip6 string }{
		{pClientNS, "cvp-c", pClient4, pClient6}, {pRouterNS, "cvp-rc", pRouter4c, pRouter6c},
		{pRouterNS, "cvp-rn", pRouter4n, pRouter6n}, {pNodeNS, "cvp-n", pNode4, pNode6},
	} {
		sh(t, "ip", "-n", x.ns, "addr", "add", x.ip4+"/24", "dev", x.ifc)
		sh(t, "ip", "-n", x.ns, "-6", "addr", "add", x.ip6+"/64", "dev", x.ifc, "nodad")
		sh(t, "ip", "-n", x.ns, "link", "set", x.ifc, "up")
	}
	sh(t, "ip", "-n", pRouterNS, "addr", "add", pOther4+"/24", "dev", "cvp-rn")
	sh(t, "ip", "-n", pClientNS, "route", "add", "default", "via", pRouter4c)
	sh(t, "ip", "-n", pClientNS, "-6", "route", "add", "default", "via", pRouter6c)
	sh(t, "ip", "-n", pNodeNS, "route", "add", "default", "via", pRouter4n)
	sh(t, "ip", "-n", pNodeNS, "-6", "route", "add", "default", "via", pRouter6n)
	sh(t, "ip", "netns", "exec", pRouterNS, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
	l := &portsLab{t: t}
	l.nft(pRouterNS, `add table ip nat
add chain ip nat post { type nat hook postrouting priority srcnat; }
add rule ip nat post oifname "cvp-rn" masquerade
add table inet path
add chain inet path transit { type filter hook forward priority 0; }`)

	state := filepath.Join(t.TempDir(), "node")
	out, err := exec.Command(bin, "invite", "create", "-state-dir", state, "-label", "acc",
		"-addr", pNode4+":7443", "-addr", "["+pNode6+"]:7443", "-max-port-rate", "10000").Output()
	if err != nil {
		t.Fatalf("invite create: %v", err)
	}
	l.invite = strings.TrimSpace(string(out))
	if redirect {
		rules, err := exec.Command(bin, "serve", "-state-dir", state, "-listen-ports", ":7445", "-print-ports-rules").Output()
		if err != nil {
			t.Fatalf("print rules: %v", err)
		}
		l.nft(pNodeNS, string(rules))
	}
	serve := exec.Command("ip", "netns", "exec", pNodeNS, bin, "serve", "-state-dir", state, "-listen-ports", ":7445")
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serve.Process.Kill(); serve.Wait() })
	time.Sleep(500 * time.Millisecond)
	return l
}

func (l *portsLab) nft(ns, rules string) {
	l.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", ns, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		l.t.Fatalf("nft in %s: %v\n%s\n%s", ns, err, out, rules)
	}
}

// path adds filter rules to the router's forward chain.
func (l *portsLab) path(rules ...string) {
	l.t.Helper()
	var b strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&b, "add rule inet path transit %s\n", r)
	}
	l.nft(pRouterNS, b.String())
}

// serveOnRouter runs a Python server in the router that answers in the node's
// place: TCP accepts and closes, UDP sends back a datagram that is not a reply.
func (l *portsLab) serveOnRouter(proto string, port int) {
	l.t.Helper()
	prog := map[string]string{
		"tcp": `import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",%d)); s.listen(64)
while True:
    c,_=s.accept(); c.recv(64); c.close()`,
		"udp": `import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("0.0.0.0",%d))
while True:
    b,a=s.recvfrom(64); s.sendto(b"\x00"*len(b),a)`,
	}[proto]
	cmd := exec.Command("ip", "netns", "exec", pRouterNS, "python3", "-c", fmt.Sprintf(prog, port))
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	time.Sleep(300 * time.Millisecond)
}

// scan runs connverifier ports from the client with args and returns the
// checks by ID and family, and the exit status.
func (l *portsLab) scan(args ...string) (map[string]result.Check, int) {
	l.t.Helper()
	cmd := exec.Command("ip", append([]string{"netns", "exec", pClientNS, bin, "ports", "-format", "json", "-yes", "-no-save"}, args...)...)
	cmd.Env = append(os.Environ(), "CONNVERIFIER_NODE="+l.invite)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Run()
	l.stderr = stderr.String()
	var run result.Run
	if err := json.Unmarshal(stdout.Bytes(), &run); err != nil {
		l.t.Fatalf("ports output: %v\n%s\n%s", err, stdout.String(), l.stderr)
	}
	byKey := map[string]result.Check{}
	for _, c := range run.Checks {
		byKey[c.ID+"/"+c.Path.Family] = c
	}
	return byKey, cmd.ProcessState.ExitCode()
}

// listed returns the ports a check's message with key lists, as ranges.
func listed(c result.Check, key string) [][2]int {
	for _, group := range [][]result.Message{c.Inferences, c.NotProven} {
		for _, m := range group {
			if m.Key != key {
				continue
			}
			var out [][2]int
			raw, _ := json.Marshal(m.Params["ports"])
			json.Unmarshal(raw, &out)
			return out
		}
	}
	return nil
}

func keys(c result.Check) []string {
	var k []string
	for _, group := range [][]result.Message{c.Inferences, c.NotProven, c.Warnings} {
		for _, m := range group {
			k = append(k, m.Key)
		}
	}
	return k
}

// expect checks that c has status and lists exactly these ports under each key,
// every other tested port open.
func expect(t *testing.T, c result.Check, status result.Status, want map[string][][2]int) {
	t.Helper()
	if c.Status != status {
		t.Errorf("%s/%s: %s, want %s; %v", c.ID, c.Path.Family, c.Status, status, keys(c))
	}
	notOpen := 0
	for key, ranges := range want {
		if got := listed(c, key); !slices.Equal(got, ranges) {
			t.Errorf("%s/%s %s: %v, want %v", c.ID, c.Path.Family, key, got, ranges)
		}
		for _, r := range ranges {
			notOpen += r[1] - r[0] + 1
		}
	}
	tested, _ := value(c, "tested")
	open, _ := value(c, "open")
	if open != tested-float64(notOpen) {
		t.Errorf("%s/%s: open %v of %v tested, want all but %d", c.ID, c.Path.Family, open, tested, notOpen)
	}
	t.Logf("%s/%s: %s, tested %v, passes %s, pauses %s, false bound %s, %d ms", c.ID, c.Path.Family, c.Status, tested,
		fmtValue(c, "passes"), fmtValue(c, "pauses"), fmtValue(c, "false_bound"), c.ElapsedMs)
}

func fmtValue(c result.Check, id string) string {
	v, _ := value(c, id)
	return fmt.Sprint(v)
}

const portRange = "1-6000"

// P1: a clean path, every port of both protocols, both families.
func TestP1Clean(t *testing.T) {
	l := newPortsLab(t, true)
	got, code := l.scan("-states", "20000")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, l.stderr)
	}
	for _, key := range []string{"tcp-ports/ipv4", "udp-ports/ipv4", "tcp-ports/ipv6", "udp-ports/ipv6"} {
		expect(t, got[key], result.Pass, nil)
	}
}

// P2: 2% loss each way on the router: probes lost on every pass are rare enough
// that none is reported blocked, and the bound says so.
func TestP2Lossy(t *testing.T) {
	l := newPortsLab(t, true)
	sh(t, "ip", "netns", "exec", pRouterNS, "tc", "qdisc", "add", "dev", "cvp-rn", "root", "netem", "loss", "2%")
	sh(t, "ip", "netns", "exec", pRouterNS, "tc", "qdisc", "add", "dev", "cvp-rc", "root", "netem", "loss", "2%")
	got, _ := l.scan("-family", "4", "-ports", portRange, "-states", "20000")
	for _, key := range []string{"tcp-ports/ipv4", "udp-ports/ipv4"} {
		c := got[key]
		expect(t, c, result.Pass, nil)
		if fb, _ := value(c, "false_bound"); fb >= 1 {
			t.Errorf("%s: false bound %v", key, fb)
		}
	}
}

// P3: the usual ways a path blocks, each on its own port.
func TestP3PathBlocking(t *testing.T) {
	l := newPortsLab(t, true)
	l.serveOnRouter("tcp", 9980)
	l.serveOnRouter("udp", 9953)
	l.nft(pRouterNS, `add chain ip nat pre { type nat hook prerouting priority dstnat; }
add rule ip nat pre iifname "cvp-rc" tcp dport 80 redirect to :9980
add rule ip nat pre iifname "cvp-rc" udp dport 53 redirect to :9953
add rule ip nat pre iifname "cvp-rc" tcp dport 8080 dnat to `+pNode4+`:8081
insert rule ip nat post oifname "cvp-rn" udp dport 5000-5009 snat to `+pOther4)
	l.path("tcp dport 25 drop", "tcp dport 445 reject with tcp reset", "udp dport 1900 drop", "udp sport 123 drop")
	got, _ := l.scan("-family", "4", "-ports", portRange+",8080", "-states", "20000")
	expect(t, got["tcp-ports/ipv4"], result.Warn, map[string][][2]int{
		"tcp_ports.inference.no_answer":   {{25, 25}},
		"tcp_ports.inference.refused":     {{445, 445}},
		"tcp_ports.inference.intercepted": {{80, 80}},
		"tcp_ports.inference.rewritten":   {{8080, 8080}},
	})
	expect(t, got["udp-ports/ipv4"], result.Warn, map[string][][2]int{
		"udp_ports.inference.intercepted":   {{53, 53}},
		"udp_ports.inference.lost_outbound": {{1900, 1900}},
		"udp_ports.inference.lost_return":   {{123, 123}},
		"udp_ports.inference.other_source":  {{5000, 5009}},
	})
}

// P4: the same filters on IPv6, which has no NAT on the way.
func TestP4IPv6Blocking(t *testing.T) {
	l := newPortsLab(t, true)
	l.path("tcp dport 25 drop", "tcp dport 445 reject with tcp reset", "udp dport 1900 drop", "udp sport 123 drop")
	got, _ := l.scan("-family", "6", "-ports", portRange, "-states", "20000")
	expect(t, got["tcp-ports/ipv6"], result.Warn, map[string][][2]int{
		"tcp_ports.inference.no_answer": {{25, 25}},
		"tcp_ports.inference.refused":   {{445, 445}},
	})
	expect(t, got["udp-ports/ipv6"], result.Warn, map[string][][2]int{
		"udp_ports.inference.lost_outbound": {{1900, 1900}},
		"udp_ports.inference.lost_return":   {{123, 123}},
	})
}

// P5, P6, P7: the router itself gives way under the scan — a small connection
// table, a limit on new flows, a limit on flows per client with a long close
// timeout as a carrier NAT keeps it. The guard pauses and slows the scan; no
// port is reported blocked that is not, or the check is INVALID.
func selfLimitedRuns(t *testing.T, setup func(l *portsLab)) {
	l := newPortsLab(t, true)
	setup(l)
	got, _ := l.scan("-family", "4", "-ports", portRange)
	for _, key := range []string{"tcp-ports/ipv4", "udp-ports/ipv4"} {
		c := got[key]
		pauses, _ := value(c, "pauses")
		if c.Status == result.Invalid {
			t.Logf("%s: INVALID after %v pauses", key, pauses)
			continue
		}
		expect(t, c, result.Pass, nil)
	}
}

func TestP5SmallTable(t *testing.T) {
	selfLimitedRuns(t, func(l *portsLab) {
		old, _ := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max")
		sh(t, "sysctl", "-q", "-w", "net.netfilter.nf_conntrack_max=1500")
		t.Cleanup(func() {
			exec.Command("sysctl", "-q", "-w", "net.netfilter.nf_conntrack_max="+strings.TrimSpace(string(old))).Run()
		})
	})
}

func TestP6NewFlowLimit(t *testing.T) {
	selfLimitedRuns(t, func(l *portsLab) { l.path("ct state new limit rate over 50/second drop") })
}

func TestP7SessionLimit(t *testing.T) {
	selfLimitedRuns(t, func(l *portsLab) {
		sh(t, "ip", "netns", "exec", pRouterNS, "sysctl", "-q", "-w", "net.netfilter.nf_conntrack_tcp_timeout_close=240")
		l.path("ct state new ct count over 1000 drop")
	})
}

// P8: a node without its redirect rules refuses every port but its own; the
// result says the rules may be missing.
func TestP8NoRedirect(t *testing.T) {
	l := newPortsLab(t, false)
	got, _ := l.scan("-family", "4", "-ports", "1-2000", "-only", ports.TCPID, "-states", "20000")
	c := got["tcp-ports/ipv4"]
	if c.Status != result.Warn || !slices.Contains(keys(c), "tcp_ports.not_proven.redirect") {
		t.Fatalf("%s %v", c.Status, keys(c))
	}
}

// P9: this host's IPv6 source address changes during the TCP scan, as a temporary
// address is replaced: the old one is deprecated, a new one preferred. Every probe
// still leaves from the address the session was opened from, none from another.
func TestP9SourceChange(t *testing.T) {
	l := newPortsLab(t, true)
	sh(t, "ip", "-n", pClientNS, "-6", "addr", "add", pClient6b+"/64", "dev", "cvp-c", "nodad", "preferred_lft", "0")
	const after = 8 * time.Second // inside the TCP scan, which lasts over 15 s
	routed := make(chan string, 1)
	go func() {
		time.Sleep(after)
		exec.Command("ip", "-n", pClientNS, "-6", "addr", "change", pClient6b+"/64", "dev", "cvp-c", "nodad", "preferred_lft", "forever").Run()
		exec.Command("ip", "-n", pClientNS, "-6", "addr", "change", pClient6+"/64", "dev", "cvp-c", "nodad", "preferred_lft", "0").Run()
		out, _ := exec.Command("ip", "-n", pClientNS, "-6", "route", "get", pNode6).Output()
		routed <- string(out)
	}()
	got, _ := l.scan("-family", "6", "-ports", portRange, "-states", "20000")
	if r := <-routed; !strings.Contains(r, "src "+pClient6b+" ") {
		t.Fatalf("new connections would not leave from %s: %s", pClient6b, r)
	}
	tcp := got["tcp-ports/ipv6"]
	if tcp.ElapsedMs <= after.Milliseconds() {
		t.Errorf("the TCP scan took %d ms, over before the address changed", tcp.ElapsedMs)
	}
	expect(t, tcp, result.Pass, nil)
	if n, _ := value(tcp, "open_other_addr"); n != 0 {
		t.Errorf("open from another address: %v", n)
	}
	expect(t, got["udp-ports/ipv6"], result.Pass, nil)
}
