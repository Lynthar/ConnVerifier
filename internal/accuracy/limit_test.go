//go:build accuracy && linux

package accuracy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

// limitLab is natLab with connections kept for an hour and rules added to the
// router's forward chain, nodeFlags going to the node.
func limitLab(t *testing.T, rules string, nodeFlags ...string) *portsLab {
	t.Helper()
	l := natLab(t, time.Hour, 0, false, nodeFlags...)
	if rules != "" {
		l.nft(pRouterNS, rules)
	}
	return l
}

// findLimit runs capacity on IPv4 from the client namespace, prefix wrapping it
// (prlimit), and returns the check id of its result.
func (l *portsLab) findLimit(id string, prefix []string, args ...string) result.Check {
	l.t.Helper()
	argv := append([]string{"netns", "exec", pClientNS}, prefix...)
	argv = append(argv, bin, "capacity", "-format", "json", "-yes", "-no-save", "-node", l.invite, "-family", "4", "-only", id)
	cmd := exec.Command("ip", append(argv, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var run result.Run
	if parseErr := json.Unmarshal(stdout.Bytes(), &run); parseErr != nil {
		l.t.Fatalf("capacity: %v; reading result: %v\n%s\n%s", err, parseErr, stdout.String(), stderr.String())
	}
	for _, c := range run.Checks {
		if c.ID == id {
			l.t.Logf("%s: %s, inferences %v", id, c.Status, c.Inferences)
			return c
		}
	}
	l.t.Fatalf("no %s in %s", id, stdout.String())
	return result.Check{}
}

// wantLimit checks the status, the stop's reason, the count and whether it is a lower bound.
func wantLimit(t *testing.T, c result.Check, metric string, status result.Status, reason string, low, high float64, atLeast bool) {
	t.Helper()
	v, m := value(c, metric)
	t.Logf("%s %v (at least %v)", metric, v, m.AtLeast)
	if c.Status != status || len(c.Inferences) == 0 || !strings.HasSuffix(c.Inferences[0].Key, ".limit."+reason) {
		t.Errorf("status %s, inferences %v; want %s for %s", c.Status, c.Inferences, status, reason)
	}
	if v < low || v > high || m.AtLeast != atLeast {
		t.Errorf("%s %v (at least %v), want %v–%v (at least %v)", metric, v, m.AtLeast, low, high, atLeast)
	}
}

// M1: a carrier's quota of 1,500 connections for the client, extra SYNs dropped.
// The control connection is one of them.
func TestM1QuotaDrops(t *testing.T) {
	l := limitLab(t, "add rule ip path transit meta l4proto tcp ct state new ct count over 1500 drop\n")
	c := l.findLimit("tcp-capacity", nil)
	wantLimit(t, c, "connections.max", result.Pass, "network", 1490, 1500, false)
	if n, _ := value(c, "dial.timeout"); n < 10 {
		t.Errorf("dial.timeout %v, want the refused connects", n)
	}
}

// M2: the same quota answering with ICMP host unreachable, as RFC 6888 asks.
func TestM2QuotaUnreachable(t *testing.T) {
	l := limitLab(t, "add rule ip path transit meta l4proto tcp ct state new ct count over 1500 reject with icmp type host-unreachable\n")
	c := l.findLimit("tcp-capacity", nil)
	wantLimit(t, c, "connections.max", result.Pass, "network", 1490, 1500, false)
	if n, _ := value(c, "dial.unreachable"); n < 10 {
		t.Errorf("dial.unreachable %v, want the refused connects", n)
	}
}

// M3: the router's whole connection table holds 3,000 entries. nf_conntrack_max is
// one value for every namespace, each of which counts its own entries.
func TestM3RouterTableFull(t *testing.T) {
	const knob = "/proc/sys/net/netfilter/nf_conntrack_max"
	l := limitLab(t, "")
	old, err := os.ReadFile(knob)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(knob, []byte("3000"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.WriteFile(knob, old, 0644) })
	c := l.findLimit("tcp-capacity", nil, "-max", "5000")
	wantLimit(t, c, "connections.max", result.Pass, "network", 2950, 3000, false)
}

// M4: a quota of 1,500 UDP flows for the client.
func TestM4UDPQuota(t *testing.T) {
	l := limitLab(t, "add rule ip path transit meta l4proto udp ct state new ct count over 1500 drop\n")
	c := l.findLimit("udp-capacity", nil)
	wantLimit(t, c, "mappings.max", result.Pass, "network", 1490, 1500, false)
}

// M5: the client may open 800 files; the path takes any number.
func TestM5HostDescriptors(t *testing.T) {
	l := limitLab(t, "")
	c := l.findLimit("tcp-capacity", []string{"prlimit", "--nofile=800:800", "--"})
	wantLimit(t, c, "connections.max", result.Warn, "host_fd", 740, 800, true)
}

// M6: the node holds 1,200 connections at most.
func TestM6NodeLimit(t *testing.T) {
	l := limitLab(t, "", "-max-conns", "1200")
	c := l.findLimit("tcp-capacity", nil)
	wantLimit(t, c, "connections.max", result.Warn, "node_busy", 1190, 1200, true)
}

// M7: the router admits 50 new connections a second and 1,500 at once: the pace
// halves until it gets through, then the count shows.
func TestM7PaceLimit(t *testing.T) {
	l := limitLab(t, `add rule ip path transit meta l4proto tcp ct state new limit rate over 50/second burst 20 packets drop
add rule ip path transit meta l4proto tcp ct state new ct count over 1500 drop
`)
	c := l.findLimit("tcp-capacity", nil)
	wantLimit(t, c, "connections.max", result.Pass, "network", 1490, 1500, false)
	if n, _ := value(c, "rate.halvings"); n < 1 {
		t.Errorf("rate.halvings %v, want the pace halved", n)
	}
}

// portHolder binds every TCP port of the client but 2,000 and keeps them, so the
// check runs out of source ports.
const portHolder = `import socket, sys
held = []
for port in range(1024, 65536):
    if 40000 <= port < 42000:
        continue
    s = socket.socket()
    try:
        s.bind(("0.0.0.0", port))
        held.append(s)
    except OSError:
        s.close()
print("ready", len(held), flush=True)
sys.stdin.read()
`

// M8: only 2,000 source ports free on the client.
func TestM8SourcePortsRunOut(t *testing.T) {
	l := limitLab(t, "")
	holder := exec.Command("ip", "netns", "exec", pClientNS, "prlimit", "--nofile=70000:70000", "--", "python3", "-c", portHolder)
	in, err := holder.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); holder.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "ready") {
		t.Fatalf("port holder: %q %v", line, err)
	}
	t.Log(strings.TrimSpace(line))
	c := l.findLimit("tcp-capacity", nil)
	wantLimit(t, c, "connections.max", result.Warn, "host_ports", 1990, 2000, true)
	if n, _ := value(c, "ports.taken"); n < 60000 {
		t.Errorf("ports.taken %v, want the held ports skipped", n)
	}
	fmt.Fprintln(in)
}
