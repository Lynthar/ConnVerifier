//go:build accuracy && linux

package accuracy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

// natIdle is how long the router of newNATLab keeps an idle TCP connection.
const natIdle = 8 * time.Second

// newNATLab is natLab forgetting an idle TCP connection after natIdle.
func newNATLab(t *testing.T) *portsLab { return natLab(t, natIdle, 0, false) }

// natLab is the routed path with a node on IPv4 behind a router that masquerades
// and forgets a TCP connection idle for tcp, a UDP mapping idle for udp (0: the
// kernel's default). It takes no connection up mid-stream and drops what it cannot
// track, or with reset answers TCP with a reset, on the way through and addressed to
// itself: otherwise a late packet passes untranslated, or the router's own stack
// resets it, and a silent NAT reads as one that resets. nodeFlags go to serve.
func natLab(t *testing.T, tcp, udp time.Duration, reset bool, nodeFlags ...string) *portsLab {
	t.Helper()
	l := &portsLab{newRoutedLab(t)}
	sysctl := []string{"ip", "netns", "exec", pRouterNS, "sysctl", "-q", "-w",
		fmt.Sprintf("net.netfilter.nf_conntrack_tcp_timeout_established=%d", int(tcp.Seconds())),
		"net.netfilter.nf_conntrack_tcp_loose=0"}
	if udp > 0 {
		sysctl = append(sysctl, fmt.Sprintf("net.netfilter.nf_conntrack_udp_timeout=%d", int(udp.Seconds())),
			fmt.Sprintf("net.netfilter.nf_conntrack_udp_timeout_stream=%d", int(udp.Seconds())))
	}
	sh(t, sysctl...)
	untracked := func(chain string) string { // what the NAT does with a packet it does not track
		rule := "add rule ip path " + chain + " ct state invalid "
		if reset {
			return rule + "meta l4proto tcp reject with tcp reset\n" + rule + "drop\n"
		}
		return rule + "drop\n"
	}
	l.nft(pRouterNS, `add table ip nat
add chain ip nat post { type nat hook postrouting priority srcnat; }
add rule ip nat post oifname "cvp-rn" masquerade
add table ip path
add chain ip path transit { type filter hook forward priority 0; }
add chain ip path in { type filter hook input priority 0; }
`+untracked("transit")+untracked(`in iifname "cvp-rn"`))
	state := filepath.Join(t.TempDir(), "node")
	out, err := exec.Command(bin, "invite", "create", "-state-dir", state, "-label", "acc", "-addr", pNode4+":7443").Output()
	if err != nil {
		t.Fatalf("invite create: %v", err)
	}
	l.invite = strings.TrimSpace(string(out))
	serve := exec.Command("ip", append([]string{"netns", "exec", pNodeNS, bin, "serve", "-state-dir", state}, nodeFlags...)...)
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serve.Process.Kill(); serve.Wait() })
	time.Sleep(500 * time.Millisecond)
	return l
}

// capacity runs connverifier capacity from the client namespace for 70 s with four
// connections and a 3 s reply timeout, a heartbeat every heartbeat.
func (l *portsLab) capacity(heartbeat time.Duration) result.Check {
	l.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", pClientNS, bin, "capacity", "-format", "json", "-yes", "-no-save",
		"-node", l.invite, "-hold", "4", "-rate", "4", "-duration", "70s",
		"-heartbeat", heartbeat.String(), "-io-timeout", "3s")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var run result.Run
	if parseErr := json.Unmarshal(stdout.Bytes(), &run); parseErr != nil || len(run.Checks) != 1 {
		l.t.Fatalf("capacity: %v; reading result: %v\n%s\n%s", err, parseErr, stdout.String(), stderr.String())
	}
	return run.Checks[0]
}

func counts(c result.Check, ids ...string) map[string]float64 {
	m := map[string]float64{}
	for _, id := range ids {
		m[id], _ = value(c, id)
	}
	return m
}

var dropBuckets = []string{"drops.timeout", "drops.closed", "drops.error", "drops.bad_ack", "drops.node_closed"}

// K1: a heartbeat every 20 s through a NAT that forgets after 8 s. Every
// connection breaks silently at its first interval heartbeat, so the drops are all
// timeouts, and a dropped connection lived a heartbeat interval and the reply
// timeout, 23 s, give or take a second. Each reconnects at once, in place of the
// dead connection the node still holds, so each drops at least twice in 70 s.
func TestK1NATForgetsIdleConnections(t *testing.T) {
	l := newNATLab(t)
	c := l.capacity(20 * time.Second)
	got := counts(c, dropBuckets...)
	t.Logf("status %s, drops %v", c.Status, got)
	if c.Status != result.Warn {
		t.Errorf("status %s, want WARN", c.Status)
	}
	if got["drops.timeout"] < 8 {
		t.Errorf("drops.timeout %v, want at least two per connection", got["drops.timeout"])
	}
	if q, _ := value(c, "rejected.quota"); q != 0 {
		t.Errorf("rejected.quota %v, want 0: a reconnect replaces the dead connection", q)
	}
	for _, id := range dropBuckets[1:] {
		if got[id] != 0 {
			t.Errorf("%s %v, want 0: a NAT that forgets drops silently", id, got[id])
		}
	}
	if acked, _ := value(c, "heartbeats.interval_acked"); acked != 0 {
		t.Errorf("heartbeats.interval_acked %v, want 0: no connection outlives the NAT's timeout", acked)
	}
	life, _ := value(c, "dropped_session.mean")
	t.Logf("dropped_session.mean %v ms", life)
	if life < 22000 || life > 24000 {
		t.Errorf("dropped_session.mean %v ms, want 23000 ± 1000", life)
	}
	if !slices.ContainsFunc(c.Inferences, func(m result.Message) bool { return m.Key == "tcp_hold.inference.silent_drops" }) {
		t.Errorf("inferences %v, want the silent drops", c.Inferences)
	}
}

// K2: the same NAT with a heartbeat every 5 s keeps every connection: no drop,
// interval heartbeats acknowledged, PASS.
func TestK2HeartbeatKeepsTheNAT(t *testing.T) {
	l := newNATLab(t)
	c := l.capacity(5 * time.Second)
	got := counts(c, dropBuckets...)
	t.Logf("status %s, drops %v", c.Status, got)
	if c.Status != result.Pass {
		t.Errorf("status %s, want PASS", c.Status)
	}
	for _, id := range dropBuckets {
		if got[id] != 0 {
			t.Errorf("%s %v, want 0", id, got[id])
		}
	}
	acked, _ := value(c, "heartbeats.interval_acked")
	t.Logf("heartbeats.interval_acked %v", acked)
	if acked < 4*10 {
		t.Errorf("heartbeats.interval_acked %v, want about 13 per connection", acked)
	}
}
