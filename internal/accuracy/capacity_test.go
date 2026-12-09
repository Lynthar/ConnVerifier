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

// newNATLab is the routed path with a node on IPv4 behind a router that
// masquerades and forgets an established TCP connection after natIdle without a
// packet. It takes no connection up mid-stream and drops what it cannot track, as
// a NAT does: otherwise a late packet passes untranslated and the node resets it.
func newNATLab(t *testing.T) *portsLab {
	t.Helper()
	l := &portsLab{newRoutedLab(t)}
	sh(t, "ip", "netns", "exec", pRouterNS, "sysctl", "-q", "-w",
		fmt.Sprintf("net.netfilter.nf_conntrack_tcp_timeout_established=%d", int(natIdle.Seconds())),
		"net.netfilter.nf_conntrack_tcp_loose=0")
	l.nft(pRouterNS, `add table ip nat
add chain ip nat post { type nat hook postrouting priority srcnat; }
add rule ip nat post oifname "cvp-rn" masquerade
add table ip path
add chain ip path transit { type filter hook forward priority 0; }
add rule ip path transit ct state invalid drop`)
	state := filepath.Join(t.TempDir(), "node")
	out, err := exec.Command(bin, "invite", "create", "-state-dir", state, "-label", "acc", "-addr", pNode4+":7443").Output()
	if err != nil {
		t.Fatalf("invite create: %v", err)
	}
	l.invite = strings.TrimSpace(string(out))
	serve := exec.Command("ip", "netns", "exec", pNodeNS, bin, "serve", "-state-dir", state)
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
		"-node", l.invite, "-clients", "4", "-start-rate", "4", "-duration", "70s",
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
	if !slices.ContainsFunc(c.Inferences, func(m result.Message) bool { return m.Key == "tcp_capacity.inference.silent_drops" }) {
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
