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

	"github.com/Lynthar/ConnVerifier/internal/probe/nat"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// The NAT and inbound cases reuse the routed lab: the router is the NAT under
// test, with the rules each case loads, and the node has a second address.
const (
	pNodeAlt4 = "10.78.2.4"
	pNodeAlt6 = "fd78:2::4"
)

// newBehaviourLab starts the node with -listen-alt on its second addresses, unless
// noAlt, behind a router running rules (nft syntax, an "ip nat" table for IPv4).
func newBehaviourLab(t *testing.T, rules string, noAlt bool) *portsLab {
	t.Helper()
	l := &portsLab{newRoutedLab(t)}
	sh(t, "ip", "-n", pNodeNS, "addr", "add", pNodeAlt4+"/24", "dev", "cvp-n")
	// Deprecated, so the host keeps sending from its main address (RFC 6724 rule 3).
	sh(t, "ip", "-n", pNodeNS, "-6", "addr", "add", pNodeAlt6+"/64", "dev", "cvp-n", "nodad", "preferred_lft", "0")
	l.nft(pRouterNS, rules)
	state := filepath.Join(t.TempDir(), "node")
	out, err := exec.Command(bin, "invite", "create", "-state-dir", state, "-label", "acc",
		"-addr", pNode4+":7443", "-addr", "["+pNode6+"]:7443").Output()
	if err != nil {
		t.Fatalf("invite create: %v", err)
	}
	l.invite = strings.TrimSpace(string(out))
	args := []string{"netns", "exec", pNodeNS, bin, "serve", "-state-dir", state}
	if !noAlt {
		args = append(args, "-listen-alt", pNodeAlt4+","+pNodeAlt6)
	}
	serve := exec.Command("ip", args...)
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serve.Process.Kill(); serve.Wait() })
	time.Sleep(500 * time.Millisecond)
	return l
}

// check runs check with args from the client namespace and returns its checks by ID.
func (l *portsLab) checkRun(args ...string) map[string]result.Check {
	l.t.Helper()
	cmd := exec.Command("ip", append([]string{"netns", "exec", l.client, bin, "check", "-format", "json", "-yes", "-no-save",
		"-node", l.invite}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var run result.Run
	if parseErr := json.Unmarshal(stdout.Bytes(), &run); parseErr != nil {
		l.t.Fatalf("check: %v; reading result: %v\n%s\n%s", err, parseErr, stdout.String(), stderr.String())
	}
	got := map[string]result.Check{}
	for _, c := range run.Checks {
		if c.Status != result.Skip {
			got[c.ID+"/"+c.Path.Family] = c
		}
	}
	return got
}

const masquerade = `add table ip nat
add chain ip nat post { type nat hook postrouting priority srcnat; }
add rule ip nat post oifname "cvp-rn" masquerade
`

// inferredFrom is c's inference keys that start with prefix.
func inferredFrom(c result.Check, prefix string) []string {
	var keys []string
	for _, m := range c.Inferences {
		if strings.HasPrefix(m.Key, prefix) {
			keys = append(keys, m.Key)
		}
	}
	return keys
}

func TestNATBehaviour(t *testing.T) {
	for _, tt := range []struct {
		name    string
		rules   string
		noAlt   bool
		mapping string
		filter  string
		p2p     string
	}{
		// Linux keeps the local port when the tuple stays unique, and passes only replies.
		{"N1 masquerade", masquerade, false, "nat.inference.mapping.independent", "nat.inference.filtering.port", nat.P2PIndependentPeers},
		{"N2 masquerade with random ports", strings.Replace(masquerade, "masquerade", "masquerade random,fully-random", 1), false,
			"nat.inference.mapping.port_dependent", "nat.inference.filtering.port", nat.P2PRelay},
		// Any new UDP to the router's outside port goes to the client: a full cone.
		{"N4 endpoint-independent filtering", masquerade + `add chain ip nat pre { type nat hook prerouting priority dstnat; }
add rule ip nat pre iifname "cvp-rn" udp dport 1024-65535 dnat to ` + pClient4 + `
`, false, "nat.inference.mapping.independent", "nat.inference.filtering.open", nat.P2PAny},
		// New UDP gets in only from an address the client's port has sent to.
		{"N5 address-dependent filtering", masquerade + `add set ip nat contacted { type inet_service . ipv4_addr; flags dynamic, timeout; timeout 2m; }
add chain ip nat pre { type nat hook prerouting priority dstnat; }
add rule ip nat pre iifname "cvp-rn" udp dport . ip saddr @contacted dnat to ` + pClient4 + `
add chain ip nat learn { type filter hook forward priority 0; }
add rule ip nat learn oifname "cvp-rn" add @contacted { udp sport . ip daddr }
`, false, "nat.inference.mapping.independent", "nat.inference.filtering.address", nat.P2PAny},
		{"N6 no second address", masquerade, true, "nat.inference.mapping.not_by_port", "nat.inference.filtering.port", "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newBehaviourLab(t, tt.rules, tt.noAlt)
			c := l.checkRun("-only", "nat", "-family", "4")["nat/ipv4"]
			if c.Status != result.Pass {
				t.Fatalf("nat %s: %+v %+v", c.Status, c.Warnings, c.Metrics)
			}
			step, _ := c.Params["p2p"].(string)
			if got := inferredFrom(c, "nat.inference.mapping."); !slices.Equal(got, []string{tt.mapping}) ||
				!slices.Contains(inferredFrom(c, "nat.inference.filtering."), tt.filter) || step != tt.p2p {
				t.Fatalf("mapping %v, filtering %v, p2p %s; metrics %+v", got, inferredFrom(c, "nat.inference.filtering."), step, c.Metrics)
			}
			if !slices.Contains(inferredFrom(c, "nat.inference."), "nat.inference.translated") {
				t.Errorf("the router's masquerade not seen: %v", c.Inferences)
			}
			t.Logf("%s: %v p2p=%s", tt.name, metricLine(c), step)
		})
	}
}

func metricLine(c result.Check) string {
	var parts []string
	for _, m := range c.Metrics {
		if m.Value != nil {
			parts = append(parts, fmt.Sprintf("%s=%g", m.ID, *m.Value))
		}
	}
	return strings.Join(parts, " ")
}

func TestInboundReach(t *testing.T) {
	for _, tt := range []struct {
		name, rules, family string
		args                []string
		reached             float64
		infer               string
	}{
		{"N7a IPv4 behind a NAT", masquerade, "4", nil, 0, "inbound.inference.blocked_nat"},
		{"N7b IPv4 with the port forwarded", masquerade + `add chain ip nat pre { type nat hook prerouting priority dstnat; }
add rule ip nat pre iifname "cvp-rn" tcp dport 45000 dnat to ` + pClient4 + `
add rule ip nat pre iifname "cvp-rn" udp dport 45000 dnat to ` + pClient4 + `
`, "4", []string{"-inbound-port", "45000"}, 1, "inbound.inference.reached"},
		{"N7c IPv6 behind a firewall", masquerade + `add table ip6 fw
add chain ip6 fw screen { type filter hook forward priority 0; }
add rule ip6 fw screen iifname "cvp-rn" ct state new drop
`, "6", nil, 0, "inbound.inference.blocked"},
		{"N7d IPv6 open", masquerade, "6", nil, 1, "inbound.inference.reached"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newBehaviourLab(t, tt.rules, false)
			args := append([]string{"-only", "inbound", "-family", tt.family}, tt.args...)
			if len(tt.args) == 0 {
				args = append(args, "-inbound")
			}
			c := l.checkRun(args...)["inbound/ipv"+tt.family]
			tcp, _ := value(c, "tcp.reached")
			if c.Status != result.Pass || tcp != tt.reached || !slices.Contains(inferredFrom(c, "inbound.inference."), tt.infer) {
				t.Fatalf("inbound %s tcp=%g %v %+v", c.Status, tcp, inferredFrom(c, ""), c.Warnings)
			}
			t.Logf("%s: %v", tt.name, metricLine(c))
		})
	}
}

// The PMTU cases need the bottleneck inside the path, where a router can say a
// packet is too big: client — r1 — r2 — node, with the r1–r2 link narrower.
const (
	mClientNS, mR1NS, mR2NS, mNodeNS = "cvacc-mc", "cvacc-m1", "cvacc-m2", "cvacc-mn"
)

func newPMTULab(t *testing.T, mtu int, r1Rules, r2Rules string) *lab {
	t.Helper()
	for _, ns := range []string{mClientNS, mR1NS, mR2NS, mNodeNS} {
		addNamespace(t, ns)
	}
	links := []struct{ a, b, an, bn, net4, net6 string }{
		{mClientNS, mR1NS, "cvm-c", "cvm-1c", "10.79.1", "fd79:1::"},
		{mR1NS, mR2NS, "cvm-12", "cvm-21", "10.79.2", "fd79:2::"},
		{mR2NS, mNodeNS, "cvm-2n", "cvm-n", "10.79.3", "fd79:3::"},
	}
	for _, k := range links {
		sh(t, "ip", "link", "add", k.an, "netns", k.a, "type", "veth", "peer", "name", k.bn, "netns", k.b)
		for i, end := range []struct{ ns, ifc string }{{k.a, k.an}, {k.b, k.bn}} {
			sh(t, "ip", "-n", end.ns, "addr", "add", fmt.Sprintf("%s.%d/24", k.net4, i+1), "dev", end.ifc)
			sh(t, "ip", "-n", end.ns, "-6", "addr", "add", fmt.Sprintf("%s%d/64", k.net6, i+1), "dev", end.ifc, "nodad")
			sh(t, "ip", "-n", end.ns, "link", "set", end.ifc, "up")
		}
	}
	for _, ifc := range []struct{ ns, name string }{{mR1NS, "cvm-12"}, {mR2NS, "cvm-21"}} {
		sh(t, "ip", "-n", ifc.ns, "link", "set", ifc.name, "mtu", fmt.Sprint(mtu))
	}
	ipv6 := mtu >= 1280 // a link under 1280 bytes carries no IPv6
	sh(t, "ip", "-n", mClientNS, "route", "add", "default", "via", "10.79.1.2")
	sh(t, "ip", "-n", mClientNS, "-6", "route", "add", "default", "via", "fd79:1::2")
	sh(t, "ip", "-n", mNodeNS, "route", "add", "default", "via", "10.79.3.1")
	sh(t, "ip", "-n", mNodeNS, "-6", "route", "add", "default", "via", "fd79:3::1")
	sh(t, "ip", "-n", mR1NS, "route", "add", "10.79.3.0/24", "via", "10.79.2.2")
	sh(t, "ip", "-n", mR2NS, "route", "add", "10.79.1.0/24", "via", "10.79.2.1")
	if ipv6 {
		sh(t, "ip", "-n", mR1NS, "-6", "route", "add", "fd79:3::/64", "via", "fd79:2::2")
		sh(t, "ip", "-n", mR2NS, "-6", "route", "add", "fd79:1::/64", "via", "fd79:2::1")
	}
	for _, ns := range []string{mR1NS, mR2NS} {
		sh(t, "ip", "netns", "exec", ns, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
	}
	pl := &portsLab{&lab{t: t, client: mClientNS}}
	if r1Rules != "" {
		pl.nft(mR1NS, r1Rules)
	}
	if r2Rules != "" {
		pl.nft(mR2NS, r2Rules)
	}
	state := filepath.Join(t.TempDir(), "node")
	out, err := exec.Command(bin, "invite", "create", "-state-dir", state, "-label", "acc",
		"-addr", "10.79.3.2:7443", "-addr", "[fd79:3::2]:7443").Output()
	if err != nil {
		t.Fatalf("invite create: %v", err)
	}
	pl.invite = strings.TrimSpace(string(out))
	serve := exec.Command("ip", "netns", "exec", mNodeNS, bin, "serve", "-state-dir", state)
	serve.Stderr = os.Stderr
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serve.Process.Kill(); serve.Wait() })
	time.Sleep(500 * time.Millisecond)
	return pl.lab
}

const dropTooBig = `add table inet quiet
add chain inet quiet out { type filter hook output priority 0; }
add rule inet quiet out icmp type destination-unreachable icmp code frag-needed drop
add rule inet quiet out icmpv6 type packet-too-big drop
`

const clampMSS = `add table inet clamp
add chain inet clamp syn { type filter hook forward priority 0; }
add rule inet clamp syn tcp flags & syn == syn tcp option maxseg size set rt mtu
`

func TestPMTU(t *testing.T) {
	for _, tt := range []struct {
		name    string
		mtu     int
		r1, r2  string
		status  result.Status
		warning string
		clamped bool
	}{
		{"N8 a narrower link that says so", 1400, "", "", result.Pass, "", false},
		// r1 sends the too-big messages for what goes to the node, r2 for what comes back.
		// TLS's first message (with its post-quantum key share) outgrows 1400 bytes, so
		// r2 clamps the SYNs both ways to keep TCP under the narrow link.
		{"N9 a black hole toward the node", 1400, dropTooBig, clampMSS, result.Warn, "pmtu.warning.black_hole", true},
		{"N10 a black hole back, TCP saved by the MSS clamped", 1400, clampMSS, dropTooBig, result.Warn, "pmtu.warning.black_hole", true},
		{"N11 too narrow for QUIC", 1220, "", "", result.Warn, "pmtu.warning.quic", false},
		// Silent both ways, TCP's own large segments vanish too: the TLS control
		// connection never completes, and the check says it could not measure.
		{"N9c a black hole both ways, TCP too", 1400, dropTooBig, dropTooBig, result.Error, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newPMTULab(t, tt.mtu, tt.r1, tt.r2)
			pl := &portsLab{l}
			for _, family := range []string{"4", "6"} {
				if family == "6" && tt.mtu < 1280 {
					continue // an IPv6 link cannot be set under 1280
				}
				c := pl.checkRun("-only", "pmtu", "-family", family)["pmtu/ipv"+family]
				if tt.status == result.Error {
					if c.Status != result.Error {
						t.Fatalf("IPv%s: %s %v, want ERROR", family, c.Status, metricLine(c))
					}
					t.Logf("IPv%s: ERROR %+v", family, c.Error)
					continue
				}
				up, _ := value(c, "pmtu.up")
				down, _ := value(c, "pmtu.down")
				var warnings []string
				for _, w := range c.Warnings {
					warnings = append(warnings, w.Key)
				}
				if c.Status != tt.status || up != float64(tt.mtu) || down != float64(tt.mtu) ||
					(tt.warning != "" && !slices.Contains(warnings, tt.warning)) {
					t.Fatalf("IPv%s: %s up %g down %g warnings %v not proven %v error %+v", family, c.Status, up, down, warnings, c.NotProven, c.Error)
				}
				if clamped := slices.ContainsFunc(c.Inferences, func(m result.Message) bool { return m.Key == "pmtu.inference.mss_clamped" }); clamped != tt.clamped {
					t.Errorf("IPv%s: MSS clamping seen %v, want %v (%v)", family, clamped, tt.clamped, metricLine(c))
				}
				t.Logf("IPv%s: %s %v", family, c.Status, metricLine(c))
			}
		})
	}
}

// The router behind another NAT: its own outside address is private, and
// miniupnpd answers UPnP, NAT-PMP and PCP but gives no address, as real routers
// behind a carrier-grade NAT do. A router that gives one is the unit tests'.
func TestPortmap(t *testing.T) {
	if _, err := exec.LookPath("miniupnpd"); err != nil {
		t.Skip("miniupnpd is not installed (apt install miniupnpd-nftables)")
	}
	for _, tt := range []struct {
		name   string
		daemon bool
		params map[string]any
		why    string
	}{
		{"N12 a router that answers but has no public address", true,
			map[string]any{"natpmp": "answered", "pcp": "answered", "upnp": "refused"}, "portmap.unsupported.no_address"},
		{"N13 a router that answers nothing", false,
			map[string]any{"natpmp": "silent", "pcp": "silent", "upnp": "silent"}, "portmap.unsupported.none"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newBehaviourLab(t, masquerade, true)
			if tt.daemon {
				conf := filepath.Join(t.TempDir(), "miniupnpd.conf")
				os.WriteFile(conf, []byte(`ext_ifname=cvp-rn
listening_ip=cvp-rc
port=0
enable_natpmp=yes
enable_pcp_pmp=yes
enable_upnp=yes
secure_mode=yes
uuid=00000000-0000-4000-8000-000000000001
allow 1024-65535 10.78.1.0/24 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
`), 0o644)
				d := exec.Command("ip", "netns", "exec", pRouterNS, "miniupnpd", "-f", conf, "-d")
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { d.Process.Kill(); d.Wait() })
				time.Sleep(time.Second)
			}
			got := l.checkRun("-only", "nat,portmap", "-lan", "-family", "4")
			c := got["portmap/ipv4"]
			for k, v := range tt.params {
				if c.Params[k] != v {
					t.Errorf("%s = %v, want %v", k, c.Params[k], v)
				}
			}
			if c.Status != result.Unsupported || len(c.Warnings) != 1 || c.Warnings[0].Key != tt.why {
				t.Fatalf("portmap %s %+v %+v", c.Status, c.Warnings, c.Params)
			}
			t.Logf("%s: %v", tt.name, c.Params)
		})
	}
}
