package node

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// portsNode serves a node with port probes on in-memory sockets, the ports
// socket granted at 7445.
type portsNode struct {
	s    *server
	inv  protocol.Invite
	tcp  *memnet.Listener
	udp  *memnet.PacketConn
	http *httptest.Server
}

func newPortsNode(t *testing.T, lim InviteLimits) *portsNode {
	t.Helper()
	dir := stateDir(t)
	inv, err := CreateInvite(dir, "test", []string{"192.0.2.10:7443"}, 0, lim)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{listen: ":0", stateDir: dir, maxConns: 10, maxSessions: 4, maxLoadSessions: 1, portsExclude: "22"}
	n := &portsNode{s: newServer(cfg, "vtest", cert, false), inv: inv, tcp: memnet.NewListener(), udp: memnet.NewPacketConn("192.0.2.10:7445")}
	n.s.portsPort = 7445
	n.s.portsExTCP, n.s.portsExUDP = portsExclusions(7445, []int{7443}, []int{7443, 7444}, [][2]int{{22, 22}})
	n.s.store.ports = true
	ctx, cancel := context.WithCancel(context.Background())
	n.s.wg.Add(2)
	go func() { defer n.s.wg.Done(); n.s.servePortsTCP(ctx, n.tcp) }()
	go func() { defer n.s.wg.Done(); n.s.servePortsUDP(ctx, n.udp) }()
	n.http = httptest.NewServer(n.s.routes())
	t.Cleanup(func() {
		cancel()
		n.tcp.Close()
		n.udp.Close()
		n.http.Close()
		n.s.wg.Wait()
	})
	return n
}

func (n *portsNode) request(t *testing.T, method, path string, body any) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, n.http.URL+path, r)
	req.Header.Set("Authorization", "Bearer "+protocol.EncodeID(n.inv.Token[:]))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (n *portsNode) open(t *testing.T, check string, rate int) protocol.SessionResponse {
	t.Helper()
	w := want(1)
	w.PortRate = rate
	resp := n.request(t, http.MethodPost, protocol.PathSessions, protocol.SessionRequest{Check: check, Want: w})
	defer resp.Body.Close()
	var sr protocol.SessionResponse
	if resp.StatusCode != http.StatusCreated || protocol.DecodeJSON(resp.Body, &sr) != nil {
		t.Fatalf("session refused: %d", resp.StatusCode)
	}
	return sr
}

func probe(sr protocol.SessionResponse, port uint16, nonce byte) [protocol.PortProbeLen]byte {
	id, _ := sr.ID()
	secret, _ := sr.SecretBytes()
	return protocol.PortProbe{Port: port, SessionID: id, Nonce: [16]byte{nonce}}.Marshal(protocol.PortsKey(secret))
}

func replyOf(t *testing.T, sr protocol.SessionResponse, b []byte) protocol.PortReply {
	t.Helper()
	secret, _ := sr.SecretBytes()
	r, err := protocol.ParsePortReply(b, protocol.PortsKey(secret))
	if err != nil {
		t.Fatalf("reply did not verify: %v", err)
	}
	return r
}

func TestPortsGrant(t *testing.T) {
	n := newPortsNode(t, DefaultInviteLimits)
	sr := n.open(t, protocol.CheckPorts, 9999)
	if sr.Ports == nil || sr.Ports.Port != 7445 || sr.Granted.PortRate != DefaultInviteLimits.MaxPortRate {
		t.Fatalf("grant %+v rate %d", sr.Ports, sr.Granted.PortRate)
	}
	wantTCP, wantUDP := [][2]int{{22, 22}, {7443, 7443}, {7445, 7445}}, [][2]int{{22, 22}, {7443, 7445}}
	if !equalRanges(sr.Ports.ExcludeTCP, wantTCP) || !equalRanges(sr.Ports.ExcludeUDP, wantUDP) {
		t.Fatalf("exclusions tcp %v udp %v", sr.Ports.ExcludeTCP, sr.Ports.ExcludeUDP)
	}
	if other := n.open(t, protocol.CheckBaseline, 100); other.Ports != nil || other.Granted.PortRate != 0 {
		t.Fatalf("a baseline session was granted port probes: %+v", other.Granted)
	}

	none := newPortsNode(t, DefaultInviteLimits)
	none.s.store.ports = false
	if sr := none.open(t, protocol.CheckPorts, 100); sr.Ports != nil || sr.Granted.PortRate != 0 {
		t.Fatalf("a node without the ports socket granted %+v", sr.Granted)
	}
	lim := DefaultInviteLimits
	lim.MaxPortRate = 0
	old := newPortsNode(t, lim)
	if sr := old.open(t, protocol.CheckPorts, 100); sr.Ports != nil {
		t.Fatal("an invite without a port rate was granted port probes")
	}
}

func equalRanges(a, b [][2]int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestPortProbeOverTCP(t *testing.T) {
	n := newPortsNode(t, DefaultInviteLimits)
	sr := n.open(t, protocol.CheckPorts, 100)
	ctx := context.Background()

	c, _ := n.tcp.Dial(ctx, "tcp", "192.0.2.10:25")
	c.SetDeadline(time.Now().Add(5 * time.Second))
	p := probe(sr, 25, 1)
	c.Write(p[:])
	var b [protocol.PortProbeLen]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatal(err)
	}
	if r := replyOf(t, sr, b[:]); r.Type != protocol.PortTypeReply || r.Port != 25 || r.Nonce != [16]byte{1} {
		t.Fatalf("reply %+v", r)
	}
	c.Close()

	// The port the node saw, not the one the probe claims, goes back: a path that
	// rewrote 80 to 81 shows up as such.
	c, _ = n.tcp.Dial(ctx, "tcp", "192.0.2.10:81")
	c.SetDeadline(time.Now().Add(5 * time.Second))
	p = probe(sr, 80, 2)
	c.Write(p[:])
	io.ReadFull(c, b[:])
	if r := replyOf(t, sr, b[:]); r.Port != 81 {
		t.Fatalf("rewritten port came back as %d", r.Port)
	}
	c.Close()

	for name, bad := range map[string][]byte{
		"unknown session": func() []byte { x := probe(sr, 25, 3); x[10] ^= 1; return x[:] }(),
		"bad MAC":         func() []byte { x := probe(sr, 25, 3); x[50] ^= 1; return x[:] }(),
		"junk":            bytes.Repeat([]byte{'x'}, protocol.PortProbeLen),
	} {
		c, _ := n.tcp.Dial(ctx, "tcp", "192.0.2.10:25")
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write(bad)
		if n, err := c.Read(b[:]); n != 0 || err != io.EOF {
			t.Errorf("%s: got %d bytes, %v; want a close without a reply", name, n, err)
		}
		c.Close()
	}
}

func TestPortProbeOverRateIsRefusedWithReason(t *testing.T) {
	lim := DefaultInviteLimits
	lim.MaxPortRate = 2
	n := newPortsNode(t, lim)
	sr := n.open(t, protocol.CheckPorts, 2)
	var types []byte
	for i := range 3 {
		c, _ := n.tcp.Dial(context.Background(), "tcp", "192.0.2.10:443")
		c.SetDeadline(time.Now().Add(5 * time.Second))
		p := probe(sr, 443, byte(i))
		c.Write(p[:])
		var b [protocol.PortProbeLen]byte
		io.ReadFull(c, b[:])
		types = append(types, replyOf(t, sr, b[:]).Type)
		c.Close()
	}
	if !bytes.Equal(types, []byte{protocol.PortTypeReply, protocol.PortTypeReply, protocol.PortTypeOverRate}) {
		t.Fatalf("reply types % x", types)
	}
}

func TestPortProbeOverUDPAndTheRecord(t *testing.T) {
	n := newPortsNode(t, DefaultInviteLimits)
	sr := n.open(t, protocol.CheckPorts, 100)
	c := n.udp.Dial()
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	for _, port := range []uint16{53, 1900} {
		p := probe(sr, port, byte(port))
		c.Write(p[:])
		b := make([]byte, 100)
		k, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		if r := replyOf(t, sr, b[:k]); r.Port != port || r.Type != protocol.PortTypeReply {
			t.Fatalf("reply %+v", r)
		}
	}
	resp := n.request(t, http.MethodGet, protocol.PathSessions+"/"+sr.SessionID+protocol.PortsSeen, nil)
	seen, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(seen) != protocol.PortsSeenLen {
		t.Fatalf("record: %d, %d bytes", resp.StatusCode, len(seen))
	}
	from, other := seen[:protocol.PortsSeenLen/2], seen[protocol.PortsSeenLen/2:]
	if !protocol.PortSeen(from, 53) || !protocol.PortSeen(from, 1900) || protocol.PortSeen(from, 54) || protocol.PortSeen(other, 53) {
		t.Fatal("record does not match the probes sent")
	}

	resp = n.request(t, http.MethodDelete, protocol.PathSessions+"/"+sr.SessionID, nil)
	var end protocol.SessionEnd
	err := protocol.DecodeJSON(resp.Body, &end)
	resp.Body.Close()
	if err != nil || end.Ports == nil || end.Ports.UDPReplies != 2 {
		t.Fatalf("session end %+v %v", end.Ports, err)
	}
}

// Only the address of a session's first UDP probe is answered; a probe from
// elsewhere is recorded apart and dropped, so the node reflects to one address.
func TestPortsUDPAnswersOneAddress(t *testing.T) {
	st := newPortsState(nil, netip.MustParseAddr("192.0.2.200"), 10, time.Now())
	first, other := netip.MustParseAddr("192.0.2.201"), netip.MustParseAddr("198.51.100.1")
	if !st.seenUDP(first, 10) || st.seenUDP(other, 11) || !st.seenUDP(first, 12) {
		t.Fatal("answered the wrong addresses")
	}
	from, elsewhere := st.seen[:protocol.PortsSeenLen/2], st.seen[protocol.PortsSeenLen/2:]
	if !protocol.PortSeen(from, 10) || !protocol.PortSeen(elsewhere, 11) || protocol.PortSeen(from, 11) || st.otherAddr.Load() != 1 {
		t.Fatal("record wrong")
	}
}

func TestPortListsAndRules(t *testing.T) {
	got, err := parsePortList("8080, 22,8000-8100,23")
	if err != nil || !equalRanges(got, [][2]int{{22, 23}, {8000, 8100}}) {
		t.Fatalf("parsed %v %v", got, err)
	}
	for _, bad := range []string{"0", "65536", "9-8", "ssh", "1-"} {
		if _, err := parsePortList(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	cfg := Config{listen: ":7443", listenPorts: ":7445", portsExclude: "22", stateDir: "x", maxConns: 1, maxSessions: 1}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rules := cfg.PortsRules()
	for _, want := range []string{
		"table inet connverifier_ports",
		"fib daddr type local tcp dport != { 22, 7443, 7445 } redirect to :7445",
		"fib daddr type local udp dport != { 22, 7443-7445 } redirect to :7445",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules lack %q:\n%s", want, rules)
		}
	}
	for name, mutate := range map[string]func(*Config){
		"no port":          func(c *Config) { c.listenPorts = "127.0.0.1" },
		"bad exclusion":    func(c *Config) { c.portsExclude = "22-x" },
		"rules without it": func(c *Config) { c.listenPorts, c.printPortsRules = "", true },
		"too many excluded": func(c *Config) {
			var ports []string
			for p := 1; p < 2*protocol.MaxPortRanges; p += 2 {
				ports = append(ports, strconv.Itoa(p))
			}
			c.portsExclude = strings.Join(ports, ",")
		},
	} {
		c := cfg
		mutate(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
