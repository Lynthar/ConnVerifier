// Package nat measures one family's path to a node: the largest packet each way
// (pmtu), how a NAT on the way rewrites and filters UDP (nat) and, when asked,
// whether a connection from outside reaches this host (inbound).
package nat

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	PMTUID        = "pmtu"
	NATID         = "nat"
	InboundID     = "inbound"
	MethodVersion = 1 // nat and inbound

	PMTUMethodVersion = 2
)

const (
	sessionS    = 300
	sessionRate = 50 // NAT datagrams a second, the most a node grants
	replyWait   = time.Second
)

// Config is one family's measurement: the checks to run, at least one.
type Config struct {
	PMTU        bool
	NAT         bool
	Inbound     bool // listen on a port and have the node call back
	InboundPort int  // the port to listen on; 0 lets the system pick
	DialTimeout time.Duration

	dial nodeclient.DialFunc // tests replace the control connection's dialer
}

func (cfg Config) validate() error {
	switch {
	case !cfg.PMTU && !cfg.NAT && !cfg.Inbound:
		return errors.New("no check selected")
	case cfg.DialTimeout <= 0:
		return errors.New("dial timeout must be positive")
	case cfg.InboundPort < 0 || cfg.InboundPort > 65535:
		return errors.New("inbound port must be 0 to 65535")
	}
	return nil
}

// Run opens a nat session over inv, one family's addresses, and returns the
// checks cfg names in the order pmtu, nat, inbound. err is a configuration fault;
// anything the network or the node does is in the checks.
func Run(ctx context.Context, cfg Config, inv protocol.Invite, version string) ([]result.Check, error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	var ids []string
	for _, c := range []struct {
		id string
		on bool
	}{{PMTUID, cfg.PMTU}, {NATID, cfg.NAT}, {InboundID, cfg.Inbound}} {
		if c.on {
			ids = append(ids, c.id)
		}
	}
	start := time.Now()
	checks := make([]result.Check, len(ids))
	for i, id := range ids {
		checks[i] = newCheck(id, inv.Addrs[0], inv.Label)
	}
	defer func() {
		for i := range checks {
			checks[i].ElapsedMs = time.Since(start).Milliseconds()
		}
	}()

	dial := cfg.dial
	if dial == nil {
		dial = netx.Dialer(cfg.DialTimeout, 0).DialContext
	}
	sess, err := nodeclient.Open(ctx, inv, dial, cfg.DialTimeout, version, protocol.SessionRequest{
		Check: protocol.CheckNAT,
		Want:  protocol.Limits{Connections: 1, DialRate: 1, DurationS: sessionS, IdleTimeoutS: 60, StampRate: sessionRate},
	})
	if err != nil {
		if se, ok := errors.AsType[*nodeclient.Error](err); ok {
			for i := range checks {
				nodeclient.Failed(&checks[i], se)
			}
			return checks, nil
		}
		return nil, err
	}
	for i, id := range ids {
		checks[i] = newCheck(id, sess.Addr, inv.Label)
		checks[i].Node.Version = sess.Resp.Node.Version
		checks[i].Node.ObservedAddr = sess.Resp.ObservedAddr
		checks[i].Node.LoadStart = nodeclient.Load(&sess.Resp.Node)
	}
	main, hasUDP := inv.UDPAddr(sess.Addr)
	switch {
	case !hasUDP:
		unsupported(checks, "nat.unsupported.invite_without_udp")
	case sess.Resp.Stamp == nil || sess.Resp.NAT == nil:
		unsupported(checks, "nat.unsupported.node")
	default:
		p := newPath(sess, main)
		for i, id := range ids {
			switch id {
			case PMTUID:
				measurePMTU(ctx, &checks[i], p)
			case NATID:
				measureNAT(ctx, &checks[i], p, sess)
			case InboundID:
				measureInbound(ctx, &checks[i], p, sess, cfg.InboundPort)
			}
		}
	}
	end := sess.End()
	for i := range checks {
		checks[i].Node.LoadEnd = nodeclient.EndLoad(end)
	}
	return checks, nil
}

func newCheck(id, node, label string) result.Check {
	v := MethodVersion
	if id == PMTUID {
		v = PMTUMethodVersion
	}
	return result.Check{
		ID: id, MethodVersion: v,
		Path:   result.Path{Node: node, Family: nodeclient.Family(node), Protocol: protocolOf(id)},
		Params: map[string]any{},
		Node:   &result.NodeReport{Label: label},
	}
}

func protocolOf(id string) string {
	if id == InboundID {
		return "tcp+udp"
	}
	return "udp"
}

func unsupported(checks []result.Check, key string) {
	for i := range checks {
		checks[i].Status = result.Unsupported
		checks[i].Warnings = append(checks[i].Warnings, result.Message{Key: key})
	}
}

// path is where a session's datagrams go: the node's STAMP port, a second port
// and an alternate address (zero when the node has none), from the address the
// session was opened over.
type path struct {
	key      []byte
	ssid     uint16
	main     netip.AddrPort
	port     netip.AddrPort
	alt      netip.AddrPort
	local    netip.Addr
	observed netip.AddrPort // this host's address as the node saw the session's connection
	family   string
	sendsDF  bool // this host's UDP probes leave with DF (netx.SendsDF)
	grant    protocol.NATGrant
	seq      uint32
}

func newPath(sess *nodeclient.Session, main string) *path {
	p := &path{
		key: protocol.NATKey(sess.Secret), ssid: sess.Resp.Stamp.SSID,
		main: netip.MustParseAddrPort(main), local: sess.Local.Addr(), family: nodeclient.Family(sess.Addr),
		grant: *sess.Resp.NAT,
	}
	p.sendsDF = netx.SendsDF(p.family)
	if g := sess.Resp.NAT; g.Port > 0 {
		p.port = netip.AddrPortFrom(p.main.Addr(), uint16(g.Port))
	}
	if a, err := netip.ParseAddrPort(sess.Resp.NAT.Alt); err == nil {
		p.alt = a
	}
	if o, err := netip.ParseAddrPort(sess.Resp.ObservedAddr); err == nil {
		p.observed = netip.AddrPortFrom(o.Addr().Unmap(), o.Port())
	}
	return p
}

func (p *path) next() uint32 { p.seq++; return p.seq }

// listen opens an unconnected UDP socket on the session's local address.
func (p *path) listen(ctx context.Context) (*net.UDPConn, error) {
	pc, err := netx.ListenPacket(ctx, netip.AddrPortFrom(p.local, 0).String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// ipHeader is the IP header in front of every packet, without options.
func (p *path) ipHeader() int {
	if p.family == "ipv6" {
		return 40
	}
	return 20
}

// ipOverhead is what a datagram's payload travels under: IP and UDP headers.
func (p *path) ipOverhead() int { return p.ipHeader() + 8 }

// mss is the TCP MSS this host advertises over an interface of mtu bytes.
func (p *path) mss(mtu int) int { return mtu - p.ipHeader() - 20 }
