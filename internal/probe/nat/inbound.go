package nat

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// inboundListen bounds how long this host listens: the node tries TCP twice for
// 3 s each, beside three UDP datagrams 0.3 s apart.
const inboundListen = 10 * time.Second

// arrivals is what reached the listening port from the node with the token.
type arrivals struct {
	mu        sync.Mutex
	tcp       bool
	udp       int
	strangers int // connections and datagrams from other addresses, closed or dropped unread
}

// measureInbound listens on one port of the session's local address, TCP and UDP,
// and has the node call back to it. Only the node's address is taken: anything
// else is closed or dropped at once, and nothing is ever sent back.
func measureInbound(ctx context.Context, c *result.Check, p *path, sess *nodeclient.Session, port int) {
	ctx, cancel := context.WithTimeout(ctx, inboundListen)
	defer cancel()
	ln, pc, err := listenBoth(ctx, p.local, port)
	if err != nil {
		failed(c, "inbound.error.listen", err)
		return
	}
	defer ln.Close()
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { ln.Close(); pc.Close() })
	defer stop()
	node := p.main.Addr()
	token := protocol.NATToken(sess.Secret)
	var got arrivals
	var wg sync.WaitGroup
	wg.Go(func() { acceptToken(ln, node, token, &got) })
	wg.Go(func() { readToken(pc, node, token, &got) })

	n := netip.MustParseAddrPort(ln.Addr().String()).Port()
	resp, err := sess.Callback(ctx, int(n))
	if err == nil {
		time.Sleep(min(time.Second, time.Until(deadlineOf(ctx)))) // datagrams sent last are on their way
	}
	cancel()
	wg.Wait()
	finishInbound(c, p, int(n), resp, err, &got)
}

func deadlineOf(ctx context.Context) time.Time {
	d, _ := ctx.Deadline()
	return d
}

// listenBoth opens TCP and UDP on the same port of local: port, or one the system
// picks. TCP and UDP take turns at the pick: Windows reserves blocks of a hundred ports
// for one of the two, and its picks run on within the block the other cannot have.
func listenBoth(ctx context.Context, local netip.Addr, port int) (ln net.Listener, pc net.PacketConn, err error) {
	at := func(port uint16) string { return netip.AddrPortFrom(local, port).String() }
	picked := func(a net.Addr) string { return at(netip.MustParseAddrPort(a.String()).Port()) }
	for try := range 10 {
		if try%2 == 0 {
			if ln, err = netx.Listen(ctx, at(uint16(port)), 0); err == nil {
				if pc, err = netx.ListenPacket(ctx, picked(ln.Addr())); err == nil {
					return ln, pc, nil
				}
				ln.Close()
			}
		} else if pc, err = netx.ListenPacket(ctx, at(0)); err == nil {
			if ln, err = netx.Listen(ctx, picked(pc.LocalAddr()), 0); err == nil {
				return ln, pc, nil
			}
			pc.Close()
		}
		if port != 0 {
			break
		}
	}
	return nil, nil, err
}

func acceptToken(ln net.Listener, node netip.Addr, token [32]byte, got *arrivals) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		if addrOf(conn.RemoteAddr()) != node {
			conn.Close()
			got.mu.Lock()
			got.strangers++
			got.mu.Unlock()
			continue
		}
		var b [32]byte
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err = io.ReadFull(conn, b[:])
		conn.Close()
		if err == nil && subtle.ConstantTimeCompare(b[:], token[:]) == 1 {
			got.mu.Lock()
			got.tcp = true
			got.mu.Unlock()
		}
	}
}

func readToken(pc net.PacketConn, node netip.Addr, token [32]byte, got *arrivals) {
	buf := make([]byte, 64)
	for {
		n, from, err := pc.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		got.mu.Lock()
		if addrOf(from) != node {
			got.strangers++
		} else if n == len(token) && subtle.ConstantTimeCompare(buf[:n], token[:]) == 1 {
			got.udp++
		}
		got.mu.Unlock()
	}
}

func addrOf(a net.Addr) netip.Addr {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func finishInbound(c *result.Check, p *path, port int, resp protocol.CallbackResponse, err error, got *arrivals) {
	c.Params["port"] = port
	if err != nil {
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, msg("inbound.warning.no_callback", map[string]any{"error": err.Error()}))
		return
	}
	c.Params["node_tcp"] = resp.TCP
	tcp := uint64(0)
	if got.tcp {
		tcp = 1
	}
	c.Metrics = append(c.Metrics,
		result.Count("tcp.reached", tcp),
		result.Count("udp.reached", uint64(got.udp)),
		result.Count("udp.sent", uint64(resp.UDP)))
	if got.strangers > 0 {
		c.Metrics = append(c.Metrics, result.Count("strangers", uint64(got.strangers)))
	}
	c.Status = result.Pass
	translated := p.observed.IsValid() && p.observed.Addr() != p.local
	for _, proto := range []struct {
		name    string
		reached bool
	}{{"TCP", got.tcp}, {"UDP", got.udp > 0}} {
		key := "inbound.inference.reached"
		switch {
		case proto.reached:
		case translated:
			key = "inbound.inference.blocked_nat"
		default:
			key = "inbound.inference.blocked"
		}
		c.Inferences = append(c.Inferences, msg(key, map[string]any{"protocol": proto.name, "port": port}, strings.ToLower(proto.name)+".reached"))
	}
	if !got.tcp && resp.TCP == protocol.CallbackConnected {
		c.Inferences = append(c.Inferences, msg("inbound.inference.answered_elsewhere", map[string]any{"port": port}, "tcp.reached"))
	}
	if (got.tcp || got.udp > 0) && p.family == "ipv6" {
		c.Inferences = append(c.Inferences, msg("inbound.inference.exposed", nil, "tcp.reached", "udp.reached"))
	}
}
