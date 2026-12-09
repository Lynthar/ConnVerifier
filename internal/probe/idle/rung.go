package idle

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

func (cfg Config) tcpRung(ctx context.Context, sess *nodeclient.Session, seq uint64, d time.Duration) outcome {
	conn, fail := echo.OpenData(ctx, cfg.dial, sess.Addr, sess.ID, sess.Secret, cfg.DialTimeout)
	if fail != nil {
		return dialFailed
	}
	defer conn.Close()
	req := protocol.Frame{Type: protocol.TypeIdle, Seq: seq, IdleTimeoutMs: uint32(d.Milliseconds())}
	conn.SetDeadline(time.Now().Add(d + cfg.tcpWait))
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if err := protocol.WriteFrame(conn, req); err != nil {
		return dialFailed
	}
	var fr protocol.FrameReader
	for {
		f, err := fr.Next(conn)
		switch {
		case os.IsTimeout(err):
			return silent
		case netx.IsReset(err):
			return reset
		case err != nil:
			return closed
		case f.Type == protocol.TypeClose:
			return nodeClosed
		case f.Type == protocol.TypeProbe && f.Seq == seq:
			// Receiving the probe proves reachability even if the ACK write fails.
			protocol.WriteFrame(conn, protocol.Frame{Type: protocol.TypeProbeAck, Seq: seq})
			return survived
		}
	}
}

func (cfg Config) udpRung(ctx context.Context, addr string, key []byte, ssid uint16, seq uint32, d time.Duration) outcome {
	conn, err := cfg.dialUDP(ctx, addr)
	if err != nil {
		return dialFailed
	}
	defer conn.Close()
	req := protocol.Hold{Kind: protocol.HoldRequest, SSID: ssid, Seq: seq, IdleMs: uint32(d.Milliseconds())}
	packet := req.Marshal(key)
	sent := time.Now()
	conn.SetDeadline(sent.Add(time.Second))
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	for attempt := 0; attempt < protocol.MaxHoldRequests; attempt++ {
		if attempt > 0 {
			sent = time.Now()
			conn.SetDeadline(sent.Add(time.Second))
		}
		if ctx.Err() != nil {
			return interrupted
		}
		if _, err := conn.Write(packet[:]); err != nil {
			return dialFailed
		}
		if !readHold(ctx, conn, key, req, protocol.HoldAck) {
			continue
		}
		conn.SetReadDeadline(sent.Add(d + cfg.udpWait))
		if readHold(ctx, conn, key, req, protocol.HoldProbe) {
			return survived
		}
		return lost
	}
	return unanswered
}

func readHold(ctx context.Context, conn net.Conn, key []byte, req protocol.Hold, kind byte) bool {
	var buf [protocol.HoldLen + 1]byte
	for ctx.Err() == nil {
		n, err := conn.Read(buf[:])
		if err != nil {
			if os.IsTimeout(err) || errors.Is(err, net.ErrClosed) {
				return false
			}
			continue // a connected UDP socket can report an ICMP error between datagrams
		}
		p, err := protocol.ParseHold(buf[:n], key)
		if err == nil && p.Kind == kind && p.SSID == req.SSID && p.Seq == req.Seq && p.IdleMs == req.IdleMs {
			return true
		}
	}
	return false
}
