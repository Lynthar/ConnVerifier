// Package node is the endpoint clients measure against. One TCP port carries both
// the HTTPS control plane and the long-connection data plane; every client holds
// an invite, and every count the node keeps has a hard limit.
package node

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/udpstp"
)

const (
	handshakeTimeout = 10 * time.Second // accept to TLS handshake or HELLO done
	writeTimeout     = 5 * time.Second
	maxPendingPerIP  = 32
	maxPendingTotal  = 1024
	maxHTTPPerIP     = 8
	maxHTTPTotal     = 512
	requestRate      = 10 // control-plane requests per second per source address
	statsInterval    = 10 * time.Second
)

type Config struct {
	listen          string
	listenUDP       string // "" means the same address as listen
	listenQUIC      string // "" means listen's host and port + 1; "off" means none
	quicPort        int    // the port clients are told; 0 means listenQUIC's
	listenSpeed     string // "" means listen's host and port + 2; "off" means none
	speedPort       int    // the port clients are told; 0 means listenSpeed's
	stateDir        string
	maxConns        int
	maxSessions     int
	maxLoadSessions int
	logConnections  bool
	listenPorts     string // "" means no port checks
	portsExclude    string
	printPortsRules bool
}

// RegisterFlags binds cfg to fs under the command-line names and defaults.
func (cfg *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.StringVar(&cfg.listen, "listen", ":7443", "TCP address to listen on (control plane and data plane share it)")
	fs.StringVar(&cfg.listenUDP, "listen-udp", "", "UDP address for STAMP (default: the -listen address)")
	fs.StringVar(&cfg.listenQUIC, "listen-quic", "", `UDP address for HTTP/3 load, or "off" (default: the -listen host, port + 1)`)
	fs.IntVar(&cfg.quicPort, "quic-port", 0, "UDP port clients are told to reach HTTP/3 on, when a port mapping changes it (default: the -listen-quic port)")
	fs.StringVar(&cfg.listenSpeed, "listen-udpstp", "", `UDP address for UDP speed tests (RFC 9946), or "off" (default: the -listen host, port + 2)`)
	fs.IntVar(&cfg.speedPort, "udpstp-port", 0, "UDP port clients are told to reach UDP speed tests on, when a port mapping changes it (default: the -listen-udpstp port)")
	fs.StringVar(&cfg.stateDir, "state-dir", DefaultStateDir(), "directory holding the node key and invites")
	fs.IntVar(&cfg.maxConns, "max-conns", 20000, "live data-plane connections across all sessions")
	fs.IntVar(&cfg.maxSessions, "max-sessions", 64, "sessions across all invites")
	fs.IntVar(&cfg.maxLoadSessions, "max-load-sessions", 1, "sessions running the load check at once (0: offer no load); more than one share this node's bandwidth")
	fs.BoolVar(&cfg.logConnections, "log-connections", false, "log each session with its invite label and client address")
	fs.StringVar(&cfg.listenPorts, "listen-ports", "", "address for port checks, TCP and UDP, that every other port of this host is redirected to by the rules -print-ports-rules prints (Linux; default: no port checks)")
	fs.StringVar(&cfg.portsExclude, "ports-exclude", "22", "ports, comma-separated, ranges as 8000-8100, not redirected to -listen-ports: this host's other services, SSH first")
	fs.BoolVar(&cfg.printPortsRules, "print-ports-rules", false, "print the nftables rules that redirect every other port to -listen-ports, and exit")
}

// Validate reports the first setting that is out of range.
func (cfg Config) Validate() error {
	switch {
	case cfg.listen == "":
		return errors.New("listen must not be empty")
	case cfg.stateDir == "":
		return errors.New("state-dir must not be empty")
	case cfg.maxConns < 1 || cfg.maxConns > protocol.MaxConnections:
		return fmt.Errorf("max-conns must be 1 to %d", protocol.MaxConnections)
	case cfg.maxSessions < 1:
		return errors.New("max-sessions must be positive")
	case cfg.maxLoadSessions < 0:
		return errors.New("max-load-sessions must not be negative")
	case cfg.quicPort < 0 || cfg.quicPort > 65535:
		return errors.New("quic-port must be 0 to 65535")
	case cfg.speedPort < 0 || cfg.speedPort > 65535:
		return errors.New("udpstp-port must be 0 to 65535")
	case cfg.printPortsRules && cfg.listenPorts == "":
		return errors.New("print-ports-rules needs listen-ports")
	}
	if _, err := cfg.quicAddr(); err != nil {
		return err
	}
	if _, err := cfg.speedAddr(); err != nil {
		return err
	}
	if cfg.listenPorts != "" {
		if p := portOf(cfg.listenPorts); p < 1 {
			return errors.New("listen-ports must name a port from 1 to 65535")
		}
		ex, err := parsePortList(cfg.portsExclude)
		if err != nil {
			return fmt.Errorf("ports-exclude: %w", err)
		}
		if len(ex) > protocol.MaxPortRanges-3 {
			return fmt.Errorf("ports-exclude: at most %d ranges", protocol.MaxPortRanges-3)
		}
	}
	return nil
}

// PrintPortsRules reports whether serve should print PortsRules instead of serving.
func (cfg Config) PrintPortsRules() bool { return cfg.printPortsRules }

// PortsRules is the nftables ruleset that sends every port of this host but the
// node's own and those excluded to -listen-ports. Validate must have passed.
func (cfg Config) PortsRules() string {
	udp := cfg.listenUDP
	if udp == "" {
		udp = cfg.listen
	}
	quic, _ := cfg.quicAddr()
	speed, _ := cfg.speedAddr()
	ex, _ := parsePortList(cfg.portsExclude)
	exTCP, exUDP := portsExclusions(portOf(cfg.listenPorts), []int{portOf(cfg.listen)}, []int{portOf(udp), portOf(quic), portOf(speed)}, ex)
	return portsRules(portOf(cfg.listenPorts), exTCP, exUDP)
}

// portOf is the port of a host:port address, or 0.
func portOf(address string) int {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// quicAddr is the UDP address for HTTP/3, or "" when it is off.
func (cfg Config) quicAddr() (string, error) {
	return cfg.besideListen(cfg.listenQUIC, 1, "listen-quic")
}

// speedAddr is the UDP address for UDP speed tests, or "" when they are off.
func (cfg Config) speedAddr() (string, error) {
	return cfg.besideListen(cfg.listenSpeed, 2, "listen-udpstp")
}

// besideListen is a UDP service's address: the one set; none for "off"; else the
// listen host with the listen port + offset.
func (cfg Config) besideListen(set string, offset int, name string) (string, error) {
	switch set {
	case "off":
		return "", nil
	case "":
	default:
		return set, nil
	}
	host, port, err := net.SplitHostPort(cfg.listen)
	if err != nil {
		return "", fmt.Errorf("listen: %w", err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535-offset {
		return "", fmt.Errorf("listen port must be 1 to %d to derive -%s; set it explicitly", 65535-offset, name)
	}
	return net.JoinHostPort(host, strconv.Itoa(p+offset)), nil
}

type counters struct {
	rejectedBusy, rejectedQuota, rejectedAuth, rejectedVersion, refusedPending, refusedHTTP, refusedPorts atomic.Uint64
}

type server struct {
	cfg       Config
	version   string
	tls       *tls.Config
	store     *store
	pending   *pending
	httpConns *pending
	requests  *requestLimiter
	stats     counters
	udp       bool   // a STAMP reflector is running
	quicPort  int    // the port HTTP/3 grants name; 0 when HTTP/3 is off
	tcpCC     string // this host's TCP congestion control, "" if unknown
	quic      quicConns
	wg        sync.WaitGroup

	speedPort  int // the port UDP speed test grants name; 0 when they are off
	speedTable []protocol.UDPSTPRate
	speedMu    sync.Mutex
	speedTests map[netip.AddrPort]*speedTest // by the client's address and port

	portsPending           *pending // port-probe connections until their probe verifies
	portsPort              int      // where port probes are granted; 0 when port checks are off
	portsExTCP, portsExUDP [][2]int
}

// Serve listens on the configured addresses and runs the node until ctx ends.
// version is reported to clients.
func Serve(ctx context.Context, cfg Config, version string) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if cfg.listenPorts != "" && runtime.GOOS != "linux" {
		return errors.New("listen-ports: port checks need a Linux node, which can tell where a redirected connection was going")
	}
	var sk Sockets
	fail := func(err error) error {
		sk.close()
		return fmt.Errorf("listen failed: %w", err)
	}
	var err error
	if sk.TCP, err = netx.Listen(ctx, cfg.listen, 0); err != nil {
		return fail(err)
	}
	udp := cfg.listenUDP
	if udp == "" {
		udp = cfg.listen
	}
	if sk.STAMP, err = netx.ListenPacket(ctx, udp); err != nil {
		return fail(err)
	}
	if addr, _ := cfg.quicAddr(); addr != "" {
		if sk.QUIC, err = netx.ListenPacket(ctx, addr); err != nil {
			return fail(err)
		}
	}
	if addr, _ := cfg.speedAddr(); addr != "" {
		if sk.Speed, err = netx.ListenPacket(ctx, addr); err != nil {
			return fail(err)
		}
		// A fast upstream test outruns the default buffer between two reads.
		if b, ok := sk.Speed.(interface{ SetReadBuffer(int) error }); ok {
			b.SetReadBuffer(speedBuffer)
		}
	}
	if cfg.listenPorts != "" {
		if sk.PortsTCP, err = netx.Listen(ctx, cfg.listenPorts, 0); err != nil {
			return fail(err)
		}
		if sk.PortsUDP, err = netx.ListenDst(ctx, cfg.listenPorts); err != nil {
			return fail(err)
		}
	}
	return ServeOn(ctx, sk, cfg, version)
}

// Sockets are what a node serves on; a nil one is a service it does not offer.
// TCP carries the control and data planes and is required; PortsTCP and PortsUDP
// take port probes and come as a pair. Listeners must come from netx, or accepted
// connections may carry keepalive.
type Sockets struct {
	TCP       net.Listener
	STAMP     net.PacketConn // STAMP reflector
	QUIC      net.PacketConn // HTTP/3 load
	Speed     net.PacketConn // UDP speed tests
	PortsTCP  net.Listener
	PortsUDP  net.PacketConn
	PortsPort int // the port probes are granted at; 0 means PortsTCP's
}

func (sk Sockets) close() {
	for _, l := range []net.Listener{sk.TCP, sk.PortsTCP} {
		if l != nil {
			l.Close()
		}
	}
	for _, c := range []net.PacketConn{sk.STAMP, sk.QUIC, sk.Speed, sk.PortsUDP} {
		if c != nil {
			c.Close()
		}
	}
}

// ServeOn runs the node on sk until ctx ends, then closes the sockets.
func ServeOn(ctx context.Context, sk Sockets, cfg Config, version string) error {
	if (sk.PortsTCP == nil) != (sk.PortsUDP == nil) {
		sk.close()
		return errors.New("port probes need both a TCP listener and a UDP socket")
	}
	cert, err := LoadIdentity(cfg.stateDir)
	if err != nil {
		sk.close()
		return err
	}
	if _, err := loadInvites(cfg.stateDir); err != nil {
		sk.close()
		return err
	}
	pin := protocol.Pin(cert.Leaf)
	udp, quicAt, quicPort, portsAt, speedAt := "off", "off", 0, "off", "off"
	if sk.STAMP != nil {
		udp = sk.STAMP.LocalAddr().String()
	}
	if sk.QUIC != nil {
		quicAt, quicPort = sk.QUIC.LocalAddr().String(), cfg.quicPort
		if quicPort == 0 {
			quicPort = addrPort(sk.QUIC.LocalAddr())
		}
	}
	s := newServer(cfg, version, cert, sk.STAMP != nil)
	s.quicPort = quicPort
	if sk.Speed != nil {
		speedAt, s.speedPort = sk.Speed.LocalAddr().String(), cfg.speedPort
		if s.speedPort == 0 {
			s.speedPort = addrPort(sk.Speed.LocalAddr())
		}
	}
	if sk.PortsTCP != nil {
		portsAt = sk.PortsTCP.Addr().String()
		s.portsPort = sk.PortsPort
		if s.portsPort == 0 {
			s.portsPort = addrPort(sk.PortsTCP.Addr())
		}
		var udpPorts []int
		for _, c := range []net.PacketConn{sk.STAMP, sk.QUIC, sk.Speed} {
			if c != nil {
				udpPorts = append(udpPorts, addrPort(c.LocalAddr()))
			}
		}
		ex, _ := parsePortList(cfg.portsExclude)
		s.portsExTCP, s.portsExUDP = portsExclusions(s.portsPort, []int{addrPort(sk.TCP.Addr())}, udpPorts, ex)
		s.store.ports = true
	}
	log.Printf("node listening on %s udp=%s quic=%s udpstp=%s ports=%s key=%s max_conns=%d max_sessions=%d state=%s",
		sk.TCP.Addr(), udp, quicAt, speedAt, portsAt, protocol.EncodeID(pin[:]), cfg.maxConns, cfg.maxSessions, cfg.stateDir)
	s.serve(ctx, sk)
	return nil
}

func newServer(cfg Config, version string, cert tls.Certificate, udp bool) *server {
	now := time.Now()
	return &server{
		tcpCC:        netenv.TCPCongestion(),
		quic:         quicConns{live: make(map[netip.Addr]int)},
		speedTable:   udpstp.Table(),
		speedTests:   make(map[netip.AddrPort]*speedTest),
		cfg:          cfg,
		version:      version,
		tls:          protocol.ServerTLS(cert),
		store:        newStore(cfg.maxConns, cfg.maxSessions, cfg.maxLoadSessions, now),
		pending:      newPending(maxPendingPerIP, maxPendingTotal),
		httpConns:    newPending(maxHTTPPerIP, maxHTTPTotal),
		portsPending: newPending(maxPendingPerIP, maxPendingTotal),
		requests:     newRequestLimiter(requestRate),
		udp:          udp,
	}
}

// serve accepts on sk until ctx ends, then closes every connection with a reason
// and waits for its goroutines.
func (s *server) serve(ctx context.Context, sk Sockets) {
	ln, pc, qc := sk.TCP, sk.STAMP, sk.QUIC
	httpLn := newConnListener(ln.Addr())
	hs := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: handshakeTimeout,
		ReadTimeout:       handshakeTimeout,
		WriteTimeout:      handshakeTimeout,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    8 << 10,
		HTTP2:             &http.HTTP2Config{MaxReceiveBufferPerConnection: h2ReceiveSize, MaxReceiveBufferPerStream: h2ReceiveSize, MaxReadFrameSize: h2MaxFrame},
		ConnContext:       func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) },
		ConnState: func(c net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				s.httpConns.release(remoteIP(c))
			}
		},
	}
	roundRobin(hs)
	s.wg.Add(3)
	go func() { defer s.wg.Done(); hs.Serve(httpLn) }()
	go func() { defer s.wg.Done(); s.expireLoop(ctx) }()
	go func() { defer s.wg.Done(); s.statsLoop(ctx) }()
	go func() { <-ctx.Done(); ln.Close() }()
	if pc != nil {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.reflect(ctx, pc) }()
		go func() { <-ctx.Done(); pc.Close() }()
	}
	if qc != nil {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.serveQUIC(ctx, qc) }()
		go func() { <-ctx.Done(); qc.Close() }()
	}
	if sk.Speed != nil {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.serveSpeed(ctx, sk.Speed) }()
		go func() { <-ctx.Done(); sk.Speed.Close() }()
	}
	if sk.PortsTCP != nil {
		s.wg.Add(2)
		go func() { defer s.wg.Done(); s.servePortsTCP(ctx, sk.PortsTCP) }()
		go func() { defer s.wg.Done(); s.servePortsUDP(ctx, sk.PortsUDP) }()
		go func() { <-ctx.Done(); sk.PortsTCP.Close(); sk.PortsUDP.Close() }()
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("accept failed: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		addr := remoteIP(conn)
		if !s.pending.acquire(addr, s.store.loadAllowance(addr)) {
			s.stats.refusedPending.Add(1)
			conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.route(ctx, conn, addr, httpLn)
		}()
	}

	// CLOSE goes out before the HTTP shutdown, which can wait a second for an HTTP/2 peer.
	closeAll(s.store.close(), protocol.ReasonShuttingDown)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hs.Shutdown(shutdownCtx)
	s.wg.Wait()
	l := s.store.load()
	log.Printf("shutdown: sessions=%d connections=%d", l.Sessions, l.Connections)
}

func (s *server) expireLoop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			conns := s.store.end(func(sess *session) bool { return !now.Before(sess.expires) })
			closeAll(conns, protocol.ReasonSessionEnded)
		}
	}
}

func (s *server) statsLoop(ctx context.Context) {
	t := time.NewTicker(statsInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l := s.store.load()
			log.Printf("stats sessions=%d connections=%d rejected_busy=%d rejected_quota=%d rejected_auth=%d refused_unauthenticated=%d refused_https=%d refused_ports=%d",
				l.Sessions, l.Connections, s.stats.rejectedBusy.Load(), s.stats.rejectedQuota.Load(),
				s.stats.rejectedAuth.Load(), s.stats.refusedPending.Load(), s.stats.refusedHTTP.Load(), s.stats.refusedPorts.Load())
		}
	}
}

func (s *server) nodeInfo() protocol.NodeInfo {
	return protocol.NodeInfo{Version: s.version, Load: s.store.load()}
}

// addrPort is a's port, or 0.
func addrPort(a net.Addr) int {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return int(ap.Port())
	}
	return 0
}

// remoteIP is the peer address with any IPv4-in-IPv6 mapping removed, so a client
// cannot get two budgets from one dual-stack listener.
func remoteIP(c net.Conn) netip.Addr {
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}
