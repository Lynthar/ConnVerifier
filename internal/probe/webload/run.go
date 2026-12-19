// Package webload measures HTTP goodput to Cloudflare and LibreSpeed servers.
package webload

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	CloudflareID  = "cloudflare"
	LibreSpeedID  = "librespeed"
	MethodVersion = 2
	mb            = 1_000_000

	phaseTime   = 10 * time.Second // each direction
	uploadGrace = 5 * time.Second  // for the upload in flight at phaseTime
)

// Traffic is what one family's check moves on a 1 Gbit/s line, in MB. It has no
// upper bound: faster lines move more.
func Traffic() int64 { return 125 * int64((2*phaseTime+uploadGrace)/time.Second) }

type method struct {
	id                  string
	down, up, maxUpload int
}

var (
	cloudflare = method{CloudflareID, 4, 4, 25 * mb}
	librespeed = method{LibreSpeedID, 6, 3, 20 * mb}
)

// CloudflareConfig requires a Network Quality account token for the four HTTPS endpoints.
type CloudflareConfig struct {
	Token       string
	DialTimeout time.Duration
	options
}

// LibreSpeedConfig selects the public server list unless ServerURL names a backend directory.
type LibreSpeedConfig struct {
	ServerURL   string
	DialTimeout time.Duration
	options
}

type options struct {
	dial                       func(context.Context, string, string) (net.Conn, error)
	lookup                     func(context.Context, string, string) ([]netip.Addr, error)
	link                       func(context.Context, string) traffic.Reader
	tls                        *tls.Config
	listURL                    string
	duration, grace, lagPeriod time.Duration
	cpuMax                     float64
}

type probe struct {
	options
	network, family  string
	userAgent, token string
	cloudflare       bool
	timeout          time.Duration
	own              *traffic.Tally
	rates            progress.RateFunc
}

func (o options) probe(family, version string, timeout time.Duration) (*probe, error) {
	var network string
	switch family {
	case "ipv4":
		network = "tcp4"
	case "ipv6":
		network = "tcp6"
	default:
		return nil, i18n.Errorf("config.webload.family", nil)
	}
	if timeout < 0 {
		return nil, i18n.Errorf("config.webload.dial_timeout", nil)
	}
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	if o.dial == nil {
		o.dial = netx.Dialer(timeout, 0).DialContext
		if o.link == nil {
			o.link = traffic.LinkTo
		}
	}
	if o.lookup == nil {
		o.lookup = net.DefaultResolver.LookupNetIP
	}
	if o.duration == 0 {
		o.duration = phaseTime
	}
	if o.grace == 0 {
		o.grace = uploadGrace
	}
	if o.lagPeriod == 0 {
		o.lagPeriod = 10 * time.Millisecond
	}
	if o.cpuMax == 0 {
		o.cpuMax = 1 - 0.5/float64(runtime.GOMAXPROCS(0))
	}
	own := traffic.NewTally(family)
	o.dial = own.Dial(o.dial)
	return &probe{options: o, network: network, family: family, userAgent: "connverifier/" + version, timeout: timeout, own: own}, nil
}

type endpoint struct{ down, up, ping string }
type server struct {
	host, name, sponsor string
	endpoints           []endpoint
}

func (p *probe) run(ctx context.Context, m method, source string, find func(context.Context) (server, *result.Message)) result.Check {
	start := time.Now()
	c := result.Check{ID: m.id, MethodVersion: MethodVersion, Path: result.Path{Family: p.family, Protocol: "tcp"},
		Metrics: []result.Metric{}, Params: map[string]any{"source_class": source, "flows_down": m.down, "flows_up": m.up, "phase_time_ms": p.duration.Milliseconds()}}
	s, discovery := find(ctx)
	c.Path.Node = s.host
	if s.name != "" {
		c.Params["server_name"] = s.name
	}
	if s.sponsor != "" {
		c.Params["sponsor"] = s.sponsor
	}
	var down, up direction
	life, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	if discovery == nil && life.Err() == nil {
		p.rates = progress.Rates(ctx, m.id, p.family)
		down = p.phase(life, stop, s, m.down, nil)
		if life.Err() == nil {
			payload := make([]byte, m.maxUpload)
			rand.Read(payload)
			up = p.phase(life, stop, s, m.up, payload)
		}
	}
	evaluate(&c, down, up, discovery, context.Cause(life), p.cpuMax)
	c.ElapsedMs = time.Since(start).Milliseconds()
	return c
}

func (p *probe) address(ctx context.Context, host string) error {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	ips, err := p.lookup(ctx, "ip"+p.network[3:], host)
	if err != nil {
		return transportError(err)
	}
	for _, ip := range ips {
		if ip.IsValid() && ip.Unmap().Is4() == (p.network == "tcp4") {
			return nil
		}
	}
	return errors.New("no address for this family")
}
