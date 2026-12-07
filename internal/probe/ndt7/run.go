package ndt7

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"runtime"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	ID            = "ndt7"
	MethodVersion = 1
)

// Config selects M-Lab by default. ServerURL selects a ws or wss origin directly.
type Config struct {
	ServerURL   string
	DialTimeout time.Duration // Zero uses five seconds.

	options   Options
	locateURL string
	find      func(context.Context, Options, string) ([]Target, error)
	link      func(context.Context, string) traffic.Reader
	lagPeriod time.Duration
	cpuMax    float64
}

// Traffic gives the payload in decimal MB for both directions, at most and on a 1 Gbit/s line.
func (cfg Config) Traffic() (most, gbit int64) {
	o := cfg.options.limits()
	gbitBytes := 125_000_000 * int64(o.Duration) / int64(time.Second)
	return 2 * o.Bytes / 1_000_000, 2 * min(o.Bytes, gbitBytes) / 1_000_000
}

// Run measures both directions on one family. Only invalid settings return a Go
// error. Discovery, connection and transfer failures are recorded in the check.
func Run(ctx context.Context, cfg Config, family, version string) (result.Check, error) {
	start := time.Now()
	o := cfg.options.limits()
	switch family {
	case "ipv4":
		o.network = "tcp4"
	case "ipv6":
		o.network = "tcp6"
	default:
		return result.Check{}, errors.New("ndt7: family must be ipv4 or ipv6")
	}
	if cfg.DialTimeout < 0 {
		return result.Check{}, errors.New("ndt7: negative dial timeout")
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.lagPeriod <= 0 {
		cfg.lagPeriod = 10 * time.Millisecond
	}
	if cfg.cpuMax <= 0 {
		cfg.cpuMax = 1 - 0.5/float64(runtime.GOMAXPROCS(0))
	}
	if o.Dial == nil {
		o.Dial = netx.Dialer(cfg.DialTimeout, 0).DialContext
		if cfg.link == nil {
			cfg.link = traffic.LinkTo
		}
	}
	own := traffic.NewTally(family)
	o.Dial = own.Dial(o.Dial)
	o.UserAgent = "connverifier/" + version
	c := result.Check{
		ID: ID, MethodVersion: MethodVersion, Path: result.Path{Family: family, Protocol: "tcp"},
		Params:  map[string]any{"source_class": "mlab", "flows": 1, "phase_time_ms": o.Duration.Milliseconds(), "direction_bytes": o.Bytes},
		Metrics: []result.Metric{},
	}
	find := func(ctx context.Context) ([]Target, error) { return cfg.locate(ctx, o) }
	if cfg.ServerURL != "" {
		t, err := TargetFromURL(cfg.ServerURL)
		if err != nil {
			return result.Check{}, err
		}
		c.Params["source_class"], c.Path.Node = "custom", t.Hostname
		find = func(context.Context) ([]Target, error) { return []Target{t}, nil }
	}
	var down, up hostWindow
	o.OnTransfer = func(upload bool, remote net.Addr) func() {
		h := &down
		if upload {
			h = &up
		}
		var link traffic.Reader
		if cfg.link != nil {
			link = cfg.link(ctx, remote.String())
		}
		return h.start(cfg.lagPeriod, link, own)
	}
	p, err := Measure(ctx, o, find)
	evaluate(&c, p, down, up, cfg.cpuMax, err, ctx.Err() != nil)
	c.ElapsedMs = time.Since(start).Milliseconds()
	return c, nil
}

var errLocateDial = errors.New("dial Locate")

type locateError struct{ error }

func (cfg Config) locate(ctx context.Context, o Options) ([]Target, error) {
	find := cfg.find
	if find == nil {
		find = Locate
	}
	dial := o.Dial
	o.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dial(ctx, network, address)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errLocateDial, err)
		}
		return c, nil
	}
	targets, err := find(ctx, o, cfg.locateURL)
	if errors.Is(err, errLocateDial) && ctx.Err() == nil {
		o.network = ""
		targets, err = find(ctx, o, cfg.locateURL)
	}
	if err != nil && !errors.Is(err, ErrNoCapacity) {
		return nil, locateError{err}
	}
	return targets, err
}

type hostWindow struct {
	elapsed          time.Duration
	ticks, late      uint64
	cpu              float64
	cpuOK, trafficOK bool
	other, own       traffic.Bytes
}

func (h *hostWindow) start(period time.Duration, link traffic.Reader, own *traffic.Tally) func() {
	before := traffic.Take(link, own)
	cpu0, cpuOK := netenv.ProcessCPU()
	lag := netenv.StartLag(period, echo.DefaultSlipLimit)
	start := time.Now()
	return func() {
		h.elapsed = time.Since(start)
		cpu1, ok := netenv.ProcessCPU()
		after := traffic.Take(link, own)
		h.ticks, h.late = lag.Stop()
		if cpuOK && ok && h.elapsed > 0 {
			h.cpu, h.cpuOK = (cpu1-cpu0).Seconds()/(h.elapsed.Seconds()*float64(runtime.GOMAXPROCS(0))), true
		}
		h.other, h.own, _, h.trafficOK = traffic.Window(before, after, 0)
	}
}

func serverName(t Target) string {
	if t.Hostname != "" {
		return t.Hostname
	}
	u, err := url.Parse(t.Download)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
