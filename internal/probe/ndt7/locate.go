// Package ndt7 discovers ndt7 servers and measures one download and upload.
package ndt7

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Subprotocol is required on both WebSocket upgrades.
const Subprotocol = "net.measurementlab.ndt.v7"

// LocateURL is the M-Lab Locate v2 endpoint for ndt7.
const LocateURL = "https://locate.measurementlab.net/v2/nearest/ndt/ndt7"

const (
	downloadPath  = "/ndt/v7/download"
	uploadPath    = "/ndt/v7/upload"
	maxCandidates = 4
	maxJSON       = 64 << 10
)

// ErrNoCapacity is Locate's HTTP 204 response.
var ErrNoCapacity = errors.New("ndt7: Locate has no capacity")

// DialFunc opens a connection through the caller's netx dialer and traffic tally.
// It must honor ctx so a canceled upgrade releases its socket.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Options applies to both discovery and measurement. Dial is required.
type Options struct {
	Dial      DialFunc
	TLS       *tls.Config   // nil uses the system roots.
	UserAgent string        // Defaults to "connverifier".
	Duration  time.Duration // Per direction. The default and maximum are 13 seconds.
	Bytes     int64         // Per direction. The default and maximum are 3 GB.
	// OnTransfer starts sampling after an upgrade and returns a function to stop
	// sampling at the local transfer limit or when the transfer ends.
	OnTransfer func(upload bool, remote net.Addr) func()
	network    string // A check pins its HTTP connections to tcp4 or tcp6.
}

func (o Options) limits() Options {
	if o.Duration <= 0 || o.Duration > maxDuration {
		o.Duration = maxDuration
	}
	if o.Bytes <= 0 || o.Bytes > maxBytes {
		o.Bytes = maxBytes
	}
	return o
}

// Target holds one server and its two signed URLs. Their query strings are credentials.
type Target struct {
	Machine, Hostname, City, Country string
	Download, Upload                 string
}

// TargetFromURL expands a ws or wss origin into the two test endpoints.
func TargetFromURL(raw string) (Target, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || !validHost(u) ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.ContainsAny(raw, "?#") {
		return Target{}, errors.New("ndt7: expected a ws:// or wss:// origin")
	}
	u.Path = downloadPath
	t := Target{Hostname: u.Hostname(), Download: u.String()}
	u.Path = uploadPath
	t.Upload = u.String()
	return t, nil
}

func validHost(u *url.URL) bool {
	if u.User != nil || u.Hostname() == "" {
		return false
	}
	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(u.Hostname())
		if err != nil || !addr.Is6() {
			return false
		}
	}
	if !strings.Contains(u.Host, ":") || strings.HasSuffix(u.Host, "]") {
		return true
	}
	_, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

func (o Options) headers() http.Header {
	ua := o.UserAgent
	if ua == "" {
		ua = "connverifier"
	}
	return http.Header{"User-Agent": {ua}}
}

func (o Options) client(ctx context.Context, dial DialFunc) (*http.Client, func()) {
	cfg := o.TLS.Clone()
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg.NextProtos = []string{"http/1.1"}
	life, cancel := context.WithCancel(ctx)
	tr := &http.Transport{
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			if o.network != "" {
				network = o.network
			}
			c, err := dial(life, network, addr)
			if err == nil {
				// The HTTP request context no longer owns a socket after a 101 response.
				context.AfterFunc(life, func() { c.Close() })
			}
			return c, err
		},
		TLSClientConfig:    cfg,
		DisableCompression: true,
	}
	return &http.Client{Transport: tr}, func() {
		cancel()
		tr.CloseIdleConnections()
	}
}

// Locate returns up to four usable servers, following redirects. An empty endpoint uses LocateURL.
func Locate(ctx context.Context, o Options, endpoint string) ([]Target, error) {
	if o.Dial == nil {
		return nil, errors.New("ndt7: missing dial function")
	}
	if endpoint == "" {
		endpoint = LocateURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header = o.headers()
	req.Header.Set("Accept", "application/json")
	client, closeClient := o.client(ctx, o.Dial)
	defer closeClient()
	resp, err := client.Do(req)
	if err != nil {
		return nil, requestError(ctx, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		return nil, ErrNoCapacity
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("ndt7: Locate returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSON+1))
	if err != nil {
		return nil, requestError(ctx, err)
	}
	if len(body) > maxJSON {
		return nil, errors.New("ndt7: Locate response exceeds 64 KiB")
	}
	var reply struct {
		Results []struct {
			Machine, Hostname string
			Location          struct{ City, Country string }
			URLs              map[string]string
		}
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return nil, err
	}
	var targets []Target
	for _, s := range reply.Results {
		down, up := s.URLs["wss://"+downloadPath], s.URLs["wss://"+uploadPath]
		if !locatedURL(down) || !locatedURL(up) {
			continue
		}
		targets = append(targets, Target{
			Machine: s.Machine, Hostname: s.Hostname, City: s.Location.City,
			Country: s.Location.Country, Download: down, Upload: up,
		})
		if len(targets) == maxCandidates {
			break
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("ndt7: Locate returned no usable servers")
	}
	return targets, nil
}

func locatedURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "wss" && validHost(u) && !strings.Contains(raw, "#")
}

func requestError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
