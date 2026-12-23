package webload

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const listLimit = 64 << 10

// RunLibreSpeed measures one address family. Only invalid settings return a Go error.
func RunLibreSpeed(ctx context.Context, cfg LibreSpeedConfig, family, version string) (result.Check, error) {
	p, err := cfg.options.probe(family, version, cfg.DialTimeout)
	if err != nil {
		return result.Check{}, err
	}
	if cfg.ServerURL == "" {
		return p.run(ctx, librespeed, "librespeed_public", p.publicServer), nil
	}
	base, err := LibreSpeedBaseURL(cfg.ServerURL)
	if err != nil {
		return result.Check{}, err
	}
	return p.run(ctx, librespeed, "librespeed_custom", func(ctx context.Context) (server, *result.Message) {
		return p.customServer(ctx, base)
	}), nil
}

// LibreSpeedBaseURL parses an HTTP or HTTPS backend URL and gives it a directory path.
func LibreSpeedBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || strings.ContainsAny(raw, "?#") {
		return nil, i18n.Errorf("config.webload.librespeed_server", nil)
	}
	if !strings.HasSuffix(u.EscapedPath(), "/") {
		u.Path += "/"
		if u.RawPath != "" {
			u.RawPath += "/"
		}
	}
	return u, nil
}

func pathAt(base *url.URL, ref string) string {
	u, err := url.Parse(ref)
	if err != nil || u.Path == "" || u.IsAbs() || u.Host != "" || u.Fragment != "" || strings.HasPrefix(ref, "//") {
		return ""
	}
	return base.ResolveReference(u).String()
}

func withQuery(raw, key string, n int) string {
	u, _ := url.Parse(raw) // Endpoints have already passed URL parsing.
	q := u.Query()
	q.Set(key, strconv.Itoa(n))
	u.RawQuery = q.Encode()
	return u.String()
}

func (p *probe) customServer(ctx context.Context, base *url.URL) (server, *result.Message) {
	s := server{host: base.Hostname(), name: base.Hostname()}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := p.client(ctx, p.network, nil)
	defer client.CloseIdleConnections()
	suffix := ".php"
	for {
		down := pathAt(base, "garbage"+suffix)
		up := pathAt(base, "empty"+suffix)
		attempt, stop := context.WithTimeout(ctx, p.timeout)
		resp, err := p.request(attempt, client, http.MethodGet, withQuery(down, "ckSize", 4), nil)
		if err != nil {
			stop()
			return s, failed("librespeed.error.backend", err)
		}
		resp.Body.Close()
		stop()
		if resp.StatusCode == http.StatusNotFound && suffix == ".php" {
			suffix = ""
			continue
		}
		if resp.StatusCode/100 != 2 {
			return s, failed("librespeed.error.backend", httpStatus(resp.StatusCode))
		}
		s.endpoints = []endpoint{{down: withQuery(down, "ckSize", 100), up: up, ping: up}}
		return s, nil
	}
}

type listEntry struct {
	Name, Server, SponsorName string
	Download                  string `json:"dlURL"`
	Upload                    string `json:"ulURL"`
	Ping                      string `json:"pingURL"`
}

func parseList(data []byte) ([]server, error) {
	var list []listEntry
	if len(data) > listLimit || json.Unmarshal(data, &list) != nil || list == nil {
		return nil, errors.New("invalid LibreSpeed server list")
	}
	var servers []server
	for _, entry := range list {
		base, err := LibreSpeedBaseURL(entry.Server)
		if err != nil {
			continue
		}
		down, up, ping := pathAt(base, entry.Download), pathAt(base, entry.Upload), pathAt(base, entry.Ping)
		if down == "" || up == "" || ping == "" {
			continue
		}
		servers = append(servers, server{host: base.Hostname(), name: cmp.Or(label(entry.Name), base.Hostname()), sponsor: label(entry.SponsorName),
			endpoints: []endpoint{{down: withQuery(down, "ckSize", 100), up: up, ping: ping}}})
	}
	return servers, nil
}

func (p *probe) serverList(ctx context.Context) ([]server, *result.Message) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	client := p.client(ctx, "tcp", nil) // either family: librespeed.org has no IPv6 address
	defer client.CloseIdleConnections()
	raw := p.listURL
	if raw == "" {
		raw = "https://librespeed.org/backend-servers/servers.php"
	}
	resp, err := p.request(ctx, client, http.MethodGet, raw, nil)
	if err != nil {
		return nil, failed("librespeed.error.list", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, failed("librespeed.error.list", httpStatus(resp.StatusCode))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, listLimit+1))
	if err != nil {
		return nil, failed("librespeed.error.list", transportError(err))
	}
	if len(b) > listLimit {
		return nil, &result.Message{Key: "librespeed.error.list_size"}
	}
	servers, err := parseList(b)
	if err != nil {
		return nil, &result.Message{Key: "librespeed.error.list_json"}
	}
	return servers, nil
}

func (p *probe) publicServer(ctx context.Context) (server, *result.Message) {
	servers, failure := p.serverList(ctx)
	if failure != nil {
		return server{}, failure
	}
	times := make([]time.Duration, len(servers))
	var resolved atomic.Bool
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i := range servers {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if p.address(ctx, servers[i].host) != nil {
				return
			}
			resolved.Store(true)
			times[i] = p.ping(ctx, servers[i])
		})
	}
	wg.Wait()
	best := -1
	for i, rtt := range times {
		if rtt > 0 && (best < 0 || rtt < times[best]) {
			best = i
		}
	}
	switch {
	case best >= 0:
		return servers[best], nil
	case len(servers) > 0 && !resolved.Load():
		return server{}, &result.Message{Key: "librespeed.error.no_address"}
	default:
		return server{}, &result.Message{Key: "librespeed.error.no_server"}
	}
}

func (p *probe) ping(ctx context.Context, s server) time.Duration {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := p.client(ctx, p.network, nil)
	defer client.CloseIdleConnections()
	var best time.Duration
	for i := 0; i < 3 && ctx.Err() == nil; i++ {
		attempt, stop := context.WithTimeout(ctx, 2*time.Second)
		start := clock.Now()
		resp, err := p.request(attempt, client, http.MethodGet, s.endpoints[0].ping, nil)
		if err == nil {
			rtt := clock.Since(start)
			if resp.StatusCode/100 == 2 && (best == 0 || rtt < best) {
				best = rtt
			}
			resp.Body.Close()
		}
		stop()
	}
	return best
}
