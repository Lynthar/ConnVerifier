package webload

import (
	"context"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// CloudflareTokenEnv names the account token used for Cloudflare Network Quality.
const CloudflareTokenEnv = "CONNVERIFIER_CLOUDFLARE_TOKEN"

// RunCloudflare measures one address family. Only invalid settings return a Go error.
func RunCloudflare(ctx context.Context, cfg CloudflareConfig, family, version string) (result.Check, error) {
	if cfg.Token == "" || strings.ContainsFunc(cfg.Token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return result.Check{}, i18n.Errorf("config.webload.cloudflare_token", nil)
	}
	p, err := cfg.options.probe(family, version, cfg.DialTimeout)
	if err != nil {
		return result.Check{}, err
	}
	p.token = cfg.Token
	p.cloudflare = true
	return p.run(ctx, cloudflare, "cloudflare", p.cloudflareServers), nil
}

func (p *probe) cloudflareServers(ctx context.Context) (server, *result.Message) {
	s := server{host: "speed.cloudflare.com"}
	for i := range cloudflare.down {
		host := "t" + strconv.Itoa(i) + "." + s.host
		if err := p.address(ctx, host); err != nil {
			return s, failed("cloudflare.error.discovery", err)
		}
		base := "https://" + host
		s.endpoints = append(s.endpoints, endpoint{down: base + "/__down?bytes=25000000", up: base + "/__up"})
	}
	return s, nil
}

func (s httpStatus) stopsCloudflare() bool {
	switch s {
	case 401, 403, 408, 413, 429:
		return true
	}
	return false
}

type cfL4 struct {
	minRTT        time.Duration
	hasRTT        bool
	retrans, sent uint64
}

// Server-Timing can have several fields and comma-separated metrics. A comma
// inside a quoted description belongs to that description.
func parseCFL4(headers []string) cfL4 {
	for _, field := range headers {
		start := 0
		quoted := false
		for i := 0; i <= len(field); i++ {
			if i < len(field) {
				switch field[i] {
				case '\\':
					if quoted {
						i++
						continue
					}
				case '"':
					quoted = !quoted
				}
				if field[i] != ',' || quoted {
					continue
				}
			}
			metric := strings.TrimSpace(field[start:i])
			start = i + 1
			name, _, _ := strings.Cut(metric, ";")
			if !strings.EqualFold(strings.TrimSpace(name), "cfL4") {
				continue
			}
			_, params, err := mime.ParseMediaType(metric)
			if err != nil {
				continue
			}
			query, _ := url.ParseQuery(strings.TrimPrefix(params["desc"], "?"))
			var info cfL4
			if us, err := strconv.ParseUint(query.Get("min_rtt"), 10, 53); err == nil {
				info.minRTT, info.hasRTT = time.Duration(us)*time.Microsecond, true
			}
			sent, e1 := strconv.ParseUint(query.Get("sent"), 10, 53)
			retrans, e2 := strconv.ParseUint(query.Get("retrans"), 10, 53)
			if e1 == nil && e2 == nil && sent > 0 {
				info.sent, info.retrans = sent, retrans
			}
			return info
		}
	}
	return cfL4{}
}

type location struct{ colo, city, country string }

func cloudflareHeaders(h http.Header) (cfL4, location) {
	return parseCFL4(h.Values("Server-Timing")), location{label(h.Get("Colo")), label(h.Get("City")), label(h.Get("Country"))}
}
