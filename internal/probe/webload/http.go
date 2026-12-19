package webload

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"unicode"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Each flow owns its transport, dialing on network. Its dial follows the flow
// lifetime even when net/http detaches a pending dial from the request that started it.
func (p *probe) client(life context.Context, network string, shortest *atomic.Int64) *http.Client {
	tlsCfg := p.tls.Clone()
	if tlsCfg == nil {
		tlsCfg = &tls.Config{}
	}
	tlsCfg.NextProtos = []string{"http/1.1"}
	tr := &http.Transport{
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			if shortest == nil {
				return p.dial(life, network, addr)
			}
			c, rtt, err := netx.TimedDial(life, p.dial, network, addr)
			if err == nil {
				for old := shortest.Load(); old == 0 || int64(rtt) < old; old = shortest.Load() {
					if shortest.CompareAndSwap(old, int64(rtt)) {
						break
					}
				}
			}
			return c, err
		},
		TLSClientConfig: tlsCfg, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type httpStatus int

func (s httpStatus) Error() string { return fmt.Sprintf("HTTP %d %s", s, http.StatusText(int(s))) }

func transportError(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}

func failed(key string, err error) *result.Message {
	return &result.Message{Key: key, Params: map[string]any{"cause": err.Error()}}
}

func (p *probe) request(ctx context.Context, client *http.Client, method, raw string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, raw, body)
	if err != nil {
		return nil, errors.New("invalid HTTP request URL")
	}
	req.Header.Set("User-Agent", p.userAgent)
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, transportError(err)
	}
	return resp, nil
}

func label(value string) string {
	if strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	return strings.TrimSpace(value)
}
