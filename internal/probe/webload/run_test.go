package webload

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const testToken = "test-BEARER-must-stay-off-the-record-8391"

func serve(t *testing.T, scheme, network string, handler http.HandlerFunc) options {
	t.Helper()
	ln := memnet.NewListener()
	var listener net.Listener = ln
	o := options{cpuMax: 2, listURL: scheme + "://list.example/servers"}
	if scheme == "https" {
		cert, err := protocol.NewIdentity(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		listener = tls.NewListener(ln, protocol.ServerTLS(cert))
		o.tls = protocol.ClientTLS(protocol.Pin(cert.Leaf))
	}
	var conns sync.WaitGroup
	s := &http.Server{ConnState: func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			conns.Add(1)
		case http.StateClosed, http.StateHijacked:
			conns.Done()
		}
	}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "HTTP/1.1" || (scheme == "https" && (r.TLS == nil || r.TLS.NegotiatedProtocol != "http/1.1")) {
			t.Errorf("protocol %s, TLS %v", r.Proto, r.TLS)
		}
		handler(w, r)
	}), BaseContext: func(net.Listener) context.Context { return t.Context() }, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan error, 1)
	go func() { done <- s.Serve(listener) }()
	t.Cleanup(func() {
		s.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
		conns.Wait()
	})
	o.dial = func(ctx context.Context, n, a string) (net.Conn, error) {
		if n != network {
			t.Errorf("dial network %q", n)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Millisecond):
		}
		return ln.Dial(ctx, n, a)
	}
	o.lookup = func(_ context.Context, n, host string) ([]netip.Addr, error) {
		if n != "ip"+network[3:] {
			t.Errorf("lookup network %q for %s", n, host)
		}
		if n == "ip6" {
			return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	return o
}

func metric(c result.Check, id string) *result.Metric {
	for i := range c.Metrics {
		if c.Metrics[i].ID == id {
			return &c.Metrics[i]
		}
	}
	return nil
}
func wantValue(t *testing.T, c result.Check, id string, want float64) {
	t.Helper()
	m := metric(c, id)
	if m == nil || m.Value == nil || *m.Value != want {
		t.Errorf("%s = %+v, want %v", id, m, want)
	}
}
func has(messages []result.Message, key string) bool {
	return slices.ContainsFunc(messages, func(m result.Message) bool { return m.Key == key })
}

func stream(w http.ResponseWriter, r *http.Request) {
	w.Write(make([]byte, 1024))
	w.(http.Flusher).Flush()
	time.Sleep(time.Second)
	w.Write(make([]byte, 1024))
	w.(http.Flusher).Flush()
	<-r.Context().Done()
}

func checkSecret(t *testing.T, c result.Check, err error) {
	t.Helper()
	var out bytes.Buffer
	fmt.Fprintln(&out, err)
	run := result.Run{Schema: result.Schema, Checks: []result.Check{c}}
	if err := report.JSON(&out, run); err != nil {
		t.Fatal(err)
	}
	for _, lang := range i18n.Supported {
		cat, _ := i18n.Load(lang)
		if err := report.Summary(&out, run, cat); err != nil {
			t.Fatal(err)
		}
		if err := report.Text(&out, run, cat); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(out.String(), testToken) {
		t.Fatal("credential in a result, rendering or error")
	}
}

func TestInterrupted(t *testing.T) {
	base := runtime.NumGoroutine()
	for _, stage := range []string{"download", "upload"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				o := serve(t, "https", "tcp4", func(w http.ResponseWriter, r *http.Request) {
					if stage == "upload" && r.URL.Path == "/__down" {
						stream(w, r)
						return
					}
					cancel()
					<-r.Context().Done()
				})
				c, err := RunCloudflare(ctx, CloudflareConfig{Token: testToken, options: o}, "ipv4", "")
				want := result.Invalid
				if stage == "upload" {
					want = result.Warn
				}
				if err != nil || c.Status != want || !has(c.Warnings, "webload.warning.interrupted") || (metric(c, "download.goodput") != nil) != (stage == "upload") {
					t.Errorf("check %+v, %v", c, err)
				}
			})
		})
	}
	until := time.Now().Add(4 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(until) {
			b := make([]byte, 1<<16)
			t.Fatalf("goroutines before %d, after %d\n%s", base, runtime.NumGoroutine(), b[:runtime.Stack(b, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}
