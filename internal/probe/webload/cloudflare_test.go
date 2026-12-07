package webload

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestCloudflare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		hosts := map[string][]string{}
		o := serve(t, "https", "tcp6", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+testToken {
				t.Error("missing bearer")
			}
			if r.UserAgent() != "connverifier/v-test" {
				t.Errorf("User-Agent %q", r.UserAgent())
			}
			mu.Lock()
			hosts[r.Host] = append(hosts[r.Host], r.Method)
			mu.Unlock()
			w.Header().Add("Server-Timing", "cache;desc=\"hit, local\"")
			w.Header().Add("Server-Timing", `cfL4;desc="?min_rtt=90001&retrans=2&sent=100&lost=4"`)
			w.Header().Set("Colo", "EXA")
			w.Header().Set("City", "Example City")
			w.Header().Set("Country", "ZZ")
			w.Header().Set("cf-meta-ip", "192.0.2.252")
			switch r.URL.Path {
			case "/__down":
				if r.Method != "GET" || r.URL.Query().Get("bytes") != "25000000" {
					t.Error("wrong download request")
				}
				stream(w, r)
			case "/__up":
				n, err := io.Copy(io.Discard, r.Body)
				if err != nil || n != mb || r.Method != "POST" || r.URL.Query().Get("bytes") != strconv.FormatInt(n, 10) || r.Header.Get("Content-Type") != "application/octet-stream" {
					t.Error("wrong upload request")
				}
				time.Sleep(12 * time.Second)
				w.WriteHeader(200)
			default:
				t.Errorf("unexpected path %s", r.URL.Path)
			}
		})
		c, err := RunCloudflare(t.Context(), CloudflareConfig{Token: testToken, options: o}, "ipv6", "v-test")
		if err != nil || c.Status != result.Warn || c.Path.Node != "speed.cloudflare.com" || c.Params["city"] != "Example City" {
			t.Fatalf("check %+v, %v", c, err)
		}
		handshake := metric(c, "handshake.rtt.min")
		if handshake == nil || handshake.Value == nil {
			t.Fatal("missing shortest local handshake")
		}
		if len(c.Inferences) != 1 || c.Inferences[0].Key != "cloudflare.inference.split_tcp" ||
			!slices.Equal(c.Inferences[0].Basis, []string{"handshake.rtt.min", "server.rtt.min"}) ||
			!maps.Equal(c.Inferences[0].Params, map[string]any{"local_ms": *handshake.Value, "server_ms": 90.001}) {
			t.Errorf("split TCP inference %+v", c.Inferences)
		}
		for i := range 4 {
			h := "t" + strconv.Itoa(i) + ".speed.cloudflare.com"
			if !slices.Equal(hosts[h], []string{"GET", "POST"}) {
				t.Errorf("%s requests %v", h, hosts[h])
			}
		}
		wantValue(t, c, "download.bytes", 4*2048)
		wantValue(t, c, "download.duration", 1000)
		wantValue(t, c, "upload.bytes", 4*mb)
		wantValue(t, c, "upload.duration", 12000)
		wantValue(t, c, "upload.goodput", 2.6667)
		wantValue(t, c, "download.flows", 4)
		wantValue(t, c, "upload.flows", 4)
		wantValue(t, c, "server.rtt.min", 90.001)
		wantValue(t, c, "server.retrans", 2)
		if m := metric(c, "server.retrans"); m.Samples != 800 || m.Low != nil || m.High != nil {
			t.Errorf("retransmission share %+v", m)
		}
		if metric(c, "upload.goodput").AtLeast {
			t.Error("split TCP qualified the rate as a lower bound")
		}
		b, _ := json.Marshal(c)
		if bytes.Contains(b, []byte("192.0.2.252")) {
			t.Error("client IP in result")
		}
		checkSecret(t, c, err)
	})
}

func TestCloudflareFailures(t *testing.T) {
	for _, code := range []int{400, 401, 403, 408, 413, 429, 500, 302} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var uploads atomic.Int32
				o := serve(t, "https", "tcp4", func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/__up" {
						uploads.Add(1)
					}
					if r.URL.Path != "/__up" && r.URL.Path != "/__down" {
						t.Error("followed a redirect")
					}
					if r.Method == "POST" {
						io.Copy(io.Discard, r.Body)
					}
					w.Header().Set("Location", "http://redirect.example/"+testToken)
					w.Header().Set("City", "Example\tCity")
					w.WriteHeader(code)
					io.WriteString(w, testToken)
				})
				c, err := RunCloudflare(t.Context(), CloudflareConfig{Token: testToken, options: o}, "ipv4", "")
				if err != nil || c.Status != result.Error || c.Error == nil {
					t.Fatalf("failure %+v %v", c, err)
				}
				if httpStatus(code).stopsCloudflare() {
					if c.Error.Key != "cloudflare.error."+strconv.Itoa(code) || uploads.Load() != 0 {
						t.Errorf("failure %v, uploads %d", c.Error, uploads.Load())
					}
				} else if c.Error.Key != "webload.error.transfer" || !strings.Contains(c.Error.Params["cause"].(string), strconv.Itoa(code)) || uploads.Load() == 0 {
					t.Errorf("ordinary failure %v, uploads %d", c.Error, uploads.Load())
				}
				if _, ok := c.Params["city"]; ok {
					t.Error("city label contains a control character")
				}
				checkSecret(t, c, err)
			})
		})
	}
}

func TestCloudflareSetupErrors(t *testing.T) {
	for _, which := range []string{"missing token", "invalid token", "family", "timeout", "discovery", "dial", "TLS", "malformed response"} {
		t.Run(which, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := serve(t, "https", "tcp4", func(w http.ResponseWriter, r *http.Request) {
					if which != "malformed response" {
						t.Error("unexpected request")
						return
					}
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					io.WriteString(rw, "HTTP/1.1 bad-status\r\n\r\n")
					rw.Flush()
				})
				cfg := CloudflareConfig{Token: testToken, options: o}
				family := "ipv4"
				switch which {
				case "missing token":
					cfg.Token = ""
				case "invalid token":
					cfg.Token += "\n"
				case "family":
					family = "any"
				case "timeout":
					cfg.DialTimeout = -1
				case "discovery":
					cfg.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
				case "dial":
					cfg.dial = func(context.Context, string, string) (net.Conn, error) {
						return nil, syscall.ECONNREFUSED
					}
				case "TLS":
					cfg.tls = &tls.Config{RootCAs: x509.NewCertPool()}
				}
				c, err := RunCloudflare(t.Context(), cfg, family, "")
				switch which {
				case "missing token", "invalid token", "family", "timeout":
					if err == nil {
						t.Fatal("accepted invalid config")
					}
				default:
					want := "webload.error.transfer"
					if which == "discovery" {
						want = "cloudflare.error.discovery"
					}
					if err != nil || c.Status != result.Error || c.Error == nil || c.Error.Key != want {
						t.Fatalf("check %+v, %v", c, err)
					}
					cause, _ := c.Error.Params["cause"].(string)
					if cause == "" || strings.Contains(cause, "https://") || which == "malformed response" && !strings.Contains(cause, "bad-status") {
						t.Errorf("unexpected cause %q", cause)
					}
				}
				checkSecret(t, c, err)
			})
		})
	}
}

func TestLastCFL4PerFlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var seen sync.Map
		o := serve(t, "https", "tcp4", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				io.Copy(io.Discard, r.Body)
				time.Sleep(11 * time.Second)
				return
			}
			if _, again := seen.LoadOrStore(r.Host, true); !again {
				w.Header().Set("Server-Timing", `cfL4;desc="?min_rtt=25&sent=10&retrans=8"`)
				io.WriteString(w, "first")
				return
			}
			switch r.Host {
			case "t0.speed.cloudflare.com":
				w.Header().Set("Server-Timing", `cfL4;desc="?min_rtt=0&sent=600"`)
			case "t1.speed.cloudflare.com":
				w.Header().Set("Server-Timing", `cfL4;desc="?min_rtt=1000&sent=50&retrans=1"`)
			case "t2.speed.cloudflare.com":
				w.Header().Set("Server-Timing", `cfL4;desc="?retrans=48"`)
			}
			stream(w, r)
		})
		c, err := RunCloudflare(t.Context(), CloudflareConfig{Token: testToken, options: o}, "ipv4", "")
		if err != nil || c.Status != result.Pass {
			t.Fatalf("check %+v, %v", c, err)
		}
		wantValue(t, c, "server.rtt.min", 0)
		wantValue(t, c, "server.retrans", 2)
		if metric(c, "server.retrans").Samples != 50 {
			t.Error("combined counters from different responses")
		}
	})
}

func TestCFL4(t *testing.T) {
	for _, tc := range []struct {
		field string
		want  cfL4
	}{
		{`cache;desc="text, cfL4;desc=?min_rtt=999", cfL4;desc="?proto=TCP&min_rtt=1251&sent=3&retrans=0"`, cfL4{minRTT: 1251 * time.Microsecond, hasRTT: true, sent: 3}},
		{`cfL4;desc="?rtt=100&min_rtt=17&sent=12"`, cfL4{minRTT: 17 * time.Microsecond, hasRTT: true}},
		{`cfL4;desc="?min_rtt=bad&sent=20&retrans=2"`, cfL4{sent: 20, retrans: 2}},
		{`cfL4;desc="?min_rtt=99999999999999999999&sent=2&retrans=-1"`, cfL4{}},
		{`cache;desc="no cfL4"`, cfL4{}}, {`cfL4;desc="?sent=0&retrans=1"`, cfL4{}},
	} {
		if got := parseCFL4([]string{"other;dur=42", tc.field}); got != tc.want {
			t.Errorf("%s = %+v want %+v", tc.field, got, tc.want)
		}
	}
}

func FuzzCFL4(f *testing.F) {
	f.Add(`cache;dur=4, cfL4;desc="?retrans=0&sent=3&min_rtt=12"`)
	f.Add(`cfL4;desc="`)
	f.Fuzz(func(t *testing.T, text string) {
		s := parseCFL4([]string{text})
		if s.minRTT < 0 || s.sent == 0 && s.retrans != 0 {
			t.Fatal("invalid counters")
		}
	})
}
