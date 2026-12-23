package ndt7

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/coder/websocket"
)

const reportedUpload = `{"TCPInfo":{"BytesReceived":8192,"ElapsedTime":10000}}`

// writePayload sends n > minMessage bytes in two messages, with a pause before each: Go's
// clock on Windows steps by about a millisecond, and goodput needs the first and the last
// byte at different times.
func writePayload(ctx context.Context, ws *websocket.Conn, n int) {
	for _, size := range []int{minMessage, n - minMessage} {
		time.Sleep(5 * time.Millisecond)
		ws.Write(ctx, websocket.MessageBinary, make([]byte, size))
	}
}

func transferHandler(t *testing.T, mode string) http.HandlerFunc {
	return wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
		if path == downloadPath {
			writePayload(ctx, ws, 8192)
			if mode == "byte limit" {
				drain(ctx, ws)
				return
			}
			if mode == "broken download" {
				return
			}
			ws.Close(websocket.StatusNormalClosure, "")
			return
		}
		if mode == "byte limit" {
			drain(ctx, ws)
			return
		}
		if _, _, err := ws.Read(ctx); err != nil {
			t.Errorf("read upload: %v", err)
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			drain(ctx, ws)
		}()
		if mode != "no server count" {
			ws.Write(ctx, websocket.MessageText, []byte(`{"Origin":"server","Test":"upload","ConnectionInfo":{"UUID":"upload-example","Client":"192.0.2.99"}}`))
			ws.Write(ctx, websocket.MessageText, []byte(reportedUpload))
			ws.Write(ctx, websocket.MessageText, []byte(`{"Origin":"client","Test":"upload","ConnectionInfo":{"UUID":"wrong-id"},"TCPInfo":{"BytesReceived":99999,"ElapsedTime":1}}`))
		}
		ws.Close(websocket.StatusNormalClosure, "")
		<-done
	})
}

type peerConn struct {
	net.Conn
	peer net.Addr
}

func (c peerConn) RemoteAddr() net.Addr { return c.peer }

func TestRunLocated(t *testing.T) {
	for _, tc := range []struct {
		family, network, peer string
		fallback              bool
	}{
		{"ipv4", "tcp4", "192.0.2.20", false},
		{"ipv6", "tcp6", "2001:db8::20", false},
		{"ipv6", "tcp6", "2001:db8::20", true},
	} {
		t.Run(fmt.Sprintf("%s/fallback=%t", tc.family, tc.fallback), func(t *testing.T) {
			serverTLS, clientTLS := tlsConfigs(t)
			test := transferHandler(t, "")
			mem := serveMem(t, serverTLS, func(w http.ResponseWriter, r *http.Request) {
				if r.UserAgent() != "connverifier/v-test" {
					t.Errorf("User-Agent %q", r.UserAgent())
				}
				if r.URL.Path == "/locate" {
					json.NewEncoder(w).Encode(map[string]any{"results": []any{listing("node.example")}})
					return
				}
				if r.URL.RawQuery != signedQuery {
					t.Error("missing signed query on upgrade")
				}
				test(w, r)
			})
			peer := &net.TCPAddr{IP: net.ParseIP(tc.peer), Port: 443}
			calls := make(chan string, 8)
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				calls <- network + " " + addr
				if tc.fallback && addr == "locate.example:443" && network == tc.network {
					return nil, errors.New("no route on this family")
				}
				c, err := mem(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return peerConn{c, peer}, nil
			}
			cfg := Config{options: Options{Dial: dial, TLS: clientTLS}, locateURL: "https://locate.example/locate", lagPeriod: time.Hour, cpuMax: 2}
			var windows []int
			cfg.link = func(_ context.Context, remote string) traffic.Reader {
				if remote != peer.String() {
					t.Errorf("sampled route to %q, want actual peer %q", remote, peer)
				}
				i := len(windows)
				windows = append(windows, 0)
				return func() (netenv.LinkCounts, bool) {
					windows[i]++
					return netenv.LinkCounts{}, true
				}
			}
			c, err := Run(t.Context(), cfg, tc.family, "v-test")
			if err != nil || c.Status != result.Pass || c.Path != (result.Path{Node: "node.example", Family: tc.family, Protocol: "tcp"}) {
				t.Fatalf("Run = %+v, %v", c, err)
			}
			if c.Params["source_class"] != "mlab" || c.Params["country"] != "ZZ" || c.Params["city"] != nil ||
				c.Node.NDT7.Upload.UUID != "upload-example" || *metric(t, c, "upload.goodput").Value != 6.5536 {
				t.Fatalf("source, location or upload lost: %+v", c)
			}
			if !slices.Equal(windows, []int{2, 2}) {
				t.Errorf("interface reads per transfer %v", windows)
			}
			want := []string{tc.network + " locate.example:443"}
			if tc.fallback {
				want = append(want, "tcp locate.example:443")
			}
			want = append(want, tc.network+" node.example:443", tc.network+" node.example:443")
			close(calls)
			var got []string
			for call := range calls {
				got = append(got, call)
			}
			if !slices.Equal(got, want) {
				t.Errorf("dials %v, want %v", got, want)
			}
			b, _ := json.Marshal(c)
			if strings.Contains(string(b), "192.0.2.99") || strings.Contains(string(b), "access_token") {
				t.Error("client address or signed URL in result")
			}
		})
	}
}

func TestRunCustom(t *testing.T) {
	for _, tc := range []struct {
		mode      string
		status    result.Status
		downLower bool
		missingUp string
	}{
		{"normal", result.Pass, false, ""},
		{"no server count", result.Warn, false, "ndt7.inference.no_server_count"},
		{"byte limit", result.Warn, true, "ndt7.inference.no_server_count"},
		{"broken download", result.Warn, true, ""},
		{"upload refused", result.Warn, false, "ndt7.inference.failed"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			handler := transferHandler(t, tc.mode)
			dial := serveMem(t, nil, func(w http.ResponseWriter, r *http.Request) {
				if tc.mode == "upload refused" && r.URL.Path == uploadPath {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				handler(w, r)
			})
			cfg := Config{ServerURL: "ws://node.example", options: Options{Dial: dial}, lagPeriod: time.Hour, cpuMax: 2,
				find: func(context.Context, Options, string) ([]Target, error) {
					t.Fatal("Locate called for custom origin")
					return nil, nil
				}}
			if tc.mode == "byte limit" {
				cfg.options.Bytes = 4096
			}
			c, err := Run(t.Context(), cfg, "ipv4", "v-test")
			if err != nil || c.Status != tc.status || c.Params["source_class"] != "custom" || c.Path.Node != "node.example" {
				t.Fatalf("Run = %+v, %v", c, err)
			}
			if m := metric(t, c, "download.goodput"); m.AtLeast != tc.downLower || *m.Value <= 0 {
				t.Errorf("download %+v", m)
			}
			if tc.missingUp != "" {
				if hasMetric(c, "upload.goodput") || hasMetric(c, "upload.bytes") || hasMetric(c, "upload.duration") || !hasMessage(c.Inferences, tc.missingUp) {
					t.Errorf("missing upload: %+v", c)
				}
			} else if m := metric(t, c, "upload.goodput"); m.AtLeast || *m.Value <= 0 {
				t.Errorf("upload %+v", m)
			}
		})
	}
}

func TestRunLocateFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		key  string
		want int32
	}{
		{"no capacity", 204, "ndt7.error.no_capacity", 1},
		{"HTTP error", 503, "ndt7.error.locate", 1},
		{"bad list", 200, "ndt7.error.locate", 1},
		{"TLS error", 0, "ndt7.error.locate", 1},
		{"no route", 0, "ndt7.error.locate_unreachable", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var serverTLS, clientTLS *tls.Config
			if tc.name == "TLS error" {
				serverTLS, clientTLS = tlsConfigs(t)
			}
			mem := serveMem(t, serverTLS, func(w http.ResponseWriter, _ *http.Request) {
				if tc.code != 0 {
					w.WriteHeader(tc.code)
				}
			})
			var dials atomic.Int32
			cfg := Config{locateURL: "http://locate.example", options: Options{TLS: clientTLS, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dials.Add(1)
				if tc.name == "no route" {
					return nil, errors.New("no route")
				}
				return mem(ctx, network, addr)
			}}}
			if tc.name == "TLS error" {
				cfg.locateURL = "https://other.example"
			}
			c, err := Run(t.Context(), cfg, "ipv4", "v-test")
			if err != nil || c.Status != result.Error || c.Error == nil || c.Error.Key != tc.key || dials.Load() != tc.want {
				t.Fatalf("Run = %+v, %v, dials %d", c, err, dials.Load())
			}
		})
	}
}

func TestRunAllRefused(t *testing.T) {
	server, client := tlsConfigs(t)
	var attempts atomic.Int32
	dial := serveMem(t, server, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/locate" {
			var entries []map[string]any
			for i := range 4 {
				e := listing("node.example")
				e["urls"].(map[string]string)["wss://"+downloadPath] = fmt.Sprintf("wss://node.example/%d%s?%s", i, downloadPath, signedQuery)
				entries = append(entries, e)
			}
			json.NewEncoder(w).Encode(map[string]any{"results": entries})
			return
		}
		if r.URL.RawQuery != signedQuery {
			t.Error("unsigned candidate")
		}
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	cfg := Config{locateURL: "https://locate.example/locate", options: Options{Dial: dial, TLS: client}}
	c, err := Run(t.Context(), cfg, "ipv4", "v-test")
	if err != nil || c.Status != result.Error || c.Error == nil || c.Error.Key != "ndt7.error.refused_many" || attempts.Load() != 4 {
		t.Fatalf("Run = %+v, %v, attempts %d", c, err, attempts.Load())
	}
	b, _ := json.Marshal(c)
	if !strings.Contains(c.Error.Params["first_cause"].(string), "403") || !strings.Contains(c.Error.Params["cause"].(string), "429") ||
		strings.Contains(string(b), "access_token") || strings.Contains(string(b), "test%2Ftoken") {
		t.Fatalf("refusal diagnostics: %s", b)
	}
}

func TestRunInterrupted(t *testing.T) {
	base := runtime.NumGoroutine()
	for _, stage := range []string{"locate", "download", "upload"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg := Config{ServerURL: "ws://node.example", lagPeriod: time.Hour}
			if stage == "locate" {
				cfg.ServerURL, cfg.locateURL = "", "http://locate.example"
				cfg.options.Dial = serveMem(t, nil, func(_ http.ResponseWriter, r *http.Request) {
					cancel()
					<-r.Context().Done()
				})
			} else {
				cfg.options.Dial = serveMem(t, nil, wsHandler(t, func(serverCtx context.Context, ws *websocket.Conn, path string) {
					if path == downloadPath {
						if stage == "upload" {
							writePayload(serverCtx, ws, 2*minMessage)
							ws.Close(websocket.StatusNormalClosure, "")
							return
						}
						ws.CloseRead(serverCtx)
						ws.Ping(serverCtx)
					} else {
						ws.Read(serverCtx)
					}
					cancel()
				}))
			}
			c, err := Run(progress.With(ctx, func(progress.Event) {}), cfg, "ipv4", "v-test")
			want := result.Invalid
			if stage == "upload" {
				want = result.Warn
			}
			if err != nil || c.Status != want || !hasMessage(c.Warnings, "ndt7.warning.interrupted") || c.Error != nil {
				t.Fatalf("Run = %+v, %v", c, err)
			}
			if hasMetric(c, "download.goodput") != (stage == "upload") || len(c.Inferences) != 0 {
				t.Errorf("unexpected measurements or inferences on interruption: %+v", c)
			}
		})
	}
	waitGoroutines(t, base)
}

func TestRunRates(t *testing.T) {
	base := runtime.NumGoroutine()
	synctest.Test(t, func(t *testing.T) {
		dial := serveMem(t, nil, wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
			if path == downloadPath {
				time.Sleep(250 * time.Millisecond)
				ws.Write(ctx, websocket.MessageBinary, make([]byte, 1024))
				time.Sleep(time.Second)
				ws.Write(ctx, websocket.MessageBinary, make([]byte, 1024))
			} else {
				ws.Read(ctx)
				time.Sleep(1250 * time.Millisecond)
				ws.Write(ctx, websocket.MessageText, []byte(reportedUpload))
			}
			time.Sleep(time.Second)
			ws.Close(websocket.StatusNormalClosure, "")
		}))
		cfg := Config{ServerURL: "ws://node.example", options: Options{Dial: dial}, lagPeriod: time.Hour, cpuMax: 2}
		var events []progress.Event
		with := progress.With(t.Context(), func(e progress.Event) { events = append(events, e) })
		var without []byte
		for i, ctx := range []context.Context{t.Context(), with} {
			c, err := Run(ctx, cfg, "ipv6", "test")
			if err != nil || c.Status != result.Pass {
				t.Fatalf("Run: %+v, %v", c, err)
			}
			if runtime.GOOS == "windows" {
				// The Windows handshake timer uses QPC, outside synctest's clock.
				for _, m := range c.Metrics {
					if strings.Contains(m.ID, "handshake.rtt") {
						*m.Value = 0
					}
				}
			}
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				without = b
			} else if !bytes.Equal(b, without) {
				t.Fatalf("without progress: %s\nwith progress: %s", without, b)
			}
		}
		want := []progress.Event{
			{Kind: progress.Rate, Check: ID, Family: "ipv6", Direction: "download", BitsPerSecond: 1024 * 8 / 0.75},
			{Kind: progress.Rate, Check: ID, Family: "ipv6", Direction: "download", BitsPerSecond: 2048 * 8 / 1.75},
			{Kind: progress.Rate, Check: ID, Family: "ipv6", Direction: "upload", BitsPerSecond: 8192 * 8 / 0.01},
		}
		if !reflect.DeepEqual(events, want) {
			t.Fatalf("rate events %+v, want %+v", events, want)
		}
	})
	waitGoroutines(t, base)
}

// The peer withholds its closing handshake until the final counter sample.
func TestSamplingEndsWithPayload(t *testing.T) {
	const limit = 4096
	ends := []chan struct{}{make(chan struct{}), make(chan struct{})}
	mem := serveMem(t, nil, wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
		end := ends[0]
		if path == downloadPath {
			writePayload(ctx, ws, limit)
		} else {
			end = ends[1]
			ws.Read(ctx)
		}
		select {
		case <-end:
		case <-ctx.Done():
			t.Error("transfer sample stayed open during WebSocket close")
			return
		}
		if code := websocket.CloseStatus(drain(ctx, ws)); code != websocket.StatusNormalClosure {
			t.Errorf("close after sampling %s: %v", path, code)
		}
	}))
	next := 0
	cfg := Config{ServerURL: "ws://node.example", options: Options{Dial: mem, Bytes: limit}}
	cfg.link = func(context.Context, string) traffic.Reader {
		end := ends[next]
		next++
		first := true
		return func() (netenv.LinkCounts, bool) {
			if !first {
				close(end)
			}
			first = false
			return netenv.LinkCounts{}, true
		}
	}
	c, err := Run(t.Context(), cfg, "ipv4", "v-test")
	if err != nil || c.Status != result.Warn || next != 2 {
		t.Fatalf("Run = %+v, %v, sampling windows %d", c, err, next)
	}
}

func TestInvalidConfig(t *testing.T) {
	for _, tc := range []struct {
		cfg    Config
		family string
	}{
		{Config{}, "ipv5"},
		{Config{DialTimeout: -time.Second}, "ipv4"},
		{Config{ServerURL: "wss://node.example?" + signedQuery}, "ipv6"},
	} {
		tc.cfg.options.Dial = func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("invalid config dialed")
			return nil, nil
		}
		if _, err := Run(t.Context(), tc.cfg, tc.family, "v-test"); err == nil || strings.Contains(err.Error(), "access_token") {
			t.Errorf("invalid config error %v", err)
		}
	}
}
