package ndt7

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/coder/websocket"
)

func target(host string) Target {
	return Target{Hostname: host, Download: "ws://" + host + downloadPath, Upload: "ws://" + host + uploadPath}
}

func fixed(targets ...Target) func(context.Context) ([]Target, error) {
	return func(context.Context) ([]Target, error) { return targets, nil }
}

func wsHandler(t *testing.T, test func(context.Context, *websocket.Conn, string)) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}})
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		defer ws.CloseNow()
		ws.SetReadLimit(maxMessage) // the most ndt7 allows, as a real server takes; the library's default is 32 KiB
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		test(ctx, ws, r.URL.Path)
	}
}

func drain(ctx context.Context, ws *websocket.Conn) error {
	for {
		_, r, err := ws.Reader(ctx)
		if err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, r); err != nil {
			return err
		}
	}
}

func tlsConfigs(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"node.example", "locate.example"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			NextProtos: []string{"h2", "http/1.1"}},
		&tls.Config{RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}}
}

func TestMeasureLocatedServer(t *testing.T) {
	serverTLS, clientTLS := tlsConfigs(t)
	serverTLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		for _, proto := range hello.SupportedProtos {
			if proto != "http/1.1" {
				t.Errorf("offered ALPN %q", proto)
			}
		}
		return nil, nil
	}
	const ua = "test-agent/1"
	test := wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
		if path == downloadPath {
			ws.CloseRead(ctx)
			if err := ws.Ping(ctx); err != nil {
				t.Errorf("download ping: %v", err)
				return
			}
			ws.Write(ctx, websocket.MessageText, []byte(specSample))
			ws.Write(ctx, websocket.MessageBinary, make([]byte, 8192))
			ws.Write(ctx, websocket.MessageText, []byte(`{"TCPInfo":{"BytesReceived":8192}}`))
			ws.Write(ctx, websocket.MessageText, bytes.Repeat([]byte(" "), maxJSON+1))
			ws.Write(ctx, websocket.MessageText, []byte("{"))
			ws.Close(websocket.StatusNormalClosure, "done")
			return
		}
		if _, _, err := ws.Read(ctx); err != nil {
			t.Errorf("first upload message: %v", err)
			return
		}
		done := make(chan error, 1)
		go func() { done <- drain(ctx, ws) }()
		if err := ws.Ping(ctx); err != nil {
			t.Errorf("upload ping: %v", err)
		}
		ws.Write(ctx, websocket.MessageText, []byte(`{"ConnectionInfo":{"UUID":"test-upload"},"TCPInfo":{"BytesReceived":8192,"ElapsedTime":10000}}`))
		ws.Close(websocket.StatusNormalClosure, "done")
		<-done
	})
	dial := serveMem(t, serverTLS, func(w http.ResponseWriter, r *http.Request) {
		alpn := r.TLS.NegotiatedProtocol
		if r.UserAgent() != ua || r.Proto != "HTTP/1.1" || (alpn != "" && alpn != "http/1.1") {
			t.Errorf("user agent %q, HTTP %s, ALPN %q", r.UserAgent(), r.Proto, r.TLS.NegotiatedProtocol)
		}
		if r.URL.Path == "/locate" {
			json.NewEncoder(w).Encode(map[string]any{"results": []any{listing("node.example")}})
			return
		}
		if r.URL.RawQuery != signedQuery || r.Header.Get("Sec-WebSocket-Extensions") != "" ||
			r.Header.Get("Sec-WebSocket-Protocol") != Subprotocol {
			t.Errorf("upgrade: %s, %v", r.URL, r.Header)
		}
		test(w, r)
	})
	var calls atomic.Int32
	o := Options{UserAgent: ua, TLS: clientTLS, Duration: 500 * time.Millisecond, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls.Add(1)
		return dial(ctx, network, addr)
	}}
	start := time.Now()
	p, err := Measure(t.Context(), o, func(ctx context.Context) ([]Target, error) {
		return Locate(ctx, o, "https://locate.example/locate")
	})
	if err != nil || p.Target.Hostname != "node.example" || p.Rejected != 0 || calls.Load() != 3 {
		t.Fatalf("target = %+v, rejected %d, dials %d, err %v", p.Target, p.Rejected, calls.Load(), err)
	}
	for _, r := range []Result{p.Download, p.Upload} {
		if r.Err != nil || r.Handshake.Before(start) || r.ConnectRTT <= 0 {
			t.Errorf("direction: %+v", r)
		}
	}
	d, u := p.Download, p.Upload
	if d.Bytes != 8192 || d.First <= 0 || d.Last <= d.First || d.UUID != "test-id" || d.OversizedText != 1 ||
		d.LastMeasurement == nil || d.LastMeasurement.TCPInfo == nil || d.LastMeasurement.TCPInfo.BytesReceived != (Int53{8192, true}) {
		t.Errorf("download: %+v", d)
	}
	if u.Bytes < 8192 || u.UUID != "test-upload" {
		t.Errorf("upload: %+v", u)
	}
	c := (observations{pair: p}).check()
	if c.Status != result.Pass || *metric(t, c, "download.goodput").Value <= 0 || *metric(t, c, "upload.goodput").Value != 6.5536 {
		t.Errorf("measured check: %+v", c)
	}
	if !slices.Equal(clientTLS.NextProtos, []string{"h2", "http/1.1"}) {
		t.Errorf("caller TLS config changed: %v", clientTLS.NextProtos)
	}
}

func TestConnectRTTUsesConnectedAddress(t *testing.T) {
	mem := serveMem(t, nil, wsHandler(t, func(_ context.Context, ws *websocket.Conn, _ string) {
		ws.Close(websocket.StatusNormalClosure, "")
	}))
	var overlap time.Duration
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		trace := httptrace.ContextClientTrace(ctx)
		if trace == nil || trace.ConnectStart == nil {
			return nil, errors.New("missing connect trace")
		}
		c, err := mem(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		trace.ConnectStart(network, c.RemoteAddr().String())
		start := clock.Now()
		time.Sleep(10 * time.Millisecond)
		overlap = clock.Since(start)
		trace.ConnectStart(network, "[2001:db8::2]:80")
		return c, nil
	}
	r := direction(t.Context(), Options{Dial: dial}.limits(), target("node.example").Download, false)
	if r.End != EndServer || r.ConnectRTT < overlap {
		t.Errorf("connect RTT %v, want at least %v; end %v, error %v", r.ConnectRTT, overlap, r.End, r.Err)
	}
}

func TestByteLimitsAndUploadSizes(t *testing.T) {
	const budget = 17*8192 + 2*16384 + 37
	sizes := make(chan []int, 1)
	closeCode := make(chan websocket.StatusCode, 1)
	dial := serveMem(t, nil, wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
		if path == downloadPath {
			ws.Write(ctx, websocket.MessageBinary, make([]byte, budget+500))
			closeCode <- websocket.CloseStatus(drain(ctx, ws))
			return
		}
		defer close(sizes)
		var lens []int
		var first []byte
		for {
			kind, data, err := ws.Read(ctx)
			if err != nil {
				if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
					t.Errorf("upload close: %v", err)
				}
				sizes <- lens
				return
			}
			if first == nil {
				first = data
				if bytes.Equal(first, bytes.Repeat(first[:1], len(first))) {
					t.Error("constant upload payload")
				}
			}
			n := min(len(first), len(data))
			if kind != websocket.MessageBinary || !bytes.Equal(first[:n], data[:n]) {
				t.Error("unexpected upload message or payload")
			}
			lens = append(lens, len(data))
		}
	}))
	p, err := Measure(t.Context(), Options{Dial: dial, Bytes: budget}, fixed(target("node.example")))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []Result{p.Download, p.Upload} {
		if r.End != EndBytes || r.Err != nil || r.Bytes != budget || r.LastMeasurement != nil {
			t.Fatalf("byte-limited direction: %+v", r)
		}
	}
	if p.Download.Last <= p.Download.First {
		t.Errorf("download payload span %v", p.Download.Last-p.Download.First)
	}
	if code := <-closeCode; code != websocket.StatusNormalClosure {
		t.Errorf("download close = %v", code)
	}
	got := <-sizes
	want := slices.Repeat([]int{8192}, 17)
	want = append(want, 16384, 16384+37-1024, 1024)
	if !slices.Equal(got, want) {
		t.Errorf("upload sizes = %v, want %v", got, want)
	}
}

func TestUploadSizeCeiling(t *testing.T) {
	const left = 4 * maxMessage
	for _, tc := range []struct{ current, sent, want int64 }{
		{8192, 8192 * 16, 8192},
		{8192, 8192 * 17, 16384},
		{maxMessage / 2, maxMessage * 10, maxMessage},
		{maxMessage, maxMessage * 20, maxMessage},
	} {
		if got := nextUploadSize(tc.current, tc.sent, left); got != tc.want {
			t.Errorf("size %d, sent %d: next %d, want %d", tc.current, tc.sent, got, tc.want)
		}
	}
}

func TestDurationSendsNormalClose(t *testing.T) {
	codes := make(chan websocket.StatusCode, 2)
	dial := serveMem(t, nil, wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
		codes <- websocket.CloseStatus(drain(ctx, ws))
	}))
	const duration = 100 * time.Millisecond
	p, err := Measure(t.Context(), Options{Dial: dial, Duration: duration}, fixed(target("node.example")))
	if err != nil || p.Download.End != EndDuration || p.Upload.End != EndDuration ||
		p.Upload.Handshake.Sub(p.Download.Handshake) < duration || time.Since(p.Upload.Handshake) < duration {
		t.Fatalf("duration: %+v, %v", p, err)
	}
	for range 2 {
		if code := <-codes; code != websocket.StatusNormalClosure {
			t.Errorf("close = %v", code)
		}
	}
}

func TestReceiveMessageLimits(t *testing.T) {
	data := make([]byte, maxMessage+1)
	for _, tc := range []struct {
		name string
		size int
		end  End
	}{
		{"maximum", maxMessage, EndServer},
		{"too small", minMessage - 1, EndError},
		{"too large", maxMessage + 1, EndError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial := serveMem(t, nil, wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
				if path == downloadPath {
					if tc.end == EndServer {
						sample := append([]byte(specSample), bytes.Repeat([]byte(" "), maxJSON-len(specSample))...)
						ws.Write(ctx, websocket.MessageText, sample)
						ws.Write(ctx, websocket.MessageText, data)
					}
					ws.Write(ctx, websocket.MessageBinary, data[:tc.size])
				}
				ws.Close(websocket.StatusNormalClosure, "")
			}))
			p, err := Measure(t.Context(), Options{Dial: dial}, fixed(target("node.example")))
			if err != nil || p.Download.End != tc.end || p.Rejected != 0 {
				t.Fatalf("message bounds: %+v, %v", p, err)
			}
			if tc.end == EndServer && (p.Download.Bytes != maxMessage || p.Download.OversizedText != 1 || p.Download.UUID != "test-id") {
				t.Errorf("legal binary or oversized text: %+v", p.Download)
			}
		})
	}
}

func TestBudgetBelowOneUploadMessage(t *testing.T) {
	dial := serveMem(t, nil, wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
		if path == downloadPath {
			ws.Write(ctx, websocket.MessageBinary, make([]byte, minMessage))
		}
		kind, _, err := ws.Reader(ctx)
		if err == nil || websocket.CloseStatus(err) != websocket.StatusNormalClosure {
			t.Errorf("expected close, got message %v, error %v", kind, err)
		}
	}))
	p, err := Measure(t.Context(), Options{Dial: dial, Bytes: minMessage - 1}, fixed(target("node.example")))
	if err != nil || p.Download.End != EndBytes || p.Download.Bytes != minMessage-1 ||
		p.Upload.End != EndBytes || p.Upload.Bytes != 0 {
		t.Errorf("sub-message budget: %+v, %v", p, err)
	}
}

func TestCandidateRefusals(t *testing.T) {
	good := wsHandler(t, func(_ context.Context, ws *websocket.Conn, _ string) {
		ws.Close(websocket.StatusNormalClosure, "")
	})
	dial := serveMem(t, nil, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "denied.example":
			w.WriteHeader(http.StatusForbidden)
		case "protocol.example", "missing.example":
			if r.Host == "protocol.example" {
				w.Header().Set("Sec-WebSocket-Protocol", "unexpected")
			}
			ws, err := websocket.Accept(w, r, nil)
			if err == nil {
				ws.CloseNow()
			}
		case "redirect.example":
			http.Redirect(w, r, "http://good.example"+r.URL.Path, http.StatusFound)
		default:
			good(w, r)
		}
	})
	o := Options{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "offline.example:") {
			return nil, errors.New("offline")
		}
		return dial(ctx, network, addr)
	}}
	for _, bad := range []string{"denied", "protocol", "missing", "offline", "redirect"} {
		t.Run(bad, func(t *testing.T) {
			p, err := Measure(t.Context(), o, fixed(target(bad+".example"), target("good.example")))
			if err != nil || p.Target.Hostname != "good.example" || p.Rejected != 1 ||
				p.Download.End != EndServer || p.Upload.End != EndServer {
				t.Fatalf("retry: %+v, %v", p, err)
			}
		})
	}
	p, err := Measure(t.Context(), o, fixed(target("denied.example"), target("missing.example"),
		target("protocol.example"), target("offline.example"), target("good.example")))
	if err == nil || p.Rejected != 4 || p.Target.Hostname != "" {
		t.Errorf("all refused: %+v, %v", p, err)
	}
}

func TestTLSRefusalTriesNext(t *testing.T) {
	server, client := tlsConfigs(t)
	dial := serveMem(t, server, transferHandler(t, "normal"))
	bad, _ := TargetFromURL("wss://wrong-name.example")
	good, _ := TargetFromURL("wss://node.example")
	p, err := Measure(t.Context(), Options{Dial: dial, TLS: client, Duration: 300 * time.Millisecond}, fixed(bad, good))
	if err != nil || p.Rejected != 1 || p.Target != good {
		t.Fatalf("TLS refusal: %+v, %v", p, err)
	}
	c := (observations{pair: p}).check()
	if c.Status != result.Pass || !hasMetric(c, "download.goodput") || !hasMetric(c, "upload.goodput") {
		t.Errorf("accepted candidate: %+v", c)
	}
}

func TestUpgradeTimeoutTriesNext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 100 * time.Millisecond
		start := time.Now()
		good := wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
			if path == downloadPath {
				if elapsed := time.Since(start); elapsed != timeout {
					t.Errorf("next candidate reached after %v, want %v", elapsed, timeout)
				}
				time.Sleep(2 * timeout)
				ws.Write(ctx, websocket.MessageBinary, make([]byte, minMessage))
			}
			ws.Close(websocket.StatusNormalClosure, "")
		})
		dial := serveMem(t, nil, func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "silent.example" {
				<-r.Context().Done()
				return
			}
			good(w, r)
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		next := target("next.example")
		p, err := Measure(ctx, Options{Dial: dial, requestTimeout: timeout}, fixed(target("silent.example"), next))
		if err != nil || ctx.Err() != nil || p.Rejected != 1 || !errors.Is(p.firstRejection, context.DeadlineExceeded) ||
			p.Target != next || p.Download.Bytes != minMessage || p.Upload.Handshake.IsZero() {
			t.Fatalf("upgrade fallback: %+v, %v", p, err)
		}
	})
}

func TestRefreshBeforeNextCandidate(t *testing.T) {
	now := time.Now()
	t1, t2 := target("first.example"), target("second.example")
	t2.Download += "?token=expired"
	good := wsHandler(t, func(_ context.Context, ws *websocket.Conn, _ string) {
		ws.Close(websocket.StatusNormalClosure, "")
	})
	dial := serveMem(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "second.example" || r.URL.RawQuery != "token=fresh" {
			t.Errorf("unexpected request %s%s", r.Host, r.URL)
		}
		good(w, r)
	})
	var elapsed atomic.Int64
	o := Options{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "first.example:80" {
			elapsed.Add(int64(56 * time.Second))
			return nil, errors.New("refused")
		}
		return dial(ctx, network, addr)
	}}
	calls := 0
	find := func(context.Context) ([]Target, error) {
		calls++
		if calls == 1 {
			return []Target{t1, t2}, nil
		}
		t1.Download += "?token=renewed"
		fresh := target("second.example")
		fresh.Download += "?token=fresh"
		fresh.Upload += "?token=fresh"
		return []Target{t1, fresh}, nil
	}
	p, err := measure(t.Context(), o, find, func() time.Time { return now.Add(time.Duration(elapsed.Load())) })
	if err != nil || calls != 2 || p.Rejected != 1 || p.Target.Hostname != "second.example" {
		t.Fatalf("refresh: %+v, %v, find called %d times", p, err, calls)
	}
}

func TestFindErrors(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected dial")
		return nil, net.ErrClosed
	}
	for _, want := range []error{ErrNoCapacity, errors.New("discovery failed")} {
		p, err := Measure(t.Context(), Options{Dial: dial}, func(context.Context) ([]Target, error) { return nil, want })
		if err != want || p.Rejected != 0 {
			t.Errorf("find failure: %+v, %v", p, err)
		}
	}
	if _, err := Measure(t.Context(), Options{Dial: dial}, fixed()); err == nil {
		t.Error("accepted empty candidate list")
	}
	if _, err := Measure(t.Context(), Options{}, fixed(target("node.example"))); err == nil {
		t.Error("accepted a missing dialer")
	}
}

func TestDirectionErrorsStayOnTarget(t *testing.T) {
	for _, mode := range []string{"abrupt download", "binary on upload", "upload refused", "peer error"} {
		t.Run(mode, func(t *testing.T) {
			test := wsHandler(t, func(ctx context.Context, ws *websocket.Conn, path string) {
				switch {
				case path == downloadPath && mode == "abrupt download":
					ws.Write(ctx, websocket.MessageBinary, make([]byte, 1024))
				case path == uploadPath && mode == "binary on upload":
					ws.Write(ctx, websocket.MessageBinary, make([]byte, 1024))
					drain(ctx, ws)
				case path == uploadPath && mode == "peer error":
					ws.Close(websocket.StatusInternalError, "test error")
				default:
					ws.Close(websocket.StatusNormalClosure, "")
				}
			})
			dial := serveMem(t, nil, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == uploadPath && mode == "upload refused" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				test(w, r)
			})
			p, err := Measure(t.Context(), Options{Dial: dial}, fixed(target("first.example"), target("second.example")))
			if err != nil || p.Target.Hostname != "first.example" || p.Rejected != 0 {
				t.Fatalf("direction error retried: %+v, %v", p, err)
			}
			failed, other := p.Upload, p.Download
			if mode == "abrupt download" {
				failed, other = p.Download, p.Upload
				if failed.Bytes != 1024 {
					t.Errorf("lost partial result: %d bytes", failed.Bytes)
				}
			}
			if failed.End != EndError || failed.Err == nil || other.End != EndServer {
				t.Errorf("end reasons: %+v", p)
			}
			if mode == "upload refused" && failed.ConnectRTT <= 0 {
				t.Error("missing TCP connect time on refused upgrade")
			}
			if mode == "peer error" && websocket.CloseStatus(failed.Err) != websocket.StatusInternalError {
				t.Errorf("lost peer close code: %v", failed.Err)
			}
		})
	}
}

func waitGoroutines(t *testing.T, base int) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(until) {
			b := make([]byte, 1<<16)
			t.Fatalf("goroutines before %d, after %d\n%s", base, runtime.NumGoroutine(), b[:runtime.Stack(b, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCancellationReleasesConnections(t *testing.T) {
	base := runtime.NumGoroutine()
	for _, stage := range []string{"dial", "download", "upload", "closing"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ready := make(chan struct{})
			dial := serveMem(t, nil, wsHandler(t, func(serverCtx context.Context, ws *websocket.Conn, path string) {
				if stage == "upload" && path == downloadPath {
					ws.Close(websocket.StatusNormalClosure, "")
					return
				}
				if path == downloadPath {
					ws.Write(serverCtx, websocket.MessageBinary, make([]byte, 1024))
				} else {
					ws.Read(serverCtx)
				}
				close(ready)
				<-serverCtx.Done()
			}))
			o := Options{Dial: dial}
			if stage == "dial" {
				o.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(ready)
					<-ctx.Done()
					return nil, ctx.Err()
				}
			}
			if stage == "closing" {
				o.Bytes = 1024
			}
			type outcome struct {
				p   Pair
				err error
			}
			done := make(chan outcome, 1)
			go func() {
				p, err := Measure(ctx, o, fixed(target("node.example")))
				done <- outcome{p, err}
			}()
			select {
			case <-ready:
			case <-time.After(3 * time.Second):
				t.Fatal("test did not reach " + stage)
			}
			cancel()
			select {
			case got := <-done:
				r := got.p.Download
				if stage == "upload" {
					r = got.p.Upload
				}
				if r.End != EndCanceled || !errors.Is(r.Err, context.Canceled) || got.p.Rejected != 0 ||
					(stage == "dial") != errors.Is(got.err, context.Canceled) {
					t.Errorf("canceled %s: %+v, %v", stage, got.p, got.err)
				}
			case <-time.After(time.Second):
				t.Fatal("cancellation took over one second")
			}
		})
	}
	waitGoroutines(t, base)
}

func TestUnansweredCloseIsBounded(t *testing.T) {
	test := wsHandler(t, func(ctx context.Context, ws *websocket.Conn, _ string) {
		ws.Write(ctx, websocket.MessageBinary, make([]byte, 1024))
		<-ctx.Done()
	})
	dial := serveMem(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == uploadPath {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		test(w, r)
	})
	start := time.Now()
	p, err := Measure(t.Context(), Options{Dial: dial, Bytes: 1024}, fixed(target("node.example")))
	elapsed := time.Since(start)
	if err != nil || p.Download.End != EndBytes || elapsed < closeWait || elapsed > closeWait+3*time.Second {
		t.Fatalf("unanswered close after %v: %+v, %v", elapsed, p, err)
	}
}
