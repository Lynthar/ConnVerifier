package ui

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/store"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

type testAPI struct {
	*server
	t *testing.T
}

const testHost = "127.0.0.1:9876"

func newAPI(t *testing.T) testAPI {
	t.Helper()
	t.Setenv(nodeclient.InviteEnv, "")
	dir := t.TempDir()
	s, err := newServer(t.Context(), Options{Lang: "en", Version: "test"}, "9876", filepath.Join(dir, "results"), filepath.Join(dir, "config", "invite"))
	if err != nil {
		t.Fatal(err)
	}
	return testAPI{s, t}
}

func inviteFor(label string) string {
	return (protocol.Invite{Label: label, Addrs: []string{"127.0.0.1:7443"}}).Encode()
}

func (a testAPI) request(ctx context.Context, method, path, body string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	r.Host = testHost
	r.Header.Set("Authorization", "Bearer "+a.token)
	return r
}

func (a testAPI) checkSecrets(h http.Header, body string) {
	a.t.Helper()
	var b bytes.Buffer
	h.Write(&b)
	for _, s := range []string{b.String(), body} {
		if strings.Contains(s, a.token) || strings.Contains(s, "cvi1_") {
			a.t.Fatal("response or log contains a credential")
		}
	}
}

func (a testAPI) send(r *http.Request, status int) *httptest.ResponseRecorder {
	a.t.Helper()
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	a.checkSecrets(w.Header(), w.Body.String())
	if w.Code != status {
		a.t.Fatalf("%s %s returned %d, want %d", r.Method, r.URL.Path, w.Code, status)
	}
	if status >= 400 {
		msg := decoded[map[string]string](a.t, w)
		if len(msg) != 1 || msg["error"] == "" || strings.HasPrefix(msg["error"], "ui.") {
			a.t.Fatalf("missing localized error for %s %s", r.Method, r.URL.Path)
		}
	}
	return w
}

func (a testAPI) call(method, path, body string, status int) *httptest.ResponseRecorder {
	a.t.Helper()
	ctx, cancel := context.WithTimeout(a.t.Context(), 5*time.Second)
	defer cancel()
	return a.send(a.request(ctx, method, path, body), status)
}

func decoded[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestRequestGuards(t *testing.T) {
	a := newAPI(t)
	for _, tt := range []struct {
		name, method, path, host, origin, site, auth string
		status                                       int
	}{
		{"foreign host", "GET", "/api/state", "elsewhere.example:9876", "", "", "valid", 403},
		{"foreign host before token", "GET", "/api/state", "elsewhere.example:9876", "", "", "", 403},
		{"wrong port", "GET", "/", "localhost:80", "", "", "", 403},
		{"static local", "GET", "/", testHost, "", "", "", 200},
		{"static head", "HEAD", "/static/index.html", testHost, "", "", "", 200},
		{"static post", "POST", "/", testHost, "", "", "valid", 405},
		{"post to asset", "POST", "/static/index.html", testHost, "", "", "", 405},
		{"same origin", "GET", "/api/state", testHost, "http://" + testHost, "same-origin", "valid", 200},
		{"localhost origin", "GET", "/api/state", "localhost:9876", "http://localhost:9876", "", "valid", 200},
		{"other spelling of host", "GET", "/api/state", testHost, "http://localhost:9876", "", "valid", 403},
		{"foreign origin", "GET", "/api/state", testHost, "https://elsewhere.example", "", "valid", 403},
		{"opaque origin before token", "GET", "/api/state", testHost, "null", "", "", 403},
		{"cross site", "GET", "/api/state", testHost, "", "cross-site", "valid", 403},
		{"same site", "GET", "/api/state", testHost, "", "same-site", "valid", 403},
		{"missing token", "GET", "/api/state", testHost, "", "", "", 401},
		{"wrong token", "GET", "/api/state", testHost, "", "", "Bearer wrong", 401},
		{"query token", "GET", "/api/state?t=" + a.token, testHost, "", "", "", 401},
		{"preflight", "OPTIONS", "/api/invite", testHost, "https://elsewhere.example", "cross-site", "", 405},
		{"unknown", "GET", "/api/missing", testHost, "", "", "valid", 404},
		{"wrong method", "POST", "/api/state", testHost, "", "", "valid", 405},
		{"text without token", "GET", "/api/text", testHost, "", "", "", 200},
		{"text wrong host", "GET", "/api/text", "elsewhere.example:9876", "", "", "", 403},
		{"text other origin", "GET", "/api/text", testHost, "https://elsewhere.example", "", "", 403},
		{"text same site", "GET", "/api/text", testHost, "", "same-site", "", 403},
		{"no run", "GET", "/api/run/events", testHost, "", "", "valid", 404},
		{"stop without a run", "POST", "/api/stop", testHost, "", "", "valid", 409},
		{"parent path", "GET", "/api/runs/../x", testHost, "", "", "valid", 404},
		{"encoded parent path", "GET", "/api/runs/%2e%2e%2fx/json", testHost, "", "", "valid", 404},
		{"unlisted", "GET", "/api/runs/20010101T010101Z-abcd", testHost, "", "", "valid", 404},
		{"windows wrong host", "GET", "/api/runs/20010101T010101Z-abcd/windows", "elsewhere.example:9876", "", "", "valid", 403},
		{"windows foreign origin", "GET", "/api/runs/20010101T010101Z-abcd/windows", testHost, "https://elsewhere.example", "", "valid", 403},
		{"windows without token", "GET", "/api/runs/20010101T010101Z-abcd/windows", testHost, "", "", "", 401},
		{"no unsaved result", "GET", "/api/runs/last", testHost, "", "", "valid", 404},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := testAPI{a.server, t}
			r := a.request(t.Context(), tt.method, tt.path, "")
			r.Host = tt.host
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			r.Header.Set("Sec-Fetch-Site", tt.site)
			if tt.auth != "valid" {
				r.Header.Set("Authorization", tt.auth)
			}
			if tt.method == "OPTIONS" {
				r.Header.Set("Access-Control-Request-Method", "PUT")
				r.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
			}
			w := a.send(r, tt.status)
			h := w.Header()
			if h.Get("Content-Security-Policy") != "default-src 'self'; frame-ancestors 'none'" ||
				h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" {
				t.Fatal("missing response protections")
			}
			if strings.HasPrefix(tt.path, "/api/") && h.Get("Cache-Control") != "no-store" {
				t.Fatal("cacheable API response")
			}
			for k := range h {
				if strings.HasPrefix(strings.ToLower(k), "access-control-") || k == "Set-Cookie" {
					t.Fatalf("unexpected header %s", k)
				}
			}
			if tt.method == "HEAD" && w.Body.Len() != 0 {
				t.Fatal("HEAD returned a body")
			}
		})
	}
}

func TestRequestObjects(t *testing.T) {
	a := newAPI(t)
	for _, body := range []string{
		`{"command":"check"}` + strings.Repeat(" ", maxBody),
		`{"command":"check"} {}`, `{"command":"check","node":"overridden"}`,
		`{"command":"check","duration_s":0}`, `{"command":"ports","mlab":false}`,
		`{"command":"capacity","clients":"12"}`, `{"command":"other"}`, "null", "[]", "{", "",
	} {
		a.call("POST", "/api/plan", body, 400)
	}
	for _, body := range []string{`{"invite":"invalid"}`, `{"invite":"x","extra":true}`, strings.Repeat(" ", maxBody+1)} {
		a.call("PUT", "/api/invite", body, 400)
	}
	a.call("POST", "/api/start", `{"plan_id":"x","extra":0}`, 400)
	a.call("POST", "/api/stop", strings.Repeat(" ", maxBody+1), 400)
}

func TestTextAndLanguage(t *testing.T) {
	a := newAPI(t)
	for _, lang := range []string{"en", "zh-CN"} {
		w := a.call("GET", "/api/text?lang="+lang, "", 200)
		got := decoded[map[string]string](t, w)
		cat := a.catalogs[lang]
		want := map[string]string{}
		for _, k := range cat.Keys() {
			if strings.HasPrefix(k, "ui.") || strings.HasPrefix(k, "status.") || strings.HasPrefix(k, "use.status.") {
				want[k] = cat.Text(k, nil)
			}
		}
		if !reflect.DeepEqual(got, want) || got["status.PASS"] == "" {
			t.Fatalf("incomplete %s catalog", lang)
		}
		state := decoded[map[string]any](t, a.call("GET", "/api/state?lang="+lang, "", 200))
		if state["lang"] != lang || state["node"] != nil || state["run"] != nil {
			t.Fatalf("initial state %v", state)
		}
	}
}

func TestServeLoopbackAndShutdown(t *testing.T) {
	dir := t.TempDir()
	for _, key := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "AppData", "LocalAppData"} {
		t.Setenv(key, dir)
	}
	t.Setenv(nodeclient.InviteEnv, "")
	baseline := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, Options{Lang: "en", Version: "loopback"}, func(address string) { ready <- address })
	}()
	var address string
	select {
	case address = <-ready:
	case err := <-done:
		t.Fatalf("Serve before ready: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not become ready")
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Path != "/" || u.RawQuery != "" {
		t.Fatal("unexpected ready address")
	}
	token, ok := strings.CutPrefix(u.Fragment, "t=")
	secret, err := base64.RawURLEncoding.DecodeString(token)
	if !ok || err != nil || len(secret) != 32 {
		t.Fatal("missing 32-byte token in the fragment")
	}
	u.Fragment, u.Path = "", "/api/state"
	r, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	tr := &http.Transport{DialContext: netx.Dialer(time.Second, 0).DialContext, DisableKeepAlives: true}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	var state struct{ Version string }
	if err != nil || resp.StatusCode != 200 || json.Unmarshal(data, &state) != nil || state.Version != "loopback" || bytes.Contains(data, []byte(token)) {
		t.Fatal("could not read state using the fragment token")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baseline {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("goroutines after Serve: %d, baseline %d\n%s", runtime.NumGoroutine(), baseline, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestComparison(t *testing.T) {
	a := newAPI(t)
	if v := decoded[report.CompareView](t, a.call("GET", "/api/compare", "", 200)); v.Empty == "" || len(v.Paths) != 0 || v.Header == "" {
		t.Fatalf("no results: %+v", v)
	}
	var checks []result.Check
	for _, pkg := range []string{"baseline", "load"} {
		data, err := os.ReadFile(filepath.Join("..", "probe", pkg, "testdata", "run.json"))
		if err != nil {
			t.Fatal(err)
		}
		var r result.Run
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		checks = append(checks, r.Checks...)
	}
	evening := time.Date(2026, 12, 14, 20, 0, 0, 0, time.FixedZone("UTC+8", 8*3600))
	for i, started := range []time.Time{evening, evening.Add(-6 * time.Hour)} {
		_, offset := started.Zone()
		run := result.Run{Schema: result.Schema, RunID: fmt.Sprintf("cmp%d", i), Started: started.UTC(), UTCOffsetS: &offset,
			Checks: checks, Uses: verdict.Uses(checks)}
		if _, err := store.Save(a.resultDir, run); err != nil {
			t.Fatal(err)
		}
	}
	v := decoded[report.CompareView](t, a.call("GET", "/api/compare", "", 200))
	if v.Empty != "" || len(v.Paths) != 1 || !strings.Contains(v.Paths[0].Runs, "1 at peak hours, 1 at other times") || len(v.Paths[0].Sections) == 0 {
		t.Fatalf("two runs: %+v", v)
	}
	a.call("POST", "/api/compare", "", 405)
}
