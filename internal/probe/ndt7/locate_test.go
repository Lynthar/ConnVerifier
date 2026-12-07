package ndt7

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
)

func serveMem(t *testing.T, cfg *tls.Config, handler http.HandlerFunc) DialFunc {
	t.Helper()
	ln := memnet.NewListener()
	var listener net.Listener = ln
	if cfg != nil {
		listener = tls.NewListener(ln, cfg)
	}
	s := &http.Server{
		Handler:     handler,
		BaseContext: func(net.Listener) context.Context { return t.Context() },
		ErrorLog:    log.New(io.Discard, "", 0), // Some tests deliberately fail the TLS handshake.
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(listener) }()
	t.Cleanup(func() {
		s.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	})
	return ln.Dial
}

const signedQuery = "access_token=test%2Ftoken&index=2&locate_version=v2&metro_rank=1"

func listing(host string) map[string]any {
	return map[string]any{
		"machine": "machine.example", "hostname": host,
		"location": map[string]string{"city": "", "country": "ZZ"},
		"urls": map[string]string{
			"wss://" + downloadPath: "wss://" + host + downloadPath + "?" + signedQuery,
			"wss://" + uploadPath:   "wss://" + host + uploadPath + "?" + signedQuery,
		},
		"unknown": true,
	}
}

func TestLocate(t *testing.T) {
	var entries []map[string]any
	for _, path := range []string{downloadPath, uploadPath} {
		entry := listing("missing.example")
		delete(entry["urls"].(map[string]string), "wss://"+path)
		entries = append(entries, entry)
	}
	for _, raw := range []string{"/relative", "ws://node.example" + uploadPath, "wss:///no-host"} {
		entry := listing("missing.example")
		entry["urls"].(map[string]string)["wss://"+uploadPath] = raw
		entries = append(entries, entry)
	}
	for i := range 5 {
		entries = append(entries, listing(fmt.Sprintf("node%d.example", i)))
	}
	body, err := json.Marshal(map[string]any{"results": entries, "unknown": true})
	if err != nil {
		t.Fatal(err)
	}
	const ua = "test-agent/1"
	dial := serveMem(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/json" ||
			r.UserAgent() != ua || (r.URL.RawQuery != "") != (r.URL.Path == "/moved") {
			t.Errorf("unexpected Locate request: %s %s %v", r.Method, r.URL, r.Header)
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/moved?next=1", http.StatusFound)
		case "/moved":
			if r.URL.RawQuery != "next=1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Write(body)
		case "/valid":
			w.Write(body)
			io.WriteString(w, strings.Repeat(" ", maxJSON-len(body)))
		case "/oversized":
			w.Write(body)
			io.WriteString(w, strings.Repeat(" ", maxJSON-len(body)+1))
		case "/capacity":
			w.WriteHeader(http.StatusNoContent)
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/bad":
			io.WriteString(w, "{")
		case "/empty":
			io.WriteString(w, `{"results":[]}`)
		case "/incomplete":
			json.NewEncoder(w).Encode(map[string]any{"results": entries[:2]})
		}
	})
	for _, path := range []string{"valid", "redirect", "capacity", "forbidden", "bad", "oversized", "empty", "incomplete"} {
		t.Run(path, func(t *testing.T) {
			got, err := Locate(t.Context(), Options{Dial: dial, UserAgent: ua}, "http://locate.example/"+path)
			switch path {
			case "valid", "redirect":
				if err != nil || len(got) != 4 {
					t.Fatalf("Locate = %v, %v", got, err)
				}
				for i, target := range got {
					host := fmt.Sprintf("node%d.example", i)
					want := Target{Machine: "machine.example", Hostname: host, Country: "ZZ",
						Download: "wss://" + host + downloadPath + "?" + signedQuery,
						Upload:   "wss://" + host + uploadPath + "?" + signedQuery}
					if target != want {
						t.Errorf("target %d = %+v, want %+v", i, target, want)
					}
				}
			default:
				if err == nil || errors.Is(err, ErrNoCapacity) != (path == "capacity") {
					t.Errorf("Locate error = %v", err)
				}
			}
		})
	}
	if _, err := Locate(t.Context(), Options{}, "http://locate.example/valid"); err == nil {
		t.Error("Locate accepted a missing dialer")
	}
}

func TestLocateCancellation(t *testing.T) {
	reading := make(chan struct{})
	dial := serveMem(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(reading)
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Locate(ctx, Options{Dial: dial}, "http://locate.example/")
		done <- err
	}()
	select {
	case <-reading:
	case <-time.After(time.Second):
		t.Fatal("Locate did not reach the server")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Locate error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Locate cancellation took over one second")
	}
}

func TestLocateTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dial := serveMem(t, nil, func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		const timeout = 100 * time.Millisecond
		start := time.Now()
		_, err := Locate(ctx, Options{Dial: dial, requestTimeout: timeout}, "http://locate.example/")
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != timeout {
			t.Fatalf("unanswered Locate request took %v: %v", time.Since(start), err)
		}
	})
}

func TestTargetFromURL(t *testing.T) {
	for _, origin := range []string{"ws://node.example:8000", "wss://192.0.2.1", "wss://[2001:db8::1]:443"} {
		got, err := TargetFromURL(origin + "/")
		if err != nil || got.Download != origin+downloadPath || got.Upload != origin+uploadPath || got.Hostname == "" {
			t.Errorf("TargetFromURL(%q) = %+v, %v", origin, got, err)
		}
	}
	for _, raw := range []string{"", "node.example", "http://node.example", "ws:///path",
		"wss://node.example/path", "ws://node.example?x=1", "wss://node.example/#f", "ws://node.example:bad"} {
		if _, err := TargetFromURL(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}
