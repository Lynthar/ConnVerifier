package webload

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestLibreSpeedCustom(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		for _, suffix := range []string{".php", ""} {
			t.Run(scheme+"/garbage"+suffix, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var probes []string
					var down, up atomic.Int32
					o := serve(t, scheme, "tcp4", func(w http.ResponseWriter, r *http.Request) {
						path := r.URL.Path
						if r.Header.Get("Authorization") != "" {
							t.Error("LibreSpeed received credentials")
						}
						if r.UserAgent() != "connverifier/v-test" {
							t.Errorf("User-Agent %q", r.UserAgent())
						}
						switch {
						case r.URL.Query().Get("ckSize") == "4":
							probes = append(probes, path)
							if path != "/backend/garbage"+suffix {
								w.WriteHeader(404)
								return
							}
							w.WriteHeader(200)
							w.(http.Flusher).Flush()
							<-r.Context().Done()
						case path == "/backend/garbage"+suffix && r.URL.Query().Get("ckSize") == "100" && r.Method == "GET":
							down.Add(1)
							stream(w, r)
						case path == "/backend/empty"+suffix && r.Method == "POST" && r.URL.RawQuery == "":
							up.Add(1)
							if n, err := io.Copy(io.Discard, r.Body); err != nil || n != mb {
								t.Error("upload size")
							}
							time.Sleep(11 * time.Second)
						default:
							t.Errorf("unexpected request %s", r.URL)
							w.WriteHeader(404)
						}
					})
					c, err := RunLibreSpeed(t.Context(), LibreSpeedConfig{ServerURL: scheme + "://node.example/backend", options: o}, "ipv4", "v-test")
					if err != nil || c.Status != result.Pass || c.Path.Node != "node.example" || c.Params["source_class"] != "librespeed_custom" {
						t.Fatalf("check %+v, %v", c, err)
					}
					want := []string{"/backend/garbage.php"}
					if suffix == "" {
						want = append(want, "/backend/garbage")
					}
					if !slices.Equal(probes, want) || down.Load() != 6 || up.Load() != 3 {
						t.Errorf("probes %v, down %d up %d", probes, down.Load(), up.Load())
					}
					wantValue(t, c, "download.bytes", 6*2048)
					wantValue(t, c, "upload.bytes", 3*mb)
					if metric(c, "server.rtt.min") != nil || metric(c, "server.retrans") != nil {
						t.Error("unexpected server metrics")
					}
				})
			})
		}
	}
}

const publicList = `[
{"name":"Slow","server":"http://slow.example/backend","dlURL":"garbage.php","ulURL":"empty.php","pingURL":"empty.php"},
{"name":"Fast","sponsorName":"Example Sponsor","server":"http://fast.example/","dlURL":"backend/garbage.php","ulURL":"backend/empty.php","pingURL":"backend/ping.php","getIpURL":"getIP.php"},
{"server":"http://absent.example/","dlURL":"d","ulURL":"u","pingURL":"p"}
]`

func TestPublicSelection(t *testing.T) {
	var mu sync.Mutex
	pings := map[string]int{}
	o := serve(t, "http", "tcp6", func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "connverifier/v-test" {
			t.Errorf("User-Agent %q", r.UserAgent())
		}
		if r.Host == "list.example" {
			io.WriteString(w, publicList)
			return
		}
		if r.Method == "GET" && r.URL.RawQuery == "" && (r.Host == "slow.example" && r.URL.Path == "/backend/empty.php" || r.Host == "fast.example" && r.URL.Path == "/backend/ping.php") {
			mu.Lock()
			pings[r.Host]++
			i := pings[r.Host]
			mu.Unlock()
			switch {
			case r.Host == "slow.example":
				time.Sleep(30 * time.Millisecond)
			case i != 2:
				time.Sleep(75 * time.Millisecond)
			}
			return
		}
		if r.Host != "fast.example" {
			t.Errorf("selected %s", r.Host)
		}
		switch r.URL.Path {
		case "/backend/garbage.php":
			if r.URL.Query().Get("ckSize") != "100" {
				t.Error("bad size")
			}
			w.Write(make([]byte, 1024))
			w.(http.Flusher).Flush()
			time.Sleep(time.Millisecond)
			w.Write(make([]byte, 1024))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/backend/empty.php":
			io.Copy(io.Discard, r.Body)
			time.Sleep(10 * time.Millisecond)
		default:
			t.Errorf("unexpected endpoint %s", r.URL)
			w.WriteHeader(404)
		}
	})
	lookup := o.lookup
	o.lookup = func(ctx context.Context, n, h string) ([]netip.Addr, error) {
		if h == "absent.example" {
			return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
		}
		return lookup(ctx, n, h)
	}
	o.duration = 100 * time.Millisecond
	o.lagPeriod = time.Second
	c, err := RunLibreSpeed(t.Context(), LibreSpeedConfig{options: o}, "ipv6", "v-test")
	if err != nil || c.Status != result.Pass || c.Path.Node != "fast.example" || c.Params["server_name"] != "Fast" || c.Params["sponsor"] != "Example Sponsor" || c.Params["source_class"] != "librespeed_public" {
		t.Fatalf("selection %+v, %v", c, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if pings["slow.example"] != 3 || pings["fast.example"] != 3 || len(pings) != 2 {
		t.Errorf("pings %v", pings)
	}
}

func TestDiscoveryErrors(t *testing.T) {
	for _, tc := range []struct {
		name, body, key string
		code            int
	}{
		{"bad JSON", "[", "librespeed.error.list_json", 200}, {"object", "{}", "librespeed.error.list_json", 200},
		{"null", "null", "librespeed.error.list_json", 200}, {"too large", strings.Repeat(" ", listLimit) + "[]", "librespeed.error.list_size", 200},
		{"refused", "", "librespeed.error.list", 403}, {"no answer", publicList, "librespeed.error.no_server", 200},
		{"no address", publicList, "librespeed.error.no_address", 200}, {"one address, no answer", publicList, "librespeed.error.no_server", 200},
		{"empty", "[]", "librespeed.error.no_server", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				o := serve(t, "http", "tcp4", func(w http.ResponseWriter, r *http.Request) {
					if r.Host != "list.example" {
						<-r.Context().Done()
						return
					}
					w.WriteHeader(tc.code)
					io.WriteString(w, tc.body)
				})
				lookup := o.lookup
				o.lookup = func(ctx context.Context, n, h string) ([]netip.Addr, error) {
					if tc.name == "no address" || tc.name == "one address, no answer" && h != "fast.example" {
						return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
					}
					return lookup(ctx, n, h)
				}
				start := time.Now()
				c, err := RunLibreSpeed(t.Context(), LibreSpeedConfig{options: o}, "ipv4", "")
				if err != nil || c.Status != result.Error || c.Error == nil || c.Error.Key != tc.key {
					t.Errorf("check %+v, %v", c, err)
				}
				if tc.name == "no answer" && time.Since(start) != 6*time.Second+time.Millisecond {
					t.Errorf("three two-second ping deadlines: %s", time.Since(start))
				}
			})
		})
	}
	for _, raw := range []string{"ftp://node.example", "https:///backend", "http://node.example/backend?", "http://node.example/#fragment", "missing"} {
		if _, err := RunLibreSpeed(t.Context(), LibreSpeedConfig{ServerURL: raw}, "ipv4", ""); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestCustomProbeFailures(t *testing.T) {
	for _, code := range []int{404, 403} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var hits atomic.Int32
				o := serve(t, "http", "tcp4", func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(code) })
				c, err := RunLibreSpeed(t.Context(), LibreSpeedConfig{ServerURL: "http://node.example", options: o}, "ipv4", "")
				want := int32(1)
				if code == 404 {
					want = 2
				}
				if err != nil || c.Error == nil || c.Error.Key != "librespeed.error.backend" || hits.Load() != want {
					t.Errorf("check %+v hits %d, %v", c, hits.Load(), err)
				}
			})
		})
	}
}

func TestListPaths(t *testing.T) {
	s, err := parseList([]byte(publicList))
	if err != nil || len(s) != 3 {
		t.Fatal(s, err)
	}
	for _, e := range s[:2] {
		base := "http://" + e.host + "/backend/"
		if e.endpoints[0].down != base+"garbage.php?ckSize=100" || e.endpoints[0].up != base+"empty.php" {
			t.Errorf("endpoints %+v", e)
		}
	}
	if _, err := parseList([]byte(strings.Repeat(" ", listLimit) + "[]")); err == nil {
		t.Error("accepted an oversized list")
	}
}

func FuzzLibreSpeedList(f *testing.F) {
	for _, seed := range []string{publicList, "null", "[{}]", "[]", `[{"server":"//host/"}]`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		servers, err := parseList(b)
		if err != nil {
			return
		}
		for _, s := range servers {
			if s.host == "" || len(s.endpoints) != 1 {
				t.Fatalf("invalid server %+v", s)
			}
			for _, raw := range []string{s.endpoints[0].down, s.endpoints[0].up, s.endpoints[0].ping} {
				if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
					t.Fatal("invalid endpoint")
				}
			}
		}
	})
}
