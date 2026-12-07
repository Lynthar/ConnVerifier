package webload

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestUploadChunks(t *testing.T) {
	for _, m := range []method{cloudflare, librespeed} {
		t.Run(m.id, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				scheme := "http"
				if m.id == CloudflareID {
					scheme = "https"
				}
				var mu sync.Mutex
				var fast string
				var firstBlock []byte
				var sizes []int64
				var held int
				o := serve(t, scheme, "tcp4", func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("ckSize") == "4" {
						return
					}
					if r.Method == "GET" {
						stream(w, r)
						return
					}
					buf := make([]byte, 64)
					if _, err := io.ReadFull(r.Body, buf); err != nil {
						t.Error(err)
						return
					}
					n, err := io.Copy(io.Discard, r.Body)
					if err != nil || n+64 != r.ContentLength {
						t.Error("incomplete request")
						return
					}
					if m.id == CloudflareID && r.URL.Query().Get("bytes") != fmt.Sprint(r.ContentLength) {
						t.Error("wrong byte reservation")
					}
					mu.Lock()
					if fast == "" {
						fast = r.RemoteAddr
						firstBlock = buf
					}
					active := fast == r.RemoteAddr
					if !bytes.Equal(firstBlock, buf) || bytes.Equal(buf, make([]byte, 64)) {
						t.Error("upload did not reuse random content")
					}
					if active {
						sizes = append(sizes, r.ContentLength)
					} else {
						held++
					}
					step := len(sizes)
					mu.Unlock()
					switch {
					case !active:
						if r.ContentLength != mb {
							t.Error("another flow changed this flow's initial size")
						}
						time.Sleep(12 * time.Second)
					case step == 2:
						time.Sleep(500 * time.Millisecond)
					case step == 8:
						<-r.Context().Done()
					default:
						time.Sleep(100 * time.Millisecond)
					}
				})
				var c result.Check
				var err error
				if m.id == CloudflareID {
					c, err = RunCloudflare(t.Context(), CloudflareConfig{options: o, Token: testToken}, "ipv4", "")
				} else {
					c, err = RunLibreSpeed(t.Context(), LibreSpeedConfig{options: o, ServerURL: "http://node.example"}, "ipv4", "")
				}
				mu.Lock()
				defer mu.Unlock()
				want := []int64{mb, 2 * mb, 2 * mb, 4 * mb, 8 * mb, 16 * mb, int64(m.maxUpload), int64(m.maxUpload)}
				if err != nil || c.Status != result.Pass || !slices.Equal(sizes, want) || held != m.up-1 {
					t.Fatalf("sizes %v, other uploads %d, check %+v, %v", sizes, held, c, err)
				}
				total := int64(held * mb)
				for _, n := range want[:7] {
					total += n
				}
				wantValue(t, c, "upload.bytes", float64(total))
				wantValue(t, c, "upload.duration", 12000)
			})
		})
	}
}

func TestTransferFailures(t *testing.T) {
	for _, mode := range []string{"unopened flow", "download cut short", "no completed upload", "LibreSpeed 413", "fatal upload"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cf := mode != "LibreSpeed 413" && mode != "no completed upload"
				scheme := "http"
				if cf {
					scheme = "https"
				}
				o := serve(t, scheme, "tcp4", func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("ckSize") == "4" {
						return
					}
					if r.Method == "GET" {
						if mode != "download cut short" {
							stream(w, r)
							return
						}
						w.Header().Set("Content-Length", "25000000")
						w.Write(make([]byte, 1024))
						w.(http.Flusher).Flush()
						time.Sleep(time.Second)
						w.Write(make([]byte, 1024))
						return
					}
					io.Copy(io.Discard, r.Body)
					switch mode {
					case "LibreSpeed 413":
						w.WriteHeader(413)
					case "fatal upload":
						w.WriteHeader(429)
					case "no completed upload":
						<-r.Context().Done()
					default:
						time.Sleep(11 * time.Second)
					}
				})
				if mode == "unopened flow" {
					dial := o.dial
					o.dial = func(ctx context.Context, n, a string) (net.Conn, error) {
						if strings.HasPrefix(a, "t3.") {
							return nil, syscall.ECONNREFUSED
						}
						return dial(ctx, n, a)
					}
				}
				var c result.Check
				var err error
				if cf {
					c, err = RunCloudflare(t.Context(), CloudflareConfig{Token: testToken, options: o}, "ipv4", "")
				} else {
					c, err = RunLibreSpeed(t.Context(), LibreSpeedConfig{ServerURL: "http://node.example", options: o}, "ipv4", "")
				}
				if err != nil {
					t.Fatal(err)
				}
				if mode == "fatal upload" {
					if c.Status != result.Error || c.Error == nil || c.Error.Key != "cloudflare.error.429" || metric(c, "download.goodput") == nil {
						t.Errorf("check %+v", c)
					}
					return
				}
				if c.Status != result.Warn {
					t.Fatalf("check %+v", c)
				}
				switch mode {
				case "unopened flow":
					wantValue(t, c, "download.flows", 3)
					wantValue(t, c, "upload.flows", 3)
					if !has(c.Inferences, "webload.inference.flows") || !metric(c, "download.goodput").AtLeast || !metric(c, "upload.goodput").AtLeast {
						t.Errorf("partial flows %+v", c)
					}
				case "download cut short":
					wantValue(t, c, "download.bytes", 4*2048)
					if !has(c.Inferences, "webload.inference.cut_short") || !metric(c, "download.goodput").AtLeast || metric(c, "upload.goodput").AtLeast {
						t.Errorf("short direction %+v", c)
					}
				default:
					wantValue(t, c, "upload.bytes", 0)
					if metric(c, "upload.goodput") != nil || !has(c.Inferences, "webload.inference.no_upload") || (mode == "LibreSpeed 413") != has(c.Inferences, "librespeed.inference.upload_size") {
						t.Errorf("upload %+v", c)
					}
					if mode == "no completed upload" {
						wantValue(t, c, "upload.transfer.duration", 14999)
					}
				}
			})
		})
	}
}

func TestEarlySuccessWithoutUploadBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := serve(t, "http", "tcp4", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("ckSize") == "4" {
				return
			}
			if r.Method == "GET" {
				stream(w, r)
				return
			}
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			io.WriteString(rw, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			rw.Flush()
		})
		c, err := RunLibreSpeed(t.Context(), LibreSpeedConfig{ServerURL: "http://node.example", options: o}, "ipv4", "")
		if err != nil || c.Status != result.Warn || metric(c, "upload.goodput") != nil {
			t.Fatalf("early acknowledgement %+v, %v", c, err)
		}
		wantValue(t, c, "upload.bytes", 0)
	})
}

type staleUploadConn struct {
	net.Conn
	stale *atomic.Bool
}

func (c staleUploadConn) Write(data []byte) (int, error) {
	if c.stale.Swap(false) {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(data)
}

func TestRetriedUploadCountedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stale atomic.Bool
		var received atomic.Int64
		o := serve(t, "http", "tcp4", func(_ http.ResponseWriter, r *http.Request) {
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			if received.Add(n) == mb {
				stale.Store(true)
				return
			}
			time.Sleep(2 * time.Second)
		})
		dial := o.dial
		o.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return staleUploadConn{c, &stale}, nil
		}
		o.duration = time.Second
		p, err := o.probe("ipv4", "v-test", 0)
		if err != nil {
			t.Fatal(err)
		}
		// The request line fills the write buffer before the transport starts copying the body.
		up := endpoint{up: "http://node.example/" + strings.Repeat("a", 8<<10)}
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		d := p.phase(ctx, cancel, server{endpoints: []endpoint{up}}, 1, make([]byte, 2*mb))
		f := &d.flows[0]
		if received.Load() != 3*mb || f.bytes.Load() != 3*mb || f.err != nil {
			t.Fatalf("received %d bytes, counted %d: %v", received.Load(), f.bytes.Load(), f.err)
		}
	})
}
