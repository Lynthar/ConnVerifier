//go:build accuracy && linux

package accuracy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	fakeToken = "accuracy-token"
	libreURL  = "http://" + nodeIP + ":8080/"
)

var webNames = []string{
	"speed.cloudflare.com", "t0.speed.cloudflare.com", "t1.speed.cloudflare.com",
	"t2.speed.cloudflare.com", "t3.speed.cloudflare.com", "librespeed.org",
}

func webHosts(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll("/etc/netns", 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join("/etc/netns", clientNS)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	hosts := "127.0.0.1 localhost\n::1 localhost\n" + nodeIP + " " + strings.Join(webNames, " ") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "hosts"), []byte(hosts), 0o644); err != nil {
		t.Fatal(err)
	}
}

func webCertificates(t *testing.T) (root, cert, key string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, kind string, der []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Accuracy test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	root = write("ca.pem", "CERTIFICATE", der)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: webNames,
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert = write("server.pem", "CERTIFICATE", der)
	der, err = x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return root, cert, write("server.key", "PRIVATE KEY", der)
}

func webLab(t *testing.T, service, mode string) *lab {
	t.Helper()
	l := newVethLab(t)
	l.shapeOpen("10ms")
	port := "8080"
	args := []string{"env", "CVACC_FAKE=" + service, os.Args[0], mode}
	if service == webload.CloudflareID || mode == "bad-list" {
		port = "443"
		webHosts(t)
		root, cert, key := webCertificates(t)
		l.clientAs = []string{"env", "SSL_CERT_FILE=" + root}
		if service == webload.CloudflareID {
			l.clientAs = append(l.clientAs, webload.CloudflareTokenEnv+"="+fakeToken)
		}
		args = append(args, cert, key)
	}
	startListener(t, nodeNS, port, args...)
	return l
}

func serveFakeWeb(service string, args []string) error {
	if len(args) != 1 && len(args) != 3 {
		return fmt.Errorf("fake %s needs a mode and an optional TLS certificate and key", service)
	}
	var handler http.Handler
	switch service {
	case webload.CloudflareID:
		status, err := strconv.Atoi(args[0])
		if err != nil {
			return err
		}
		handler = fakeCloudflare(status)
	case webload.LibreSpeedID:
		handler = fakeLibreSpeed(args[0])
	default:
		return fmt.Errorf("unknown fake service %q", service)
	}
	port := "8080"
	if len(args) == 3 {
		port = "443"
	}
	ln, err := netx.Listen(context.Background(), nodeIP+":"+port, 0)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: handler}
	if len(args) == 3 {
		return server.ServeTLS(ln, args[1], args[2])
	}
	return server.Serve(ln)
}

func sendDownload(w http.ResponseWriter, size int) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(size))
	var block [32 << 10]byte
	for size > 0 {
		n, err := w.Write(block[:min(size, len(block))])
		if err != nil {
			return
		}
		size -= n
	}
}

func receiveUpload(w http.ResponseWriter, r *http.Request, want int64) {
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil || n == 0 || (want > 0 && n != want) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func fakeCloudflare(status int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+fakeToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
		if err != nil || n <= 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/__down":
			sendDownload(w, n)
		case r.Method == http.MethodPost && r.URL.Path == "/__up":
			receiveUpload(w, r, int64(n))
		default:
			http.NotFound(w, r)
		}
	})
}

func fakeLibreSpeed(mode string) http.Handler {
	mux := http.NewServeMux()
	if mode == "bad-list" {
		mux.HandleFunc("GET /backend-servers/servers.php", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "[{")
		})
		return mux
	}
	suffix := ".php"
	var triedPHP atomic.Bool
	if mode == "go" {
		suffix = ""
		mux.HandleFunc("GET /garbage.php", func(w http.ResponseWriter, r *http.Request) {
			triedPHP.Store(true)
			http.NotFound(w, r)
		})
	}
	mux.HandleFunc("GET /garbage"+suffix, func(w http.ResponseWriter, r *http.Request) {
		if mode == "go" && !triedPHP.Load() {
			http.Error(w, "expected the PHP probe first", http.StatusBadRequest)
			return
		}
		n, err := strconv.Atoi(r.URL.Query().Get("ckSize"))
		if err != nil || n < 4 || n > 1024 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sendDownload(w, n*1_000_000)
	})
	mux.HandleFunc("GET /empty"+suffix, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("POST /empty"+suffix, func(w http.ResponseWriter, r *http.Request) { receiveUpload(w, r, 0) })
	return mux
}

func TestW1WebGoodput(t *testing.T) {
	for _, tc := range []struct {
		id, mode string
		flags    []string
	}{
		{webload.CloudflareID, "200", []string{"-cloudflare"}},
		{webload.LibreSpeedID, "php", []string{"-librespeed-server", libreURL}},
	} {
		t.Run(tc.id, func(t *testing.T) {
			l := webLab(t, tc.id, tc.mode)
			c := l.openCheck(tc.id, result.Pass, tc.flags...)
			down := goodput(t, c, "download", false)
			up := goodput(t, c, "upload", false)
			if down < downMbit*rateFloor || up < upMbit*rateFloor || up > upMbit {
				t.Errorf("down/up %.3f/%.3f Mbit/s, want download ≥ %.1f and upload in [%.1f, %d]",
					down, up, downMbit*rateFloor, upMbit*rateFloor, upMbit)
			}
		})
	}
}

func TestW2WebErrorsAndFallback(t *testing.T) {
	for _, status := range []string{"401", "429"} {
		t.Run("cloudflare-"+status, func(t *testing.T) {
			l := webLab(t, webload.CloudflareID, status)
			c := l.openCheck(webload.CloudflareID, result.Error, "-cloudflare")
			wantError(t, c, "cloudflare.error."+status)
		})
	}
	t.Run("bad-list", func(t *testing.T) {
		l := webLab(t, webload.LibreSpeedID, "bad-list")
		// The non-interactive public-list check counts saved results in its temporary state directory.
		c := l.openCheck(webload.LibreSpeedID, result.Error, "-librespeed", "-no-save=false")
		wantError(t, c, "librespeed.error.list_json")
	})
	t.Run("go-backend", func(t *testing.T) {
		l := webLab(t, webload.LibreSpeedID, "go")
		c := l.openCheck(webload.LibreSpeedID, result.Pass, "-librespeed-server", libreURL)
		goodput(t, c, "download", false)
		goodput(t, c, "upload", false)
	})
}
