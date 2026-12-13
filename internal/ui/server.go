// Package ui serves ConnVerifier's local browser interface.
package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

//go:embed static
var files embed.FS

type Options struct {
	Lang    string // the catalog language to start in; the page may ask for the other
	Version string // the build version, for runner.NewRun
}

type server struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	opts                  Options
	token, port           string
	resultDir, invitePath string
	catalogs              map[string]*i18n.Catalog

	inviteMu sync.Mutex
	saved    string
	session  string
	source   string

	mu        sync.Mutex
	plan      *plan
	current   *run
	recording string // the current run's recording directory, when available

	// Tests replace these; nil runs the corresponding measurement.
	runCheck     func(context.Context, runner.Plan, string) ([]result.Check, error)
	runCapacity  func(context.Context, runner.CapacityPlan, string) ([]result.Check, []string, error)
	runPorts     func(context.Context, runner.PortsPlan, string) ([]result.Check, error)
	runStability func(context.Context, runner.StabilityPlan, string, *store.Recorder) ([]result.Check, error)
}

func newServer(ctx context.Context, opts Options, port, resultDir, invitePath string) (*server, error) {
	if opts.Lang == "" {
		opts.Lang = i18n.Detect(os.Getenv, i18n.SystemLanguage)
	}
	s := &server{opts: opts, port: port, resultDir: resultDir, invitePath: invitePath, catalogs: make(map[string]*i18n.Catalog)}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			return nil, err
		}
		s.catalogs[lang] = cat
	}
	if s.catalogs[opts.Lang] == nil {
		return nil, errors.New("unsupported interface language")
	}
	var err error
	if s.saved, err = nodeclient.SavedInvite(invitePath); err != nil {
		return nil, err
	}
	var secret [32]byte
	rand.Read(secret[:])
	s.token = base64.RawURLEncoding.EncodeToString(secret[:])
	s.ctx, s.cancel = context.WithCancel(ctx)
	return s, nil
}

// Serve listens on 127.0.0.1 through netx, serves until ctx ends, then stops the
// run in progress (as an interrupt; it is saved if it ends in time) and returns.
// ready, unless nil, is called once with the page's address including the token.
func Serve(ctx context.Context, opts Options, ready func(url string)) error {
	dir, err := store.Dir()
	if err != nil {
		return err
	}
	path, err := nodeclient.SavedInvitePath()
	if err != nil {
		return err
	}
	ln, err := netx.Listen(ctx, "127.0.0.1:0", 0)
	if err != nil {
		return err
	}
	defer ln.Close()
	s, err := newServer(ctx, opts, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), dir, path)
	if err != nil {
		return err
	}
	return s.serve(ln, ready)
}

func (s *server) serve(ln net.Listener, ready func(string)) error {
	httpd := &http.Server{Handler: s, DisableGeneralOptionsHandler: true}
	defer httpd.Close()
	stopped := make(chan struct{})
	var serveErr error
	go func() {
		defer close(stopped)
		serveErr = httpd.Serve(ln)
	}()
	if ready != nil {
		ready("http://" + ln.Addr().String() + "/#t=" + s.token)
	}
	select {
	case <-s.ctx.Done():
	case <-stopped:
	}
	s.cancel()
	drain, endDrain := context.WithTimeout(context.Background(), load.MaxDrain)
	defer endDrain()
	if r := s.currentRun(); r != nil {
		select {
		case <-r.finished:
		case <-drain.Done():
		}
	}
	err := httpd.Shutdown(drain)
	<-stopped
	if !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return err
}

type request struct {
	*http.Request
	w   http.ResponseWriter
	cat *i18n.Catalog
}

func (q request) json(status int, value any) {
	q.w.Header().Set("Content-Type", "application/json")
	q.w.WriteHeader(status)
	json.NewEncoder(q.w).Encode(value)
}

func (q request) fail(status int, key string) {
	q.json(status, map[string]string{"error": q.cat.Text(key, nil)})
}

func (q request) allow(methods ...string) bool {
	for _, method := range methods {
		if q.Method == method {
			return true
		}
	}
	q.w.Header().Set("Allow", strings.Join(methods, ", "))
	q.fail(http.StatusMethodNotAllowed, "ui.error.method")
	return false
}

const maxBody = 16 << 10

// body reads at most one bounded JSON object. An empty body is allowed on actions without options.
func (q request) body(dst any, optional bool) bool {
	data, err := io.ReadAll(http.MaxBytesReader(q.w, q.Body, maxBody))
	data = bytes.TrimSpace(data)
	if err == nil && ((optional && len(data) == 0) || decodeObject(data, dst)) {
		return true
	}
	q.fail(http.StatusBadRequest, "ui.error.body")
	return false
}

func decodeObject(data []byte, dst any) bool {
	if len(data) == 0 || data[0] != '{' {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && dec.Decode(&struct{}{}) == io.EOF
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cat := s.catalogs[r.URL.Query().Get("lang")]
	if cat == nil {
		cat = s.catalogs[s.opts.Lang]
	}
	q := request{r, w, cat}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	api := strings.HasPrefix(r.URL.Path, "/api/")
	if api {
		h.Set("Cache-Control", "no-store")
	}
	if r.Host != "127.0.0.1:"+s.port && r.Host != "localhost:"+s.port {
		q.fail(http.StatusForbidden, "ui.error.host")
		return
	}
	if r.Method == http.MethodOptions {
		q.fail(http.StatusMethodNotAllowed, "ui.error.method")
		return
	}
	if !api {
		s.static(q)
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 0 && (len(origins) != 1 || origins[0] != "http://"+r.Host) {
		q.fail(http.StatusForbidden, "ui.error.origin")
		return
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		q.fail(http.StatusForbidden, "ui.error.origin")
		return
	}
	if r.URL.Path != "/api/text" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.token)) != 1 {
		q.fail(http.StatusUnauthorized, "ui.error.token")
		return
	}
	s.api(q)
}

func (s *server) static(q request) {
	name := strings.TrimPrefix(q.URL.Path, "/")
	if q.URL.Path == "/" {
		name = "static/index.html"
	} else if !strings.HasPrefix(name, "static/") {
		q.fail(http.StatusNotFound, "ui.error.not_found")
		return
	}
	if !q.allow(http.MethodGet, http.MethodHead) {
		return
	}
	data, err := files.ReadFile(name)
	if err != nil {
		q.fail(http.StatusNotFound, "ui.error.not_found")
		return
	}
	http.ServeContent(q.w, q.Request, name, time.Time{}, bytes.NewReader(data))
}

func (s *server) api(q request) {
	method := http.MethodGet
	var handle func(request)
	switch q.URL.Path {
	case "/api/text":
		handle = catalogText
	case "/api/state":
		handle = s.state
	case "/api/invite":
		if q.allow(http.MethodPut, http.MethodDelete) {
			s.invite(q)
		}
		return
	case "/api/plan":
		method, handle = http.MethodPost, s.makePlan
	case "/api/start":
		method, handle = http.MethodPost, s.start
	case "/api/stop":
		method, handle = http.MethodPost, s.stop
	case "/api/run/events":
		handle = s.events
	case "/api/runs":
		handle = s.list
	case "/api/compare":
		handle = s.comparison
	default:
		if strings.HasPrefix(q.URL.Path, "/api/runs/") {
			s.result(q)
		} else {
			q.fail(http.StatusNotFound, "ui.error.not_found")
		}
		return
	}
	if q.allow(method) {
		handle(q)
	}
}

func catalogText(q request) {
	items := make(map[string]string)
	for _, key := range q.cat.Keys() {
		if strings.HasPrefix(key, "ui.") || strings.HasPrefix(key, "status.") || strings.HasPrefix(key, "use.status.") {
			items[key] = q.cat.Text(key, nil)
		}
	}
	q.json(http.StatusOK, items)
}
