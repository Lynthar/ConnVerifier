package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
	"github.com/Lynthar/ConnVerifier/internal/share"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

func (a testAPI) putInvite(raw string, remember bool) nodeView {
	a.t.Helper()
	body, err := json.Marshal(map[string]any{"invite": raw, "remember": remember})
	if err != nil {
		a.t.Fatal(err)
	}
	return decoded[nodeView](a.t, a.call("PUT", "/api/invite", string(body), 200))
}

func (a testAPI) planFor(body string) planView {
	a.t.Helper()
	p := decoded[planView](a.t, a.call("POST", "/api/plan", body, 200))
	if p.ID == "" || p.Notices == nil || p.MLab.Notice == nil {
		a.t.Fatal("incomplete plan")
	}
	return p
}

func (a testAPI) startPlan(id string, mlab bool, status int) {
	a.t.Helper()
	body, _ := json.Marshal(map[string]any{"plan_id": id, "mlab": mlab})
	w := a.call("POST", "/api/start", string(body), status)
	if status == 202 {
		v := decoded[struct{ Run runState }](a.t, w).Run
		if !v.Running || v.Command == "" || v.Seq != 0 || v.RunID != "" {
			a.t.Fatalf("start response %+v", v)
		}
	}
}

type eventRow struct {
	Seq         uint64        `json:"seq"`
	Kind        string        `json:"kind"`
	Text        string        `json:"text"`
	Status      result.Status `json:"status"`
	Label       string        `json:"label"`
	Value       string        `json:"value"`
	RunID       string        `json:"run_id"`
	Interrupted bool          `json:"interrupted"`
	Error       string        `json:"error"`
	Check       string        `json:"check"`
	Family      string        `json:"family"`
	ElapsedMs   int64         `json:"elapsed_ms"`
	DurationMs  int64         `json:"duration_ms"`
	P50Ms       *float64      `json:"p50_ms"`
	LossPct     *float64      `json:"loss_pct"`
	Events      int           `json:"events"`
	Event       result.Event  `json:"event"`
}

func readEvents(t *testing.T, w *httptest.ResponseRecorder) []eventRow {
	t.Helper()
	if w.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatal("expected NDJSON")
	}
	var rows []eventRow
	for _, line := range strings.Split(strings.TrimSpace(w.Body.String()), "\n") {
		var row eventRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if rows[len(rows)-1].Kind != "done" {
		t.Fatal("stream ended before done")
	}
	return rows
}

func (a testAPI) done() eventRow {
	a.t.Helper()
	rows := readEvents(a.t, a.call("GET", "/api/run/events", "", 200))
	return rows[len(rows)-1]
}

func fakeCheck(id string) result.Check {
	return result.Check{ID: id, Status: result.Pass, MethodVersion: 1,
		Path: result.Path{Family: "ipv4", Protocol: "tcp", Node: "127.0.0.1:7443"},
		Node: &result.NodeReport{Label: "Test node"}, Params: map[string]any{}, Metrics: []result.Metric{}}
}

func (a testAPI) fakeRuns(measure func(context.Context, string) result.Check) {
	a.runCheck = func(ctx context.Context, _ runner.Plan, _ string) ([]result.Check, error) {
		return []result.Check{measure(ctx, "tcp-load")}, nil
	}
	a.runCapacity = func(ctx context.Context, _ runner.CapacityPlan, _ string) ([]result.Check, []string, error) {
		return []result.Check{measure(ctx, "tcp-capacity")}, []string{"ipv4"}, nil
	}
	a.runPorts = func(ctx context.Context, _ runner.PortsPlan, _ string) ([]result.Check, error) {
		return []result.Check{measure(ctx, "tcp-ports")}, nil
	}
	a.runStability = func(ctx context.Context, _ runner.StabilityPlan, _ string, r *store.Recorder) ([]result.Check, error) {
		checks := []result.Check{measure(ctx, "stability")}
		return checks, r.Close()
	}
}

func TestInviteToSharedResult(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })
	for _, tt := range []struct {
		command, options, update string
		stress, steps            int
	}{
		{"check", `{"command":"check","family":"4"}`, "rate", 3, 7},
		{"capacity", `{"command":"capacity","only":"tcp-capacity","max":12}`, "hold", 1, 1},
		{"ports", `{"command":"ports","only":"tcp-ports","family":"4","ports":"443,8000-8001"}`, "scan", 1, 1},
	} {
		t.Run(tt.command, func(t *testing.T) {
			a := newAPI(t)
			raw := inviteFor("Test node")
			if n := a.putInvite(raw, true); n != (nodeView{"Test node", "saved"}) {
				t.Fatalf("node %+v", n)
			}
			if saved, err := nodeclient.SavedInvite(a.invitePath); err != nil || saved != raw {
				t.Fatal("invite not remembered")
			}
			a.fakeRuns(func(ctx context.Context, id string) result.Check {
				c := fakeCheck(id)
				e := progress.Event{Family: c.Path.Family, Checks: []string{id}, Kind: progress.Begin, Step: 1, Steps: tt.steps}
				progress.Send(ctx, e)
				e.Check = id
				switch tt.update {
				case "rate":
					e.Kind, e.Direction, e.BitsPerSecond = progress.Rate, "download", 312e6
				case "hold":
					e.Kind, e.Target, e.Active = progress.Hold, 12, 10
				case "scan":
					e.Kind, e.Pass, e.Total, e.Done = progress.Scan, 1, 3, 2
				}
				progress.Send(ctx, e)
				e.Kind, e.Status = progress.End, c.Status
				progress.Send(ctx, e)
				return c
			})
			p := a.planFor(tt.options)
			if p.MLab.Offered || len(p.Notices) == 0 || p.Steps != tt.steps || p.Stress != tt.stress {
				t.Fatalf("plan %+v", p)
			}
			a.startPlan(p.ID, false, 202)
			rows := readEvents(t, a.call("GET", "/api/run/events?lang=zh-CN", "", 200))
			if len(rows) != 4 || rows[0].Kind != "begin" || rows[0].Text == "" || rows[1].Kind != tt.update ||
				rows[2].Kind != "end" || rows[2].Status != result.Pass || rows[2].Text != rows[0].Text {
				t.Fatalf("events %+v", rows)
			}
			if tt.update == "rate" && (rows[1].Label != "TCP 负载（IPv4） · 下行" || rows[1].Value != "312 Mbit/s") {
				t.Fatalf("rate %+v", rows[1])
			}
			done := rows[3]
			if done.Seq != 4 || done.Interrupted || done.Error != "" || done.RunID == "" {
				t.Fatalf("done %+v", done)
			}
			state := decoded[struct {
				Run  runState
				Node nodeView
			}](t, a.call("GET", "/api/state", "", 200))
			if state.Run != (runState{Command: tt.command, Seq: 4, RunID: done.RunID}) || state.Node.Source != "saved" {
				t.Fatalf("state %+v", state)
			}
			path, err := store.Latest(a.resultDir)
			if err != nil || resultID(path) != done.RunID {
				t.Fatal("done does not name the saved file")
			}
			record, err := store.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			base := "/api/runs/" + done.RunID
			cat := a.catalogs["en"]
			views := decoded[struct {
				Summary report.SummaryView
				Detail  report.DetailView
			}](t, a.call("GET", base, "", 200))
			if !reflect.DeepEqual(views.Summary, report.NewSummaryView(record, cat)) || !reflect.DeepEqual(views.Detail, report.NewDetailView(record, cat)) {
				t.Fatal("result differs from the report views")
			}
			items := decoded[[]listItem](t, a.call("GET", "/api/runs", "", 200))
			if len(items) != 1 || items[0].ID != done.RunID || items[0].Command != tt.command || items[0].Interrupted ||
				!reflect.DeepEqual(items[0].ListView, report.NewListView(record, cat)) {
				t.Fatalf("list %+v", items)
			}
			shared, err := share.Redact(record)
			if err != nil {
				t.Fatal(err)
			}
			for suffix, want := range map[string]result.Run{"json": record, "share.json": shared} {
				var b bytes.Buffer
				if err := report.JSON(&b, want); err != nil {
					t.Fatal(err)
				}
				w := a.call("GET", base+"/"+suffix, "", 200)
				if b.String() != w.Body.String() || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") {
					t.Fatalf("wrong download for %s", suffix)
				}
			}
			var summary bytes.Buffer
			if err := report.Summary(&summary, shared, cat); err != nil {
				t.Fatal(err)
			}
			w := a.call("GET", base+"/share.txt", "", 200)
			if w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || w.Body.String() != summary.String() || strings.Contains(w.Body.String(), "Test node") {
				t.Fatal("wrong shared summary")
			}
			a.call("GET", "/api/runs/last", "", 404)
			a.call("DELETE", "/api/invite", "", 200)
			if saved, err := nodeclient.SavedInvite(a.invitePath); err != nil || saved != "" {
				t.Fatal("invite still remembered")
			}
			if state := decoded[struct{ Node *nodeView }](t, a.call("GET", "/api/state", "", 200)); state.Node != nil {
				t.Fatal("invite still active")
			}
			a.checkSecrets(nil, logs.String())
		})
	}
}

func TestInvitePrecedence(t *testing.T) {
	a := newAPI(t)
	saved := inviteFor("Remembered")
	a.putInvite(saved, true)
	// A new server starts without the session selection. cmd promotes a saved invite into the environment.
	s, err := newServer(t.Context(), a.opts, a.port, a.resultDir, a.invitePath)
	if err != nil {
		t.Fatal(err)
	}
	a.server = s
	node := func() nodeView {
		return decoded[struct{ Node nodeView }](t, a.call("GET", "/api/state", "", 200)).Node
	}
	for _, env := range []string{"", saved} {
		t.Setenv(nodeclient.InviteEnv, env)
		if n := node(); n != (nodeView{"Remembered", "saved"}) {
			t.Fatalf("remembered node %+v", n)
		}
	}
	t.Setenv(nodeclient.InviteEnv, inviteFor("Environment"))
	if n := node(); n != (nodeView{"Environment", "env"}) {
		t.Fatalf("environment node %+v", n)
	}
	a.putInvite(inviteFor("Pasted"), false)
	if n := node(); n != (nodeView{"Pasted", "session"}) {
		t.Fatalf("session node %+v", n)
	}
	a.call("DELETE", "/api/invite", "", 200)
	if n := node(); n != (nodeView{"Environment", "env"}) {
		t.Fatalf("node after forgetting %+v", n)
	}

	// cmd puts the remembered invite into the environment at startup; forgetting
	// it takes it from there too.
	a.putInvite(saved, true)
	t.Setenv(nodeclient.InviteEnv, saved)
	a.call("DELETE", "/api/invite", "", 200)
	if n := node(); n != (nodeView{}) || os.Getenv(nodeclient.InviteEnv) != "" {
		t.Fatalf("node after forgetting the remembered invite %+v", n)
	}
}

func TestCommandsShareOneRunAndStopSaves(t *testing.T) {
	commands := []string{"check", "capacity", "ports", "stability"}
	for _, command := range commands {
		t.Run(command, func(t *testing.T) {
			a := newAPI(t)
			a.putInvite(inviteFor("Test node"), false)
			a.fakeRuns(func(ctx context.Context, id string) result.Check {
				<-ctx.Done()
				return fakeCheck(id)
			})
			plan := func(cmd string) planView { return a.planFor(`{"command":"` + cmd + `"}`) }
			p := plan(command)
			a.startPlan(p.ID, false, 202)
			a.startPlan(p.ID, false, 409)
			for _, other := range commands {
				a.startPlan(plan(other).ID, false, 409)
			}
			a.call("POST", "/api/stop", "", 200)
			done := a.done()
			if !done.Interrupted || done.Error != "" || done.RunID == "" {
				t.Fatalf("stop %+v", done)
			}
			record := decoded[result.Run](t, a.call("GET", "/api/runs/"+done.RunID+"/json", "", 200))
			items := decoded[[]listItem](t, a.call("GET", "/api/runs", "", 200))
			if !record.Interrupted || len(items) != 1 || !items[0].Interrupted {
				t.Fatal("interrupted result missing from saved results")
			}
			if command == "stability" {
				a.call("GET", "/api/runs/"+done.RunID+"/windows", "", 200)
			}
			a.call("POST", "/api/stop", "", 409)
		})
	}
}

func TestMLabRequiresConsent(t *testing.T) {
	a := newAPI(t)
	p := a.planFor(`{"command":"check","family":"4"}`)
	if !p.MLab.Offered || !strings.Contains(strings.Join(p.MLab.Notice, " "), "CC0") {
		t.Fatal("missing M-Lab offer or disclosure")
	}
	a.runCheck = func(ctx context.Context, p runner.Plan, version string) ([]result.Check, error) {
		// The real runner produces its skipped rows; the local probes see cancellation before sending.
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		return runner.Check(stopped, p, version)
	}
	a.startPlan(p.ID, false, 202)
	done := a.done()
	record := decoded[result.Run](t, a.call("GET", "/api/runs/"+done.RunID+"/json", "", 200))
	i := slices.IndexFunc(record.Checks, func(c result.Check) bool { return c.ID == "ndt7" })
	if i < 0 || record.Checks[i].Status != result.Skip || len(record.Checks[i].Warnings) == 0 ||
		record.Checks[i].Warnings[0].Key != "check.mlab_declined" {
		t.Fatal("ndt7 was not skipped for lack of consent")
	}
	a.startPlan(p.ID, true, 410)
}

func TestPlanReplacementAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAPI(t)
		a.putInvite(inviteFor("Test node"), false)
		first := a.planFor(`{"command":"capacity"}`)
		last := a.planFor(`{"command":"capacity","max":100}`)
		a.startPlan(first.ID, false, 410)
		time.Sleep(10 * time.Minute)
		a.startPlan(last.ID, false, 410)
	})
}

func TestInvalidInvite(t *testing.T) {
	a := newAPI(t)
	for lang, cat := range a.catalogs {
		w := a.call("PUT", "/api/invite?lang="+lang, `{"invite":"cvi1_x"}`, 400)
		if got, want := decoded[map[string]string](t, w)["error"], cat.Text("ui.error.invite", nil); !cat.Has("ui.error.invite") || got != want {
			t.Errorf("%s: got %q, want %q", lang, got, want)
		}
	}
}

func TestPlanOptions(t *testing.T) {
	a := newAPI(t)
	a.call("POST", "/api/plan", `{"command":"capacity"}`, 400)
	a.call("POST", "/api/plan", `{"command":"ports"}`, 400)
	a.call("POST", "/api/plan", `{"command":"stability"}`, 400)
	a.putInvite(inviteFor("Test node"), false)
	for _, tc := range []struct {
		body, key string
		params    map[string]any
	}{
		{`{"command":"check","family":"ipv4"}`, "config.runner.family", map[string]any{"value": `"ipv4"`}},
		{`{"command":"check","iperf3":"--help"}`, "config.extern.iperf_host", nil},
		{`{"command":"check","iperf3":"["}`, "config.extern.iperf_address", nil},
		{`{"command":"capacity","max":0}`, "config.capacity.max", map[string]any{"max": 1000000}},
		{`{"command":"capacity","only":"tcp-hold"}`, "config.runner.only", map[string]any{"value": `"tcp-hold"`, "checks": runner.CapacityCheckNames()}},
		{`{"command":"ports","ports":"65536"}`, "config.ports.range", map[string]any{"value": `"65536"`}},
		{`{"command":"ports","family":"6"}`, "config.runner.missing_family", map[string]any{"family": "6"}},
		{`{"command":"ports","only":"tcp-ports,udp-ports"}`, "ui.error.ports_options", nil},
		{`{"command":"ports","ports":"` + inviteFor("Test node") + `"}`, "ui.error.ports_options", nil},
		{`{"command":"stability","duration_s":119}`, "config.stability.duration", nil},
		{`{"command":"stability","duration_s":86401}`, "config.stability.duration", nil},
		{`{"command":"stability","only":"tcp-idle,tcp-ports"}`, "config.runner.only", map[string]any{"value": `"tcp-ports"`, "checks": runner.StabilityCheckNames()}},
		{`{"command":"stability","family":"ipv4"}`, "config.runner.family", map[string]any{"value": `"ipv4"`}},
		{`{"command":"stability","family":"6"}`, "config.runner.missing_family", map[string]any{"family": "6"}},
		{`{"command":"stability","only":"` + inviteFor("Test node") + `"}`, "ui.error.stability_options", nil},
	} {
		for lang, cat := range a.catalogs {
			w := a.call("POST", "/api/plan?lang="+lang, tc.body, 400)
			got := decoded[map[string]string](t, w)["error"]
			if want := cat.Text(tc.key, tc.params); !cat.Has(tc.key) || got != want {
				t.Errorf("%s %s: got %q, want %q", lang, tc.body, got, want)
			}
		}
	}
	c := a.planFor(`{"command":"capacity","max":17}`)
	if len(c.Notices) != 1 || !strings.Contains(c.Notices[0], "17") || c.Steps != 2 {
		t.Fatalf("capacity notice %v", c.Notices)
	}
	t.Setenv(webload.CloudflareTokenEnv, "test-account-token")
	p := a.planFor(`{"command":"check","family":"4","mlab":true,"cloudflare":true,"librespeed":true,"ookla":true,"iperf3":"192.0.2.7:5201"}`)
	var cfg runner.Config
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	cfg.RegisterFlags(flags)
	if err := flags.Parse([]string{"-node", inviteFor("Test node"), "-family", "4", "-mlab", "-cloudflare", "-librespeed", "-ookla", "-iperf3", "192.0.2.7:5201"}); err != nil {
		t.Fatal(err)
	}
	want, err := cfg.Plan(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	var notices []string
	for _, m := range want.Notice() {
		notices = append(notices, report.Message(a.catalogs["en"], m))
	}
	if p.MLab.Offered || p.Steps != want.Steps() || p.Stress != want.Stress() || !slices.Equal(p.Notices, notices) {
		t.Fatal("plan for explicitly selected services differs from the command line")
	}
}

func TestShutdownWaitsForInterruptedSave(t *testing.T) {
	a := newAPI(t)
	a.putInvite(inviteFor("Test node"), false)
	cleaning := make(chan struct{})
	cleanup, release := context.WithCancel(t.Context())
	defer release()
	a.fakeRuns(func(ctx context.Context, id string) result.Check {
		<-ctx.Done()
		close(cleaning)
		<-cleanup.Done()
		return fakeCheck(id)
	})
	ready := make(chan struct{})
	returned := make(chan error, 1)
	go func() {
		returned <- a.serve(memnet.NewListener(), func(string) { close(ready) })
	}()
	<-ready
	a.startPlan(a.planFor(`{"command":"capacity"}`).ID, false, 202)
	a.cancel()
	select {
	case <-cleaning:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not cancel the measurement")
	}
	select {
	case <-returned:
		t.Fatal("server returned while the measurement was still cleaning up")
	default:
	}
	release()
	select {
	case err := <-returned:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not finish shutting down")
	}
	path, err := store.Latest(a.resultDir)
	if err != nil {
		t.Fatal(err)
	}
	record, err := store.Load(path)
	if err != nil || !record.Interrupted {
		t.Fatalf("interrupted result not saved at shutdown: %v", err)
	}
}

func TestUnsavedResult(t *testing.T) {
	a := newAPI(t)
	if err := os.WriteFile(a.resultDir, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	a.putInvite(inviteFor("Test node"), false)
	a.fakeRuns(func(_ context.Context, id string) result.Check { return fakeCheck(id) })
	a.startPlan(a.planFor(`{"command":"capacity"}`).ID, false, 202)
	end := a.done()
	if end.RunID != "" || end.Error != a.catalogs["en"].Text("ui.error.save_result", nil) {
		t.Fatalf("unsaved %+v", end)
	}
	zh := readEvents(t, a.call("GET", "/api/run/events?lang=zh-CN", "", 200))
	if zh[len(zh)-1].Error == end.Error {
		t.Fatal("save error did not change language")
	}
	a.call("GET", "/api/runs/last", "", 200)
	record := decoded[result.Run](t, a.call("GET", "/api/runs/last/json", "", 200))
	if len(record.Checks) != 1 || record.Checks[0].ID != "tcp-capacity" {
		t.Fatal("lost the unsaved result")
	}
}

func TestEventStreamReconnect(t *testing.T) {
	a := newAPI(t)
	a.putInvite(inviteFor("Test node"), false)
	live := make(chan struct{})
	next := make(chan struct{})
	a.fakeRuns(func(ctx context.Context, id string) result.Check {
		progress.Send(ctx, progress.Event{Kind: progress.Begin, Checks: []string{id}, Family: "ipv4", Step: 1, Steps: 1})
		select {
		case <-ctx.Done():
			return fakeCheck(id)
		case <-live:
		}
		rate := progress.Event{Kind: progress.Rate, Check: id, Family: "ipv4", Direction: "download"}
		progress.Send(ctx, rate) // 2, replaced by 4
		select {
		case <-ctx.Done():
			return fakeCheck(id)
		case <-next:
		}
		rate.Direction = "upload"
		progress.Send(ctx, rate)
		rate.Direction, rate.BitsPerSecond = "download", 123e6
		progress.Send(ctx, rate)
		rate.Family = "ipv6"
		progress.Send(ctx, rate)
		for _, kind := range []progress.Kind{progress.Hold, progress.Scan} {
			e := progress.Event{Kind: kind, Check: id, Family: "ipv4"}
			progress.Send(ctx, e)
			e.Active, e.Done = 1, 1
			progress.Send(ctx, e)
		}
		progress.Send(ctx, progress.Event{Kind: progress.End, Check: id, Status: result.Pass, Family: "ipv4"})
		return fakeCheck(id)
	})
	a.startPlan(a.planFor(`{"command":"check","family":"4"}`).ID, false, 202)
	listener := memnet.NewListener()
	disconnected := make(chan struct{})
	httpd := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		a.ServeHTTP(w, req)
		close(disconnected)
	})}
	defer httpd.Close()
	go httpd.Serve(listener)
	tr := &http.Transport{DialContext: listener.Dial}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), "GET", "http://"+testHost+"/api/run/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	var first, second eventRow
	if err := dec.Decode(&first); err != nil || first.Kind != "begin" || first.Seq != 1 {
		t.Fatalf("first event %+v: %v", first, err)
	}
	close(live)
	if err := dec.Decode(&second); err != nil || second.Kind != "rate" || second.Seq != 2 {
		t.Fatalf("live update %+v: %v", second, err)
	}
	resp.Body.Close()
	select {
	case <-disconnected:
	case <-time.After(5 * time.Second):
		t.Fatal("stream handler remained after disconnect")
	}
	close(next)
	if end := a.done(); end.Interrupted {
		t.Fatal("disconnect stopped the measurement")
	}
	w := a.call("GET", "/api/run/events?after=2&lang=zh-CN", "", 200)
	rows := readEvents(t, w)
	var seqs []uint64
	for _, row := range rows {
		seqs = append(seqs, row.Seq)
	}
	if !slices.Equal(seqs, []uint64{3, 4, 5, 7, 9, 10, 11}) || rows[1].Value != "123 Mbit/s" ||
		!strings.Contains(rows[0].Label, "上行") || !strings.Contains(rows[2].Label, "IPv6") {
		t.Fatalf("replay %+v", rows)
	}
	w = a.call("GET", "/api/run/events?after=11", "", 200)
	if w.Body.Len() != 0 {
		t.Fatal("replayed done twice")
	}
}
