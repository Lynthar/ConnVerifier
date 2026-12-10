package ui

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

func TestStabilityPlan(t *testing.T) {
	a := newAPI(t)
	invite := inviteFor("Test node")
	a.putInvite(invite, false)
	for _, tc := range []struct {
		only    string
		seconds int
	}{
		{"", 0}, {"tcp-idle,udp-idle", 120}, {"stability", 86400},
	} {
		var cfg runner.StabilityConfig
		fs := flag.NewFlagSet("stability", flag.ContinueOnError)
		cfg.RegisterFlags(fs)
		args := []string{"-node", invite, "-family", "4", "-only", tc.only}
		if tc.seconds != 0 {
			args = append(args, "-duration", fmt.Sprintf("%ds", tc.seconds))
		}
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		want, err := cfg.Plan(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"command":"stability","family":"4","only":%q,"duration_s":%d}`, tc.only, tc.seconds)
		p := a.planFor(body)
		if p.Stress != 0 || p.Steps != want.Runs() || p.DurationMs != want.Duration().Milliseconds() ||
			!slices.Equal(p.Notices, []string{report.Message(a.catalogs["en"], want.Notice())}) {
			t.Fatalf("plan for %s: %+v", body, p)
		}
	}
	other := decoded[map[string]any](t, a.call("POST", "/api/plan", `{"command":"capacity"}`, 200))
	if _, ok := other["duration_ms"]; ok {
		t.Fatal("capacity plan includes the stability duration")
	}
}

func TestStabilityEventStreamAndSave(t *testing.T) {
	a := newAPI(t)
	a.putInvite(inviteFor("Test node"), false)
	at := time.Now().UTC()
	open := result.Event{At: at, Kind: "unreachable", Open: true, Params: map[string]any{"after_route": true}}
	closed := open
	closed.Open, closed.DurationMs = false, 20000
	address := result.Event{At: at, Kind: "address", Params: map[string]any{"from": "192.0.2.1", "to": "192.0.2.2"}}
	route := result.Event{At: at, Kind: "route", Params: map[string]any{"from": "eth0 192.0.2.1", "to": "eth1 192.0.2.2"}}
	tick := progress.Event{Kind: progress.Tick, Check: stability.ID, Family: "ipv4", Elapsed: 10 * time.Second,
		Duration: 2 * time.Minute, P50Ms: new(2.5), LossPct: new(0.0)}
	event := func(e result.Event) progress.Event {
		return progress.Event{Kind: progress.TimelineEvent, Check: stability.ID, Family: "ipv4", Timeline: e}
	}
	second := tick
	second.Elapsed, second.EventCount, second.P50Ms, second.LossPct = 20*time.Second, 1, nil, nil
	updates := []progress.Event{tick, event(open), second, event(closed), event(address), event(route)}
	live, finish := make(chan struct{}), make(chan struct{})
	a.runStability = func(ctx context.Context, _ runner.StabilityPlan, _ string, rec *store.Recorder) ([]result.Check, error) {
		for _, update := range updates {
			progress.Send(ctx, update)
			if update.Kind == progress.TimelineEvent {
				rec.Event(update.Family, update.Timeline)
			}
		}
		rec.Window("ipv4", stability.Window{Start: at, End: at.Add(10 * time.Second), Sent: 50, Received: 49})
		close(live)
		select {
		case <-ctx.Done():
		case <-finish:
		}
		c := fakeCheck(stability.ID)
		c.Events = []result.Event{closed, address, route}
		err := rec.Close()
		rec.Annotate(&c)
		return []result.Check{c}, err
	}
	p := a.planFor(`{"command":"stability","family":"4","duration_s":120}`)
	a.startPlan(p.ID, false, 202)
	select {
	case <-live:
	case <-time.After(5 * time.Second):
		t.Fatal("no stability updates")
	}
	if items := decoded[[]listItem](t, a.call("GET", "/api/runs", "", 200)); len(items) != 0 {
		t.Fatalf("active recording listed as saved: %+v", items)
	}
	dirs, err := store.Interrupted(a.resultDir)
	if err != nil || len(dirs) != 1 {
		t.Fatalf("active recording: %v, %v", dirs, err)
	}
	active := decoded[windowsView](t, a.call("GET", "/api/runs/"+resultID(dirs[0])+"/windows", "", 200))
	if len(active.Windows) != 0 || active.Truncated {
		t.Fatalf("unsealed window returned: %+v", active)
	}
	close(finish)
	done := a.done()
	if done.Error != "" || done.Interrupted || done.RunID == "" {
		t.Fatalf("completion %+v", done)
	}
	for lang, cat := range a.catalogs {
		w := a.call("GET", "/api/run/events?after=0&lang="+lang, "", 200)
		rows := readEvents(t, w)
		if len(rows) != len(updates)+1 {
			t.Fatalf("%s: got %d events", lang, len(rows))
		}
		for i, e := range updates {
			row := rows[i]
			if row.Seq != uint64(i+1) || row.Check != e.Check || row.Family != e.Family {
				t.Fatalf("%s: wrong sequence or path: %+v", lang, row)
			}
			if e.Kind == progress.Tick {
				if row.Kind != "tick" || row.ElapsedMs != e.Elapsed.Milliseconds() || row.DurationMs != e.Duration.Milliseconds() ||
					row.Events != e.EventCount || !reflect.DeepEqual(row.P50Ms, e.P50Ms) || !reflect.DeepEqual(row.LossPct, e.LossPct) {
					t.Fatalf("tick %+v", row)
				}
			} else if row.Kind != "timeline" || !reflect.DeepEqual(row.Event, e.Timeline) || row.Text != report.ProgressText(cat, e) {
				t.Fatalf("timeline %+v", row)
			}
		}
		empty := strings.Split(w.Body.String(), "\n")[2]
		if strings.Contains(empty, "p50_ms") || strings.Contains(empty, "loss_pct") {
			t.Fatalf("missing readings in %s", empty)
		}
	}
	base := "/api/runs/" + done.RunID
	r := decoded[result.Run](t, a.call("GET", base+"/json", "", 200))
	if len(r.Checks) != 1 || r.Checks[0].Params["windows"] != done.RunID+".d" {
		t.Fatalf("result and recording have different names: %s, %+v", done.RunID, r.Checks)
	}
	items := decoded[[]listItem](t, a.call("GET", "/api/runs", "", 200))
	if len(items) != 1 || items[0].ID != done.RunID || items[0].Command != "stability" || items[0].Interrupted {
		t.Fatalf("saved list %+v", items)
	}
	if view := decoded[windowsView](t, a.call("GET", base+"/windows", "", 200)); len(view.Windows) != 1 || view.Windows[0].Received != 49 {
		t.Fatalf("saved windows %+v", view)
	}
}

func TestStabilityRecordingErrorPreservesResult(t *testing.T) {
	for _, tc := range []struct {
		name               string
		begin, write, save bool // disk operations that fail
	}{
		{name: "begin", begin: true}, {name: "write", write: true},
		{name: "save", save: true}, {name: "begin and save", begin: true, save: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAPI(t)
			a.putInvite(inviteFor("Test node"), false)
			if tc.begin {
				if err := os.WriteFile(a.resultDir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			a.runStability = func(_ context.Context, _ runner.StabilityPlan, _ string, rec *store.Recorder) ([]result.Check, error) {
				checks := []result.Check{fakeCheck(stability.ID)}
				if tc.begin {
					if rec != nil {
						t.Error("got a recorder in an unwritable directory")
					}
					if !tc.save {
						if err := os.Remove(a.resultDir); err != nil {
							t.Error(err)
						}
					}
					return checks, nil
				}
				if tc.write {
					if err := os.Mkdir(filepath.Join(rec.Dir(), ".windows-0001.jsonl.part"), 0o700); err != nil {
						t.Error(err)
					}
				}
				if tc.save {
					if err := os.Mkdir(strings.TrimSuffix(rec.Dir(), ".d")+".json", 0o700); err != nil {
						t.Error(err)
					}
				}
				rec.Window("ipv4", stability.Window{Sent: 3})
				return checks, rec.Close()
			}
			a.startPlan(a.planFor(`{"command":"stability","family":"4"}`).ID, false, 202)
			end := a.done()
			id := end.RunID
			if tc.save {
				if id != "" {
					t.Fatal("unsaved result has a file ID")
				}
				id = "last"
			}
			for lang, cat := range a.catalogs {
				rows := readEvents(t, a.call("GET", "/api/run/events?lang="+lang, "", 200))
				msg := rows[len(rows)-1].Error
				if strings.Contains(msg, cat.Text("ui.error.recording", nil)) != (tc.begin || tc.write) ||
					strings.Contains(msg, cat.Text("ui.error.save_result", nil)) != tc.save {
					t.Fatalf("%s completion: %q", lang, msg)
				}
			}
			record := decoded[result.Run](t, a.call("GET", "/api/runs/"+id+"/json", "", 200))
			if len(record.Checks) != 1 || record.Checks[0].ID != stability.ID {
				t.Fatal("lost result on recorder error")
			}
			if tc.begin {
				a.call("GET", "/api/runs/"+id+"/windows", "", 404)
			} else if tc.save {
				v := decoded[windowsView](t, a.call("GET", "/api/runs/last/windows", "", 200))
				if len(v.Windows) != 1 || v.Windows[0].Sent != 3 {
					t.Fatalf("unsaved result lost its recording: %+v", v)
				}
			}
		})
	}
}

func TestInterruptedRunAndSealedWindows(t *testing.T) {
	a := newAPI(t)
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rec, err := store.Begin(a.resultDir, start, "abcd")
	if err != nil {
		t.Fatal(err)
	}
	window := func(offset time.Duration) stability.Window {
		at := start.Add(offset)
		return stability.Window{Start: at, End: at.Add(10 * time.Second), Sent: 50, Received: 48,
			MinMs: new(0.0), P50Ms: new(2.5), P95Ms: new(4.5), MaxMs: new(5.0), Drops: 1}
	}
	v6 := window(10 * time.Minute)
	late, early := window(11*time.Minute), window(0)
	early.Invalid, early.P50Ms, early.P95Ms = true, nil, nil
	rec.Window("ipv6", v6) // seals the first segment
	rec.Window("ipv4", late)
	rec.Window("ipv4", early)
	rec.Event("ipv6", result.Event{At: start, Kind: "route"})
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rec.Dir(), ".windows-0003.jsonl.part"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	crash := resultID(rec.Dir())
	save := func(at time.Time) string {
		r := result.Run{Schema: result.Schema, RunID: "1234", Started: at, Ended: at}
		path, err := store.Save(a.resultDir, r)
		if err != nil {
			t.Fatal(err)
		}
		return resultID(path)
	}
	before, after := save(start.Add(-time.Hour)), save(start.Add(time.Hour))
	items := decoded[[]listItem](t, a.call("GET", "/api/runs", "", 200))
	if len(items) != 3 || items[0].ID != after || items[1].ID != crash || items[2].ID != before ||
		!items[1].Interrupted || items[1].Command != "stability" {
		t.Fatalf("history %+v", items)
	}
	want, err := store.Load(rec.Dir())
	if err != nil {
		t.Fatal(err)
	}
	base := "/api/runs/" + crash
	detail := decoded[struct{ Detail report.DetailView }](t, a.call("GET", base, "", 200))
	if !reflect.DeepEqual(detail.Detail, report.NewDetailView(want, a.catalogs["en"])) {
		t.Fatal("interrupted result differs from report replay")
	}
	w := a.call("GET", base+"/windows", "", 200)
	view := decoded[windowsView](t, w)
	if view.Truncated || len(view.Windows) != 3 {
		t.Fatalf("sealed windows %+v", view)
	}
	for i, expected := range []stability.Window{early, late, v6} {
		row := view.Windows[i]
		if row.Family != []string{"ipv4", "ipv4", "ipv6"}[i] || row.Start != expected.Start || row.End != expected.End ||
			row.Sent != expected.Sent || row.Received != expected.Received || row.Drops != expected.Drops || row.Invalid != expected.Invalid ||
			!reflect.DeepEqual(row.MinMs, expected.MinMs) || !reflect.DeepEqual(row.P50Ms, expected.P50Ms) ||
			!reflect.DeepEqual(row.P95Ms, expected.P95Ms) || !reflect.DeepEqual(row.MaxMs, expected.MaxMs) {
			t.Fatalf("window %d: %+v", i, row)
		}
	}
	if strings.Contains(w.Body.String(), "null") {
		t.Fatal("absent RTTs must be omitted")
	}
	for _, limit := range []int{w.Body.Len(), w.Body.Len() - 1} {
		capped, err := readWindows(rec.Dir(), limit)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(capped)
		if err != nil || len(data)+1 > limit || len(capped.Windows) < 2 || capped.Truncated != (limit < w.Body.Len()) {
			t.Fatalf("budget %d: %d bytes, truncated %t: %v", limit, len(data)+1, capped.Truncated, err)
		}
	}
	if err := os.WriteFile(filepath.Join(rec.Dir(), "windows.truncated"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if marked := decoded[windowsView](t, a.call("GET", base+"/windows", "", 200)); !marked.Truncated {
		t.Fatal("lost the recorder's truncation flag")
	}
	a.call("GET", "/api/runs/"+before+"/windows", "", 404)
	a.call("GET", "/api/runs/missing/windows", "", 404)
}
