package store

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func testWindow(i int) stability.Window {
	left := start.Add(time.Duration(i) * 10 * time.Second)
	return stability.Window{Start: left, End: left.Add(10 * time.Second), Sent: 4, Received: 3}
}

func begin(t *testing.T, dir string, at time.Time, id string) *Recorder {
	t.Helper()
	r, err := Begin(dir, at, id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func requireFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, want) {
		t.Fatalf("%s contains %v, want %v", dir, names, want)
	}
}

func TestRecorderRotatesAndCloses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")
	r := begin(t, dir, start.In(time.FixedZone("UTC+8", 8*3600)), "ABCD1234")
	path := filepath.Join(dir, "20260102T030405Z-abcd.d")
	for i := range 59 {
		r.Window("ipv4", testWindow(i))
	}
	requireFiles(t, path, ".windows-0001.jsonl.part", "events.jsonl")
	if runtime.GOOS != "windows" {
		for _, p := range []string{dir, path, filepath.Join(path, "events.jsonl"), filepath.Join(path, ".windows-0001.jsonl.part")} {
			fi, err := os.Stat(p)
			if err != nil || fi.Mode().Perm()&0o077 != 0 {
				t.Fatalf("expected owner-only %s: %v, %v", p, fi, err)
			}
		}
	}
	r.Window("ipv4", testWindow(59))
	requireFiles(t, path, "events.jsonl", "windows-0001.jsonl")
	r.Window("ipv6", testWindow(60))
	requireFiles(t, path, ".windows-0002.jsonl.part", "events.jsonl", "windows-0001.jsonl")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	requireFiles(t, path, "events.jsonl", "windows-0001.jsonl", "windows-0002.jsonl")
}

func TestRecorderByteLimitsKeepEvents(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")
	r := begin(t, dir, start, "abcd")
	path := filepath.Join(dir, "20260102T030405Z-abcd.d")
	w := testWindow(0)
	b, err := json.Marshal(windowRow{"ipv4", w})
	if err != nil {
		t.Fatal(err)
	}
	lineSize := len(b) + 1
	const mib = 1 << 20
	for range mib/lineSize + 1 {
		r.Window("ipv4", w)
	}
	requireFiles(t, path, ".windows-0002.jsonl.part", "events.jsonl", "windows-0001.jsonl")
	for i := mib/lineSize + 1; i < 64*mib/lineSize+3; i++ {
		r.Window("ipv4", w)
	}
	r.Event("ipv6", result.Event{At: start, Kind: "route"})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := readRecording(path)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, p := range info.segments {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() > mib || fi.Size()%int64(lineSize) != 0 {
			t.Errorf("segment %s has %d bytes", p, fi.Size())
		}
		total += fi.Size()
	}
	c := result.Check{}
	r.Annotate(&c)
	if total != int64(64*mib/lineSize*lineSize) || !info.truncated ||
		len(c.Warnings) != 1 || c.Warnings[0].Key != "stability.warning.windows_truncated" {
		t.Fatalf("saved %d bytes, truncated %v, warnings %v", total, info.truncated, c.Warnings)
	}
	if events := info.family("ipv6").events; len(events) != 1 || events[0].Kind != "route" {
		t.Fatalf("events after the cap: %v", events)
	}
}

func TestRecorderCrash(t *testing.T) {
	const childDir = "CONNVERIFIER_TEST_CRASH_DIR"
	if dir := os.Getenv(childDir); dir != "" {
		r := begin(t, dir, start, "abcd")
		for i := range 121 {
			w := testWindow(i)
			w.Invalid = i == 1
			r.Window("ipv4", w)
		}
		e := result.Event{At: start, Kind: "unreachable"}
		r.Event("ipv4", e)
		e.DurationMs = 30_000
		r.Event("ipv4", e)
		e = result.Event{At: start.Add(1190 * time.Second), Kind: "loss", Params: map[string]any{"peak_pct": 25}}
		r.Event("ipv4", e)
		r.Event("ipv6", e)
		e.DurationMs = 7000
		r.Event("ipv6", e)
		r.Event("ipv4", result.Event{At: start.Add(1211 * time.Second), Kind: "drop", Params: map[string]any{"bucket": "timeout"}})
		r.Event("ipv4", result.Event{At: start.Add(20 * time.Second), Kind: "route"})
		return // the child process exits with no Recorder.Close
	}
	dir := filepath.Join(t.TempDir(), "results")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecorderCrash$")
	cmd.Env = append(os.Environ(), childDir+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("recording child: %v\n%s", err, out)
	}
	path := filepath.Join(dir, "20260102T030405Z-abcd.d")
	requireFiles(t, path, ".windows-0003.jsonl.part", "events.jsonl", "windows-0001.jsonl", "windows-0002.jsonl")
	// A torn final append must leave every earlier synced event readable.
	f, err := os.OpenFile(filepath.Join(path, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"family":"ipv4","at":`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if dirs, err := Interrupted(dir); err != nil || !slices.Equal(dirs, []string{path}) {
		t.Fatalf("interrupted: %v, %v", dirs, err)
	}
	if at, events, segments, err := InterruptedCounts(path); err != nil || at != start || events != 5 || segments != 2 {
		t.Fatalf("list: %v, %d events, %d segments, %v", at, events, segments, err)
	}
	run, err := Load(path)
	if err != nil || !run.Interrupted || run.ElapsedMs != 1211000 || len(run.Checks) != 2 {
		t.Fatalf("replay: %+v, %v", run, err)
	}
	v4, v6 := run.Checks[0], run.Checks[1]
	if v4.Status != result.Invalid || v4.Path.Family != "ipv4" || v4.ElapsedMs != 1200000 || len(v4.Events) != 4 ||
		v4.Events[0].DurationMs != 30000 || v4.Events[0].Open || v4.Events[0].Params["after_route"] != true ||
		v4.Events[2].DurationMs != 21000 || !v4.Events[2].Open || v4.Events[3].Open ||
		v6.Path.Family != "ipv6" || len(v6.Events) != 1 || v6.Events[0].DurationMs != 7000 || v6.Events[0].Open {
		t.Fatalf("replayed timelines: %+v, %+v", v4, v6)
	}
	metrics := map[string]result.Metric{}
	for _, m := range v4.Metrics {
		metrics[m.ID] = m
	}
	for id, want := range map[string]float64{"windows": 120, "windows.invalid": 1, "valid.ms": 1190000, "invalid.ms": 10000,
		"unreachable.count": 1, "unreachable.ms": 20000, "drops.timeout": 1, "loss": 25} {
		if m := metrics[id]; m.Value == nil || *m.Value != want {
			t.Errorf("%s: %+v, want %g", id, m, want)
		}
	}
	loss := metrics["loss"]
	if loss.Samples != 476 || loss.Low == nil || loss.High == nil {
		t.Errorf("replayed loss: %+v", loss)
	}
	for _, id := range []string{"rtt.p50", "rtt.p95", "rtt.p99", "rtt.baseline", "address.queries.failed"} {
		if _, ok := metrics[id]; ok {
			t.Errorf("replay reported %s without raw measurements", id)
		}
	}
}

func TestSaveRetainsRunsWithTheirRecordings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")
	for i := range Keep + 2 {
		at, id := start.Add(time.Duration(i)*time.Second), fmt.Sprintf("r%03d", i)
		if i < 5 {
			if err := begin(t, dir, at, id).Close(); err != nil {
				t.Fatal(err)
			}
		}
		if i != 1 && i != 3 && i != 4 {
			if _, err := Save(dir, run(at, id)); err != nil {
				t.Fatal(err)
			}
		}
	}
	saved, err := List(dir)
	if err != nil || len(saved) != Keep-2 {
		t.Fatalf("saved: %d, %v", len(saved), err)
	}
	want := []string{filepath.Join(dir, "20260102T030409Z-r004.d"), filepath.Join(dir, "20260102T030408Z-r003.d")}
	if dirs, err := Interrupted(dir); err != nil || !slices.Equal(dirs, want) {
		t.Fatalf("orphan recordings: %v, %v", dirs, err)
	}
	for _, old := range []string{"20260102T030405Z-r000.json", "20260102T030405Z-r000.d", "20260102T030406Z-r001.d"} {
		if _, err := os.Stat(filepath.Join(dir, old)); !os.IsNotExist(err) {
			t.Errorf("old run %s: %v", old, err)
		}
	}
	requireFiles(t, filepath.Join(dir, "20260102T030407Z-r002.d"), "events.jsonl")
}
