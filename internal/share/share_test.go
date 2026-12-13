package share

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

var timeType = reflect.TypeOf(time.Time{})

// container reports whether t is something walked into rather than a value of
// its own: a struct, or a pointer to or a slice of one.
func container(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	return t.Kind() == reflect.Struct && t != timeType
}

// Whoever adds a field to a result must say what becomes of it in a shared copy.
func TestEveryFieldSaysWhatBecomesOfIt(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var visit func(reflect.Type)
	visit = func(typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		if seen[typ] {
			return
		}
		seen[typ] = true
		for i := range typ.NumField() {
			f := typ.Field(i)
			class := f.Tag.Get("share")
			switch {
			case container(f.Type):
				if class != "" {
					t.Errorf("%s.%s is walked into and must carry no share tag", typ.Name(), f.Name)
				}
				visit(f.Type)
			case class == "keep" || class == "drop":
			case class == "node" || class == "label":
				if f.Type.Kind() != reflect.String {
					t.Errorf("%s.%s: %s applies to a string", typ.Name(), f.Name, class)
				}
			case class == "params":
				if f.Type != reflect.TypeOf(map[string]any{}) {
					t.Errorf("%s.%s: params applies to a map of parameters", typ.Name(), f.Name)
				}
			default:
				t.Errorf("%s.%s has no share tag: say keep, drop, node, label or params", typ.Name(), f.Name)
			}
		}
	}
	visit(reflect.TypeOf(result.Run{}))
}

// canaries are what must not come through; planted holds them in every form a
// result can carry text in.
var canaries = []string{"canary-host.example", "198.51.100.77", "2001:db8::77", "00:11:22:33:44:55", "alice"}

const planted = "dial tcp 198.51.100.77:443: connect: refused; lookup canary-host.example on [2001:db8::77]:53; " +
	"open /Users/alice/Library/x: denied; C:\\Users\\alice\\AppData; via 00:11:22:33:44:55"

// fill plants a canary in every field that is not kept as it is.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := range 2 {
			fill(v.Index(i))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Field(i)
			switch v.Type().Field(i).Tag.Get("share") {
			case "":
				fill(f)
			case "node":
				f.SetString("canary-host.example:7443")
			case "label":
				f.SetString("alice's node")
			case "drop":
				switch f.Kind() {
				case reflect.String:
					f.SetString("198.51.100.77:51234")
				case reflect.Pointer:
					f.Set(reflect.New(f.Type().Elem()))
				}
			case "params":
				f.Set(reflect.ValueOf(map[string]any{
					"addr": "canary-host.example:7443", "error": planted, "last_error": planted, "message": planted,
					"something_new": "canary-host.example", "nested": []any{"alice", 3.0}, "deeper": map[string]any{"error": planted},
					"count": 3.0, "phase": "download", "gateway_class": "private",
				}))
			}
		}
	}
}

func TestNoCanarySurvives(t *testing.T) {
	var run result.Run
	fill(reflect.ValueOf(&run).Elem())
	before, _ := json.Marshal(run)
	for _, c := range canaries {
		if !bytes.Contains(before, []byte(c)) {
			t.Fatalf("the planted result does not hold %q", c)
		}
	}
	shared, err := Redact(run)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(shared)
	for _, c := range canaries {
		if bytes.Contains(after, []byte(c)) {
			t.Errorf("%q came through:\n%s", c, after)
		}
	}
	if again, _ := json.Marshal(run); !bytes.Equal(again, before) {
		t.Error("Redact changed the result it was given")
	}
	if run.UTCOffsetS == nil || shared.UTCOffsetS != nil {
		t.Errorf("UTC offset %v, shared %v: the shared copy must not tell the time zone", run.UTCOffsetS, shared.UTCOffsetS)
	}
	p := shared.Checks[0].Warnings[0].Params
	if !shared.Shared || p["count"] != 3.0 || p["phase"] != "download" || p["gateway_class"] != "private" || p["something_new"] != Removed {
		t.Errorf("shared %v, parameters %v", shared.Shared, p)
	}
}

// Every golden result, shared: no address or node name is left, the node reads the
// same wherever it is named, and the copy still renders in full.
func TestGoldenResultsShared(t *testing.T) {
	for _, pkg := range []string{"capacity", "baseline", "load", "udpload", "gateway", "dns", "ports", "idle", "stability"} {
		data, err := os.ReadFile(filepath.Join("..", "probe", pkg, "testdata", "run.json"))
		if err != nil {
			t.Fatal(err)
		}
		run, err := report.Parse(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		shared, err := Redact(run)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := report.JSON(&out, shared); err != nil {
			t.Fatal(err)
		}
		for _, c := range run.Checks {
			for _, secret := range []string{c.Path.Node, nodeOf(c).Label, nodeOf(c).ObservedAddr} {
				if secret != "" && strings.Contains(out.String(), secret) {
					t.Errorf("%s: %q is still in the shared copy", pkg, secret)
				}
			}
		}
		for i, c := range shared.Checks {
			if run.Checks[i].Path.Node != "" && (c.Path.Node != "node-1" || nodeOf(c).Label != "node-1") {
				t.Errorf("%s: node %q named %q, want node-1 for both", pkg, c.Path.Node, nodeOf(c).Label)
			}
		}
		for _, lang := range i18n.Supported {
			cat, _ := i18n.Load(lang)
			var text bytes.Buffer
			if err := report.Text(&text, shared, cat); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(text.String(), "{") || strings.Contains(text.String(), Removed) {
				t.Errorf("%s %s: the shared copy renders with a gap:\n%s", pkg, lang, text.String())
			}
		}
	}
}

func TestOpenDownloadShared(t *testing.T) {
	data, err := os.ReadFile("../probe/ndt7/testdata/run.json")
	if err != nil {
		t.Fatal(err)
	}
	run, err := report.Parse(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	run.Uses = verdict.Uses(run.Checks)
	run.Notes = verdict.Notes(run.Checks, run.Uses)
	shared, err := Redact(run)
	if err != nil {
		t.Fatal(err)
	}
	if len(shared.Uses) != 1 || shared.Uses[0].SourceClass != "mlab" || shared.Uses[0].Node != "node-1" || shared.Checks[0].Path.Node != "node-1" {
		t.Fatalf("wrong source after sharing: %+v", shared.Uses)
	}
	jsonData, err := json.Marshal(shared)
	if err != nil {
		t.Fatal(err)
	}
	local := run.Checks[0]
	place := local.Params["city"].(string)
	if bytes.Contains(jsonData, []byte(place)) || bytes.Contains(jsonData, []byte(local.Path.Node)) {
		t.Error("the shared JSON names the server or city")
	}
	for _, lang := range i18n.Supported {
		cat, _ := i18n.Load(lang)
		for _, r := range []result.Run{run, shared} {
			var summary bytes.Buffer
			if err := report.Summary(&summary, r, cat); err != nil {
				t.Fatal(err)
			}
			p := map[string]any{"family": "IPv4", "source_class": cat.Text("class.mlab", nil), "place": place}
			heading := "summary.path.open"
			if !r.Shared {
				heading += "_location"
			}
			for _, key := range []string{heading, "note.open_download"} {
				if !strings.Contains(summary.String(), cat.Text(key, p)) {
					t.Errorf("%s shared=%v: missing %s in:\n%s", lang, r.Shared, key, summary.String())
				}
			}
			if r.Shared && (strings.Contains(summary.String(), place) || strings.Contains(summary.String(), Removed)) {
				t.Errorf("%s: shared summary shows a location or placeholder", lang)
			}
		}
	}
}

func nodeOf(c result.Check) result.NodeReport {
	if c.Node == nil {
		return result.NodeReport{}
	}
	return *c.Node
}

func TestTimelineAddressesRemoved(t *testing.T) {
	run := result.Run{Checks: []result.Check{{Events: []result.Event{
		{Kind: "address", At: time.Unix(30, 0).UTC(), Params: map[string]any{"from": "198.51.100.7", "to": "198.51.100.9"}},
		{Kind: "route", At: time.Unix(31, 0).UTC(), Params: map[string]any{"from": "eth0 192.0.2.5", "to": "eth1 192.0.2.9"}},
		{Kind: "drop", At: time.Unix(32, 0).UTC(), Params: map[string]any{"bucket": "node_closed", "reason": "replaced"}},
		{Kind: "loss", At: time.Unix(33, 0).UTC(), Open: true, DurationMs: 8000, Params: map[string]any{"peak_pct": 12.5}},
	}}}}
	shared, err := Redact(run)
	if err != nil {
		t.Fatal(err)
	}
	es := shared.Checks[0].Events
	for i, e := range es {
		if !e.At.Equal(run.Checks[0].Events[i].At) || e.Kind != run.Checks[0].Events[i].Kind {
			t.Fatal(e)
		}
	}
	if len(es[0].Params) != 0 || len(es[1].Params) != 0 || es[2].Params["bucket"] != "node_closed" || es[2].Params["reason"] != "replaced" ||
		!es[3].Open || es[3].DurationMs != 8000 || es[3].Params["peak_pct"] != 12.5 || run.Checks[0].Events[0].Params["from"] == nil {
		t.Fatalf("shared timeline %+v", es)
	}
}
