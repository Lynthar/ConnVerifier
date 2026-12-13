package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/compare"
	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/verdict"
)

// compareRuns are runs of one path, built from the golden checks: evening runs with
// half the bandwidth and a longer round trip, afternoon runs as the goldens' node
// allows, and one evening run whose download was only a lower bound.
func compareRuns(t *testing.T) []result.Run {
	t.Helper()
	var checks []result.Check
	for _, pkg := range []string{"baseline", "load"} {
		checks = append(checks, goldenChecks(t, pkg)...)
	}
	for i := range checks {
		checks[i].Inferences, checks[i].Warnings, checks[i].NotProven = nil, nil, nil
	}
	base := envelope(checks)
	base.Host = &result.Host{Interfaces: []result.Interface{{Family: "ipv4", Route: result.RouteNode, Kind: "wired"}}}
	zone := time.FixedZone("UTC+8", 8*3600)
	run := func(n int, local time.Time, value func(comp result.Component) float64, bound bool) result.Run {
		data, _ := json.Marshal(base)
		var r result.Run
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		_, offset := local.Zone()
		r.RunID, r.Started, r.UTCOffsetS = fmt.Sprintf("run-%d", n), local.UTC(), &offset
		for i := range r.Uses {
			for j := range r.Uses[i].Conditions {
				for k := range r.Uses[i].Conditions[j].Components {
					comp := &r.Uses[i].Conditions[j].Components[k]
					if comp.Value != nil && comp.Status != result.Skip {
						v := value(*comp)
						comp.Value, comp.AtLeast, comp.Upper, comp.Status = &v, bound && comp.ID == verdict.Download, nil, result.Pass
					}
				}
			}
		}
		return r
	}
	spread := func(i int) float64 { return 1 + 0.02*float64(i%3) }
	var runs []result.Run
	for i := range 6 {
		day := time.Date(2026, 12, 14+i%5, 0, 0, 0, 0, zone).AddDate(0, 0, 7*(i/5))
		runs = append(runs,
			run(i, day.Add(20*time.Hour), func(c result.Component) float64 {
				switch c.ID {
				case verdict.Download, verdict.Upload:
					return 310 * spread(i)
				case verdict.RoundTrip:
					return 88 * spread(i)
				case verdict.Loss:
					return 0.2
				}
				return 12 * spread(i)
			}, false),
			run(10+i, day.Add(14*time.Hour), func(c result.Component) float64 {
				switch c.ID {
				case verdict.Download, verdict.Upload:
					return 620 * spread(i)
				case verdict.RoundTrip:
					return 52 * spread(i)
				case verdict.Loss:
					return 0.2
				}
				return 12 * spread(i+1)
			}, false))
	}
	runs = append(runs, run(20, time.Date(2026, 12, 23, 21, 0, 0, 0, zone), func(c result.Component) float64 {
		if c.ID == verdict.Loss {
			return 0.2
		}
		return 90
	}, true))
	return runs
}

var rawKey = regexp.MustCompile(`\b(compare|component|use|host|condition)\.[a-z_]+\b`)

func TestCompareGolden(t *testing.T) {
	v := compare.Build(compareRuns(t), compare.Options{})
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for name, view := range map[string]compare.View{"compare": v, "compare-empty": compare.Build(nil, compare.Options{})} {
			var b bytes.Buffer
			if err := Compare(&b, view, cat); err != nil {
				t.Fatal(err)
			}
			if s := b.String(); rawKey.MatchString(s) || strings.Contains(s, "{") {
				t.Errorf("%s %s has a raw key or placeholder:\n%s", name, lang, s)
			}
			golden(t, name+"."+lang+".txt", b.Bytes())
		}
	}
	cat, _ := i18n.Load("en")
	data, err := json.MarshalIndent(NewCompareView(v, cat), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "compare-view.en.json", append(data, '\n'))
	var b bytes.Buffer
	if err := CompareJSON(&b, v); err != nil {
		t.Fatal(err)
	}
	var back compare.View
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || len(back.Paths) != 1 {
		t.Errorf("JSON comparison reads back as %+v, %v", back, err)
	}
}
