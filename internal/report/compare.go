package report

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Lynthar/ConnVerifier/internal/compare"
	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// CompareView holds the localized content of a comparison, in reading order.
type CompareView struct {
	Header     string            `json:"header"`
	Empty      string            `json:"empty,omitempty"`
	Paths      []ComparePathView `json:"paths"`
	NotesTitle string            `json:"notes_title"`
	Notes      []string          `json:"notes"`
}

type ComparePathView struct {
	Heading  string           `json:"heading"`
	Runs     string           `json:"runs"`
	Sections []CompareSection `json:"sections"`
	Left     string           `json:"left,omitempty"`
}

type CompareSection struct {
	Title string       `json:"title"`
	Rows  []CompareRow `json:"rows"`
}

type CompareRow struct {
	Verdict string   `json:"verdict"` // compare.Worse, Better, Same or TooFew
	Text    string   `json:"text"`
	Lines   []string `json:"lines,omitempty"` // the uses whose lines the difference crosses
}

// CompareJSON writes the comparison as indented JSON.
func CompareJSON(w io.Writer, v compare.View) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// Compare writes the comparison as text.
func Compare(w io.Writer, v compare.View, cat *i18n.Catalog) error {
	cv := NewCompareView(v, cat)
	var b strings.Builder
	b.WriteString(cv.Header + "\n")
	if cv.Empty != "" {
		b.WriteString("\n" + cv.Empty + "\n")
	}
	for _, p := range cv.Paths {
		fmt.Fprintf(&b, "\n%s\n  %s\n", p.Heading, p.Runs)
		for _, s := range p.Sections {
			fmt.Fprintf(&b, "  %s\n", s.Title)
			for _, r := range s.Rows {
				fmt.Fprintf(&b, "    %s\n", r.Text)
				for _, l := range r.Lines {
					fmt.Fprintf(&b, "      %s\n", l)
				}
			}
		}
		if p.Left != "" {
			fmt.Fprintf(&b, "  %s\n", p.Left)
		}
	}
	fmt.Fprintf(&b, "\n%s\n", cv.NotesTitle)
	for _, n := range cv.Notes {
		fmt.Fprintf(&b, "  - %s\n", n)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// NewCompareView localizes a comparison; the page shows the same view.
func NewCompareView(v compare.View, cat *i18n.Catalog) CompareView {
	cv := CompareView{
		Header:     cat.Text("compare.header", nil),
		Paths:      []ComparePathView{},
		NotesTitle: cat.Text("summary.notes", nil),
		Notes:      []string{cat.Text("compare.note.path", nil), cat.Text("compare.note.test", map[string]any{"runs": compare.MinRuns})},
	}
	if len(v.Paths) == 0 {
		cv.Empty = cat.Text("compare.none", map[string]any{"runs": compare.MinRuns})
	}
	for _, p := range v.Paths {
		label := p.Label
		if label == "" {
			label = p.Node
		}
		pv := ComparePathView{
			Heading: cat.Text("compare.path", map[string]any{
				"label": label, "family": familyText(p.Family), "kind": cat.Text("host.kind."+p.Kind, nil),
				"first": p.First.Local().Format("2006-01-02"), "last": p.Last.Local().Format("2006-01-02"),
			}),
			Runs:     cat.Text("compare.runs", map[string]any{"peak": p.PeakRuns, "other": p.OtherRuns}),
			Sections: []CompareSection{},
		}
		for _, condition := range []string{compare.Idle, compare.Loaded} {
			s := CompareSection{Title: cat.Text("compare.section."+condition, nil)}
			for _, r := range p.Rows {
				if r.Condition == condition {
					s.Rows = append(s.Rows, compareRow(cat, r))
				}
			}
			if len(s.Rows) > 0 {
				pv.Sections = append(pv.Sections, s)
			}
		}
		var left []string
		for _, item := range []struct {
			key   string
			count int
		}{{"lower_bound", p.Left.LowerBound}, {"node_busy", p.Left.NodeBusy}, {"version", p.Left.Version}} {
			if item.count > 0 {
				left = append(left, cat.Text("compare.left."+item.key, map[string]any{"count": item.count}))
			}
		}
		if len(left) > 0 {
			pv.Left = cat.Text("compare.left", map[string]any{"items": strings.Join(left, cat.Text("summary.join", nil))})
		}
		cv.Paths = append(cv.Paths, pv)
	}
	return cv
}

func compareRow(cat *i18n.Catalog, r compare.Row) CompareRow {
	what := cat.Text("component."+r.Quantity+".what", nil)
	if r.Quantity == compare.ExcessDelay {
		stat := r.Metric[strings.LastIndex(r.Metric, ".")+1:]
		what = cat.Text("compare.quantity.stat", map[string]any{"what": what, "stat": stat})
	}
	if r.Check != "" && (r.Quantity == compare.Download || r.Quantity == compare.Upload) {
		what = cat.Text("compare.quantity.check", map[string]any{"what": what, "check": checkName(cat, r.Check, nil)})
	}
	params := map[string]any{"what": capitalized(what), "peak": groupText(cat, r.Unit, r.Peak), "other": groupText(cat, r.Unit, r.Other)}
	switch r.Verdict {
	case compare.Worse, compare.Better:
		params["verdict"] = cat.Text("compare.verdict."+r.Verdict, map[string]any{"change": changeText(cat, r)})
	case compare.Same:
		params["verdict"] = cat.Text("compare.verdict.same", nil)
	default:
		params["verdict"] = cat.Text("compare.verdict.too_few", map[string]any{"needed": r.Needed})
	}
	row := CompareRow{Verdict: r.Verdict, Text: cat.Text("compare.row", params)}
	for _, l := range r.Lines {
		row.Lines = append(row.Lines, cat.Text("compare.line", map[string]any{
			"use":   cat.Text("use."+l.Use, nil),
			"peak":  cat.Text("use.status."+string(l.Peak), nil),
			"other": cat.Text("use.status."+string(l.Other), nil),
			"good":  shortValue(cat, result.Metric{Unit: r.Unit, Value: &l.Good}),
			"bad":   shortValue(cat, result.Metric{Unit: r.Unit, Value: &l.Bad}),
		}))
	}
	return row
}

// groupText is a group's median and, when they differ, its least and greatest value.
func groupText(cat *i18n.Catalog, unit string, g compare.Group) string {
	if g.Median == nil {
		return cat.Text("compare.group.none", nil)
	}
	median := shortValue(cat, result.Metric{Unit: unit, Value: g.Median})
	if *g.Min == *g.Max {
		return cat.Text("compare.group.one", map[string]any{"median": median, "runs": g.Runs})
	}
	lower := shortValue(cat, result.Metric{Unit: unit, Value: g.Min})
	upper := shortValue(cat, result.Metric{Unit: unit, Value: g.Max})
	if _, u, ok := strings.Cut(upper, " "); ok { // the unit once, after the range
		lower = strings.TrimSuffix(lower, " "+u)
	}
	return cat.Text("compare.group", map[string]any{"median": median, "runs": g.Runs, "min": lower, "max": upper})
}

// capitalized starts a quantity's name, written for the middle of a sentence, with
// a capital where its script has one.
func capitalized(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[size:]
}

// changeText says how far the peak median lies from the other: a rate in percent,
// a loss in percentage points, a delay in its own unit.
func changeText(cat *i18n.Catalog, r compare.Row) string {
	if r.Change == nil || *r.Change == 0 {
		return cat.Text("compare.change.none", nil)
	}
	size := math.Abs(*r.Change)
	var amount string
	switch r.Unit {
	case result.UnitMbps:
		amount = sig3(size) + "%"
	case result.UnitPercent:
		amount = cat.Text("compare.change.points", map[string]any{"value": sig3(size)})
	default:
		amount = shortValue(cat, result.Metric{Unit: r.Unit, Value: &size})
	}
	if *r.Change < 0 {
		return cat.Text("compare.change.lower", map[string]any{"amount": amount})
	}
	return cat.Text("compare.change.higher", map[string]any{"amount": amount})
}
