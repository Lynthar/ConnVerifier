package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestViewGolden(t *testing.T) {
	zone = time.UTC
	run := summaryRuns(t)["check"]
	golden := func(name string, view any) {
		t.Helper()
		data, err := json.MarshalIndent(view, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		compare(t, name, append(data, '\n'))
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		golden("summary-view."+lang+".json", NewSummaryView(run, cat))
		if lang == "en" {
			golden("detail-view.en.json", NewDetailView(run, cat))
		}
	}
}

func TestViewText(t *testing.T) {
	for name, run := range summaryRuns(t) {
		t.Run(name, func(t *testing.T) { checkViewText(t, run) })
	}
}

// Reassemble both texts using only the data a page receives.
func checkViewText(t *testing.T, run result.Run) {
	t.Helper()
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		summary, detail := NewSummaryView(run, cat), NewDetailView(run, cat)
		var s, d strings.Builder
		if err := Summary(&s, run, cat); err != nil {
			t.Fatal(err)
		}
		if want := summaryFromLines(summary); s.String() != want {
			t.Errorf("%s summary differs from its view: %s", lang, firstDiff(s.String(), want))
		}
		if err := Text(&d, run, cat); err != nil {
			t.Fatal(err)
		}
		if want := detailFromLines(detail); d.String() != want {
			t.Errorf("%s detail differs from its view: %s", lang, firstDiff(d.String(), want))
		}
		if len(detail.Checks) != len(run.Checks) {
			t.Fatalf("%s: %d detail blocks for %d checks", lang, len(detail.Checks), len(run.Checks))
		}
		for _, path := range summary.Paths {
			for _, use := range path.Uses {
				for _, c := range use.Conditions {
					if !strings.Contains(c.Verdict, c.Why) || !strings.Contains(c.Text, c.Verdict) {
						t.Errorf("%s: %s condition %q: why %q is not part of verdict %q", lang, use.ID, c.Scenario, c.Why, c.Verdict)
					}
				}
			}
		}
		for _, row := range summary.Checks {
			check := run.Checks[row.Index]
			if row.ID != check.ID || row.Family != check.Path.Family || row.Status != check.Status || detail.Checks[row.Index].Status != row.Status {
				t.Errorf("%s: row %d (%s %s %s) does not match its check", lang, row.Index, row.ID, row.Family, row.Status)
			}
			if !strings.Contains(row.Text, row.Detail) {
				t.Errorf("%s: row %d shows detail absent from its text: %q", lang, row.Index, row.Detail)
			}
		}
	}
}

func summaryFromLines(v SummaryView) string {
	lines := []string{v.Header}
	if v.Interrupted != "" {
		lines = append(lines, v.Interrupted)
	}
	for _, path := range v.Paths {
		lines = append(lines, "", path.Heading)
		for _, use := range path.Uses {
			var conditions []string
			for _, c := range use.Conditions {
				conditions = append(conditions, c.Text)
			}
			lines = append(lines, strings.Join(conditions, "\n"))
		}
	}
	lines = append(lines, "", v.ChecksTitle)
	for _, check := range v.Checks {
		lines = append(lines, check.Text)
	}
	notes := v.Notes
	if v.OpenFlags != "" {
		notes = append(notes, v.OpenFlags)
	}
	if len(notes) > 0 {
		lines = append(lines, "", v.NotesTitle)
		for _, note := range notes {
			lines = append(lines, "  - "+note)
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func detailFromLines(v DetailView) string {
	var blocks []string
	add := func(b Block) {
		var lines []string
		for _, line := range b.Lines {
			lines = append(lines, line.Text)
		}
		blocks = append(blocks, strings.Join(lines, "\n")+"\n")
	}
	if v.Host != nil {
		add(*v.Host)
	}
	if v.Uses != nil {
		add(*v.Uses)
	}
	for _, b := range v.Checks {
		add(b)
	}
	text := strings.Join(blocks, "\n")
	if v.Interrupted != "" {
		text = v.Interrupted + "\n\n" + text
	}
	return text
}
