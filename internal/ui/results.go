package ui

import (
	"bytes"
	"net/http"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/compare"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/idle"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/share"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

type listItem struct {
	report.ListView
	ID          string `json:"id"`
	Interrupted bool   `json:"interrupted"`
	Command     string `json:"command"`
}

func resultID(path string) string { return strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)) }

// The saved envelope identifies the command by the checks it produced.
func commandOf(r result.Run) string {
	for _, c := range r.Checks {
		switch c.ID {
		case capacity.HoldID, capacity.TCPID:
			return "capacity"
		case ports.TCPID, ports.UDPID:
			return "ports"
		case idle.TCPID, idle.UDPID, stability.ID:
			return "stability"
		}
	}
	return "check"
}

func (s *server) savedRuns() ([]store.RunFiles, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := store.ListRuns(s.resultDir)
	if s.recording != "" && s.current.state().Running {
		files = slices.DeleteFunc(files, func(f store.RunFiles) bool {
			return f.Result == "" && f.Recording == s.recording
		})
	}
	return files, err
}

func (s *server) list(q request) {
	runs, err := s.savedRuns()
	if err != nil {
		q.fail(http.StatusInternalServerError, "ui.error.read_result")
		return
	}
	items := make([]listItem, 0, len(runs))
	for _, files := range runs {
		path := files.Path()
		record, err := store.Load(path)
		if err != nil {
			continue // one unreadable file does not hide the others
		}
		command := "stability" // an interrupted recording may have no sealed rows
		if files.Result != "" {
			command = commandOf(record)
		}
		items = append(items, listItem{ListView: report.NewListView(record, q.cat), ID: resultID(path),
			Interrupted: record.Interrupted, Command: command})
	}
	q.json(http.StatusOK, items)
}

// comparison sets the saved results side by side by time of day, as the compare
// command does with no flags; an interrupted recording is not compared.
func (s *server) comparison(q request) {
	runs, err := s.savedRuns()
	if err != nil {
		q.fail(http.StatusInternalServerError, "ui.error.read_result")
		return
	}
	var records []result.Run
	for _, files := range runs {
		if files.Result == "" {
			continue
		}
		if record, err := store.Load(files.Result); err == nil { // one unreadable file does not hide the others
			records = append(records, record)
		}
	}
	q.json(http.StatusOK, report.NewCompareView(compare.Build(records, compare.Options{}), q.cat))
}

func findRun(runs []store.RunFiles, id string) store.RunFiles {
	for _, files := range runs {
		if resultID(files.Path()) == id {
			return files
		}
	}
	return store.RunFiles{}
}

func (s *server) unsavedResult() (*result.Run, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.current; r != nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.outcome != nil && r.outcome.unsaved != nil {
			return r.outcome.unsaved, s.recording
		}
	}
	return nil, ""
}

// load opens only paths in the store's inventory. "last" is the current run's unsaved result.
func (s *server) load(id string) (*result.Run, error) {
	if id == "last" {
		r, _ := s.unsavedResult()
		return r, nil
	}
	runs, err := s.savedRuns()
	if err != nil {
		return nil, err
	}
	path := findRun(runs, id).Path()
	if path == "" {
		return nil, nil
	}
	r, err := store.Load(path)
	return &r, err
}

func (s *server) result(q request) {
	id, format, suffix := strings.Cut(strings.TrimPrefix(q.URL.Path, "/api/runs/"), "/")
	if id == "" || suffix && format != "json" && format != "share.json" && format != "share.txt" && format != "windows" {
		q.fail(http.StatusNotFound, "ui.error.not_found")
		return
	}
	if !q.allow(http.MethodGet) {
		return
	}
	if format == "windows" {
		s.windows(q, id)
		return
	}
	record, err := s.load(id)
	if err != nil {
		q.fail(http.StatusInternalServerError, "ui.error.read_result")
		return
	}
	if record == nil {
		q.fail(http.StatusNotFound, "ui.error.not_found")
		return
	}
	if !suffix {
		q.json(http.StatusOK, map[string]any{"summary": report.NewSummaryView(*record, q.cat), "detail": report.NewDetailView(*record, q.cat)})
		return
	}
	r := *record
	if format != "json" {
		if r, err = share.Redact(r); err != nil {
			q.fail(http.StatusInternalServerError, "ui.error.read_result")
			return
		}
	}
	if format == "share.txt" {
		q.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		report.Summary(q.w, r, q.cat)
		return
	}
	var b bytes.Buffer
	if err := report.JSON(&b, r); err != nil {
		q.fail(http.StatusInternalServerError, "ui.error.read_result")
		return
	}
	q.w.Header().Set("Content-Type", "application/json")
	q.w.Header().Set("Content-Disposition", `attachment; filename="`+id+"."+format+`"`)
	b.WriteTo(q.w)
}
