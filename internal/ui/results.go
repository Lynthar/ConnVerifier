package ui

import (
	"bytes"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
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

func resultID(path string) string { return strings.TrimSuffix(filepath.Base(path), ".json") }

// The saved envelope identifies the command by the checks it produced.
func commandOf(r result.Run) string {
	for _, c := range r.Checks {
		switch c.ID {
		case capacity.ID:
			return "capacity"
		case ports.TCPID, ports.UDPID:
			return "ports"
		}
	}
	return "check"
}

func (s *server) list(q request) {
	paths, err := store.List(s.resultDir)
	if err != nil {
		q.fail(http.StatusInternalServerError, "ui.error.read_result")
		return
	}
	items := make([]listItem, 0, len(paths))
	for _, path := range paths {
		record, err := store.Load(path)
		if err != nil {
			continue // one unreadable file does not hide the others
		}
		items = append(items, listItem{ListView: report.NewListView(record, q.cat), ID: resultID(path),
			Interrupted: record.Interrupted, Command: commandOf(record)})
	}
	q.json(http.StatusOK, items)
}

// load opens only paths returned by List. "last" refers to the current run's unsaved result.
func (s *server) load(id string) (*result.Run, error) {
	if id == "last" {
		if r := s.currentRun(); r != nil {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.outcome != nil {
				return r.outcome.unsaved, nil
			}
		}
		return nil, nil
	}
	paths, err := store.List(s.resultDir)
	if err != nil {
		return nil, err
	}
	for _, path := range paths {
		if resultID(path) == id {
			r, err := store.Load(path)
			return &r, err
		}
	}
	return nil, nil
}

func (s *server) result(q request) {
	id, format, suffix := strings.Cut(strings.TrimPrefix(q.URL.Path, "/api/runs/"), "/")
	if id == "" || suffix && format != "json" && format != "share.json" && format != "share.txt" {
		q.fail(http.StatusNotFound, "ui.error.not_found")
		return
	}
	if !q.allow(http.MethodGet) {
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
