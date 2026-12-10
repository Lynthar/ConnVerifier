package ui

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

type windowView struct {
	Family   string    `json:"family"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Sent     uint64    `json:"sent"`
	Received uint64    `json:"received"`
	MinMs    *float64  `json:"min_ms,omitempty"`
	P50Ms    *float64  `json:"p50_ms,omitempty"`
	P95Ms    *float64  `json:"p95_ms,omitempty"`
	MaxMs    *float64  `json:"max_ms,omitempty"`
	Invalid  bool      `json:"invalid"`
	Drops    uint64    `json:"drops"`
}

type windowsView struct {
	Windows   []windowView `json:"windows"`
	Truncated bool         `json:"truncated"`
}

func readWindows(dir string, maxBodyBytes int) (windowsView, error) {
	view := windowsView{Windows: []windowView{}}
	remaining := maxBodyBytes - len(`{"windows":[],"truncated":false}`+"\n")
	full := errors.New("window response is full")
	truncated, err := store.ReadWindows(dir, func(family string, w stability.Window) error {
		row := windowView{Family: family, Start: w.Start, End: w.End, Sent: w.Sent, Received: w.Received,
			MinMs: w.MinMs, P50Ms: w.P50Ms, P95Ms: w.P95Ms, MaxMs: w.MaxMs, Invalid: w.Invalid, Drops: w.Drops}
		data, err := json.Marshal(row)
		if err != nil {
			return err
		}
		size := len(data)
		if len(view.Windows) > 0 {
			size++ // comma between rows
		}
		if size > remaining {
			return full
		}
		remaining -= size
		view.Windows = append(view.Windows, row)
		return nil
	})
	if err != nil && err != full {
		return windowsView{}, err
	}
	view.Truncated = truncated || err == full
	slices.SortFunc(view.Windows, func(a, b windowView) int {
		if a.Family != b.Family {
			return strings.Compare(a.Family, b.Family)
		}
		return a.Start.Compare(b.Start)
	})
	return view, nil
}

func (s *server) windows(q request, id string) {
	if id == "last" {
		_, dir := s.unsavedResult()
		if dir == "" {
			q.fail(http.StatusNotFound, "ui.error.not_found")
			return
		}
		id = resultID(dir)
	}
	runs, err := store.ListRuns(s.resultDir)
	if err != nil {
		q.fail(http.StatusInternalServerError, "ui.error.read_result")
		return
	}
	dir := findRun(runs, id).Recording
	if dir == "" {
		q.fail(http.StatusNotFound, "ui.error.not_found")
		return
	}
	view, err := readWindows(dir, 32<<20)
	if errors.Is(err, os.ErrNotExist) {
		q.fail(http.StatusNotFound, "ui.error.not_found")
		return
	}
	if err != nil {
		q.fail(http.StatusInternalServerError, "ui.error.read_result")
		return
	}
	q.json(http.StatusOK, view)
}
