package ui

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/report"
)

type entry struct {
	seq uint64
	e   progress.Event
	end *completion
}

func (r *run) send(e progress.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch e.Kind {
	case progress.Begin:
		e.Checks = slices.Clone(e.Checks)
	case progress.Tick:
		if e.P50Ms != nil {
			e.P50Ms = new(*e.P50Ms)
		}
		if e.LossPct != nil {
			e.LossPct = new(*e.LossPct)
		}
	case progress.TimelineEvent:
		e.Timeline.Params = maps.Clone(e.Timeline.Params)
	case progress.Rate, progress.Hold, progress.Scan, progress.Wait:
		i := slices.IndexFunc(r.log, func(prev entry) bool {
			p := prev.e
			return p.Kind == e.Kind && p.Check == e.Check && p.Family == e.Family && (e.Kind != progress.Rate || p.Direction == e.Direction)
		})
		if i >= 0 {
			r.log = slices.Delete(r.log, i, i+1)
		}
	}
	r.seq++
	r.log = append(r.log, entry{seq: r.seq, e: e})
	close(r.changed)
	r.changed = make(chan struct{})
}

// after takes the pending events and their wakeup channel under the same lock.
func (r *run) after(seq uint64) ([]entry, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := sort.Search(len(r.log), func(i int) bool { return r.log[i].seq > seq })
	if first == len(r.log) {
		return nil, r.changed
	}
	return slices.Clone(r.log[first:]), r.changed
}

func (v entry) view(cat *i18n.Catalog) map[string]any {
	if d := v.end; d != nil {
		var messages []string
		for _, key := range d.errorKeys {
			messages = append(messages, cat.Text(key, nil))
		}
		return map[string]any{"seq": v.seq, "kind": "done", "run_id": d.id, "interrupted": d.interrupted, "error": strings.Join(messages, " ")}
	}
	e := v.e
	row := map[string]any{"seq": v.seq, "family": e.Family}
	if e.Kind != progress.Begin {
		row["check"] = e.Check
	}
	switch e.Kind {
	case progress.Begin:
		row["kind"], row["step"], row["steps"], row["checks"] = "begin", e.Step, e.Steps, e.Checks
	case progress.End:
		row["kind"], row["status"] = "end", e.Status
	case progress.Rate:
		row["kind"], row["direction"], row["bps"] = "rate", e.Direction, e.BitsPerSecond
		row["label"], row["value"] = report.ProgressRate(cat, e)
		return row
	case progress.Hold:
		row["kind"], row["target"], row["active"], row["drops"] = "hold", e.Target, e.Active, e.Drops
	case progress.Scan:
		row["kind"], row["pass"], row["done"], row["total"] = "scan", e.Pass, e.Done, e.Total
		row["reached"], row["paused"] = e.Reached, e.Paused
	case progress.Tick:
		row["kind"], row["events"] = "tick", e.EventCount
		row["elapsed_ms"], row["duration_ms"] = e.Elapsed.Milliseconds(), e.Duration.Milliseconds()
		if e.P50Ms != nil {
			row["p50_ms"] = *e.P50Ms
		}
		if e.LossPct != nil {
			row["loss_pct"] = *e.LossPct
		}
		return row
	case progress.Wait:
		row["kind"], row["elapsed_ms"], row["duration_ms"] = "wait", e.Elapsed.Milliseconds(), e.Duration.Milliseconds()
	case progress.TimelineEvent:
		ev := e.Timeline
		if ev.Params == nil {
			ev.Params = map[string]any{}
		}
		row["kind"] = "timeline"
		row["event"] = map[string]any{"at": ev.At, "kind": ev.Kind, "duration_ms": ev.DurationMs, "open": ev.Open, "params": ev.Params}
	}
	if e.Kind == progress.Begin || e.Kind == progress.End {
		row["text"] = report.ProgressName(cat, e) // the page shows the step and the status itself
	} else {
		row["text"] = report.ProgressText(cat, e)
	}
	return row
}

func (s *server) events(q request) {
	r := s.currentRun()
	if r == nil {
		q.fail(http.StatusNotFound, "ui.error.no_run")
		return
	}
	var after uint64
	if value := q.URL.Query().Get("after"); value != "" {
		var err error
		if after, err = strconv.ParseUint(value, 10, 64); err != nil {
			q.fail(http.StatusBadRequest, "ui.error.after")
			return
		}
	}
	q.w.Header().Set("Content-Type", "application/x-ndjson")
	ctl := http.NewResponseController(q.w)
	if err := ctl.Flush(); err != nil {
		return
	}
	enc := json.NewEncoder(q.w)
	for q.Context().Err() == nil {
		entries, changed := r.after(after)
		for _, v := range entries {
			if err := enc.Encode(v.view(q.cat)); err != nil || ctl.Flush() != nil {
				return
			}
			after = v.seq
		}
		if changed == nil {
			return
		}
		select {
		case <-changed:
		case <-q.Context().Done():
			return
		}
	}
}
