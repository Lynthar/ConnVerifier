package ui

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
	"github.com/Lynthar/ConnVerifier/internal/store"
)

type runState struct {
	Command string `json:"command"`
	Running bool   `json:"running"`
	Seq     uint64 `json:"seq"`
	RunID   string `json:"run_id"`
}

type completion struct {
	id          string
	interrupted bool
	errorKeys   []string
	unsaved     *result.Run
}

type run struct {
	command  string
	finished chan struct{}

	mu      sync.Mutex
	cancel  context.CancelFunc // nil once the measurement has ended and its interrupt status is fixed
	seq     uint64
	log     []entry
	changed chan struct{} // closed on every update; nil after done
	outcome *completion
}

func (s *server) currentRun() *run {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

func (r *run) state() runState {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := runState{Command: r.command, Running: r.outcome == nil, Seq: r.seq}
	if r.outcome != nil {
		v.RunID = r.outcome.id
	}
	return v
}

func (s *server) start(q request) {
	var in struct {
		PlanID string `json:"plan_id"`
		MLab   bool   `json:"mlab"`
	}
	if !q.body(&in, false) {
		return
	}
	s.mu.Lock()
	if s.current != nil && s.current.state().Running {
		s.mu.Unlock()
		q.fail(http.StatusConflict, "ui.error.running")
		return
	}
	p := s.plan
	if p == nil || p.id != in.PlanID || !time.Now().Before(p.expires) || s.ctx.Err() != nil {
		s.mu.Unlock()
		q.fail(http.StatusGone, "ui.error.plan_gone")
		return
	}
	if p.command == "check" && !in.MLab && p.check.OffersMLab() {
		p.check.DeclineMLab()
	}
	ctx, cancel := context.WithCancel(s.ctx)
	r := &run{command: p.command, cancel: cancel, finished: make(chan struct{}), changed: make(chan struct{})}
	s.current, s.plan, s.recording = r, nil, ""
	state := r.state()
	s.mu.Unlock()
	go s.execute(progress.With(ctx, r.send), r, p)
	q.json(http.StatusAccepted, map[string]runState{"run": state})
}

func (s *server) stop(q request) {
	if !q.body(&struct{}{}, true) {
		return
	}
	r := s.currentRun()
	if r == nil || !r.interrupt() {
		q.fail(http.StatusConflict, "ui.error.no_run")
		return
	}
	q.json(http.StatusOK, struct{}{})
}

func (r *run) interrupt() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel == nil {
		return false
	}
	r.cancel()
	return true
}

func (s *server) execute(ctx context.Context, r *run, p *plan) {
	started := time.Now()
	end := &completion{}
	var id string
	var recorder *store.Recorder
	if p.command == "stability" {
		id = runner.NewRunID()
		s.mu.Lock()
		var err error
		recorder, err = store.Begin(s.resultDir, started, id)
		if err != nil {
			end.errorKeys = append(end.errorKeys, "ui.error.recording")
		} else {
			s.recording = recorder.Dir()
		}
		s.mu.Unlock()
	}
	checks, families, err := s.measure(ctx, p, recorder)
	if err != nil && recorder != nil && checks != nil {
		// Stability returns its checks alongside a recorder write or close error.
		end.errorKeys = append(end.errorKeys, "ui.error.recording")
		err = nil
	}
	var record result.Run
	if err == nil {
		record = runner.NewRunWithID(id, started, time.Now(), families, s.opts.Version, checks...)
	}
	r.mu.Lock()
	end.interrupted = ctx.Err() != nil
	r.cancel()
	r.cancel = nil
	r.mu.Unlock()
	if err != nil {
		end.errorKeys = append(end.errorKeys, "ui.error.measure")
	} else {
		record.Interrupted = end.interrupted
		path, err := store.Save(s.resultDir, record)
		if err != nil {
			end.unsaved = &record
			end.errorKeys = append(end.errorKeys, "ui.error.save_result")
		} else {
			end.id = resultID(path)
		}
	}
	r.mu.Lock()
	r.outcome = end
	r.seq++
	r.log = append(r.log, entry{seq: r.seq, end: end})
	close(r.changed)
	r.changed = nil
	close(r.finished)
	r.mu.Unlock()
}

func (s *server) measure(ctx context.Context, p *plan, recorder *store.Recorder) ([]result.Check, []string, error) {
	switch p.command {
	case "check":
		f := s.runCheck
		if f == nil {
			f = runner.Check
		}
		checks, err := f(ctx, p.check, s.opts.Version)
		return checks, p.check.Families(), err
	case "ports":
		f := s.runPorts
		if f == nil {
			f = runner.Ports
		}
		checks, err := f(ctx, p.ports, s.opts.Version)
		return checks, p.ports.Families(), err
	case "stability":
		f := s.runStability
		if f == nil {
			f = runner.Stability
		}
		checks, err := f(ctx, p.stability, s.opts.Version, recorder)
		return checks, p.stability.Families(), err
	default: // capacity
		f := s.runCapacity
		if f == nil {
			f = runner.Capacity
		}
		c, err := f(ctx, p.capacity, s.opts.Version)
		var families []string
		if c.Path.Family != "" {
			families = []string{c.Path.Family}
		}
		return []result.Check{c}, families, err
	}
}
