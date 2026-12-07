package ui

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
)

type plan struct {
	command string
	id      string
	expires time.Time

	check    runner.Plan
	capacity capacity.Config
	ports    runner.PortsPlan
}

type planView struct {
	ID      string   `json:"plan_id"`
	Notices []string `json:"notices"`
	MLab    struct {
		Offered bool     `json:"offered"`
		Notice  []string `json:"notice"`
	} `json:"mlab"`
	Stress int `json:"stress"`
	Steps  int `json:"steps"`
}

type checkOptions struct {
	Command    string `json:"command"`
	Family     string `json:"family"`
	MLab       bool   `json:"mlab"`
	Cloudflare bool   `json:"cloudflare"`
	LibreSpeed bool   `json:"librespeed"`
	Ookla      bool   `json:"ookla"`
	Iperf3     string `json:"iperf3"`
}

type capacityOptions struct {
	Command   string `json:"command"`
	Clients   *int   `json:"clients"`
	Heartbeat int    `json:"heartbeat_s"`
	Duration  int    `json:"duration_s"`
}

type portsOptions struct {
	Command string `json:"command"`
	Only    string `json:"only"`
	Family  string `json:"family"`
	Ports   string `json:"ports"`
}

type flagConfig interface {
	RegisterFlags(*flag.FlagSet)
	Validate() error
}

func parseOptions(cfg flagConfig, invite string, args ...string) error {
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg.RegisterFlags(fs)
	if err := fs.Parse(append(args, "-node="+invite)); err != nil {
		return err
	}
	return cfg.Validate()
}

func (s *server) makePlan(q request) {
	var raw json.RawMessage
	if !q.body(&raw, false) {
		return
	}
	var in struct{ Command string }
	if err := json.Unmarshal(raw, &in); err != nil {
		q.fail(http.StatusBadRequest, "ui.error.body")
		return
	}
	invite, _, err := s.activeInvite()
	if err != nil {
		q.fail(http.StatusBadRequest, "invite.invalid")
		return
	}
	p := &plan{command: in.Command}
	view := planView{Notices: []string{}}
	view.MLab.Notice = []string{}
	notices, problem := p.prepare(q.Context(), raw, invite, &view)
	if problem != "" {
		q.fail(http.StatusBadRequest, problem)
		return
	}
	for _, m := range notices {
		line := report.Message(q.cat, m)
		if view.MLab.Offered && m.Key == "mlab.notice" {
			view.MLab.Notice = append(view.MLab.Notice, line)
		} else {
			view.Notices = append(view.Notices, line)
		}
	}
	p.id, p.expires = rand.Text(), time.Now().Add(10*time.Minute)
	s.mu.Lock()
	s.plan = p
	s.mu.Unlock()
	view.ID = p.id
	q.json(http.StatusOK, view)
}

func (p *plan) prepare(ctx context.Context, raw json.RawMessage, invite string, v *planView) ([]result.Message, string) {
	switch p.command {
	case "check":
		var in checkOptions
		if !decodeObject(raw, &in) {
			return nil, "ui.error.body"
		}
		args := []string{"-family=" + in.Family, "-mlab=" + strconv.FormatBool(in.MLab),
			"-cloudflare=" + strconv.FormatBool(in.Cloudflare), "-librespeed=" + strconv.FormatBool(in.LibreSpeed), "-ookla=" + strconv.FormatBool(in.Ookla)}
		if in.Iperf3 != "" {
			args = append(args, "-iperf3="+in.Iperf3)
		}
		var cfg runner.Config
		if err := parseOptions(&cfg, invite, args...); err != nil {
			return nil, "ui.error.check_options"
		}
		check, err := cfg.Plan(ctx, true)
		if err != nil {
			return nil, "ui.error.check_plan"
		}
		p.check = check
		v.MLab.Offered, v.Stress, v.Steps = check.OffersMLab(), check.Stress(), check.Steps()
		return check.Notice(), ""
	case "capacity":
		var in capacityOptions
		if !decodeObject(raw, &in) {
			return nil, "ui.error.body"
		}
		var args []string
		if in.Clients != nil {
			args = append(args, "-clients="+strconv.Itoa(*in.Clients))
		}
		if in.Heartbeat != 0 {
			args = append(args, "-heartbeat="+strconv.Itoa(in.Heartbeat)+"s")
		}
		if in.Duration != 0 {
			args = append(args, "-duration="+strconv.Itoa(in.Duration)+"s")
		}
		if err := parseOptions(&p.capacity, invite, args...); err != nil {
			if errors.Is(err, nodeclient.ErrNoInvite) {
				return nil, "ui.error.need_invite"
			}
			return nil, "ui.error.capacity_options"
		}
		v.Stress, v.Steps = 1, 1
		return []result.Message{p.capacity.Notice()}, ""
	case "ports":
		var in portsOptions
		if !decodeObject(raw, &in) {
			return nil, "ui.error.body"
		}
		if in.Only != "" && in.Only != ports.TCPID && in.Only != ports.UDPID {
			return nil, "ui.error.ports_options"
		}
		var cfg runner.PortsConfig
		if err := parseOptions(&cfg, invite, "-only="+in.Only, "-family="+in.Family, "-ports="+in.Ports); err != nil {
			if errors.Is(err, nodeclient.ErrNoInvite) {
				return nil, "ui.error.need_invite"
			}
			return nil, "ui.error.ports_options"
		}
		pp, err := cfg.Plan(ctx)
		if err != nil {
			return nil, "ui.error.ports_family"
		}
		p.ports = pp
		v.Stress, v.Steps = pp.Runs(), pp.Runs()
		return []result.Message{pp.Notice()}, ""
	default:
		return nil, "ui.error.command"
	}
}
