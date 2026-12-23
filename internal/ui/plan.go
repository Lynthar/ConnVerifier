package ui

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/ports"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
)

type plan struct {
	command string
	id      string
	expires time.Time

	check     runner.Plan
	capacity  runner.CapacityPlan
	ports     runner.PortsPlan
	stability runner.StabilityPlan
}

type planView struct {
	ID      string   `json:"plan_id"`
	Notices []string `json:"notices"`
	MLab    struct {
		Offered bool     `json:"offered"`
		Notice  []string `json:"notice"`
	} `json:"mlab"`
	Stress     int   `json:"stress"`
	Steps      int   `json:"steps"`
	DurationMs int64 `json:"duration_ms,omitempty"`
}

type checkOptions struct {
	Command    string `json:"command"`
	Family     string `json:"family"`
	MLab       bool   `json:"mlab"`
	Cloudflare bool   `json:"cloudflare"`
	LibreSpeed bool   `json:"librespeed"`
	Ookla      bool   `json:"ookla"`
	Iperf3     string `json:"iperf3"`
	Inbound    bool   `json:"inbound"`
	LAN        bool   `json:"lan"`
}

type capacityOptions struct {
	Command string `json:"command"`
	Only    string `json:"only"`
	Family  string `json:"family"`
	Max     *int   `json:"max"`
}

type portsOptions struct {
	Command string `json:"command"`
	Only    string `json:"only"`
	Family  string `json:"family"`
	Ports   string `json:"ports"`
}

type stabilityOptions struct {
	Command  string `json:"command"`
	Only     string `json:"only"`
	Family   string `json:"family"`
	Duration int    `json:"duration_s"`
}

type flagConfig interface {
	RegisterFlags(*flag.FlagSet)
	Validate() error
}

type option struct {
	name, value string
}

func parseOptions(cfg flagConfig, invite string, options ...option) error {
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	// Set uses the same flag parser as the CLI and returns the value's original error.
	for _, o := range append(options, option{"node", invite}) {
		if err := fs.Set(o.name, o.value); err != nil {
			return err
		}
	}
	return cfg.Validate()
}

func planError(err error, fallback string) error {
	if errors.Is(err, nodeclient.ErrNoInvite) {
		return i18n.Errorf("ui.error.need_invite", nil)
	}
	var config *i18n.Error
	if errors.As(err, &config) {
		return err
	}
	return i18n.Errorf(fallback, nil)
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
		q.fail(http.StatusBadRequest, "ui.error.invite")
		return
	}
	p := &plan{command: in.Command}
	view := planView{Notices: []string{}}
	view.MLab.Notice = []string{}
	notices, err := p.prepare(q.Context(), raw, invite, &view)
	if err != nil {
		message := i18n.Text(q.cat, err)
		// A rejected option may quote the invite it was given, which never goes back to the page.
		if strings.Contains(message, protocol.InvitePrefix) {
			q.fail(http.StatusBadRequest, "ui.error."+p.command+"_options")
			return
		}
		q.json(http.StatusBadRequest, map[string]string{"error": message})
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

func (p *plan) prepare(ctx context.Context, raw json.RawMessage, invite string, v *planView) ([]result.Message, error) {
	switch p.command {
	case "check":
		var in checkOptions
		if !decodeObject(raw, &in) {
			return nil, i18n.Errorf("ui.error.body", nil)
		}
		args := []option{
			{"family", in.Family}, {"mlab", strconv.FormatBool(in.MLab)},
			{"cloudflare", strconv.FormatBool(in.Cloudflare)}, {"librespeed", strconv.FormatBool(in.LibreSpeed)},
			{"ookla", strconv.FormatBool(in.Ookla)}, {"inbound", strconv.FormatBool(in.Inbound)},
			{"lan", strconv.FormatBool(in.LAN)},
		}
		if in.Iperf3 != "" {
			args = append(args, option{"iperf3", in.Iperf3})
		}
		var cfg runner.Config
		if err := parseOptions(&cfg, invite, args...); err != nil {
			return nil, planError(err, "ui.error.check_options")
		}
		check, err := cfg.Plan(ctx, true)
		if err != nil {
			return nil, planError(err, "ui.error.check_plan")
		}
		p.check = check
		v.MLab.Offered, v.Stress, v.Steps = check.OffersMLab(), check.Stress(), check.Steps()
		return check.Notice(), nil
	case "capacity":
		var in capacityOptions
		if !decodeObject(raw, &in) {
			return nil, i18n.Errorf("ui.error.body", nil)
		}
		args := []option{{"only", in.Only}, {"family", in.Family}}
		if in.Max != nil {
			args = append(args, option{"max", strconv.Itoa(*in.Max)})
		}
		var cfg runner.CapacityConfig
		if err := parseOptions(&cfg, invite, args...); err != nil {
			return nil, planError(err, "ui.error.capacity_options")
		}
		cp, err := cfg.Plan(ctx)
		if err != nil {
			return nil, planError(err, "ui.error.capacity_options")
		}
		p.capacity = cp
		v.Stress, v.Steps = cp.Steps(), cp.Steps()
		return cp.Notice(), nil
	case "ports":
		var in portsOptions
		if !decodeObject(raw, &in) {
			return nil, i18n.Errorf("ui.error.body", nil)
		}
		if in.Only != "" && in.Only != ports.TCPID && in.Only != ports.UDPID {
			return nil, i18n.Errorf("ui.error.ports_options", nil)
		}
		var cfg runner.PortsConfig
		if err := parseOptions(&cfg, invite, option{"only", in.Only}, option{"family", in.Family}, option{"ports", in.Ports}); err != nil {
			return nil, planError(err, "ui.error.ports_options")
		}
		pp, err := cfg.Plan(ctx)
		if err != nil {
			return nil, planError(err, "ui.error.ports_family")
		}
		p.ports = pp
		v.Stress, v.Steps = pp.Runs(), pp.Runs()
		return []result.Message{pp.Notice()}, nil
	case "stability":
		var in stabilityOptions
		if !decodeObject(raw, &in) {
			return nil, i18n.Errorf("ui.error.body", nil)
		}
		args := []option{{"only", in.Only}, {"family", in.Family}}
		if in.Duration != 0 {
			args = append(args, option{"duration", strconv.Itoa(in.Duration) + "s"})
		}
		var cfg runner.StabilityConfig
		if err := parseOptions(&cfg, invite, args...); err != nil {
			return nil, planError(err, "config.stability.duration")
		}
		sp, err := cfg.Plan(ctx)
		if err != nil {
			return nil, planError(err, "ui.error.stability_options")
		}
		p.stability = sp
		v.Steps, v.DurationMs = sp.Runs(), sp.Duration().Milliseconds()
		return []result.Message{sp.Notice()}, nil
	default:
		return nil, i18n.Errorf("ui.error.command", nil)
	}
}
