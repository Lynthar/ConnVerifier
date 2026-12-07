package runner

import (
	"context"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/dns"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// stepCount counts probe calls after the plan's selections and skips are settled.
func (p Plan) stepCount() int {
	n := p.Loads() + p.UDPLoads()
	for _, id := range []string{gateway.ID, dns.ID} {
		if p.cfg.Selected(id) {
			n += len(p.families)
		}
	}
	if p.cfg.Selected(baseline.UDPID) {
		for _, g := range p.groups {
			if g.runs() {
				n++ // both baselines share a session
			}
		}
	}
	for _, c := range p.open {
		n += c.runs()
	}
	return n
}

type runSteps struct{ current, total int }

func (s *runSteps) begin(ctx context.Context, family string, checks ...string) {
	s.current++
	progress.Send(ctx, progress.Event{Kind: progress.Begin, Family: family, Checks: checks, Step: s.current, Steps: s.total})
}

func endChecks(ctx context.Context, checks ...result.Check) {
	for _, c := range checks {
		progress.Send(ctx, progress.Event{Kind: progress.End, Check: c.ID, Family: c.Path.Family, Status: c.Status})
	}
}

// Capacity runs one connection-capacity check and reports its start and result.
func Capacity(ctx context.Context, cfg capacity.Config, version string) (result.Check, error) {
	steps := runSteps{total: 1}
	steps.begin(ctx, "", capacity.ID)
	c, err := capacity.Run(ctx, cfg, version)
	if err == nil {
		endChecks(ctx, c)
	}
	return c, err
}
