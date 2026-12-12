package runner

import (
	"context"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/dns"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/probe/nat"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Steps counts probe calls after the plan's selections and skips are settled.
func (p Plan) Steps() int {
	n := p.Loads() + p.UDPLoads()
	for _, id := range []string{gateway.ID, dns.ID} {
		if p.cfg.Selected(id) {
			n += len(p.families)
		}
	}
	natSelected := p.cfg.Selected(nat.PMTUID) || p.cfg.Selected(nat.NATID) || p.cfg.Selected(nat.InboundID)
	for _, g := range p.groups {
		if !g.runs() {
			continue
		}
		if p.cfg.Selected(baseline.UDPID) {
			n++ // both baselines share a session
		}
		if natSelected {
			n++ // pmtu, nat and inbound share one
		}
	}
	n += p.portmaps()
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
