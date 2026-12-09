package idle

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func newCheck(id, transport, family string, sess *nodeclient.Session, label string) result.Check {
	return result.Check{
		ID: id, MethodVersion: MethodVersion,
		Path: result.Path{Node: sess.Addr, Family: family, Protocol: transport},
		Node: &result.NodeReport{Label: label, Version: sess.Resp.Node.Version},
	}
}

// Only an apparent loss needs the node's record. A missing sequence, like a
// zero send count, means the node has no probe on record for that rung.
func reconcile(tcp, udp []rung, record protocol.IdleResponse) {
	bySeq := make(map[uint64]protocol.TCPIdle, len(record.TCP))
	for _, p := range record.TCP {
		bySeq[p.Seq] = p
	}
	for i, r := range tcp {
		if r.outcome.isLost() {
			p := bySeq[uint64(r.seq)]
			switch {
			case p.ProbeSentMs == 0:
				tcp[i].outcome = nodeNotSent
			case p.Outcome == protocol.IdleReset:
				tcp[i].outcome = reset
			}
		}
	}
	sent := make(map[uint32]int, len(record.UDP))
	for _, p := range record.UDP {
		sent[p.Seq] = p.ProbesSent
	}
	for i, r := range udp {
		if r.outcome.isLost() && sent[r.seq] == 0 {
			udp[i].outcome = nodeNotSent
		}
	}
}

type tally struct {
	total, losses, invalid        uint64
	longestSurvived, shortestLost time.Duration
	counts                        map[outcome]uint64
}

var invalidReasons = [...]outcome{dialFailed, nodeClosed, unanswered, nodeNotSent, hostSlept, interrupted}

func finishCheck(c *result.Check, rs []rung, unsupported string) {
	slices.SortFunc(rs, func(a, b rung) int { return cmp.Compare(a.idle, b.idle) })
	t := tally{total: uint64(len(rs)), counts: make(map[outcome]uint64)}
	var longest time.Duration
	var individual []result.Metric
	for _, r := range rs {
		longest = r.idle
		t.counts[r.outcome]++
		var value uint64
		switch {
		case r.outcome == survived:
			t.longestSurvived, value = r.idle, 1
		case r.outcome.isLost():
			t.losses++
			if t.shortestLost == 0 {
				t.shortestLost = r.idle
			}
		default:
			t.invalid++
			continue
		}
		id := "rung." + strconv.FormatInt(int64(r.idle.Round(time.Second)/time.Second), 10)
		individual = append(individual, result.Count(id, value))
	}
	c.Params = map[string]any{"max_idle_ms": longest.Milliseconds(), "rungs": len(rs)}
	c.Metrics = []result.Metric{
		result.Count("rungs", t.total), result.Count("rungs.survived", t.counts[survived]),
		result.Count("rungs.lost", t.losses), result.Count("rungs.invalid", t.invalid),
	}
	ms := func(d time.Duration) *float64 { v := float64(d.Milliseconds()); return &v }
	if t.longestSurvived > 0 {
		c.Metrics = append(c.Metrics, result.Metric{ID: "idle.survived", Unit: result.UnitMs, Value: ms(t.longestSurvived), AtLeast: t.losses == 0})
	}
	if t.shortestLost > 0 {
		c.Metrics = append(c.Metrics, result.Metric{ID: "idle.lost", Unit: result.UnitMs, Value: ms(t.shortestLost)})
	}
	if t.longestSurvived > 0 { // 0.8 of what survived, in whole seconds
		c.Metrics = append(c.Metrics, result.Metric{ID: "heartbeat.suggested", Unit: result.UnitMs, Value: ms((t.longestSurvived * 8 / 10).Truncate(time.Second))})
	}
	if c.ID == TCPID {
		for _, mode := range []outcome{silent, closed, reset} {
			c.Metrics = append(c.Metrics, result.Count("rungs.lost."+string(mode), t.counts[mode]))
		}
	}
	for _, reason := range invalidReasons {
		if n := t.counts[reason]; n > 0 {
			c.Metrics = append(c.Metrics, result.Count("rungs.invalid."+string(reason), n))
		}
	}
	c.Metrics = append(c.Metrics, individual...)
	evaluate(c, t, unsupported)
}

func evaluate(c *result.Check, t tally, unsupported string) {
	switch {
	case unsupported != "":
		c.Status = result.Unsupported
		c.Warnings = append(c.Warnings, result.Message{Key: unsupported})
	case t.total == 0:
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, result.Message{Key: "idle.warning.too_short"})
	case t.invalid*2 > t.total:
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, result.Message{Key: "idle.warning.too_few_valid",
			Params: map[string]any{"valid": t.total - t.invalid, "total": t.total}, Basis: []string{"rungs", "rungs.invalid"}})
		for _, reason := range invalidReasons {
			if n := t.counts[reason]; n > 0 {
				c.Warnings = append(c.Warnings, result.Message{Key: "idle.warning." + string(reason),
					Params: map[string]any{"count": n}, Basis: []string{"rungs.invalid." + string(reason)}})
			}
		}
	case t.longestSurvived == 0:
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, result.Message{Key: "idle.warning.none_survived", Basis: []string{"rungs.survived", "rungs.lost"}})
	case t.shortestLost > 0 && t.longestSurvived > t.shortestLost:
		c.Status = result.Warn
		c.Inferences = append(c.Inferences, result.Message{Key: "idle.inference.inconsistent", Basis: []string{"idle.survived", "idle.lost"}})
	default:
		c.Status = result.Pass
	}
	if t.longestSurvived > 0 {
		m := result.Message{Key: "idle.inference.at_least", Params: map[string]any{"survived": t.longestSurvived.Seconds()}, Basis: []string{"idle.survived"}}
		if t.shortestLost > 0 {
			m.Key = "idle.inference.interval"
			m.Params["lost"] = t.shortestLost.Seconds()
			m.Basis = append(m.Basis, "idle.lost")
		}
		c.Inferences = append(c.Inferences, m)
	}
	if t.counts[reset] > 0 {
		c.Inferences = append(c.Inferences, result.Message{Key: "tcp_idle.inference.reset", Basis: []string{"rungs.lost.reset"}})
	}
}
