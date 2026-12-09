package idle

import (
	"math"
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func findMetric(c result.Check, id string) result.Metric {
	for _, m := range c.Metrics {
		if m.ID == id {
			return m
		}
	}
	return result.Metric{}
}

func wantMetric(t *testing.T, c result.Check, id string, want float64) result.Metric {
	t.Helper()
	m := findMetric(c, id)
	if m.Value == nil || *m.Value != want {
		t.Fatalf("%s: want %s = %v, got %+v", c.ID, id, want, m)
	}
	return m
}

func hasMessage(ms []result.Message, key string) bool {
	return slices.ContainsFunc(ms, func(m result.Message) bool { return m.Key == key })
}

func syntheticRungs(states ...outcome) []rung {
	var rs []rung
	for i, state := range states {
		rs = append(rs, rung{seq: uint32(i + 1), idle: time.Duration(i+1) * 15 * time.Second, outcome: state})
	}
	return rs
}

func TestStatusRules(t *testing.T) {
	tests := []struct {
		name, id           string
		states             []outcome
		unsupported        string
		record             *protocol.IdleResponse
		sleep              bool
		status             result.Status
		warning, infer     string
		longest, firstLost float64
		losses, invalid    int
		reason             outcome
	}{
		{name: "0 no interval fits", id: TCPID, status: result.Invalid, warning: "idle.warning.too_short"},
		{name: "0 invite has no UDP port", id: UDPID, unsupported: "udp_idle.unsupported.invite_without_udp", status: result.Unsupported},
		{name: "0 session has no STAMP grant", id: UDPID, unsupported: "udp_idle.unsupported.node_without_stamp", status: result.Unsupported},
		{name: "1 fewer than half valid", id: UDPID, states: []outcome{unanswered, dialFailed, survived},
			status: result.Invalid, warning: "idle.warning.too_few_valid", longest: 45, invalid: 2, reason: unanswered},
		{name: "2 every valid interval lost", id: TCPID, states: []outcome{silent, closed, reset, nodeClosed},
			status: result.Invalid, warning: "idle.warning.none_survived", infer: "tcp_idle.inference.reset", firstLost: 15, losses: 3, invalid: 1, reason: nodeClosed},
		{name: "3 a longer interval survived", id: UDPID, states: []outcome{lost, survived},
			status: result.Warn, infer: "idle.inference.inconsistent", longest: 30, firstLost: 15, losses: 1},
		{name: "4 bounded interval", id: TCPID, states: []outcome{survived, closed},
			status: result.Pass, infer: "idle.inference.interval", longest: 15, firstLost: 30, losses: 1},
		{name: "4 exactly half valid", id: UDPID, states: []outcome{survived, interrupted},
			status: result.Pass, infer: "idle.inference.at_least", longest: 15, invalid: 1, reason: interrupted},
		{name: "TCP probe not sent", id: TCPID, states: []outcome{survived, closed},
			record: &protocol.IdleResponse{TCP: []protocol.TCPIdle{{Seq: 2, Outcome: protocol.IdlePending}}},
			status: result.Pass, longest: 15, invalid: 1, reason: nodeNotSent},
		{name: "UDP probe not sent", id: UDPID, states: []outcome{survived, lost},
			record: &protocol.IdleResponse{UDP: []protocol.UDPIdle{{Seq: 2, Requests: 1}}},
			status: result.Pass, longest: 15, invalid: 1, reason: nodeNotSent},
		{name: "node saw the reset", id: TCPID, states: []outcome{survived, silent},
			record: &protocol.IdleResponse{TCP: []protocol.TCPIdle{{Seq: 2, ProbeSentMs: 1, Outcome: protocol.IdleReset}}},
			status: result.Pass, longest: 15, firstLost: 30, losses: 1, infer: "tcp_idle.inference.reset"},
		{name: "sleep overlapped the apparent loss", id: TCPID, states: []outcome{survived, silent}, sleep: true,
			status: result.Pass, longest: 15, invalid: 1, reason: hostSlept},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := syntheticRungs(tt.states...)
			if tt.record != nil {
				if tt.id == TCPID {
					reconcile(rs, nil, *tt.record)
				} else {
					reconcile(nil, rs, *tt.record)
				}
			}
			if tt.sleep {
				start := time.Now()
				watch := sleepWatch{last: start.Add(20 * time.Second), wall: start.Round(0).Add(14 * time.Second)}
				watch.sample(start.Add(21 * time.Second))
				for i := range rs {
					rs[i].start, rs[i].end = start, start.Add(rs[i].idle)
					watch.exclude(&rs[i])
				}
			}
			c := result.Check{ID: tt.id}
			finishCheck(&c, rs, tt.unsupported)
			if c.Status != tt.status || (tt.warning != "" && !hasMessage(c.Warnings, tt.warning)) ||
				(tt.unsupported != "" && !hasMessage(c.Warnings, tt.unsupported)) || (tt.infer != "" && !hasMessage(c.Inferences, tt.infer)) {
				t.Fatalf("status %s, warnings %+v, inferences %+v", c.Status, c.Warnings, c.Inferences)
			}
			wantMetric(t, c, "rungs", float64(len(rs)))
			wantMetric(t, c, "rungs.survived", float64(len(rs)-tt.losses-tt.invalid))
			wantMetric(t, c, "rungs.lost", float64(tt.losses))
			wantMetric(t, c, "rungs.invalid", float64(tt.invalid))
			if tt.reason != "" {
				wantMetric(t, c, "rungs.invalid."+string(tt.reason), 1)
			}
			if tt.infer == "tcp_idle.inference.reset" {
				wantMetric(t, c, "rungs.lost.reset", 1)
			}
			for id, v := range map[string]float64{"idle.survived": 1000 * tt.longest, "idle.lost": 1000 * tt.firstLost, "heartbeat.suggested": 1000 * math.Floor(.8*tt.longest)} {
				if v == 0 {
					if m := findMetric(c, id); m.ID != "" {
						t.Errorf("unexpected metric %s", id)
					}
					continue
				}
				m := wantMetric(t, c, id, v)
				if m.Unit != result.UnitMs || m.AtLeast != (id == "idle.survived" && tt.losses == 0) {
					t.Errorf("%s: unit %s, at least %t", id, m.Unit, m.AtLeast)
				}
			}
			for _, lang := range i18n.Supported {
				cat, err := i18n.Load(lang)
				if err != nil {
					t.Fatal(err)
				}
				for _, ms := range [][]result.Message{c.Warnings, c.Inferences} {
					for _, m := range ms {
						if !cat.Has(m.Key) {
							t.Errorf("%s lacks %s", lang, m.Key)
						}
					}
				}
			}
		})
	}
}

func TestRefinedIntervalPrecision(t *testing.T) {
	rs := syntheticRungs(survived, silent)
	ds := subdivisions(rs, rs[1].idle)
	want := []int64{17143, 19286, 21429, 23571, 25714, 27857}
	if len(ds) != len(want) {
		t.Fatal(ds)
	}
	for i, d := range ds {
		if d != time.Duration(want[i])*time.Millisecond {
			t.Errorf("interval %d = %s, want %d ms", i, d, want[i])
		}
	}
	rs = append(rs, rung{idle: ds[0], outcome: survived}, rung{idle: ds[1], outcome: silent}, rung{idle: ds[2], outcome: dialFailed})
	c := result.Check{ID: TCPID}
	finishCheck(&c, rs, "")
	wantMetric(t, c, "idle.survived", 17143)
	wantMetric(t, c, "idle.lost", 19286)
	wantMetric(t, c, "heartbeat.suggested", 13000)
	wantMetric(t, c, "rung.17", 1)
	wantMetric(t, c, "rung.19", 0)
	if findMetric(c, "rung.21").ID != "" {
		t.Fatal("invalid interval has a value")
	}
}

func TestSleepWindow(t *testing.T) {
	start := time.Now()
	for _, tc := range []struct {
		extra   time.Duration
		overlap outcome
	}{{5 * time.Second, survived}, {5*time.Second + time.Nanosecond, hostSlept}} {
		watch := sleepWatch{last: start, wall: start.Round(0).Add(-tc.extra)}
		wake := start.Add(time.Second)
		watch.sample(wake)
		for _, tt := range []struct {
			start, end time.Time
			want       outcome
		}{{start.Add(-time.Second), start, survived}, {start.Add(-time.Second), wake, tc.overlap},
			{start, wake.Add(time.Second), tc.overlap}, {wake, wake.Add(time.Second), survived}} {
			r := rung{start: tt.start, end: tt.end, outcome: survived}
			watch.exclude(&r)
			if r.outcome != tt.want {
				t.Errorf("wall advanced an extra %s: got %s, want %s", tc.extra, r.outcome, tt.want)
			}
		}
	}
}
