package verdict

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/ndt7"
	"github.com/Lynthar/ConnVerifier/internal/probe/udpload"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const node = "192.0.2.10:7443"

func num(id, unit string, v float64) result.Metric {
	return result.Metric{ID: id, Unit: unit, Value: &v, Samples: 1000}
}

func check(id string, st result.Status, family string, ms map[string]float64) result.Check {
	c := result.Check{ID: id, Status: st, Path: result.Path{Node: node, Family: family}}
	for k, v := range ms {
		c.Metrics = append(c.Metrics, num(k, "", v))
	}
	return c
}

// good is a run on one path where every judged metric is well inside its good line.
func good(family string) map[string]map[string]float64 {
	phase := func() map[string]float64 {
		m := map[string]float64{"download.goodput": 300, "upload.goodput": 150}
		for _, p := range loadPhases {
			m[p+".udp.loss"], m[p+".udp.rtt.p95"], m[p+".udp.rtt.p99"] = 0, 25, 28
		}
		return m
	}
	return map[string]map[string]float64{
		baseline.UDPID: {"loss": 0, "rtt.min": 20, "rtt.p95": 24, "pdv.p95": 4, "pdv.p99": 6},
		load.TCPID:     phase(),
		load.QUICID:    phase(),
	}
}

func build(family string, ms map[string]map[string]float64) []result.Check {
	var cs []result.Check
	for _, id := range []string{baseline.UDPID, load.TCPID, load.QUICID} {
		if m, ok := ms[id]; ok {
			cs = append(cs, check(id, result.Pass, family, m))
		}
	}
	return cs
}

func cond(t *testing.T, uses []result.Use, use, family, id string) result.Condition {
	t.Helper()
	for _, u := range uses {
		if u.ID == use && u.Family == family {
			for _, c := range u.Conditions {
				if c.ID == id {
					return c
				}
			}
		}
	}
	t.Fatalf("no %s %s condition of %s in %+v", family, id, use, uses)
	return result.Condition{}
}

func component(t *testing.T, c result.Condition, id string) result.Component {
	t.Helper()
	for _, x := range c.Components {
		if x.ID == id {
			return x
		}
	}
	t.Fatalf("no component %s in %+v", id, c)
	return result.Component{}
}

// lineRows mirrors the lines table of docs/methods/uses.md, row for row. idle names
// the metric the idle condition reads; loaded the one of each load phase, where an
// excess delay is that round trip above rtt.min.
var lineRows = []struct {
	use, component, unit string
	good, bad            float64
	higher               bool
	idleCheck, idle      string
	loaded               string
}{
	{VideoCall, Loss, result.UnitPercent, 1, 3, false, baseline.UDPID, "loss", "udp.loss"},
	{VideoCall, RoundTrip, result.UnitMs, 70, 200, false, baseline.UDPID, "rtt.p95", "udp.rtt.p95"},
	{VideoCall, ExcessDelay, result.UnitMs, 60, 200, false, baseline.UDPID, "pdv.p95", "udp.rtt.p95"},
	{VideoCall, Download, result.UnitMbps, 4, 1, true, load.QUICID, "download.goodput", ""},
	{VideoCall, Upload, result.UnitMbps, 4, 1, true, load.QUICID, "upload.goodput", ""},
	{Gaming, Loss, result.UnitPercent, 0.5, 2, false, baseline.UDPID, "loss", "udp.loss"},
	{Gaming, RoundTrip, result.UnitMs, 55, 140, false, baseline.UDPID, "rtt.p95", "udp.rtt.p95"},
	{Gaming, ExcessDelay, result.UnitMs, 30, 100, false, baseline.UDPID, "pdv.p99", "udp.rtt.p99"},
	{BulkDownload, Download, result.UnitMbps, 100, 10, true, load.TCPID, "download.goodput", ""},
}

func TestLines(t *testing.T) {
	const step = 0.25
	for _, r := range lineRows {
		worse := func(v float64) float64 {
			if r.higher {
				return v - step
			}
			return v + step
		}
		for _, tc := range []struct {
			v    float64
			want result.Status
		}{
			{r.good, result.Pass}, {worse(r.good), result.Warn}, {r.bad, result.Warn}, {worse(r.bad), result.Fail},
		} {
			ms := good("ipv4")
			ms[r.idleCheck][r.idle] = tc.v
			c := component(t, cond(t, Uses(build("ipv4", ms)), r.use, "ipv4", Idle), r.component)
			if c.Status != tc.want || c.Good != r.good || c.Bad != r.bad || c.Unit != r.unit || c.Value == nil || *c.Value != tc.v {
				t.Errorf("%s %s idle at %v: %+v, want %s with lines %v and %v", r.use, r.component, tc.v, c, tc.want, r.good, r.bad)
			}
			if r.loaded == "" {
				continue
			}
			ms = good("ipv4")
			at := tc.v
			if r.component == ExcessDelay {
				at += ms[baseline.UDPID]["rtt.min"]
			}
			for _, id := range loadChecks {
				for _, phase := range loadPhases {
					ms[id][phase+"."+r.loaded] = at
				}
			}
			lc := cond(t, Uses(build("ipv4", ms)), r.use, "ipv4", Loaded)
			if got := component(t, lc, r.component); got.Status != tc.want || got.Value == nil || *got.Value != tc.v {
				t.Errorf("%s %s loaded at %v: %+v, want %s", r.use, r.component, tc.v, got, tc.want)
			}
		}
	}
}

// TestStatusRules mirrors the status rules of docs/methods/uses.md.
func TestStatusRules(t *testing.T) {
	for _, tc := range []struct {
		name      string
		change    func(ms map[string]map[string]float64, cs *[]result.Check)
		condition string
		want      result.Status
	}{
		{"1 a component worse than its bad line, whatever else is unknown",
			func(ms map[string]map[string]float64, _ *[]result.Check) {
				ms[baseline.UDPID]["loss"] = 9
				delete(ms[baseline.UDPID], "pdv.p95")
			}, Idle, result.Fail},
		{"3 a metric that is missing", func(ms map[string]map[string]float64, _ *[]result.Check) {
			delete(ms[baseline.UDPID], "pdv.p95")
		}, Idle, result.Invalid},
		{"3 a check that ended INVALID", nil, Idle, result.Invalid},
		{"3 a goodput that is a lower bound short of the good line", nil, Idle, result.Invalid},
		{"2 nothing it reads ran", func(ms map[string]map[string]float64, _ *[]result.Check) {
			delete(ms, baseline.UDPID)
			delete(ms, load.TCPID)
			ms[load.QUICID] = map[string]float64{}
		}, Idle, result.Skip},
		{"4 a component between its lines", func(ms map[string]map[string]float64, _ *[]result.Check) {
			ms[baseline.UDPID]["loss"] = 2
		}, Idle, result.Warn},
		{"5 every component within its good line", nil, Idle, result.Pass},
		{"5 every component of every load phase within its good line", nil, Loaded, result.Pass},
		{"6 a phase between its lines, the rest good", func(ms map[string]map[string]float64, _ *[]result.Check) {
			ms[load.TCPID]["bidirectional.udp.loss"] = 2
		}, Loaded, result.Warn},
		{"6 the worst load phase decides", func(ms map[string]map[string]float64, _ *[]result.Check) {
			ms[load.TCPID]["download.udp.loss"] = 2
			ms[load.QUICID]["upload.udp.rtt.p95"] = 900
		}, Loaded, result.Fail},
		{"7 no load ran", func(ms map[string]map[string]float64, _ *[]result.Check) {
			delete(ms, load.TCPID)
			delete(ms, load.QUICID)
		}, Loaded, result.Skip},
		{"7 a load ran and has nothing to read", nil, Loaded, result.Invalid},
	} {
		ms := good("ipv4")
		if tc.change != nil {
			tc.change(ms, nil)
		}
		cs := build("ipv4", ms)
		switch tc.name {
		case "3 a check that ended INVALID":
			cs[0].Status = result.Invalid
		case "3 a goodput that is a lower bound short of the good line":
			for i := range cs[2].Metrics {
				if m := &cs[2].Metrics[i]; m.ID == "upload.goodput" {
					v := 3.0
					m.Value, m.AtLeast = &v, true
				}
			}
		case "2 nothing it reads ran":
			cs[0].Status = result.Skip
		case "7 a load ran and has nothing to read":
			cs[1].Status, cs[2].Status = result.Invalid, result.Skip
		}
		got := cond(t, Uses(cs), VideoCall, "ipv4", tc.condition)
		if got.Status != tc.want {
			t.Errorf("%s: %s, want %s (%+v)", tc.name, got.Status, tc.want, got)
		}
		if tc.name == "6 the worst load phase decides" && (got.Check != load.QUICID || got.Phase != "upload") {
			t.Errorf("%s: read from %s %s, want the QUIC load's upload phase", tc.name, got.Check, got.Phase)
		}
	}
}

// A lower bound at or past the good line passes: the true value is no lower.
func TestLowerBoundPastTheGoodLine(t *testing.T) {
	cs := build("ipv4", good("ipv4"))
	for i := range cs[1].Metrics {
		if m := &cs[1].Metrics[i]; m.ID == "download.goodput" {
			m.AtLeast = true
		}
	}
	c := component(t, cond(t, Uses(cs), BulkDownload, "ipv4", Idle), Download)
	if c.Status != result.Pass || !c.AtLeast {
		t.Errorf("%+v, want PASS and the lower-bound mark kept", c)
	}
}

// Each node and family is judged alone, and a run without a node has no uses.
func TestPathsStayApart(t *testing.T) {
	v6 := good("ipv6")
	v6[baseline.UDPID]["loss"] = 9
	uses := Uses(append(build("ipv4", good("ipv4")), build("ipv6", v6)...))
	if len(uses) != 6 {
		t.Fatalf("%d uses, want three for each of two families", len(uses))
	}
	if a, b := cond(t, uses, Gaming, "ipv4", Idle).Status, cond(t, uses, Gaming, "ipv6", Idle).Status; a != result.Pass || b != result.Fail {
		t.Errorf("ipv4 %s, ipv6 %s; want PASS and FAIL", a, b)
	}
	if got := Uses([]result.Check{{ID: "gateway", Status: result.Pass, Path: result.Path{Family: "ipv4"}}}); got != nil {
		t.Errorf("uses without a node: %+v", got)
	}
}

// Every metric a verdict names must be one the checks report: the golden results
// of the baseline and load packages hold the names those packages emit.
func TestBasisMetricsExist(t *testing.T) {
	var checks []result.Check
	for _, f := range []string{"../probe/baseline/testdata/run.json", "../probe/load/testdata/run.json"} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var r result.Run
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		checks = append(checks, r.Checks...) // the QUIC load is on another port of the node
	}
	by := map[string]*result.Check{}
	for i := range checks {
		by[checks[i].ID] = &checks[i]
	}
	uses := Uses(checks)
	if len(uses) != 3 {
		t.Fatalf("%d uses, want 3", len(uses))
	}
	for _, u := range uses {
		for _, c := range u.Conditions {
			if len(c.Components) == 0 {
				t.Errorf("%s %s read nothing", u.ID, c.ID)
			}
			for _, x := range c.Components {
				for _, ref := range x.Basis {
					if ch := by[ref.Check]; ch == nil || find(ch, ref.Metric) == nil {
						t.Errorf("%s %s %s names %s of %s, which the golden result does not hold", u.ID, c.ID, x.ID, ref.Metric, ref.Check)
					}
				}
			}
		}
	}
}

func keys(ms []result.Message) []string {
	var ks []string
	for _, m := range ms {
		ks = append(ks, m.Key)
	}
	return ks
}

func TestNotes(t *testing.T) {
	gw := func(family string, loss, pdv float64) result.Check {
		c := check(gateway.ID, result.Pass, family, map[string]float64{"loss": loss, "pdv.p95": pdv})
		c.Path.Node = ""
		return c
	}
	openAt := func(id string, st result.Status) result.Check {
		return result.Check{ID: id, Status: st, Path: result.Path{Node: "speed.example", Family: "ipv4"}}
	}
	open := func(st result.Status) result.Check { return openAt(ndt7.ID, st) }
	for _, tc := range []struct {
		name   string
		checks func() []result.Check
		want   []string
	}{
		{"a clean run says only that it is about this node", func() []result.Check {
			return append(build("ipv4", good("ipv4")), gw("ipv4", 5, 90))
		}, []string{"note.this_node"}},
		{"no check against a node", func() []result.Check { return []result.Check{gw("ipv4", 0, 1)} }, []string{"note.no_node"}},
		{"bandwidth from an open server", func() []result.Check { return []result.Check{open(result.Pass)} }, []string{"note.no_node.open"}},
		{"open server with a warning", func() []result.Check { return []result.Check{open(result.Warn)} }, []string{"note.no_node.open"}},
		{"open server without a rate", func() []result.Check { return []result.Check{open(result.Error)} }, []string{"note.no_node"}},
		{"every open service is no node", func() []result.Check {
			return []result.Check{openAt(webload.CloudflareID, result.Error), openAt(webload.LibreSpeedID, result.Pass)}
		}, []string{"note.no_node.open"}},
		{"a node and an open server", func() []result.Check {
			return append(build("ipv4", good("ipv4")), open(result.Pass))
		}, []string{"note.this_node"}},
		{"the gateway hop alone past a line the family did not meet", func() []result.Check {
			ms := good("ipv4")
			ms[baseline.UDPID]["loss"] = 2
			return append(build("ipv4", ms), gw("ipv4", 1.5, 3), gw("ipv6", 9, 900))
		}, []string{"note.gateway.loss", "note.this_node"}},
		{"QUIC at under half of TCP, the node's congestion control known", func() []result.Check {
			ms := good("ipv4")
			ms[load.QUICID]["download.goodput"] = 100
			cs := build("ipv4", ms)
			cs[1].Node = &result.NodeReport{TCPCongestion: "bbr"}
			return cs
		}, []string{"note.loads_apart.cc", "note.this_node"}},
		{"QUIC under half of TCP but only a lower bound: no gap shown", func() []result.Check {
			ms := good("ipv4")
			ms[load.QUICID]["upload.goodput"] = 40
			cs := build("ipv4", ms)
			for i := range cs[2].Metrics {
				if cs[2].Metrics[i].ID == "upload.goodput" {
					cs[2].Metrics[i].AtLeast, cs[2].Metrics[i].Unit = true, result.UnitMbps
				}
			}
			return cs
		}, []string{"note.lower_bound", "note.this_node"}},
		{"UDP capacity at over twice the TCP goodput", func() []result.Check {
			return append(build("ipv4", good("ipv4")), check(udpload.ID, result.Pass, "ipv4", map[string]float64{"download.capacity": 310, "upload.capacity": 301}))
		}, []string{"note.udp_apart", "note.this_node"}},
		{"UDP capacity near the TCP goodput", func() []result.Check {
			return append(build("ipv4", good("ipv4")), check(udpload.ID, result.Pass, "ipv4", map[string]float64{"download.capacity": 310, "upload.capacity": 160}))
		}, []string{"note.this_node"}},
		{"UDP under half of TCP but only a lower bound, or on the other family: no gap shown", func() []result.Check {
			u := check(udpload.ID, result.Warn, "ipv4", map[string]float64{"upload.capacity": 150})
			u.Metrics = append(u.Metrics, result.Metric{ID: "download.capacity", Unit: result.UnitMbps, Value: new(float64), AtLeast: true})
			return append(build("ipv4", good("ipv4")), u, check(udpload.ID, result.Pass, "ipv6", map[string]float64{"download.capacity": 9, "upload.capacity": 9}))
		}, []string{"note.lower_bound", "note.this_node"}},
		{"the UDP best second was a burst: what held is compared", func() []result.Check {
			u := check(udpload.ID, result.Warn, "ipv4", map[string]float64{"download.capacity": 900, "download.capacity.held": 290, "upload.capacity": 150})
			u.Inferences = []result.Message{{Key: "udp_load.inference.not_held", Params: map[string]any{"phase": "download"}}}
			return append(build("ipv4", good("ipv4")), u)
		}, []string{"note.this_node"}},
		{"a goodput that is a lower bound", func() []result.Check {
			cs := build("ipv4", good("ipv4"))
			cs[1].Metrics = append(cs[1].Metrics, result.Metric{ID: "bidirectional.goodput.download", Unit: result.UnitMbps, Value: new(float64), AtLeast: true})
			return cs
		}, []string{"note.lower_bound", "note.this_node"}},
	} {
		cs := tc.checks()
		if got := keys(Notes(cs, Uses(cs))); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
