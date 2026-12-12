package verdict

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/gateway"
	"github.com/Lynthar/ConnVerifier/internal/probe/idle"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/nat"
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
	for _, id := range []string{baseline.UDPID, load.TCPID, load.QUICID, idle.TCPID, idle.UDPID, capacity.TCPID, capacity.UDPID} {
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
	{LongLived, TCPIdle, result.UnitMs, 1_800_000, 300_000, true, idle.TCPID, "idle.survived", ""},
	{LongLived, UDPIdle, result.UnitMs, 120_000, 30_000, true, idle.UDPID, "idle.survived", ""},
	{Many, TCPConns, result.UnitCount, 3000, 1000, true, capacity.TCPID, "connections.max", ""},
	{Many, UDPMappings, result.UnitCount, 3000, 1000, true, capacity.UDPID, "mappings.max", ""},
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
			switch r.use {
			case LongLived:
				ms[r.idleCheck] = map[string]float64{"idle.lost": tc.v + step}
			case Many:
				ms[r.idleCheck] = map[string]float64{}
			}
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

func TestIdleTimeoutRules(t *testing.T) {
	ms := func(v float64) *float64 { return &v }
	for _, tc := range []struct {
		name           string
		checkStatus    result.Status
		survived, lost *float64
		want           result.Status
	}{
		{"lower bound at good", result.Pass, ms(1_800_000), nil, result.Pass},
		{"upper bound at bad", result.Warn, ms(240_000), ms(300_000), result.Fail},
		{"interval from bad up to good", result.Pass, ms(300_000), ms(1_800_000), result.Warn},
		{"lower bound short of good", result.Pass, ms(1_799_999), nil, result.Invalid},
		{"interval crosses bad", result.Pass, ms(299_999), ms(300_001), result.Invalid},
		{"interval crosses good", result.Pass, ms(1_799_999), ms(1_800_001), result.Invalid},
		{"skipped", result.Skip, nil, nil, result.Skip},
		{"unsupported", result.Unsupported, nil, nil, result.Skip},
		{"missing measurement", result.Pass, nil, nil, result.Invalid},
		{"check error", result.Error, nil, nil, result.Invalid},
		{"invalid check", result.Invalid, nil, nil, result.Invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcp := check(idle.TCPID, tc.checkStatus, "ipv4", nil)
			basis := []result.Ref{{Check: idle.TCPID, Metric: "idle.survived"}}
			atLeast := tc.survived != nil && tc.lost == nil
			if tc.survived != nil {
				tcp.Metrics = append(tcp.Metrics, result.Metric{ID: "idle.survived", Unit: result.UnitMs, Value: tc.survived, AtLeast: atLeast})
			}
			if tc.lost != nil {
				tcp.Metrics = append(tcp.Metrics, result.Metric{ID: "idle.lost", Unit: result.UnitMs, Value: tc.lost})
				basis = append(basis, result.Ref{Check: idle.TCPID, Metric: "idle.lost"})
			}
			uses := Uses([]result.Check{tcp})
			if len(uses) != 1 || uses[0].ID != LongLived || len(uses[0].Conditions) != 1 {
				t.Fatalf("one idle check gave uses %+v", uses)
			}
			c := cond(t, uses, LongLived, "ipv4", Idle)
			got := component(t, c, TCPIdle)
			if got.Status != tc.want || !reflect.DeepEqual(got.Value, tc.survived) || !reflect.DeepEqual(got.Upper, tc.lost) ||
				got.AtLeast != atLeast || !slices.Equal(got.Basis, basis) {
				t.Errorf("got %+v, want %s with the measured bounds and sources", got, tc.want)
			}
			if len(c.Components) != 2 || component(t, c, UDPIdle).Status != result.Skip {
				t.Errorf("unmeasured UDP in %+v", c)
			}
		})
	}
}

func TestManyConnectionsPaths(t *testing.T) {
	tcp := check(capacity.TCPID, result.Pass, "ipv4", map[string]float64{"connections.max": 5000})
	udp := check(capacity.UDPID, result.Warn, "ipv4", map[string]float64{"mappings.max": 1500})
	bound := check(capacity.TCPID, result.Warn, "ipv4", map[string]float64{"connections.max": 2000})
	bound.Metrics[0].AtLeast = true
	above := check(capacity.TCPID, result.Pass, "ipv4", map[string]float64{"connections.max": 20000})
	above.Metrics[0].AtLeast = true
	few := check(capacity.UDPID, result.Pass, "ipv4", map[string]float64{"mappings.max": 600})
	notRun := check(capacity.UDPID, result.Skip, "ipv4", nil)
	broken := check(capacity.TCPID, result.Invalid, "ipv4", nil)
	for _, tc := range []struct {
		name   string
		checks []result.Check
		want   result.Status
	}{
		{"the worse decides", []result.Check{tcp, udp}, result.Warn},
		{"a bound past the good line", []result.Check{above, check(capacity.UDPID, result.Pass, "ipv4", map[string]float64{"mappings.max": 4000})}, result.Pass},
		{"a bound short of the good line", []result.Check{bound, udp}, result.Invalid},
		{"a failure decides over a bound", []result.Check{bound, few}, result.Fail},
		{"one of them not run", []result.Check{tcp, notRun}, result.Invalid},
		{"neither measured", []result.Check{broken, notRun}, result.Invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uses := Uses(tc.checks)
			if len(uses) != 1 || uses[0].ID != Many {
				t.Fatalf("uses %+v", uses)
			}
			if c := cond(t, uses, Many, "ipv4", Idle); c.Status != tc.want || len(c.Components) != 2 {
				t.Errorf("got %+v, want %s", c, tc.want)
			}
		})
	}
}

// The P2P step comes from the nat check's metrics alone, beside the capacity
// counts when both ran on a path, or by itself when only nat did.
func TestP2PDirect(t *testing.T) {
	natCheck := func(st result.Status, m map[string]float64) result.Check {
		m["mapping.answered"] = 2
		return check(nat.NATID, st, "ipv4", m)
	}
	open := natCheck(result.Pass, map[string]float64{"mapping.varies_by_address": 0, "mapping.varies_by_port": 0, "filter.other_port": 3, "filter.other_address": 0})
	peers := natCheck(result.Pass, map[string]float64{"mapping.varies_by_address": 0, "mapping.varies_by_port": 0, "filter.other_port": 0, "filter.other_address": 0})
	relay := natCheck(result.Pass, map[string]float64{"mapping.varies_by_address": 100, "mapping.varies_by_port": 100, "filter.other_port": 0})
	noAlt := natCheck(result.Pass, map[string]float64{"mapping.varies_by_port": 0, "filter.other_port": 3})
	unsteady := natCheck(result.Warn, map[string]float64{"mapping.varies_by_address": 50, "mapping.varies_by_port": 50})
	unanswered := check(nat.NATID, result.Invalid, "ipv4", map[string]float64{"mapping.answered": 0})
	tcp := check(capacity.TCPID, result.Pass, "ipv4", map[string]float64{"connections.max": 5000})
	udp := check(capacity.UDPID, result.Pass, "ipv4", map[string]float64{"mappings.max": 4000})
	for _, tc := range []struct {
		name       string
		checks     []result.Check
		want       result.Status
		components int
	}{
		{"direct with any peer", []result.Check{open}, result.Pass, 1},
		{"direct with peers that keep their port", []result.Check{peers}, result.Warn, 1},
		{"a relay", []result.Check{relay}, result.Fail, 1},
		{"no second address", []result.Check{noAlt}, result.Invalid, 1},
		{"an unsteady NAT", []result.Check{unsteady}, result.Invalid, 1},
		{"no answer", []result.Check{unanswered}, result.Invalid, 1},
		{"beside the capacity counts", []result.Check{tcp, udp, relay}, result.Fail, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uses := Uses(tc.checks)
			if len(uses) != 1 || uses[0].ID != Many {
				t.Fatalf("uses %+v", uses)
			}
			c := cond(t, uses, Many, "ipv4", Idle)
			if c.Status != tc.want || len(c.Components) != tc.components {
				t.Fatalf("got %+v, want %s", c, tc.want)
			}
			if p := c.Components[len(c.Components)-1]; p.ID != P2PDirect || p.Unit != result.UnitStep {
				t.Fatalf("last component %+v", p)
			}
		})
	}
}

func TestLongLivedPaths(t *testing.T) {
	tcp := check(idle.TCPID, result.Pass, "ipv4", map[string]float64{"idle.survived": 1_800_000})
	tcp.Metrics[0].AtLeast = true
	udp := check(idle.UDPID, result.Pass, "ipv4", map[string]float64{"idle.survived": 30_000, "idle.lost": 120_000})
	udp.Path.Node = "192.0.2.10:7444"
	otherNode := udp
	otherNode.Path.Node = "192.0.2.20:7443"
	failed := check(idle.TCPID, result.Pass, "ipv4", map[string]float64{"idle.survived": 15_000, "idle.lost": 30_000})
	skipped := check(idle.UDPID, result.Unsupported, "ipv4", nil)
	base := build("ipv4", good("ipv4"))
	for _, tc := range []struct {
		name   string
		checks []result.Check
		ids    []string
		want   result.Status
	}{
		{"UDP decides on the same host", []result.Check{tcp, udp}, []string{LongLived}, result.Warn},
		{"TCP failure decides over missing UDP", []result.Check{failed, skipped}, []string{LongLived}, result.Fail},
		{"UDP alone", []result.Check{udp}, []string{LongLived}, result.Invalid},
		{"neither ran", []result.Check{skipped}, []string{LongLived}, result.Skip},
		{"baseline and load only", base, []string{VideoCall, Gaming, BulkDownload}, ""},
		{"idle on another node", append(slices.Clone(base), otherNode), []string{VideoCall, Gaming, BulkDownload, LongLived}, result.Invalid},
		{"all on one path", slices.Concat(base, []result.Check{tcp, udp}), []string{VideoCall, Gaming, BulkDownload, LongLived}, result.Warn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uses := Uses(tc.checks)
			var ids []string
			for _, u := range uses {
				ids = append(ids, u.ID)
			}
			if !slices.Equal(ids, tc.ids) {
				t.Fatalf("got uses %v, want %v", ids, tc.ids)
			}
			if tc.want != "" && cond(t, uses, LongLived, "ipv4", Idle).Status != tc.want {
				t.Errorf("got %+v, want %s for long-lived connections", uses, tc.want)
			}
		})
	}
	tcp.Path.Node = "node.example:7443"
	for _, path := range []result.Path{otherNode.Path, {Node: tcp.Path.Node, Family: "ipv6"}} {
		udp.Path = path
		uses := Uses([]result.Check{tcp, udp})
		if len(uses) != 2 || uses[0].Conditions[0].Status != result.Invalid || uses[1].Conditions[0].Status != result.Invalid {
			t.Errorf("TCP and UDP on separate paths: %+v", uses)
		}
	}
}

// Each node and family is judged alone. A gateway alone has no uses.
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

func TestDownloadSources(t *testing.T) {
	down := func(id, source string, mbps float64, bound bool) result.Check {
		c := check(id, result.Pass, "ipv4", nil)
		c.Metrics = []result.Metric{num("download.goodput", result.UnitMbps, mbps)}
		c.Metrics[0].AtLeast = bound
		if bound {
			c.Status = result.Warn
		}
		if source != "" {
			c.Path.Node = id + ".example"
			c.Params = map[string]any{"source_class": source, "city": id + " City"}
		}
		return c
	}
	ndt := down(ndt7.ID, "mlab", 9, false)
	custom := down(ndt7.ID, "custom", 10, false)
	cf := down(webload.CloudflareID, "cloudflare", 50, false)
	libre := down(webload.LibreSpeedID, "librespeed_public", 150, false)
	ndtBound := down(ndt7.ID, "mlab", 100, true)
	ndtShort := down(ndt7.ID, "mlab", 99, true)
	cfBound := down(webload.CloudflareID, "cloudflare", 200, true)
	libreBound := down(webload.LibreSpeedID, "librespeed_custom", 300, true)
	tcp := down(load.TCPID, "", 11, false)
	tcpBound := down(load.TCPID, "", 9, true)
	failed, skipped, noRate := ndt, cf, tcp
	failed.Status, skipped.Status, noRate.Metrics = result.Error, result.Skip, nil

	for _, tc := range []struct {
		name     string
		checks   []result.Check
		want     result.Check
		status   result.Status
		nodeUses bool
	}{
		{"ndt7 alone", []result.Check{ndt}, ndt, result.Fail, false},
		{"first exact in service order", []result.Check{libre, cf, custom}, custom, result.Warn, false},
		{"exact before ndt7 lower bound", []result.Check{ndtBound, libre, cf}, cf, result.Warn, false},
		{"first bound on good line", []result.Check{libreBound, cfBound, ndtBound}, ndtBound, result.Pass, false},
		{"first bound below good line", []result.Check{cfBound, ndtShort, libreBound}, ndtShort, result.Invalid, false},
		{"failed and skipped sources", []result.Check{failed, skipped, libreBound}, libreBound, result.Pass, false},
		{"node TCP takes precedence", []result.Check{ndt, tcp}, tcp, result.Warn, true},
		{"node TCP lower bound takes precedence", []result.Check{tcpBound, libre}, tcpBound, result.Invalid, true},
		{"node TCP without download", []result.Check{noRate, cf}, cf, result.Warn, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uses := Uses(tc.checks)
			wantCount := 1
			if tc.nodeUses {
				wantCount = 3
			}
			if len(uses) != wantCount {
				t.Fatalf("got %d uses, want %d: %+v", len(uses), wantCount, uses)
			}
			for _, u := range uses {
				if u.ID != BulkDownload && (u.SourceClass != "" || u.Node != node) {
					t.Errorf("realtime use on an open server: %+v", u)
				}
			}
			source, _ := tc.want.Params["source_class"].(string)
			u := uses[len(uses)-1]
			if u.ID != BulkDownload || u.MethodVersion != MethodVersion || u.Node != tc.want.Path.Node || u.SourceClass != source || u.Family != "ipv4" {
				t.Fatalf("got use %+v, want download to %s (%s) on IPv4", u, tc.want.Path.Node, source)
			}
			c := cond(t, uses, BulkDownload, "ipv4", Idle)
			x := component(t, c, Download)
			want := tc.want.Metrics[0]
			if c.Status != tc.status || x.Status != tc.status || x.Value == nil || *x.Value != *want.Value || x.AtLeast != want.AtLeast ||
				!slices.Equal(x.Basis, []result.Ref{{Check: tc.want.ID, Metric: "download.goodput"}}) {
				t.Errorf("got %s with %+v, want %s from %s with %+v", c.Status, x, tc.status, tc.want.ID, want)
			}
			notes := Notes(tc.checks, uses)
			if slices.Contains(keys(notes), "note.this_node") != tc.nodeUses || slices.Contains(keys(notes), "note.no_node.open") == tc.nodeUses {
				t.Errorf("wrong node notes: %v", keys(notes))
			}
			var openNotes []result.Message
			for _, n := range notes {
				if n.Key == "note.open_download" {
					openNotes = append(openNotes, n)
				}
			}
			if source == "" {
				if len(openNotes) != 0 {
					t.Errorf("node download with open notes: %+v", openNotes)
				}
			} else if len(openNotes) != 1 || openNotes[0].Params["source_class"] != source ||
				openNotes[0].Params["family"] != u.Family {
				t.Errorf("wrong open download notes: %+v", openNotes)
			}
		})
	}

	v6 := libre
	v6.Params = map[string]any{"source_class": "librespeed_public"}
	v6.Path.Family = "ipv6"
	unrouted := check(load.TCPID, result.Skip, "ipv6", nil)
	unrouted.Path.Node = "[2001:db8::10]:7443"
	for _, cs := range [][]result.Check{{v6, tcp, ndt}, {tcp, unrouted, ndt, v6}} {
		uses := Uses(cs)
		if len(uses) != 4 || uses[2].Node != node || uses[2].SourceClass != "" || uses[3].SourceClass != "librespeed_public" ||
			cond(t, uses, BulkDownload, "ipv4", Idle).Status != result.Warn || cond(t, uses, BulkDownload, "ipv6", Idle).Status != result.Pass {
			t.Fatalf("wrong uses on mixed paths: %+v", uses)
		}
		if notes := Notes(cs, uses); !slices.Equal(keys(notes), []string{"note.this_node", "note.open_download"}) ||
			notes[1].Params["family"] != "ipv6" || notes[1].Params["source_class"] != "librespeed_public" {
			t.Errorf("wrong notes on mixed paths: %+v", notes)
		}
	}
	if uses := Uses([]result.Check{failed, skipped}); len(uses) != 0 {
		t.Errorf("uses without a download measurement: %+v", uses)
	}
	failed.Path.Family = "ipv6"
	if uses := Uses([]result.Check{unrouted, failed}); len(uses) != 0 {
		t.Errorf("a skipped node path and a failed open test gave uses: %+v", uses)
	}
}

// Every metric a verdict names must be one its source check's golden result holds.
func TestBasisMetricsExist(t *testing.T) {
	for _, tc := range []struct {
		dirs []string
		want int
	}{
		{[]string{"baseline/testdata/run.json", "load/testdata/run.json"}, 3},
		{[]string{"idle/testdata/run.json"}, 1},
		{[]string{"capacity/testdata/ramp.json", "capacity/testdata/udp.json"}, 1},
		{[]string{"nat/testdata/run.json"}, 1},
		{[]string{"ndt7/testdata/run.json"}, 1},
		{[]string{"webload/testdata/cloudflare/run.json"}, 1},
		{[]string{"webload/testdata/librespeed/run.json"}, 1},
	} {
		t.Run(tc.dirs[0], func(t *testing.T) {
			var checks []result.Check
			for _, dir := range tc.dirs {
				data, err := os.ReadFile("../probe/" + dir)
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
			if len(uses) != tc.want {
				t.Fatalf("%d uses, want %d", len(uses), tc.want)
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
		})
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

// A tool's download cannot change a use, even on the node's own address and family.
func TestExternalMeasurements(t *testing.T) {
	for _, id := range []string{"ookla", "iperf3"} {
		c := result.Check{ID: id, Path: result.Path{Node: "192.0.2.10:5201", Family: "ipv4"}, Status: result.Pass,
			Metrics: []result.Metric{result.Mbps("download.goodput", 1e9)}}
		for _, checks := range [][]result.Check{{c}, {c, {ID: load.TCPID, Status: result.Skip, Path: c.Path}}} {
			if uses := Uses(checks); len(uses) != 0 {
				t.Errorf("%s yielded uses: %+v", id, uses)
			}
		}
		if n := Notes([]result.Check{c}, nil); len(n) != 1 || n[0].Key != "note.no_node.open" {
			t.Errorf("%s treated as a node: %+v", id, n)
		}
		node := build("ipv4", good("ipv4"))
		c.Path = node[0].Path
		if want, got := Uses(node), Uses(append(node, c)); !reflect.DeepEqual(want, got) {
			t.Errorf("%s changed the node's uses", id)
		}
	}
}
