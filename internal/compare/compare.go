// Package compare sets the runs saved on this host side by side by time of day:
// for each path to a node, the runs that started on a weekday between 19:00 and
// 23:00 local time against all the others, quantity by quantity, read from the
// uses each run recorded. It measures nothing.
package compare

import (
	"cmp"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/stats"
)

// MethodVersion changes with any rule of docs/methods/compare.md.
const MethodVersion = 1

const (
	// MinRuns is how many runs each group needs before it is tested.
	MinRuns = 5
	alpha   = 0.05
	// peakFrom and peakTo bound the peak hours, local time, Monday to Friday.
	peakFrom, peakTo = 19, 23
)

// Verdicts of a row.
const (
	Worse  = "worse"   // the peak runs are worse, and the difference holds
	Better = "better"  // the peak runs are better, and the difference holds
	Same   = "same"    // no difference shown, with runs enough to show one
	TooFew = "too_few" // too few runs to show a difference
)

// Options select the runs and paths to compare.
type Options struct {
	Node   string    // a node's label or address; empty for every node
	Family string    // "ipv4" or "ipv6"; empty for both
	Since  time.Time // leave out runs that started earlier; zero for all
	// Local is the time zone of runs saved before results recorded their offset.
	Local *time.Location
}

// View is the comparison of every path, the same for the terminal, JSON and the page.
type View struct {
	MethodVersion int    `json:"method_version"`
	Paths         []Path `json:"paths"`
}

// Path is one node, family and kind of interface on this host's side.
type Path struct {
	Node      string    `json:"node"` // the address its newest run used
	Label     string    `json:"label,omitempty"`
	Family    string    `json:"family"`
	Kind      string    `json:"kind"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	PeakRuns  int       `json:"peak_runs"`
	OtherRuns int       `json:"other_runs"`
	Rows      []Row     `json:"rows"`
	Left      Left      `json:"left_out"`
}

// Left counts the measurements a path's rows leave out, and why.
type Left struct {
	LowerBound int `json:"lower_bound"`   // a bandwidth known only as at least some value
	Version    int `json:"other_version"` // measured by another method version than the newest
	NodeBusy   int `json:"node_busy"`     // the node served others, or fell behind, during that load
}

// Row is one quantity: a component of the uses, under one condition.
type Row struct {
	Condition string   `json:"condition"`       // Idle or Loaded
	Quantity  string   `json:"quantity"`        // the component's ID
	Check     string   `json:"check,omitempty"` // empty under load: the worst phase of either load
	Metric    string   `json:"metric"`          // the basis metric, without a load phase
	Unit      string   `json:"unit"`
	Peak      Group    `json:"peak"`
	Other     Group    `json:"other"`
	Change    *float64 `json:"change,omitempty"` // peak median less the other's; for a rate, as a percentage of the other's
	P         *float64 `json:"p,omitempty"`
	Adjusted  *float64 `json:"p_adjusted,omitempty"`
	Verdict   string   `json:"verdict"`
	Needed    int      `json:"needed,omitempty"` // runs each group needs to tell, when too few
	Lines     []Line   `json:"lines,omitempty"`  // uses whose lines the difference crosses
}

// Group is one side of a row.
type Group struct {
	Runs   int      `json:"runs"`
	Median *float64 `json:"median,omitempty"`
	Min    *float64 `json:"min,omitempty"`
	Max    *float64 `json:"max,omitempty"`
}

// Line is a use whose judgement of a quantity differs between the two medians.
type Line struct {
	Use   string        `json:"use"`
	Good  float64       `json:"good"`
	Bad   float64       `json:"bad"`
	Peak  result.Status `json:"peak"`
	Other result.Status `json:"other"`
}

// Identifiers of the uses and checks, as verdict and the checks name them; a test
// holds them equal. This package cannot import those: report renders comparisons,
// and the checks' tests import report.
const (
	Idle        = "idle"
	Loaded      = "loaded"
	Loss        = "loss"
	RoundTrip   = "round_trip"
	ExcessDelay = "excess_delay"
	Download    = "bandwidth.download"
	Upload      = "bandwidth.upload"
	tcpLoad     = "tcp-load"
	quicLoad    = "quic-load"
	udpLoad     = "udp-load"
)

// compared are the uses whose quantities a time of day can move.
var compared = []string{"video_call", "gaming", "bulk_download"}

// loadChecks are the checks whose node tells whether it served others meanwhile.
var loadChecks = []string{tcpLoad, quicLoad, udpLoad}

// nodeLimited are the messages by which a load check says the node fell behind.
var nodeLimited = []string{
	"load.inference.node_limited",
	"udp_load.inference.sender_limited.node",
	"udp_load.inference.receiver_limited.node",
}

type pathKey struct{ host, family, kind string }

type quantityKey struct{ condition, quantity, check, metric string }

type sample struct {
	at      time.Time
	peak    bool
	value   float64
	version string
}

type quantity struct {
	unit    string
	lines   map[string][2]float64 // use: good, bad
	samples []sample
	runs    map[string]bool // runs already counted: two uses may share the quantity
}

type pathData struct {
	node, label string
	first, last time.Time
	runs        map[string]bool // run ID: peak
	quantities  map[quantityKey]*quantity
	left        Left
}

// Build compares the runs given, any order.
func Build(runs []result.Run, o Options) View {
	if o.Local == nil {
		o.Local = time.Local
	}
	paths := map[pathKey]*pathData{}
	for i := range runs {
		r := &runs[i]
		if r.Interrupted || r.Shared || r.Started.Before(o.Since) {
			continue
		}
		peak := Peak(LocalStart(*r, o.Local))
		for _, u := range r.Uses {
			if !slices.Contains(compared, u.ID) || u.Node == "" || u.SourceClass != "" ||
				(o.Family != "" && u.Family != o.Family) {
				continue
			}
			label := labelOf(r, u)
			if o.Node != "" && o.Node != label && o.Node != u.Node && o.Node != hostOf(u.Node) {
				continue
			}
			key := pathKey{hostOf(u.Node), u.Family, kindOf(r, u.Family)}
			p := paths[key]
			if p == nil {
				p = &pathData{runs: map[string]bool{}, quantities: map[quantityKey]*quantity{}}
				paths[key] = p
			}
			p.add(r, u, label, peak)
		}
	}
	keys := slices.SortedFunc(func(yield func(pathKey) bool) {
		for k := range paths {
			if !yield(k) {
				return
			}
		}
	}, func(a, b pathKey) int {
		return cmp.Or(cmp.Compare(paths[a].label, paths[b].label), cmp.Compare(a.host, b.host),
			cmp.Compare(a.family, b.family), cmp.Compare(a.kind, b.kind))
	})
	v := View{MethodVersion: MethodVersion, Paths: []Path{}}
	for _, k := range keys {
		v.Paths = append(v.Paths, paths[k].view(k))
	}
	return v
}

// LocalStart is when the run started on this host's clock at the time.
func LocalStart(r result.Run, local *time.Location) time.Time {
	if r.UTCOffsetS != nil {
		return r.Started.In(time.FixedZone("", *r.UTCOffsetS))
	}
	return r.Started.In(local)
}

// Peak reports whether t falls in the peak hours: 19:00 to 23:00, Monday to Friday.
func Peak(t time.Time) bool {
	wd := t.Weekday()
	return wd != time.Saturday && wd != time.Sunday && t.Hour() >= peakFrom && t.Hour() < peakTo
}

func (p *pathData) add(r *result.Run, u result.Use, label string, peak bool) {
	if p.last.IsZero() || r.Started.After(p.last) {
		p.node, p.last = u.Node, r.Started
		if label != "" {
			p.label = label
		}
	}
	if p.first.IsZero() || r.Started.Before(p.first) {
		p.first = r.Started
	}
	for _, c := range u.Conditions {
		for _, comp := range c.Components {
			if len(comp.Basis) == 0 || comp.Status == result.Skip {
				continue
			}
			ref := comp.Basis[0]
			key := quantityKey{c.ID, comp.ID, ref.Check, withoutPhase(ref.Metric)}
			if c.ID == Loaded { // the worst load phase, whichever load it came from
				key.check = ""
			}
			q := p.quantities[key]
			if q == nil {
				q = &quantity{unit: comp.Unit, lines: map[string][2]float64{}, runs: map[string]bool{}}
				p.quantities[key] = q
			}
			q.lines[u.ID] = [2]float64{comp.Good, comp.Bad}
			if q.runs[r.RunID] {
				continue
			}
			q.runs[r.RunID] = true
			switch {
			case comp.AtLeast:
				p.left.LowerBound++
				continue
			case comp.Value == nil || comp.Upper != nil || comp.Status == result.Invalid:
				continue
			case nodeBusy(r, u, ref.Check):
				p.left.NodeBusy++
				continue
			}
			p.runs[r.RunID] = peak
			q.samples = append(q.samples, sample{at: r.Started, peak: peak, value: *comp.Value, version: versionOf(r, u, comp.Basis)})
		}
	}
}

func (p *pathData) view(k pathKey) Path {
	out := Path{Node: p.node, Label: p.label, Family: k.family, Kind: k.kind, First: p.first, Last: p.last, Left: p.left, Rows: []Row{}}
	for _, peak := range p.runs {
		if peak {
			out.PeakRuns++
		} else {
			out.OtherRuns++
		}
	}
	keys := slices.SortedFunc(func(yield func(quantityKey) bool) {
		for k := range p.quantities {
			if !yield(k) {
				return
			}
		}
	}, compareKeys)
	var tested []int
	var ps []float64
	var higher []bool // per row: the peak runs read higher, by median and then by mean
	for _, key := range keys {
		q := p.quantities[key]
		if len(q.samples) == 0 {
			continue
		}
		newest := slices.MaxFunc(q.samples, func(a, b sample) int { return a.at.Compare(b.at) }).version
		var peak, other []float64
		for _, s := range q.samples {
			switch {
			case s.version != newest:
				out.Left.Version++
			case s.peak:
				peak = append(peak, s.value)
			default:
				other = append(other, s.value)
			}
		}
		row := Row{Condition: key.condition, Quantity: key.quantity, Check: key.check, Metric: key.metric, Unit: q.unit,
			Peak: groupOf(peak), Other: groupOf(other), Verdict: TooFew}
		if row.Peak.Median != nil && row.Other.Median != nil {
			change := *row.Peak.Median - *row.Other.Median
			if q.unit == result.UnitMbps {
				change = math.NaN()
				if *row.Other.Median > 0 {
					change = 100 * (*row.Peak.Median - *row.Other.Median) / *row.Other.Median
				}
			}
			if !math.IsNaN(change) {
				row.Change = ptr(round4(change))
			}
		}
		if len(peak) >= MinRuns && len(other) >= MinRuns {
			row.P = ptr(stats.RankSum(peak, other))
			tested = append(tested, len(out.Rows))
			ps = append(ps, *row.P)
		}
		up := row.Peak.Median != nil && row.Other.Median != nil &&
			(*row.Peak.Median > *row.Other.Median || *row.Peak.Median == *row.Other.Median && mean(peak) > mean(other))
		higher = append(higher, up)
		out.Rows = append(out.Rows, row)
	}
	for i := range out.Rows {
		if row := &out.Rows[i]; row.P == nil { // as if every row were tested
			row.Needed = needed(row.Peak.Runs, row.Other.Runs, len(out.Rows))
		}
	}
	adjusted := stats.Holm(ps)
	for i, at := range tested {
		row := &out.Rows[at]
		row.Adjusted = ptr(round4(adjusted[i]))
		row.P = ptr(round4(*row.P))
		q := p.quantities[quantityKey{row.Condition, row.Quantity, row.Check, row.Metric}]
		switch {
		case adjusted[i] < alpha:
			row.Verdict = Worse
			if higher[at] == higherIsBetter(q) {
				row.Verdict = Better
			}
			row.Lines = crossed(q, *row.Peak.Median, *row.Other.Median)
		case stats.MinRankSum(row.Peak.Runs, row.Other.Runs) < alpha/float64(len(tested)):
			row.Verdict = Same
		default:
			row.Needed = needed(row.Peak.Runs, row.Other.Runs, len(tested))
		}
	}
	return out
}

// needed is how many runs each group would need for two groups entirely apart to
// show a difference among m tested quantities.
func needed(n1, n2, m int) int {
	n := max(n1, n2, MinRuns)
	for stats.MinRankSum(max(n1, n), max(n2, n)) >= alpha/float64(m) {
		n++
	}
	return n
}

// higherIsBetter reads the direction of a quantity from the uses' lines: a rate is
// better higher, a delay or a loss lower.
func higherIsBetter(q *quantity) bool {
	for _, l := range q.lines { // every use of a quantity points its lines the same way
		return l[0] > l[1]
	}
	return false
}

func mean(values []float64) float64 {
	var sum float64
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

// crossed lists the uses whose judgement of the quantity the two medians differ in.
func crossed(q *quantity, peak, other float64) []Line {
	var out []Line
	for _, use := range compared {
		l, ok := q.lines[use]
		if !ok {
			continue
		}
		if a, b := judge(peak, l), judge(other, l); a != b {
			out = append(out, Line{Use: use, Good: l[0], Bad: l[1], Peak: a, Other: b})
		}
	}
	return out
}

// judge places a value against a use's good and bad lines as the uses do: at the
// good line is good, past the bad line is bad.
func judge(v float64, l [2]float64) result.Status {
	good, bad := l[0], l[1]
	if good > bad { // higher is better
		good, bad, v = -good, -bad, -v
	}
	switch {
	case v <= good:
		return result.Pass
	case v > bad:
		return result.Fail
	}
	return result.Warn
}

func groupOf(values []float64) Group {
	g := Group{Runs: len(values)}
	if len(values) == 0 {
		return g
	}
	s := slices.Sorted(slices.Values(values))
	median := s[len(s)/2]
	if len(s)%2 == 0 {
		median = (s[len(s)/2-1] + s[len(s)/2]) / 2
	}
	g.Median, g.Min, g.Max = ptr(round4(median)), ptr(s[0]), ptr(s[len(s)-1])
	return g
}

// compareKeys orders rows idle before loaded, then as the uses table lists the
// quantities.
func compareKeys(a, b quantityKey) int {
	order := []string{Loss, RoundTrip, ExcessDelay, Download, Upload}
	rank := func(q string) int {
		if i := slices.Index(order, q); i >= 0 {
			return i
		}
		return len(order)
	}
	conditions := []string{Idle, Loaded}
	return cmp.Or(cmp.Compare(slices.Index(conditions, a.condition), slices.Index(conditions, b.condition)),
		cmp.Compare(rank(a.quantity), rank(b.quantity)), cmp.Compare(a.metric, b.metric), cmp.Compare(a.check, b.check))
}

// withoutPhase drops the load phase a loaded quantity was read from: the uses take
// the worst phase of each run, which may differ from run to run.
func withoutPhase(metric string) string {
	for _, phase := range []string{"download.", "upload.", "bidirectional."} {
		if rest, ok := strings.CutPrefix(metric, phase); ok && strings.Contains(rest, ".") {
			return rest
		}
	}
	return metric
}

// nodeBusy reports whether the load check a quantity rests on ran while the node
// served another session, at its start or its end, or fell behind.
func nodeBusy(r *result.Run, u result.Use, id string) bool {
	if !slices.Contains(loadChecks, id) {
		return false
	}
	c := checkOf(r, u, id)
	if c == nil {
		return false
	}
	if n := c.Node; n != nil && (n.LoadStart != nil && n.LoadStart.Sessions > 1 || n.LoadEnd != nil && n.LoadEnd.Sessions > 0) {
		return true
	}
	for _, msgs := range [][]result.Message{c.Inferences, c.Warnings, c.NotProven} {
		for _, m := range msgs {
			if slices.Contains(nodeLimited, m.Key) {
				return true
			}
		}
	}
	return false
}

// versionOf names the methods a value was measured by: the uses' and each basis
// check's, the TCP and QUIC loads under one name as they share a method version.
func versionOf(r *result.Run, u result.Use, basis []result.Ref) string {
	s := fmt.Sprintf("uses %d", u.MethodVersion)
	for _, ref := range basis {
		if c := checkOf(r, u, ref.Check); c != nil {
			id := c.ID
			if id == quicLoad {
				id = tcpLoad
			}
			s += fmt.Sprintf(", %s %d", id, c.MethodVersion)
		}
	}
	return s
}

func checkOf(r *result.Run, u result.Use, id string) *result.Check {
	for i := range r.Checks {
		c := &r.Checks[i]
		if c.ID == id && c.Path.Family == u.Family && hostOf(c.Path.Node) == hostOf(u.Node) {
			return c
		}
	}
	return nil
}

func labelOf(r *result.Run, u result.Use) string {
	for _, c := range r.Checks {
		if c.Node != nil && c.Node.Label != "" && hostOf(c.Path.Node) == hostOf(u.Node) {
			return c.Node.Label
		}
	}
	return ""
}

func kindOf(r *result.Run, family string) string {
	if r.Host != nil {
		for _, i := range r.Host.Interfaces {
			if i.Family == family {
				return i.Kind
			}
		}
	}
	return "unknown"
}

func hostOf(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func ptr(v float64) *float64 { return &v }

// round4 keeps derived values to four decimals, so that they read the same on
// every architecture.
func round4(x float64) float64 { return math.Round(x*1e4) / 1e4 }
