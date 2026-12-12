package report

import (
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Summary writes r's SummaryView in plain words: what each use can expect, a line for each check
// and what to keep in mind. Open and external checks skipped for lack of a flag share one note.
// It computes nothing: every number is one of r's.
func Summary(w io.Writer, r result.Run, cat *i18n.Catalog) error {
	v := NewSummaryView(r, cat)
	var b strings.Builder
	b.WriteString(v.Header + "\n")
	if v.Interrupted != "" {
		b.WriteString(v.Interrupted + "\n")
	}
	for _, path := range v.Paths {
		b.WriteString("\n" + path.Heading + "\n")
		for _, use := range path.Uses {
			for i, condition := range use.Conditions {
				if i > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(condition.Text)
			}
			b.WriteByte('\n')
		}
	}
	b.WriteString("\n" + v.ChecksTitle + "\n")
	for _, check := range v.Checks {
		b.WriteString(check.Text + "\n")
		for _, e := range check.Events {
			b.WriteString("  " + e + "\n")
		}
	}
	notes := v.Notes
	if v.OpenFlags != "" {
		notes = append(notes, v.OpenFlags)
	}
	if len(notes) > 0 {
		b.WriteString("\n" + v.NotesTitle + "\n")
		for _, note := range notes {
			b.WriteString("  - " + note + "\n")
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// NewSummaryView renders the run's uses, check headlines and notes in cat's language.
func NewSummaryView(r result.Run, cat *i18n.Catalog) SummaryView {
	v := SummaryView{
		Header: cat.Text("summary.header", map[string]any{
			"time": r.Started.Local().Format("2006-01-02 15:04"), "elapsed": took(cat, r.ElapsedMs),
		}),
		Paths:       []PathView{},
		ChecksTitle: cat.Text("summary.checks", nil),
		Checks:      make([]CheckLine, 0, len(r.Checks)),
		NotesTitle:  cat.Text("summary.notes", nil),
	}
	if label := nodeLabel(r.Checks, ""); label != "" {
		v.Header += cat.Text("summary.header.node", map[string]any{"label": label})
	}
	if r.Interrupted {
		v.Interrupted = cat.Text("summary.interrupted", nil)
	}

	var last result.Use
	for i, u := range r.Uses {
		if i == 0 || u.Node != last.Node || u.Family != last.Family || u.SourceClass != last.SourceClass {
			v.Paths = append(v.Paths, PathView{Heading: pathHeading(cat, r, u)})
		}
		path := &v.Paths[len(v.Paths)-1]
		path.Uses = append(path.Uses, useView(cat, u))
		last = u
	}

	said := map[string]bool{}
	var flags []string
	for i, c := range r.Checks {
		if flag := unnamedFlag(cat, c); flag != "" {
			if !slices.Contains(flags, flag) {
				flags = append(flags, flag)
			}
			continue
		}
		v.Checks = append(v.Checks, checkLine(cat, i, c, said, r.Shared))
	}

	v.Notes = summaryNotes(cat, r)
	if len(flags) > 0 {
		v.OpenFlags = cat.Text("summary.open_flags", map[string]any{"flags": strings.Join(flags, cat.Text("summary.join", nil))})
	}
	return v
}

// nodeLabel is the name the node at addr gave itself, or that of the run's first
// node when addr is empty.
func nodeLabel(checks []result.Check, addr string) string {
	for _, c := range checks {
		if c.Node != nil && c.Node.Label != "" && (addr == "" || c.Path.Node == addr) {
			return c.Node.Label
		}
	}
	return ""
}

func pathHeading(cat *i18n.Catalog, r result.Run, u result.Use) string {
	if u.SourceClass != "" {
		params := map[string]any{"family": familyText(u.Family), "source_class": paramText(cat, "source_class", u.SourceClass)}
		return serverText(cat, "summary.path.open", params, usePlace(r.Checks, u), r.Shared)
	}
	label := nodeLabel(r.Checks, u.Node)
	if label == "" {
		label = u.Node
	}
	if u.Family == "" {
		return cat.Text("summary.path.nofamily", map[string]any{"label": label})
	}
	return cat.Text("summary.path", map[string]any{"family": familyText(u.Family), "label": label})
}

func unnamedFlag(cat *i18n.Catalog, c result.Check) string {
	if c.Status == result.Skip && len(c.Warnings) > 0 {
		switch c.Warnings[0].Key {
		case "check.mlab_not_named":
			return "-mlab"
		case "check.cloudflare_not_named":
			return cat.Text("summary.flag.cloudflare", nil)
		case "check.librespeed_not_named":
			return "-librespeed"
		case "check.ookla_not_named":
			return "-ookla"
		case "check.iperf3_not_named":
			return "-iperf3 HOST"
		}
	}
	return ""
}

// checkPlace is where an open check's server is: its city, else its country, else
// the server's name or the provider's site code.
func checkPlace(c result.Check) string {
	for _, key := range []string{"city", "country", "server_name", "colo"} {
		if s, _ := c.Params[key].(string); s != "" {
			return s
		}
	}
	return ""
}

// usePlace is checkPlace of the open check u's download was read from.
func usePlace(checks []result.Check, u result.Use) string {
	for _, c := range checks {
		if c.Path.Family == u.Family && c.Path.Node == u.Node && c.Params["source_class"] == u.SourceClass {
			return checkPlace(c)
		}
	}
	return ""
}

func serverText(cat *i18n.Catalog, key string, params map[string]any, place string, shared bool) string {
	if place != "" && !shared {
		key += "_location"
		params["place"] = place
	}
	return cat.Text(key, params)
}

// useView holds a use's answer on an idle line, then a line of its own for each
// further condition, named by what fills the line.
func useView(cat *i18n.Catalog, u result.Use) UseView {
	use := UseView{ID: u.ID, Name: cat.Text("use."+u.ID, nil), Conditions: make([]ConditionView, len(u.Conditions))}
	for i, c := range u.Conditions {
		line := ConditionView{Status: c.Status, Verdict: verdictText(cat, c), Why: verdictWhy(cat, c)}
		if i == 0 {
			line.Text = cat.Text("summary.use", map[string]any{"use": use.Name, "verdict": line.Verdict})
		} else {
			line.Scenario = scenario(cat, c)
			line.Text = cat.Text("summary.use.also", map[string]any{"condition": line.Scenario, "verdict": line.Verdict})
		}
		use.Conditions[i] = line
	}
	return use
}

// scenario names a condition as what happens on the line. A loaded one is named
// by the phase that decided it; when every phase was good, by any load.
func scenario(cat *i18n.Catalog, c result.Condition) string {
	if c.ID != "loaded" {
		return cat.Text("condition."+c.ID, nil)
	}
	if key := "summary.scenario." + c.Phase; c.Status != result.Pass && cat.Has(key) {
		return cat.Text(key, nil)
	}
	return cat.Text("summary.scenario.any", nil)
}

// verdictText is a condition's status and the quantities that decided it: the
// failing ones, the ones between the lines, or the ones that could not be told.
// A good answer shows its loss and round trip, or its only quantity.
func verdictText(cat *i18n.Catalog, c result.Condition) string {
	status := cat.Text("use.status."+string(c.Status), nil)
	why := verdictWhy(cat, c)
	if why == "" {
		return status
	}
	return cat.Text("summary.verdict", map[string]any{"status": status, "why": why})
}

// verdictWhy is the quantities that decided a condition, joined, or "" when none did.
func verdictWhy(cat *i18n.Catalog, c result.Condition) string {
	var why []string
	for _, x := range c.Components {
		decides := x.Status == c.Status
		switch c.Status {
		case result.Invalid:
			decides = x.Status == result.Invalid || x.Status == result.Skip
		case result.Pass:
			decides = len(c.Components) == 1 || x.ID == "loss" || x.ID == "round_trip" ||
				x.ID == "tcp_idle" || x.ID == "udp_idle"
		case result.Skip:
			decides = false
		}
		if decides {
			why = append(why, componentText(cat, x))
		}
	}
	return strings.Join(why, cat.Text("summary.join", nil))
}

func componentText(cat *i18n.Catalog, x result.Component) string {
	if x.Value == nil {
		return cat.Text("component.unknown", map[string]any{"what": cat.Text("component."+x.ID+".what", nil)})
	}
	text := cat.Text("component."+x.ID, map[string]any{"value": componentValue(cat, x)})
	if x.Status == result.Invalid {
		return cat.Text("component.short_of", map[string]any{"text": text})
	}
	return text
}

func componentValue(cat *i18n.Catalog, x result.Component) string {
	if x.Unit == result.UnitStep && x.Value != nil {
		return stepText(cat, x.ID, *x.Value)
	}
	lower := shortValue(cat, result.Metric{Unit: x.Unit, Value: x.Value, AtLeast: x.AtLeast})
	if x.Upper == nil {
		return lower
	}
	upper := shortValue(cat, result.Metric{Unit: x.Unit, Value: x.Upper})
	_, unit, _ := strings.Cut(upper, " ")
	return strings.TrimSuffix(lower, " "+unit) + "–" + upper
}

// stepText names rung v of component id's ladder.
func stepText(cat *i18n.Catalog, id string, v float64) string {
	return cat.Text("component."+id+".step."+strconv.Itoa(int(v)), nil)
}

// shortValue renders a metric without its interval and sample count.
func shortValue(cat *i18n.Catalog, m result.Metric) string {
	if m.Insufficient || m.Value == nil {
		return cat.Text("summary.na", nil)
	}
	var v string
	switch m.Unit {
	case result.UnitMbps:
		v = sig3(*m.Value) + " Mbit/s"
	case result.UnitMs:
		v = formatMs(*m.Value)
	case result.UnitPercent:
		v = sig3(*m.Value) + "%"
	case result.UnitBytes:
		v = formatBytes(*m.Value)
	default:
		v = strconv.FormatFloat(*m.Value, 'f', -1, 64)
	}
	if m.AtLeast {
		v = cat.Text("value.at_least", map[string]any{"value": v})
	}
	return v
}

var placeholder = regexp.MustCompile(`\{[a-z0-9_.]+\}`)

// checkLine is one check in a line: its name, its status and, when it measured,
// the catalog's headline for it, whose placeholders are the check's metric IDs.
// A check without a measurement gives its reason instead, once per reason.
func checkLine(cat *i18n.Catalog, index int, c result.Check, said map[string]bool, shared bool) CheckLine {
	params := checkParams(cat, c)
	name := checkName(cat, c.ID, params)
	if params["source_class"] != nil && c.Path.Node != "" {
		name = serverText(cat, "summary."+c.ID+".server", params, checkPlace(c), shared)
	}
	line := CheckLine{Index: index, ID: c.ID, Family: c.Path.Family, Status: c.Status, Name: nameWithFamily(cat, name, c.Path.Family)}
	p := map[string]any{"name": line.Name, "status": cat.Text("status."+string(c.Status), nil)}
	measured := c.Status == result.Pass || c.Status == result.Warn
	var detail string
	switch {
	case measured:
		for _, m := range c.Metrics {
			params[m.ID] = shortValue(cat, m)
		}
		headline := "summary.headline." + c.ID
		switch _, lost := params["idle.lost"]; {
		case c.ID == "stability" && len(c.Events) == 0:
			headline = "summary.stability.quiet"
		case (c.ID == "tcp-idle" || c.ID == "udp-idle") && !lost:
			headline += ".at_least" // nothing lost: no upper bound to state
		}
		detail = placeholder.ReplaceAllString(cat.Text(headline, params), cat.Text("summary.na", nil))
		if why := firstWhy(cat, c); why != "" {
			detail = cat.Text("summary.check.why", map[string]any{"detail": detail, "why": why})
		}
	case c.Error != nil:
		detail = Message(cat, *c.Error)
	case len(c.Warnings) > 0:
		detail = Message(cat, c.Warnings[0])
	}
	key := "summary.check.bare"
	if detail != "" && !said[detail] {
		line.Detail = detail
		p["detail"] = detail
		switch {
		case !measured:
			key = "summary.check.reason" // a reason is a sentence of its own
			said[detail] = true
		case c.Params["tool"] != nil:
			key = "summary.check.reported"
		default:
			key = "summary.check"
		}
	}
	line.Text = cat.Text(key, p)
	for _, e := range c.Events {
		line.Events = append(line.Events, eventText(cat, e, false))
	}
	return line
}

// took is how long a run took as people say it: whole seconds, and minutes from one.
func took(cat *i18n.Catalog, ms int64) string {
	s := (ms + 500) / 1000
	if s < 60 {
		return cat.Text("summary.took.s", map[string]any{"s": s})
	}
	return cat.Text("summary.took.min", map[string]any{"min": s / 60, "s": s % 60})
}

// firstWhy is, for a check that warned, its first inference the catalog has a
// plain short form of, given the inference's own parameters; a phase it names is
// also said as when it happened ({while}) and as a direction ({dir}).
func firstWhy(cat *i18n.Catalog, c result.Check) string {
	if c.Status != result.Warn {
		return ""
	}
	for _, m := range c.Inferences {
		key := "summary.why." + m.Key
		if !cat.Has(key) {
			continue
		}
		p := maps.Clone(m.Params)
		if p == nil {
			p = map[string]any{}
		}
		if phase, ok := m.Params["phase"].(string); ok {
			p["while"] = cat.Text("summary.while."+phase, nil)
			if cat.Has("summary.dir." + phase) {
				p["dir"] = cat.Text("summary.dir."+phase, nil)
			}
		}
		return cat.Text(key, p)
	}
	return ""
}

// checkParams are a check's parameters as text, for its name and headline.
func checkParams(cat *i18n.Catalog, c result.Check) map[string]any {
	params := map[string]any{}
	for name, v := range c.Params {
		params[name] = paramText(cat, name, v)
	}
	return params
}

// checkName is a check's short name. A parameter it names but the check lacks is
// left out: a skipped DNS check has no resolver, and reads "DNS resolver".
func checkName(cat *i18n.Catalog, id string, params map[string]any) string {
	return strings.TrimSpace(placeholder.ReplaceAllString(cat.Text("check."+id+".short", params), ""))
}

func nameWithFamily(cat *i18n.Catalog, name, family string) string {
	if f := familyText(family); f != "" {
		return cat.Text("summary.check.family", map[string]any{"name": name, "family": f})
	}
	return name
}

// summaryNotes are what a reader must know to read the lines above rightly: how
// this host is connected, the run's notes, and the measured checks' warnings.
func summaryNotes(cat *i18n.Catalog, r result.Run) []string {
	notes := []string{}
	if r.Host != nil {
		for _, key := range hostNotes(cat, r.Host) {
			notes = append(notes, cat.Text(key, nil))
		}
	}
	for _, c := range r.Checks {
		if c.ID == "stability" {
			for _, m := range c.NotProven {
				notes = append(notes, Message(cat, m))
			}
		}
		if c.Status != result.Pass && c.Status != result.Warn {
			continue // its line above already gives the reason
		}
		for _, m := range c.Warnings {
			notes = append(notes, cat.Text("summary.note.warning", map[string]any{
				"name": checkName(cat, c.ID, checkParams(cat, c)), "message": Message(cat, m),
			}))
		}
	}
	for _, m := range r.Notes {
		notes = append(notes, Message(cat, m))
	}
	return notes
}

// ListLine is a saved result in one line: its file, when the run started, its
// node, and how many checks ended in each status.
func ListLine(cat *i18n.Catalog, file string, r result.Run) string {
	v := NewListView(r, cat)
	counts := make([]string, len(v.Counts))
	for i, count := range v.Counts {
		counts[i] = count.Text
	}
	p := map[string]any{"file": file, "time": v.Time, "statuses": strings.Join(counts, cat.Text("summary.join", nil))}
	if v.Node != "" {
		p["node"] = v.Node
		return cat.Text("report.list.line.node", p)
	}
	return cat.Text("report.list.line", p)
}

// InterruptedLine describes the events and sealed segments available to replay.
func InterruptedLine(cat *i18n.Catalog, dir string, started time.Time, events, segments int) string {
	return cat.Text("report.list.interrupted", map[string]any{"file": dir, "time": started.Local().Format("2006-01-02 15:04"),
		"events": events, "segments": segments})
}

// NewListView gives the start time, node label and nonzero check counts in display order.
func NewListView(r result.Run, cat *i18n.Catalog) ListView {
	v := ListView{Time: r.Started.Local().Format("2006-01-02 15:04"), Node: nodeLabel(r.Checks, ""), Counts: []StatusCount{}}
	counts := make(map[result.Status]int)
	for _, c := range r.Checks {
		counts[c.Status]++
	}
	for _, st := range []result.Status{result.Pass, result.Warn, result.Fail, result.Invalid, result.Error, result.Unsupported, result.Skip} {
		if n := counts[st]; n > 0 {
			text := cat.Text("report.list.status", map[string]any{"status": cat.Text("status."+string(st), nil), "count": n})
			v.Counts = append(v.Counts, StatusCount{Status: st, Text: text})
		}
	}
	return v
}
