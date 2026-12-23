// Package report renders a result.Run as JSON for programs or as text for people.
// Both read the same Run, so they cannot disagree about a status or a value.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Parse reads a run as JSON wrote it, so that a stored result renders as it did
// when it was made.
func Parse(r io.Reader) (result.Run, error) {
	var run result.Run
	if err := json.NewDecoder(r).Decode(&run); err != nil {
		return run, err
	}
	if run.Schema != result.Schema {
		return run, fmt.Errorf("not a %s result (schema %q)", result.Schema, run.Schema)
	}
	return run, nil
}

// JSON writes r as indented JSON followed by a newline.
func JSON(w io.Writer, r result.Run) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// Text writes r's DetailView as label-value lines in cat's language. Lines are not aligned into
// columns: mixed-width CJK text would misalign them in many terminals.
func Text(w io.Writer, r result.Run, cat *i18n.Catalog) error {
	v := NewDetailView(r, cat)
	var b strings.Builder
	if v.Interrupted != "" {
		b.WriteString(v.Interrupted + "\n\n")
	}
	if v.Host != nil {
		v.Host.writeText(&b)
	}
	if v.Uses != nil {
		if v.Host != nil {
			b.WriteByte('\n')
		}
		v.Uses.writeText(&b)
	}
	for i, check := range v.Checks {
		if i > 0 || v.Host != nil || v.Uses != nil {
			b.WriteByte('\n')
		}
		check.writeText(&b)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// NewDetailView renders the host, uses and each check as ordered lines in cat's language.
func NewDetailView(r result.Run, cat *i18n.Catalog) DetailView {
	v := DetailView{Checks: make([]Block, len(r.Checks))}
	if r.Interrupted {
		v.Interrupted = cat.Text("summary.interrupted", nil)
	}
	if r.Host != nil {
		v.Host = hostBlock(r.Host, cat)
	}
	if len(r.Uses) > 0 {
		v.Uses = usesBlock(r, cat)
	}
	for i, c := range r.Checks {
		v.Checks[i] = checkBlock(c, cat)
	}
	return v
}

func (b *Block) writeText(w *strings.Builder) {
	for _, line := range b.Lines {
		w.WriteString(line.Text)
		w.WriteByte('\n')
	}
}

func (b *Block) line(kind LineKind, indent, text string) {
	b.Lines = append(b.Lines, Line{Kind: kind, Indent: indent, Text: indent + text})
}

func (b *Block) item(text string) {
	b.line(Item, "  ", "- "+text)
}

func (b *Block) field(cat *i18n.Catalog, indent, label, value string) {
	text := cat.Text("line.field", map[string]any{"label": label, "value": value})
	b.Lines = append(b.Lines, Line{Kind: Field, Indent: indent, Label: label, Value: value, Text: indent + text})
}

// usesBlock renders every use with each quantity, its value, both lines and the
// metrics it was read from, then the run's notes.
func usesBlock(r result.Run, cat *i18n.Catalog) *Block {
	b := &Block{}
	b.line(Section, "", cat.Text("section.uses", nil))
	for _, u := range r.Uses {
		for _, c := range u.Conditions {
			cond := cat.Text("condition."+c.ID, nil)
			if c.Check != "" {
				cond = cat.Text("detail.condition.source", map[string]any{
					"condition": cond, "check": cat.Text("check."+c.Check+".short", nil), "phase": cat.Text("phase."+c.Phase, nil),
				})
			}
			b.line(Section, "  ", cat.Text("detail.use", map[string]any{
				"use": cat.Text("use."+u.ID, nil), "path": pathText(result.Path{Node: u.Node, Family: u.Family}), "condition": cond,
				"status": cat.Text("use.status."+string(c.Status), nil), "code": string(c.Status), "version": u.MethodVersion,
			}))
			for _, x := range c.Components {
				var basis []string
				for _, ref := range x.Basis {
					basis = append(basis, ref.Check+" "+ref.Metric)
				}
				good, bad := shortValue(cat, result.Metric{Unit: x.Unit, Value: &x.Good}), shortValue(cat, result.Metric{Unit: x.Unit, Value: &x.Bad})
				if x.Unit == result.UnitStep {
					good, bad = stepText(cat, x.ID, x.Good), stepText(cat, x.ID, x.Bad)
				}
				value := cat.Text("detail.component.value", map[string]any{
					"value": componentValue(cat, x), "basis": strings.Join(basis, ", "), "good": good, "bad": bad,
				})
				b.field(cat, "    ", cat.Text("component."+x.ID+".what", nil), value)
			}
		}
	}
	for _, m := range r.Notes {
		b.item(Message(cat, m))
	}
	return b
}

func checkBlock(c result.Check, cat *i18n.Catalog) Block {
	b := Block{Status: c.Status}
	b.line(Header, "", cat.Text("line.header", map[string]any{
		"title":  cat.Text("check."+c.ID+".title", nil),
		"status": cat.Text("status."+string(c.Status), nil),
		"code":   string(c.Status),
	}))
	if c.Status == result.Skip { // it did not run: nothing but why
		for _, m := range c.Warnings {
			b.item(Message(cat, m))
		}
		return b
	}
	label := "label.node"
	if c.Path.Node == "" || c.Params["tool"] != nil { // this host's surroundings or an external tool's path
		label = "label.path"
	}
	b.field(cat, "", cat.Text(label, nil), pathText(c.Path))
	b.field(cat, "", cat.Text("label.method_version", nil), strconv.Itoa(c.MethodVersion))
	b.field(cat, "", cat.Text("label.elapsed", nil), formatMs(float64(c.ElapsedMs)))

	if len(c.Params) > 0 {
		b.line(Section, "", cat.Text("section.params", nil))
		names := make([]string, 0, len(c.Params))
		for name := range c.Params {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			b.field(cat, "  ", cat.Text("param."+name, nil), paramText(cat, name, c.Params[name]))
		}
	}

	if n := c.Node; n != nil {
		b.addNode(n, cat)
	}

	b.line(Section, "", cat.Text("section.metrics", nil))
	for _, m := range c.Metrics {
		b.field(cat, "  ", metricLabel(cat, c.ID, m.ID), metricText(cat, m))
	}
	if len(c.Events) > 0 {
		b.line(Section, "", cat.Text("section.events", nil))
		for _, e := range c.Events {
			b.item(eventText(cat, e, false))
		}
	}

	messages := func(section string, msgs []result.Message) {
		if len(msgs) == 0 {
			return
		}
		b.line(Section, "", cat.Text(section, nil))
		for _, m := range msgs {
			b.item(Message(cat, m))
		}
	}
	messages("section.inferences", c.Inferences)
	messages("section.not_proven", c.NotProven)
	messages("section.warnings", c.Warnings)
	if c.Error != nil {
		messages("section.error", []result.Message{*c.Error})
	}
	return b
}

func eventText(cat *i18n.Catalog, e result.Event, live bool) string {
	key := "stability.event." + e.Kind
	params := messageParams(cat, e.Params)
	timing := "event.point"
	switch e.Kind {
	case "address", "route":
		if e.Params["from"] != nil && e.Params["to"] != nil {
			key += ".details"
		}
	case "drop":
		bucket, _ := e.Params["bucket"].(string)
		key += "." + bucket
		if reason, ok := e.Params["reason"].(string); ok {
			params["reason"] = cat.Text("stability.reason."+reason, nil)
		}
	case "unreachable", "loss", "latency":
		if e.Params["after_route"] == true {
			key += ".route"
		}
		switch {
		case live:
			timing = "event.started"
		case e.Open:
			timing = "event.open"
		default:
			timing = "event.interval"
		}
	}
	return cat.Text(timing, map[string]any{"at": e.At.Local().Format("15:04:05"), // the header gives the date
		"duration": formatMs(float64(e.DurationMs)), "what": cat.Text(key, params)})
}

// metricLabel names a metric. An ID scoped to a phase, such as "download.rpm", is
// named by the scope and the unscoped metric, so each is translated once.
func metricLabel(cat *i18n.Catalog, check, id string) string {
	if key := "metric." + check + "." + id; cat.Has(key) {
		return cat.Text(key, nil)
	}
	if seconds, ok := strings.CutPrefix(id, "rung."); ok {
		return cat.Text("metric.rung", map[string]any{"seconds": seconds})
	}
	if scope, rest, ok := strings.Cut(id, "."); ok && !cat.Has("metric."+id) && cat.Has("scope."+scope) {
		return cat.Text("line.scoped", map[string]any{"scope": cat.Text("scope."+scope, nil), "label": cat.Text("metric."+rest, nil)})
	}
	return cat.Text("metric."+id, nil)
}

// Message renders one message in cat's language, formatting its parameters the
// same way as everywhere else in the report.
func Message(cat *i18n.Catalog, m result.Message) string {
	return cat.Text(m.Key, messageParams(cat, m.Params))
}

// messageParams formats numeric "_ms" parameters as durations and "_pct" ones as
// percentages, the way metrics are shown, so messages do not print raw numbers.
// A "phase", "direction", "why", "family" or any "_class" names an identifier shown in the reader's language.
func messageParams(cat *i18n.Catalog, params map[string]any) map[string]any {
	out := make(map[string]any, len(params))
	for name, v := range params {
		if strings.HasSuffix(name, "_class") {
			out[name] = paramText(cat, name, v)
			continue
		}
		if f, ok := number(v); ok && strings.HasSuffix(name, "_ms") {
			out[name] = formatMs(f)
			continue
		}
		if f, ok := number(v); ok && strings.HasSuffix(name, "_pct") {
			out[name] = sig3(f) + "%"
			continue
		}
		if s, ok := v.(string); ok && name == "family" {
			out[name] = familyText(s)
			continue
		}
		if rs, ok := portRanges(v); ok && name == "ports" {
			out[name] = portRangesText(cat, rs)
			continue
		}
		if f, ok := v.(float64); ok { // as a number read back from JSON is
			out[name] = strconv.FormatFloat(f, 'f', -1, 64)
			continue
		}
		if s, ok := v.(string); ok && name == "direction" && cat.Has("summary.dir."+s) {
			out[name] = cat.Text("summary.dir."+s, nil)
			continue
		}
		if s, ok := v.(string); ok && (name == "phase" || name == "direction" || name == "why") {
			out[name] = cat.Text(map[string]string{"phase": "scope.", "direction": "scope.", "why": "stop."}[name]+s, nil)
			continue
		}
		out[name] = v
	}
	return out
}

// addNode renders what the node reported about itself, under its own heading so
// it is never read as something the client measured.
func (b *Block) addNode(n *result.NodeReport, cat *i18n.Catalog) {
	if ndt := n.NDT7; ndt != nil {
		hasID := false
		for _, side := range []struct {
			key string
			dir *result.NDT7Direction
		}{{"node.ndt7.download_uuid", ndt.Download}, {"node.ndt7.upload_uuid", ndt.Upload}} {
			if side.dir != nil && side.dir.UUID != "" {
				if !hasID {
					b.line(Section, "", cat.Text("section.node", nil))
					hasID = true
				}
				b.field(cat, "  ", cat.Text(side.key, nil), side.dir.UUID)
			}
		}
		return
	}
	b.line(Section, "", cat.Text("section.node", nil))
	b.field(cat, "  ", cat.Text("node.label", nil), n.Label)
	if n.Version != "" {
		b.field(cat, "  ", cat.Text("node.version", nil), n.Version)
	}
	if n.ObservedAddr != "" {
		b.field(cat, "  ", cat.Text("node.observed_addr", nil), n.ObservedAddr)
	}
	if n.FDLimit > 0 {
		b.field(cat, "  ", cat.Text("node.fd_limit", nil), strconv.Itoa(n.FDLimit))
	}
	if n.ListenDrops != nil {
		b.field(cat, "  ", cat.Text("node.listen_drops", nil), strconv.FormatUint(*n.ListenDrops, 10))
	}
	if n.RefusedUnproven != nil {
		b.field(cat, "  ", cat.Text("node.refused_unproven", nil), strconv.FormatUint(*n.RefusedUnproven, 10))
	}
	if g := n.Granted; g != nil {
		stamp := ""
		if g.StampRate > 0 {
			stamp = cat.Text("node.grant_stamp", map[string]any{"rate": g.StampRate})
		}
		if g.LoadBytes > 0 {
			stamp += cat.Text("node.grant_load", map[string]any{"bytes": formatBytes(float64(g.LoadBytes)), "connections": g.LoadConnections})
		}
		if g.PortRate > 0 {
			stamp += cat.Text("node.grant_ports", map[string]any{"rate": g.PortRate})
		}
		b.field(cat, "  ", cat.Text("node.granted", nil), Message(cat, result.Message{Key: "node.grant_value", Params: map[string]any{
			"connections": g.Connections, "rate": g.DialRate,
			"duration_ms": g.DurationS * 1000, "idle_ms": g.IdleTimeoutS * 1000, "stamp": stamp,
		}}))
	}
	if n.TCPCongestion != "" {
		b.field(cat, "  ", cat.Text("node.tcp_congestion", nil), n.TCPCongestion)
	}
	if tr := n.Traffic; tr != nil {
		b.field(cat, "  ", cat.Text("node.traffic", nil), cat.Text("node.traffic_value", map[string]any{
			"sent": formatBytes(float64(tr.SentBytes)), "received": formatBytes(float64(tr.ReceivedBytes)),
			"over": tr.LagOver, "ticks": tr.LagTicks,
		}))
	}
	for _, l := range []struct {
		key  string
		load *result.NodeLoad
	}{{"node.load_start", n.LoadStart}, {"node.load_end", n.LoadEnd}} {
		if l.load != nil {
			b.field(cat, "  ", cat.Text(l.key, nil), cat.Text("node.load_value", map[string]any{
				"sessions": l.load.Sessions, "connections": l.load.Connections, "max": l.load.MaxConnections,
			}))
		}
	}
}

// hostBlock renders what this host tells about its routes out. It comes before the
// checks, so a Wi-Fi hop or a tunnel is known before any number is read.
func hostBlock(h *result.Host, cat *i18n.Catalog) *Block {
	b := &Block{}
	b.line(Section, "", cat.Text("section.host", nil))
	for _, ifc := range h.Interfaces {
		label := cat.Text("host.interface."+ifc.Route, map[string]any{"family": familyText(ifc.Family)})
		b.field(cat, "  ", label, cat.Text("host.kind."+ifc.Kind, nil))
	}
	for _, key := range hostNotes(cat, h) {
		b.item(cat.Text(key, nil))
	}
	return b
}

// hostNotes are the catalog keys of what h's interface kinds mean for a result,
// each once.
func hostNotes(cat *i18n.Catalog, h *result.Host) []string {
	var notes []string
	for _, ifc := range h.Interfaces {
		if key := "host.note." + ifc.Kind; cat.Has(key) && !slices.Contains(notes, key) {
			notes = append(notes, key)
		}
	}
	return notes
}

// portRanges reads a list of port ranges as a check holds it, or as JSON gives it
// back: pairs of numbers.
func portRanges(v any) ([][2]int, bool) {
	if rs, ok := v.([][2]int); ok {
		return rs, true
	}
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	rs := make([][2]int, 0, len(list))
	for _, e := range list {
		pair, ok := e.([]any)
		if !ok || len(pair) != 2 {
			return nil, false
		}
		lo, okLo := pair[0].(float64)
		hi, okHi := pair[1].(float64)
		if !okLo || !okHi {
			return nil, false
		}
		rs = append(rs, [2]int{int(lo), int(hi)})
	}
	return rs, true
}

// maxRangesShown bounds a port list in text; JSON keeps every range.
const maxRangesShown = 40

// portRangesText renders port ranges as "25, 135–139, 445", and says how many
// more there are past maxRangesShown.
func portRangesText(cat *i18n.Catalog, rs [][2]int) string {
	parts := make([]string, 0, min(len(rs), maxRangesShown))
	for _, r := range rs[:min(len(rs), maxRangesShown)] {
		if r[0] == r[1] {
			parts = append(parts, strconv.Itoa(r[0]))
		} else {
			parts = append(parts, strconv.Itoa(r[0])+"–"+strconv.Itoa(r[1]))
		}
	}
	text := strings.Join(parts, ", ")
	if len(rs) > maxRangesShown {
		text = cat.Text("value.more_ranges", map[string]any{"list": text, "more": len(rs) - maxRangesShown})
	}
	return text
}

func familyText(family string) string {
	return map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}[family]
}

func pathText(p result.Path) string {
	var parts []string
	if p.Node != "" {
		parts = append(parts, p.Node)
	}
	if f := familyText(p.Family); f != "" {
		parts = append(parts, f)
	}
	if p.Protocol != "" {
		parts = append(parts, strings.ToUpper(p.Protocol))
	}
	return strings.Join(parts, " · ")
}

// paramText renders a parameter; a zero value uses the catalog's "<param>.zero"
// text when one exists, because zero means "disabled" or "unlimited" there, and a
// "_class" parameter names an address class, shown in cat's language.
func paramText(cat *i18n.Catalog, name string, v any) string {
	if s, ok := v.(string); ok && strings.HasSuffix(name, "_class") {
		return cat.Text("class."+s, nil)
	} else if ok && cat.Has("param."+name+"."+s) {
		return cat.Text("param."+name+"."+s, nil)
	}
	f, ok := number(v)
	if !ok {
		return fmt.Sprint(v)
	}
	if f == 0 && cat.Has("param."+name+".zero") {
		return cat.Text("param."+name+".zero", nil)
	}
	if strings.HasSuffix(name, "_ms") {
		return formatMs(f)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func metricText(cat *i18n.Catalog, m result.Metric) string {
	if m.Insufficient || m.Value == nil {
		return cat.Text("label.insufficient", map[string]any{"samples": m.Samples})
	}
	var v string
	switch m.Unit {
	case result.UnitLevel:
		return cat.Text("level."+strconv.Itoa(int(*m.Value)), nil)
	case result.UnitMbps:
		v = sig3(*m.Value) + " Mbit/s"
	case result.UnitRPM:
		v = strconv.FormatFloat(*m.Value, 'f', 0, 64) + " RPM"
	case result.UnitBytes:
		v = formatBytes(*m.Value)
	case result.UnitMs:
		v = formatMs(*m.Value)
	case result.UnitPercent:
		v = sig3(*m.Value) + "%"
		if m.Low != nil && m.High != nil {
			return cat.Text("value.with_interval", map[string]any{"value": v, "low": sig3(*m.Low), "high": sig3(*m.High) + "%", "samples": m.Samples})
		}
	default:
		v = strconv.FormatFloat(*m.Value, 'f', -1, 64)
	}
	if m.AtLeast {
		v = cat.Text("value.at_least", map[string]any{"value": v})
	}
	if m.Samples > 0 && m.Unit != result.UnitCount {
		return cat.Text("value.with_samples", map[string]any{"value": v, "samples": m.Samples})
	}
	return v
}

// formatMs renders milliseconds in the largest unit below the value (µs, ms, s or
// min) with about three significant digits and no trailing zeros.
func formatMs(ms float64) string {
	switch {
	case ms < 1:
		return sig3(ms*1000) + " µs"
	case ms < 1000:
		return sig3(ms) + " ms"
	case ms < 60_000:
		return sig3(ms/1000) + " s"
	default:
		return sig3(ms/60_000) + " min"
	}
}

// formatBytes renders a byte count in decimal units (B, kB, MB, GB) with about
// three significant digits.
// formatBytes keeps sizes under 10 000 exact: a packet of 1492 bytes is not 1.49 kB.
func formatBytes(n float64) string {
	switch {
	case n < 1e4:
		return strconv.FormatFloat(n, 'f', 0, 64) + " B"
	case n < 1e6:
		return sig3(n/1e3) + " kB"
	case n < 1e9:
		return sig3(n/1e6) + " MB"
	default:
		return sig3(n/1e9) + " GB"
	}
}

func sig3(v float64) string {
	decimals := 0
	switch {
	case v < 10:
		decimals = 2
	case v < 100:
		decimals = 1
	}
	s := strconv.FormatFloat(v, 'f', decimals, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}
