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

// Text writes r as label-value lines in cat's language. Lines are not aligned into
// columns: mixed-width CJK text would misalign them in many terminals.
func Text(w io.Writer, r result.Run, cat *i18n.Catalog) error {
	var b strings.Builder
	if r.Interrupted {
		b.WriteString(cat.Text("summary.interrupted", nil) + "\n\n")
	}
	if r.Host != nil {
		writeHost(&b, r.Host, cat)
	}
	if len(r.Uses) > 0 {
		if r.Host != nil {
			b.WriteString("\n")
		}
		writeUses(&b, r, cat)
	}
	for i, c := range r.Checks {
		if i > 0 || r.Host != nil || len(r.Uses) > 0 {
			b.WriteString("\n")
		}
		writeCheck(&b, c, cat)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeUses renders every use with each quantity, its value, both lines and the
// metrics it was read from, then the run's notes.
func writeUses(b *strings.Builder, r result.Run, cat *i18n.Catalog) {
	b.WriteString(cat.Text("section.uses", nil) + "\n")
	for _, u := range r.Uses {
		for _, c := range u.Conditions {
			cond := cat.Text("condition."+c.ID, nil)
			if c.Check != "" {
				cond = cat.Text("detail.condition.source", map[string]any{
					"condition": cond, "check": cat.Text("check."+c.Check+".short", nil), "phase": cat.Text("phase."+c.Phase, nil),
				})
			}
			b.WriteString("  " + cat.Text("detail.use", map[string]any{
				"use": cat.Text("use."+u.ID, nil), "path": pathText(result.Path{Node: u.Node, Family: u.Family}), "condition": cond,
				"status": cat.Text("use.status."+string(c.Status), nil), "code": string(c.Status), "version": u.MethodVersion,
			}) + "\n")
			for _, x := range c.Components {
				var basis []string
				for _, ref := range x.Basis {
					basis = append(basis, ref.Check+" "+ref.Metric)
				}
				line := result.Metric{Unit: x.Unit}
				good, bad := x.Good, x.Bad
				line.Value = &good
				p := map[string]any{"what": cat.Text("component."+x.ID+".what", nil), "value": componentValue(cat, x), "good": shortValue(cat, line)}
				line.Value = &bad
				p["bad"], p["basis"] = shortValue(cat, line), strings.Join(basis, ", ")
				b.WriteString("    " + cat.Text("detail.component", p) + "\n")
			}
		}
	}
	for _, m := range r.Notes {
		b.WriteString("  - " + Message(cat, m) + "\n")
	}
}

func writeCheck(b *strings.Builder, c result.Check, cat *i18n.Catalog) {
	field := func(indent, label, value string) {
		b.WriteString(indent + cat.Text("line.field", map[string]any{"label": label, "value": value}) + "\n")
	}

	b.WriteString(cat.Text("line.header", map[string]any{
		"title":  cat.Text("check."+c.ID+".title", nil),
		"status": cat.Text("status."+string(c.Status), nil),
		"code":   string(c.Status),
	}) + "\n")
	if c.Status == result.Skip { // it did not run: nothing but why
		for _, m := range c.Warnings {
			b.WriteString("  - " + Message(cat, m) + "\n")
		}
		return
	}
	label := "label.node"
	if c.Path.Node == "" || c.Params["tool"] != nil { // this host's surroundings or an external tool's path
		label = "label.path"
	}
	field("", cat.Text(label, nil), pathText(c.Path))
	field("", cat.Text("label.method_version", nil), strconv.Itoa(c.MethodVersion))
	field("", cat.Text("label.elapsed", nil), formatMs(float64(c.ElapsedMs)))

	if len(c.Params) > 0 {
		b.WriteString(cat.Text("section.params", nil) + "\n")
		names := make([]string, 0, len(c.Params))
		for name := range c.Params {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			field("  ", cat.Text("param."+name, nil), paramText(cat, name, c.Params[name]))
		}
	}

	if n := c.Node; n != nil {
		writeNode(b, field, n, cat)
	}

	b.WriteString(cat.Text("section.metrics", nil) + "\n")
	for _, m := range c.Metrics {
		field("  ", metricLabel(cat, c.ID, m.ID), metricText(cat, m))
	}

	messages := func(section string, msgs []result.Message) {
		if len(msgs) == 0 {
			return
		}
		b.WriteString(cat.Text(section, nil) + "\n")
		for _, m := range msgs {
			b.WriteString("  - " + Message(cat, m) + "\n")
		}
	}
	messages("section.inferences", c.Inferences)
	messages("section.not_proven", c.NotProven)
	messages("section.warnings", c.Warnings)
	if c.Error != nil {
		messages("section.error", []result.Message{*c.Error})
	}
}

// metricLabel names a metric. An ID scoped to a phase, such as "download.rpm", is
// named by the scope and the unscoped metric, so each is translated once.
func metricLabel(cat *i18n.Catalog, check, id string) string {
	if key := "metric." + check + "." + id; cat.Has(key) {
		return cat.Text(key, nil)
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
// A "phase", "direction", "why", "family" or "source_class" names an identifier shown in the reader's language.
func messageParams(cat *i18n.Catalog, params map[string]any) map[string]any {
	out := make(map[string]any, len(params))
	for name, v := range params {
		if name == "source_class" {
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
		if s, ok := v.(string); ok && (name == "phase" || name == "direction" || name == "why") {
			out[name] = cat.Text(map[string]string{"phase": "scope.", "direction": "scope.", "why": "stop."}[name]+s, nil)
			continue
		}
		out[name] = v
	}
	return out
}

// writeNode renders what the node reported about itself, under its own heading so
// it is never read as something the client measured.
func writeNode(b *strings.Builder, field func(indent, label, value string), n *result.NodeReport, cat *i18n.Catalog) {
	if ndt := n.NDT7; ndt != nil {
		hasID := false
		for _, side := range []struct {
			key string
			dir *result.NDT7Direction
		}{{"node.ndt7.download_uuid", ndt.Download}, {"node.ndt7.upload_uuid", ndt.Upload}} {
			if side.dir != nil && side.dir.UUID != "" {
				if !hasID {
					b.WriteString(cat.Text("section.node", nil) + "\n")
					hasID = true
				}
				field("  ", cat.Text(side.key, nil), side.dir.UUID)
			}
		}
		return
	}
	b.WriteString(cat.Text("section.node", nil) + "\n")
	field("  ", cat.Text("node.label", nil), n.Label)
	if n.Version != "" {
		field("  ", cat.Text("node.version", nil), n.Version)
	}
	if n.ObservedAddr != "" {
		field("  ", cat.Text("node.observed_addr", nil), n.ObservedAddr)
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
		field("  ", cat.Text("node.granted", nil), Message(cat, result.Message{Key: "node.grant_value", Params: map[string]any{
			"connections": g.Connections, "rate": g.DialRate,
			"duration_ms": g.DurationS * 1000, "idle_ms": g.IdleTimeoutS * 1000, "stamp": stamp,
		}}))
	}
	if n.TCPCongestion != "" {
		field("  ", cat.Text("node.tcp_congestion", nil), n.TCPCongestion)
	}
	if tr := n.Traffic; tr != nil {
		field("  ", cat.Text("node.traffic", nil), cat.Text("node.traffic_value", map[string]any{
			"sent": formatBytes(float64(tr.SentBytes)), "received": formatBytes(float64(tr.ReceivedBytes)),
			"over": tr.LagOver, "ticks": tr.LagTicks,
		}))
	}
	for _, l := range []struct {
		key  string
		load *result.NodeLoad
	}{{"node.load_start", n.LoadStart}, {"node.load_end", n.LoadEnd}} {
		if l.load != nil {
			field("  ", cat.Text(l.key, nil), cat.Text("node.load_value", map[string]any{
				"sessions": l.load.Sessions, "connections": l.load.Connections, "max": l.load.MaxConnections,
			}))
		}
	}
}

// writeHost renders what this host tells about its routes out. It comes before the
// checks, so a Wi-Fi hop or a tunnel is known before any number is read.
func writeHost(b *strings.Builder, h *result.Host, cat *i18n.Catalog) {
	b.WriteString(cat.Text("section.host", nil) + "\n")
	for _, ifc := range h.Interfaces {
		label := cat.Text("host.interface."+ifc.Route, map[string]any{"family": familyText(ifc.Family)})
		b.WriteString("  " + cat.Text("line.field", map[string]any{"label": label, "value": cat.Text("host.kind."+ifc.Kind, nil)}) + "\n")
	}
	for _, key := range hostNotes(cat, h) {
		b.WriteString("  - " + cat.Text(key, nil) + "\n")
	}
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
func formatBytes(n float64) string {
	switch {
	case n < 1e3:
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
