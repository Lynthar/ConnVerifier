package report

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Progress writes step and check updates, keeping one live line on a terminal.
type Progress struct {
	mu     sync.Mutex
	w      io.Writer
	cat    *i18n.Catalog
	live   bool
	closed bool

	prefix    string
	family    string
	remaining []string
	line      string
}

// NewProgress writes progress and any interleaved log output to w.
func NewProgress(w io.Writer, cat *i18n.Catalog, live bool) *Progress {
	return &Progress{w: w, cat: cat, live: live}
}

// Send renders one event. After Close it has no effect.
func (p *Progress) Send(e progress.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || (!p.live && e.Kind != progress.Begin && e.Kind != progress.End) {
		return
	}
	switch e.Kind {
	case progress.Begin:
		p.prefix = p.cat.Text("progress.step", map[string]any{"step": e.Step, "steps": e.Steps})
		text := p.beginText(e.Family, e.Checks)
		if !p.live {
			fmt.Fprintln(p.w, text)
			return
		}
		p.family, p.remaining = e.Family, slices.Clone(e.Checks)
		p.redraw(text)
	case progress.End:
		p.clear()
		fmt.Fprintln(p.w, p.cat.Text("progress.end", map[string]any{
			"check": p.names(e.Family, e.Check), "status": p.cat.Text("status."+string(e.Status), nil),
		}))
		if i := slices.Index(p.remaining, e.Check); i >= 0 {
			p.remaining = slices.Delete(p.remaining, i, i+1)
		}
		if len(p.remaining) > 0 {
			p.redraw(p.beginText(p.family, p.remaining))
		}
	case progress.Rate:
		p.redraw(p.prefix + p.cat.Text("progress.rate", map[string]any{
			"check": p.names(e.Family, e.Check), "dir": p.cat.Text("summary.dir."+e.Direction, nil),
			"rate": shortValue(p.cat, result.Mbps("", e.BitsPerSecond)),
		}))
	case progress.Hold:
		p.redraw(p.prefix + p.cat.Text("progress.hold", map[string]any{
			"check": p.names(e.Family, e.Check), "target": e.Target, "active": e.Active, "drops": e.Drops,
		}))
	case progress.Scan:
		paused := ""
		if e.Paused {
			paused = p.cat.Text("progress.scan.paused", nil)
		}
		p.redraw(p.prefix + p.cat.Text("progress.scan", map[string]any{
			"check": p.names(e.Family, e.Check), "pass": e.Pass, "done": e.Done,
			"total": e.Total, "reached": e.Reached, "paused": paused,
		}))
	}
}

func (p *Progress) beginText(family string, ids []string) string {
	return p.prefix + p.cat.Text("progress.begin", map[string]any{"checks": p.names(family, ids...)})
}

func (p *Progress) names(family string, ids ...string) string {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = checkName(p.cat, id, nil)
	}
	return nameWithFamily(p.cat, strings.Join(names, p.cat.Text("progress.join", nil)), family)
}

// Write passes log output through and restores any live progress line below it.
func (p *Progress) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.line == "" {
		return p.w.Write(b)
	}
	line := p.line
	p.clear()
	n, err := p.w.Write(b)
	p.redraw(line)
	return n, err
}

// Close erases the live line. Subsequent log writes go straight to the writer.
func (p *Progress) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	p.closed = true
}

func (p *Progress) redraw(line string) {
	padding := max(displayWidth(p.line)-displayWidth(line), 0)
	fmt.Fprint(p.w, "\r", line, strings.Repeat(" ", padding))
	p.line = line
}

func (p *Progress) clear() {
	if p.line != "" {
		p.redraw("")
		io.WriteString(p.w, "\r")
	}
}

func displayWidth(s string) int {
	width := 0
	for _, r := range s {
		width++
		if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul) ||
			(r >= 0x3000 && r <= 0x303f) || (r >= 0xff01 && r <= 0xff60) {
			width++
		}
	}
	return width
}
