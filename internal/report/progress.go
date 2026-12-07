package report

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Progress writes step and check updates, keeping one live line on a terminal.
// It writes on a goroutine of its own, so a stalled terminal (a selection in a
// Windows console window stops every write to it) never stalls the measurement.
type Progress struct {
	queue  chan queued
	done   chan struct{}
	enter  sync.RWMutex // guards closed; Close takes it to close queue
	closed bool

	mu   sync.Mutex // the display state below
	w    io.Writer
	cat  *i18n.Catalog
	live bool

	prefix    string
	family    string
	remaining []string
	line      string
	rates     map[string]checkRates
}

type timedRate struct {
	value string
	at    time.Time
}

type checkRates struct{ down, up timedRate }

// queued is an event or, when log is not nil, a log write.
type queued struct {
	e   progress.Event
	log []byte
}

// NewProgress writes progress and any interleaved log output to w until Close,
// which the caller must call.
func NewProgress(w io.Writer, cat *i18n.Catalog, live bool) *Progress {
	p := &Progress{queue: make(chan queued, 64), done: make(chan struct{}), w: w, cat: cat, live: live, rates: make(map[string]checkRates)}
	go func() {
		defer close(p.done)
		for q := range p.queue {
			p.mu.Lock()
			if q.log != nil {
				p.writeLog(q.log)
			} else {
				p.render(q.e)
			}
			p.mu.Unlock()
		}
	}()
	return p
}

// Send queues one event. Rate, Hold and Scan are dropped while the queue is full
// and only Begin and End wait for room. After Close it has no effect.
func (p *Progress) Send(e progress.Event) {
	if !p.live && e.Kind != progress.Begin && e.Kind != progress.End {
		return
	}
	p.enter.RLock()
	defer p.enter.RUnlock()
	switch {
	case p.closed:
	case e.Kind == progress.Begin || e.Kind == progress.End:
		p.queue <- queued{e: e}
	default:
		select {
		case p.queue <- queued{e: e}:
		default:
		}
	}
}

// render shows one event. A live line keeps both directions updated in the last
// two seconds.
func (p *Progress) render(e progress.Event) {
	switch e.Kind {
	case progress.Begin:
		clear(p.rates)
		p.prefix = p.cat.Text("progress.step", map[string]any{"step": e.Step, "steps": e.Steps})
		text := p.beginText(e.Family, e.Checks)
		if !p.live {
			fmt.Fprintln(p.w, text)
			return
		}
		p.family, p.remaining = e.Family, slices.Clone(e.Checks)
		p.redraw(text)
	case progress.End:
		delete(p.rates, e.Check)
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
		p.redraw(p.rateLine(e))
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

func (p *Progress) rateLine(e progress.Event) string {
	r := p.rates[e.Check]
	latest := timedRate{value: sig3(*result.Mbps("", e.BitsPerSecond).Value), at: time.Now()}
	if e.Direction == "download" {
		r.down = latest
	} else {
		r.up = latest
	}
	p.rates[e.Check] = r
	check := p.names(e.Family, e.Check)
	if latest.at.Sub(r.down.at) <= 2*time.Second && latest.at.Sub(r.up.at) <= 2*time.Second {
		return p.prefix + p.cat.Text("progress.rate.both", map[string]any{
			"check": check, "down": r.down.value, "up": r.up.value,
		})
	}
	return p.prefix + p.cat.Text("progress.rate", map[string]any{
		"check": check, "dir": p.cat.Text("summary.dir."+e.Direction, nil), "rate": latest.value,
	})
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

// Write queues log output in order with the events; it appears above any live
// line. After Close it goes straight to the writer.
func (p *Progress) Write(b []byte) (int, error) {
	p.enter.RLock()
	defer p.enter.RUnlock()
	if !p.closed {
		p.queue <- queued{log: slices.Clone(b)}
		return len(b), nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.w.Write(b)
}

func (p *Progress) writeLog(b []byte) {
	line := p.line
	p.clear()
	p.w.Write(b)
	if line != "" {
		p.redraw(line)
	}
}

// Close writes what is queued, erases the live line and stops the display.
func (p *Progress) Close() {
	p.enter.Lock()
	p.closed = true
	close(p.queue)
	p.enter.Unlock()
	<-p.done
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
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
