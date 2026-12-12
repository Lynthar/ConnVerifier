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

	prefix string
	begin  progress.Event // checks of the current step that have yet to end
	line   string
	rates  map[string]checkRates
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

// Send waits for room for step boundaries and timeline events. Live readings
// may be dropped when the queue is full. After Close it has no effect.
func (p *Progress) Send(e progress.Event) {
	if e.Kind == progress.TimelineEvent && e.Timeline.DurationMs > 0 {
		return // the terminal announces each event once, when it starts
	}
	keep := e.Kind == progress.Begin || e.Kind == progress.End || e.Kind == progress.TimelineEvent
	if !p.live && !keep {
		return
	}
	p.enter.RLock()
	defer p.enter.RUnlock()
	switch {
	case p.closed:
	case keep:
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
		text := ProgressText(p.cat, e)
		if !p.live {
			fmt.Fprintln(p.w, text)
			return
		}
		p.prefix = stepPrefix(p.cat, e)
		p.begin = e
		p.begin.Checks = slices.Clone(e.Checks)
		p.redraw(text)
	case progress.End:
		delete(p.rates, e.Check)
		p.clear()
		fmt.Fprintln(p.w, ProgressText(p.cat, e))
		if i := slices.Index(p.begin.Checks, e.Check); i >= 0 {
			p.begin.Checks = slices.Delete(p.begin.Checks, i, i+1)
		}
		if len(p.begin.Checks) > 0 {
			p.redraw(ProgressText(p.cat, p.begin))
		}
	case progress.Rate:
		p.redraw(p.rateLine(e))
	case progress.Hold, progress.Scan, progress.Wait:
		p.redraw(p.prefix + ProgressText(p.cat, e))
	case progress.Tick:
		p.redraw(ProgressText(p.cat, e))
	case progress.TimelineEvent:
		p.writeLog([]byte(ProgressText(p.cat, e) + "\n"))
	}
}

// ProgressText renders a progress update other than a rate in the reader's language.
func ProgressText(cat *i18n.Catalog, e progress.Event) string {
	switch e.Kind {
	case progress.Begin:
		return stepPrefix(cat, e) + cat.Text("progress.begin", map[string]any{"checks": progressNames(cat, e.Family, e.Checks...)})
	case progress.End:
		return cat.Text("progress.end", map[string]any{
			"check": progressNames(cat, e.Family, e.Check), "status": cat.Text("status."+string(e.Status), nil),
		})
	case progress.Hold:
		return cat.Text("progress.hold", map[string]any{
			"check": progressNames(cat, e.Family, e.Check), "target": e.Target, "active": e.Active, "drops": e.Drops,
		})
	case progress.Tick:
		var echo string
		if e.P50Ms != nil {
			echo = cat.Text("progress.tick.rtt", map[string]any{"rtt": formatMs(*e.P50Ms)})
		}
		if e.LossPct != nil {
			echo += cat.Text("progress.tick.loss", map[string]any{"loss": sig3(*e.LossPct) + "%"})
		}
		return cat.Text("progress.tick", map[string]any{"check": ProgressName(cat, e), "elapsed": took(cat, e.Elapsed.Milliseconds()),
			"duration": took(cat, e.Duration.Milliseconds()), "echo": echo, "count": e.EventCount})
	case progress.Wait:
		return cat.Text("progress.wait", map[string]any{"check": ProgressName(cat, e), "remaining": took(cat, (e.Duration - e.Elapsed).Milliseconds())})
	case progress.TimelineEvent:
		started := e.Timeline.Open && e.Timeline.DurationMs == 0
		return cat.Text("progress.event", map[string]any{"check": ProgressName(cat, e), "event": eventText(cat, e.Timeline, started)})
	case progress.Scan:
		paused := ""
		if e.Paused {
			paused = cat.Text("progress.scan.paused", nil)
		}
		return cat.Text("progress.scan", map[string]any{
			"check": progressNames(cat, e.Family, e.Check), "pass": e.Pass, "done": e.Done,
			"total": e.Total, "reached": e.Reached, "paused": paused,
		})
	}
	return ""
}

// ProgressName names the checks of a Begin event, or the check of any other, with
// its family.
func ProgressName(cat *i18n.Catalog, e progress.Event) string {
	if e.Kind == progress.Begin {
		return progressNames(cat, e.Family, e.Checks...)
	}
	return progressNames(cat, e.Family, e.Check)
}

func rateParts(cat *i18n.Catalog, e progress.Event) (check, direction, number string) {
	return progressNames(cat, e.Family, e.Check), cat.Text("summary.dir."+e.Direction, nil), sig3(*result.Mbps("", e.BitsPerSecond).Value)
}

// ProgressRate renders a Rate event as a check and direction label and a value with its unit.
func ProgressRate(cat *i18n.Catalog, e progress.Event) (label, value string) {
	check, dir, n := rateParts(cat, e)
	return cat.Text("progress.rate.label", map[string]any{"check": check, "dir": dir}), n + " " + result.UnitMbps
}

func (p *Progress) rateLine(e progress.Event) string {
	r := p.rates[e.Check]
	check, dir, n := rateParts(p.cat, e)
	latest := timedRate{value: n, at: time.Now()}
	if e.Direction == "download" {
		r.down = latest
	} else {
		r.up = latest
	}
	p.rates[e.Check] = r
	if latest.at.Sub(r.down.at) <= 2*time.Second && latest.at.Sub(r.up.at) <= 2*time.Second {
		return p.prefix + p.cat.Text("progress.rate.both", map[string]any{
			"check": check, "down": r.down.value, "up": r.up.value,
		})
	}
	return p.prefix + p.cat.Text("progress.rate", map[string]any{
		"check": check, "dir": dir, "rate": latest.value,
	})
}

func stepPrefix(cat *i18n.Catalog, e progress.Event) string {
	return cat.Text("progress.step", map[string]any{"step": e.Step, "steps": e.Steps})
}

func progressNames(cat *i18n.Catalog, family string, ids ...string) string {
	names := make([]string, len(ids))
	for i, id := range ids {
		names[i] = checkName(cat, id, nil)
	}
	return nameWithFamily(cat, strings.Join(names, cat.Text("progress.join", nil)), family)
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
