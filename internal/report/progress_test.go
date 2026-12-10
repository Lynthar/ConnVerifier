package report

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestProgress(t *testing.T) {
	spaces := func(n int) string { return strings.Repeat(" ", n) }
	erase := func(n int) string { return "\r" + spaces(n) + "\r" }
	for _, tt := range []struct {
		name, lang string
		live       bool
		want       string
	}{
		{"redirected English", "en", false,
			"[1/5] UDP round trip and loss, TCP round trip (IPv4)…\n" +
				"  UDP round trip and loss (IPv4): pass\n  TCP round trip (IPv4): fail\n" +
				"[2/5] DNS resolver (IPv6)…\n  DNS resolver (IPv6): pass\n  DNS resolver (IPv6): attention\n" +
				"[3/5] TCP load (IPv4)…\nlog message\n  TCP load (IPv4): attention\n" +
				"[4/5] TCP long-lived connections…\n  TCP long-lived connections (IPv6): pass\n" +
				"[5/5] TCP ports (IPv6)…\nafter close"},
		{"redirected Chinese", "zh-CN", false,
			"[1/5] UDP 往返与丢包、TCP 往返（IPv4）…\n" +
				"  UDP 往返与丢包（IPv4）：通过\n  TCP 往返（IPv4）：未达标\n" +
				"[2/5] DNS 解析器（IPv6）…\n  DNS 解析器（IPv6）：通过\n  DNS 解析器（IPv6）：注意\n" +
				"[3/5] TCP 跑满（IPv4）…\nlog message\n  TCP 跑满（IPv4）：注意\n" +
				"[4/5] TCP 长连接…\n  TCP 长连接（IPv6）：通过\n" +
				"[5/5] TCP 端口（IPv6）…\nafter close"},
		{"terminal English", "en", true,
			"\r[1/5] UDP round trip and loss, TCP round trip (IPv4)…" +
				erase(53) + "  UDP round trip and loss (IPv4): pass\n\r[1/5] TCP round trip (IPv4)…" +
				erase(28) + "  TCP round trip (IPv4): fail\n" +
				"\r[2/5] DNS resolver (IPv6)…" + erase(26) + "  DNS resolver (IPv6): pass\n  DNS resolver (IPv6): attention\n" +
				"\r[3/5] TCP load (IPv4)…\r[3/5] TCP load (IPv4): downstream 312 Mbit/s" +
				"\r[3/5] TCP load (IPv4): downstream 312 · upstream 7 Mbit/s" +
				erase(57) + "log message\n\r[3/5] TCP load (IPv4): downstream 312 · upstream 7 Mbit/s" +
				erase(57) + "  TCP load (IPv4): attention\n" +
				"\r[4/5] TCP long-lived connections…\r[4/5] TCP long-lived connections (IPv6): target 10, active 8, drops 2" +
				erase(69) + "  TCP long-lived connections (IPv6): pass\n" +
				"\r[5/5] TCP ports (IPv6)…\r[5/5] TCP ports (IPv6), pass 1: 2/10, reached 1—paused: control down" +
				"\r[5/5] TCP ports (IPv6), pass 1: 5/10, reached 4" + spaces(21) + erase(47) + "after close"},
		{"terminal Chinese", "zh-CN", true,
			"\r[1/5] UDP 往返与丢包、TCP 往返（IPv4）…" +
				erase(39) + "  UDP 往返与丢包（IPv4）：通过\n\r[1/5] TCP 往返（IPv4）…" +
				erase(23) + "  TCP 往返（IPv4）：未达标\n" +
				"\r[2/5] DNS 解析器（IPv6）…" + erase(25) + "  DNS 解析器（IPv6）：通过\n  DNS 解析器（IPv6）：注意\n" +
				"\r[3/5] TCP 跑满（IPv4）…\r[3/5] TCP 跑满（IPv4）：下行 312 Mbit/s" +
				"\r[3/5] TCP 跑满（IPv4）：下行 312 · 上行 7 Mbit/s" +
				erase(48) + "log message\n\r[3/5] TCP 跑满（IPv4）：下行 312 · 上行 7 Mbit/s" +
				erase(48) + "  TCP 跑满（IPv4）：注意\n" +
				"\r[4/5] TCP 长连接…\r[4/5] TCP 长连接（IPv6）：目标 10，在线 8，掉线 2" +
				erase(49) + "  TCP 长连接（IPv6）：通过\n" +
				"\r[5/5] TCP 端口（IPv6）…\r[5/5] TCP 端口（IPv6），第 1 遍：2/10，通 1（暂停，对照端口不通）" +
				"\r[5/5] TCP 端口（IPv6），第 1 遍：5/10，通 4" + spaces(22) + erase(43) + "after close"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cat, err := i18n.Load(tt.lang)
			if err != nil {
				t.Fatal(err)
			}
			var b bytes.Buffer
			p := NewProgress(&b, cat, tt.live)
			begin := func(step int, family string, ids ...string) {
				p.Send(progress.Event{Kind: progress.Begin, Checks: ids, Family: family, Step: step, Steps: 5})
			}
			end := func(id, family string, status result.Status) {
				p.Send(progress.Event{Kind: progress.End, Check: id, Family: family, Status: status})
			}
			write := func(s string) {
				t.Helper()
				if n, err := p.Write([]byte(s)); err != nil || n != len(s) {
					t.Fatalf("Write(%q) = %d, %v", s, n, err)
				}
			}
			begin(1, "ipv4", "udp-baseline", "tcp-baseline")
			end("udp-baseline", "ipv4", result.Pass)
			end("tcp-baseline", "ipv4", result.Fail)
			begin(2, "ipv6", "dns")
			end("dns", "ipv6", result.Pass)
			end("dns", "ipv6", result.Warn)
			begin(3, "ipv4", "tcp-load")
			p.Send(progress.Event{Kind: progress.Rate, Check: "tcp-load", Family: "ipv4", Direction: "download", BitsPerSecond: 312345678})
			p.Send(progress.Event{Kind: progress.Rate, Check: "tcp-load", Family: "ipv4", Direction: "upload", BitsPerSecond: 7e6})
			write("log message\n")
			end("tcp-load", "ipv4", result.Warn)
			begin(4, "", "tcp-capacity")
			p.Send(progress.Event{Kind: progress.Hold, Check: "tcp-capacity", Family: "ipv6", Target: 10, Active: 8, Drops: 2})
			end("tcp-capacity", "ipv6", result.Pass)
			begin(5, "ipv6", "tcp-ports")
			p.Send(progress.Event{Kind: progress.Scan, Check: "tcp-ports", Family: "ipv6", Pass: 1, Total: 10, Done: 2, Reached: 1, Paused: true})
			p.Send(progress.Event{Kind: progress.Scan, Check: "tcp-ports", Family: "ipv6", Pass: 1, Total: 10, Done: 5, Reached: 4})
			p.Close()
			end("tcp-ports", "ipv6", result.Pass)
			write("after close")
			if got := b.String(); got != tt.want {
				t.Errorf("output %q\nwant   %q", got, tt.want)
			}
		})
	}
}

func TestProgressExpiresIdleDirection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cat, _ := i18n.Load("en")
		var b lockedBuffer
		p := NewProgress(&b, cat, true)
		defer p.Close()
		send := func(e progress.Event) {
			p.Send(e)
			synctest.Wait() // the display has written it
		}
		begin := progress.Event{Kind: progress.Begin, Checks: []string{"tcp-load"}, Family: "ipv4", Step: 1, Steps: 1}
		down := progress.Event{Kind: progress.Rate, Check: "tcp-load", Family: "ipv4", Direction: "download", BitsPerSecond: 312e6}
		up := progress.Event{Kind: progress.Rate, Check: "tcp-load", Family: "ipv4", Direction: "upload", BitsPerSecond: 7e6}
		send(begin)
		send(up)
		time.Sleep(2 * time.Second)
		b.Reset()
		send(down)
		if got, want := b.String(), "\r[1/1] TCP load (IPv4): downstream 312 · upstream 7 Mbit/s"; got != want {
			t.Fatalf("at two seconds: %q, want %q", got, want)
		}
		time.Sleep(time.Nanosecond)
		b.Reset()
		send(down)
		if got, want := b.String(), "\r[1/1] TCP load (IPv4): downstream 312 Mbit/s"+strings.Repeat(" ", 13); got != want {
			t.Fatalf("after two seconds: %q, want %q", got, want)
		}
		send(begin)
		b.Reset()
		send(up)
		if got, want := b.String(), "\r[1/1] TCP load (IPv4): upstream 7 Mbit/s"; got != want {
			t.Errorf("after Begin: %q, want %q", got, want)
		}
	})
}

// A terminal that takes no output, as a Windows console does while text in it is
// selected, holds up no Send: the events that keep coming are dropped.
func TestProgressSendDoesNotWaitForTheTerminal(t *testing.T) {
	cat, _ := i18n.Load("en")
	r, w := io.Pipe()
	p := NewProgress(w, cat, true)
	p.Send(progress.Event{Kind: progress.Begin, Checks: []string{"tcp-load"}, Family: "ipv4", Step: 1, Steps: 1})
	sent := make(chan struct{})
	go func() {
		for range 1000 {
			p.Send(progress.Event{Kind: progress.Rate, Check: "tcp-load", Family: "ipv4", Direction: "download", BitsPerSecond: 1e6})
		}
		close(sent)
	}()
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("Send waited for a terminal that reads nothing")
	}
	go io.Copy(io.Discard, r)
	p.Close()
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedBuffer) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.Reset()
}

func TestDisplayWidth(t *testing.T) {
	if got := displayWidth("A…漢あカ한、！"); got != 14 {
		t.Errorf("display width %d, want 14", got)
	}
}

func TestStabilityProgress(t *testing.T) {
	p50, loss := 8.5, 2.0
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct{ lang, elapsed, echo, count, event string }{
		{"en", "12 s / 2 min 0 s", "round trip 8.5 ms · loss 2%", "events 1", "The public address changed."},
		{"zh-CN", "已跑 12 秒 / 共 2 分 0 秒", "时延 8.5 ms · 丢包 2%", "事件 1", "公网地址变了。"},
	} {
		cat, _ := i18n.Load(tc.lang)
		tick := progress.Event{Kind: progress.Tick, Check: "stability", Family: "ipv4", Elapsed: 12 * time.Second, Duration: 2 * time.Minute,
			P50Ms: &p50, LossPct: &loss, EventCount: 1}
		event := progress.Event{Kind: progress.TimelineEvent, Check: "stability", Family: "ipv4", Timeline: result.Event{At: at, Kind: "address"}}
		for _, live := range []bool{false, true} {
			var out bytes.Buffer
			p := NewProgress(&out, cat, live)
			p.Send(tick)
			p.Send(event)
			p.Close()
			got := out.String()
			if strings.Count(got, tc.event) != 1 || !strings.Contains(got, at.Format(time.RFC3339)) || !strings.Contains(got, "IPv4") ||
				strings.Contains(got, tc.elapsed) != live || strings.Contains(got, tc.echo) != live || strings.Contains(got, tc.count) != live {
				t.Errorf("%s live %v: %q", tc.lang, live, got)
			}
		}
		tick.P50Ms, tick.LossPct = nil, nil
		if got := ProgressText(cat, tick); strings.Contains(got, "%") || strings.Contains(got, " ms") || !strings.Contains(got, tc.count) {
			t.Error(got)
		}
		run := result.Run{Checks: []result.Check{{ID: "stability", Status: result.Pass}}}
		var summary bytes.Buffer
		if err := Summary(&summary, run, cat); err != nil || !strings.Contains(summary.String(), cat.Text("summary.stability.quiet", nil)) {
			t.Errorf("quiet summary %q, %v", summary.String(), err)
		}
		run.Checks[0].Events = []result.Event{event.Timeline}
		summary.Reset()
		if err := Summary(&summary, run, cat); err != nil || strings.Count(summary.String(), tc.event) != 1 {
			t.Errorf("event summary %q, %v", summary.String(), err)
		}
	}
}

func TestFullProgressQueueDropsTicksAndKeepsEvents(t *testing.T) {
	cat, _ := i18n.Load("en")
	r, w := io.Pipe()
	p := NewProgress(w, cat, true)
	ticksDone := make(chan struct{})
	go func() {
		for range 1000 {
			p.Send(progress.Event{Kind: progress.Tick, Check: "stability", EventCount: 7})
		}
		close(ticksDone)
		p.Send(progress.Event{Kind: progress.TimelineEvent, Check: "stability", Timeline: result.Event{Kind: "route", At: time.Unix(0, 0)}})
		p.Close()
		w.Close()
	}()
	select {
	case <-ticksDone:
	case <-time.After(2 * time.Second):
		r.Close()
		t.Fatal("ticks blocked on the full queue")
	}
	got, err := io.ReadAll(r)
	r.Close()
	if n := bytes.Count(got, []byte("events 7")); err != nil || n == 0 || n >= 1000 || bytes.Count(got, []byte("The outbound route changed.")) != 1 {
		t.Fatalf("rendered %d ticks, timeline event missing or repeated, read error %v", n, err)
	}
}

func TestStabilityIntervalProgress(t *testing.T) {
	cat, _ := i18n.Load("en")
	e := progress.Event{Kind: progress.TimelineEvent, Check: "stability", Family: "ipv4",
		Timeline: result.Event{At: time.Unix(0, 0).UTC(), Kind: "unreachable", Open: true}}
	var out bytes.Buffer
	p := NewProgress(&out, cat, false)
	p.Send(e)
	e.Timeline.Open, e.Timeline.DurationMs = false, 20000
	p.Send(e)
	p.Close()
	if got := out.String(); !strings.Contains(got, "began") || strings.Count(got, "No echo came back") != 1 {
		t.Fatalf("terminal announcements: %q", got)
	}
	if got := ProgressText(cat, e); !strings.Contains(got, "20 s") || strings.Contains(got, "began") {
		t.Fatalf("closed interval: %q", got)
	}
}
