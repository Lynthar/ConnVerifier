package webload

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
)

type flow struct {
	bytes     atomic.Uint64
	first     atomic.Pointer[time.Time]
	last      time.Time
	opened    bool
	handshake time.Duration
	server    cfL4
	place     location
	err       error
	failedAt  time.Time
}

type direction struct {
	host  traffic.HostWindow
	flows []flow
}

// payload counts all flows from the first byte of the earliest one.
func (d *direction) payload() (uint64, time.Time) {
	var count uint64
	var first time.Time
	for i := range d.flows {
		f := &d.flows[i]
		count += f.bytes.Load()
		if at := f.first.Load(); at != nil && (first.IsZero() || at.Before(first)) {
			first = *at
		}
	}
	return count, first
}

var errPhaseDone = errors.New("phase time limit")

func (p *probe) phase(parent context.Context, abort context.CancelCauseFunc, s server, count int, payload []byte) direction {
	d := direction{flows: make([]flow, count)}
	start := time.Now()
	issueUntil := start.Add(p.duration)
	end := issueUntil
	dir := "download"
	if payload != nil {
		end = end.Add(p.grace)
		dir = "upload"
	}
	ctx, cancel := context.WithDeadlineCause(parent, end, errPhaseDone)
	defer cancel()
	wait := p.rates.Sample(ctx, dir, func() (float64, bool) {
		n, first := d.payload()
		if span := time.Since(first); !first.IsZero() && span > 0 {
			return float64(n) * 8 / span.Seconds(), true
		}
		return 0, false
	})

	var once sync.Once
	var finish func()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		once.Do(func() {
			var link traffic.Reader
			if p.link != nil {
				link = p.link(ctx, info.Conn.RemoteAddr().String())
			}
			finish = d.host.Start(p.lagPeriod, echo.DefaultSlipLimit, link, p.own)
		})
	}})
	var wg sync.WaitGroup
	clients := make([]*http.Client, count)
	for i := range count {
		var rtt atomic.Int64
		client := p.client(ctx, p.network, &rtt)
		clients[i] = client
		wg.Go(func() {
			f := &d.flows[i]
			err := p.transfer(ctx, abort, client, s.endpoints[i%len(s.endpoints)], issueUntil, payload, f)
			f.handshake = time.Duration(rtt.Load())
			if err != nil && !errors.Is(context.Cause(ctx), errPhaseDone) {
				f.err, f.failedAt = err, time.Now()
			}
		})
	}
	wg.Wait()
	if finish != nil {
		finish()
	}
	cancel()
	for _, client := range clients {
		client.CloseIdleConnections()
	}
	wait()
	return d
}

func (p *probe) transfer(ctx context.Context, abort context.CancelCauseFunc, client *http.Client, e endpoint, issueUntil time.Time, payload []byte, f *flow) error {
	var buf []byte
	if payload == nil {
		buf = make([]byte, 32<<10)
	} else {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() {
			if f.first.Load() == nil {
				now := time.Now()
				f.first.CompareAndSwap(nil, &now)
			}
		}})
	}

	size := mb
	for time.Now().Before(issueUntil) {
		if err := ctx.Err(); err != nil {
			return err
		}
		began := time.Now()
		var resp *http.Response
		var err error
		var wrote chan error
		if payload == nil {
			resp, err = p.request(ctx, client, http.MethodGet, e.down, nil)
		} else {
			raw := e.up
			if p.cloudflare {
				raw = withQuery(raw, "bytes", size)
			}
			// A retry after a zero-byte write needs the write result from the new connection.
			reqCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				GotConn:      func(httptrace.GotConnInfo) { wrote = make(chan error, 1) },
				WroteRequest: func(info httptrace.WroteRequestInfo) { wrote <- info.Err },
			})
			resp, err = p.request(reqCtx, client, http.MethodPost, raw, bytes.NewReader(payload[:size]))
		}
		if err != nil {
			return err
		}
		f.opened = true
		if p.cloudflare {
			info, place := cloudflareHeaders(resp.Header)
			f.server = info
			if place != (location{}) {
				f.place = place
			}
		}
		if resp.StatusCode/100 != 2 {
			status := httpStatus(resp.StatusCode)
			if p.cloudflare && status.stopsCloudflare() {
				abort(status)
			}
			resp.Body.Close()
			return status
		}
		if payload == nil {
			err = f.receive(resp.Body, buf)
		} else {
			err = f.acknowledge(ctx, resp.Body, wrote, size)
			if err == nil && f.last.Sub(began) < 500*time.Millisecond {
				size = min(2*size, len(payload))
			}
		}
		resp.Body.Close()
		if err != nil {
			return transportError(err)
		}
	}
	return ctx.Err()
}

func (f *flow) receive(body io.Reader, buf []byte) error {
	before := f.bytes.Load()
	for {
		n, err := body.Read(buf)
		if n > 0 {
			f.last = time.Now()
			if f.first.Load() == nil {
				first := f.last
				f.first.Store(&first)
			}
			f.bytes.Add(uint64(n))
		}
		if err == io.EOF {
			if f.bytes.Load() == before {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// An early 2xx can arrive while net/http is still writing the request body.
// Count it only after the complete write and the acknowledgement.
func (f *flow) acknowledge(ctx context.Context, body io.Reader, wrote <-chan error, size int) error {
	select {
	case err := <-wrote:
		if err != nil {
			return err
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.bytes.Add(uint64(size))
	f.last = time.Now()
	_, err := io.Copy(io.Discard, io.LimitReader(body, 64<<10))
	return err
}
