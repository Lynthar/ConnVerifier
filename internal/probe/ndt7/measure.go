package ndt7

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/coder/websocket"
)

// End identifies what stopped one direction. Zero means it did not run.
type End int

const (
	// EndServer records an orderly close from the peer.
	EndServer End = iota + 1
	// EndDuration records the local time limit.
	EndDuration
	// EndBytes records an exhausted payload budget, including an upload budget below one legal message.
	EndBytes
	// EndError records a failed upgrade or transfer.
	EndError
	// EndCanceled records cancellation by the caller.
	EndCanceled
)

// Result is one direction. First and Last are payload times relative to Handshake.
type Result struct {
	Bytes           int64
	First, Last     time.Duration
	Handshake       time.Time
	ConnectRTT      time.Duration // TCP dial only.
	LastMeasurement *Measurement
	UUID            string
	OversizedText   int
	End             End
	Err             error
}

// Pair holds the first target that accepted a download and the measurements on that target.
type Pair struct {
	Target           Target
	Rejected         int
	firstRejection   error
	Download, Upload Result
}

const (
	maxDuration = 13 * time.Second
	maxBytes    = 3_000_000_000
	tokenMaxAge = 55 * time.Second
)

// Measure tries up to four download upgrades. After one succeeds, errors belong to the direction.
// The finder must honor ctx so cancellation can interrupt discovery.
func Measure(ctx context.Context, o Options, find func(context.Context) ([]Target, error)) (Pair, error) {
	return measure(ctx, o, find, time.Now)
}

func measure(ctx context.Context, o Options, find func(context.Context) ([]Target, error), now func() time.Time) (Pair, error) {
	var p Pair
	if o.Dial == nil || find == nil {
		return p, errors.New("ndt7: a dial function and a target finder are required")
	}
	o = o.limits()
	var refused []string
	lastErr := errors.New("ndt7: no usable candidates")
locate:
	for {
		if ctx.Err() != nil {
			p.Download = failure(ctx, ctx.Err())
			return p, ctx.Err()
		}
		targets, err := find(ctx)
		if err != nil {
			if ctx.Err() != nil {
				p.Download = failure(ctx, err)
			}
			return p, err
		}
		expires := now().Add(tokenMaxAge)
		// A fresh token for an already refused endpoint is still the same candidate.
		previous := refused
		for _, t := range targets[:min(len(targets), maxCandidates)] {
			endpoint, _, _ := strings.Cut(t.Download, "?")
			if slices.Contains(previous, endpoint) {
				continue
			}
			if now().After(expires) {
				continue locate
			}
			down := direction(ctx, o, t.Download, false)
			if !down.Handshake.IsZero() {
				p.Target, p.Download = t, down
				p.Upload = direction(ctx, o, t.Upload, true)
				return p, nil
			}
			if down.End == EndCanceled {
				p.Download = down
				return p, down.Err
			}
			refused = append(refused, endpoint)
			if p.Rejected == 0 {
				p.firstRejection = down.Err
			}
			p.Rejected++
			lastErr = fmt.Errorf("ndt7: %d download upgrades refused: %w", p.Rejected, down.Err)
			if p.Rejected == maxCandidates {
				break
			}
		}
		return p, lastErr
	}
}

func failure(ctx context.Context, err error) Result {
	if ctx.Err() != nil {
		return Result{End: EndCanceled, Err: ctx.Err()}
	}
	return Result{End: EndError, Err: err}
}

func direction(ctx context.Context, o Options, endpoint string, upload bool) Result {
	if ctx.Err() != nil {
		return failure(ctx, ctx.Err())
	}
	var payload []byte
	if upload {
		payload = make([]byte, min(int64(maxMessage), o.Bytes))
		rand.Read(payload)
	}
	var raw net.Conn
	var rtt atomic.Int64
	client, closeClient := o.client(ctx, func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		start := clock.Now()
		// Time the chosen address's connect attempt even when IPv4 and IPv6 race.
		var starts sync.Map
		dialCtx = httptrace.WithClientTrace(dialCtx, &httptrace.ClientTrace{
			ConnectStart: func(_, addr string) { starts.Store(addr, clock.Now()) },
		})
		c, err := o.Dial(dialCtx, network, addr)
		if err == nil {
			if t, ok := starts.Load(c.RemoteAddr().String()); ok {
				start = t.(time.Time)
			}
			rtt.Store(int64(clock.Since(start)))
			raw = c
		}
		return c, err
	})
	defer closeClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ws, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{
		HTTPClient:      client,
		HTTPHeader:      o.headers(),
		Subprotocols:    []string{Subprotocol},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err == nil && ws.Subprotocol() != Subprotocol {
		raw.Close()
		ws.CloseNow()
		err = errors.New("ndt7: subprotocol was not negotiated")
	}
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // The request URL may contain an access token.
		}
		r := failure(ctx, err)
		r.ConnectRTT = time.Duration(rtt.Load())
		return r
	}
	r := Result{Handshake: time.Now(), ConnectRTT: time.Duration(rtt.Load())}
	ws.SetReadLimit(-1) // Oversized text is drained in bounded memory.
	transfer(ctx, ws, raw, o, payload, &r)
	return r
}
