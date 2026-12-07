package ndt7

import (
	"cmp"
	"errors"
	"math"
	"net/url"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func evaluate(c *result.Check, p Pair, down, up traffic.HostWindow, cpuMax float64, err error, interrupted bool) {
	scope := result.Message{Key: "ndt7.note.scope", Params: map[string]any{"duration_ms": c.Params["phase_time_ms"]}}
	if place := cmp.Or(p.Target.City, p.Target.Country); place != "" {
		scope.Key, scope.Params["place"] = "ndt7.note.scope_location", place
	}
	c.NotProven = append(c.NotProven, scope)
	interrupted = interrupted || p.Download.End == EndCanceled || p.Upload.End == EndCanceled
	if interrupted {
		c.Warnings = append(c.Warnings, result.Message{Key: "ndt7.warning.interrupted"})
	}
	if err != nil {
		if interrupted {
			c.Status = result.Invalid
		} else {
			c.Status, c.Error = result.Error, startError(p, err)
		}
		return
	}

	c.Path.Node = serverName(p.Target)
	if p.Target.Country != "" {
		c.Params["country"] = p.Target.Country
	}
	if p.Target.City != "" {
		c.Params["city"] = p.Target.City
	}
	n := result.NDT7Report{Download: p.Download.serverReport(), Upload: p.Upload.serverReport()}
	if n.Download != nil || n.Upload != nil {
		c.Node = &result.NodeReport{NDT7: &n}
	}
	gotDown := recordDirection(c, "download", p.Download, n.Download, down, cpuMax)
	gotUp := recordDirection(c, "upload", p.Upload, n.Upload, up, cpuMax)
	var shortest time.Duration
	for _, rtt := range []time.Duration{p.Download.ConnectRTT, p.Upload.ConnectRTT} {
		if rtt > 0 && (shortest == 0 || rtt < shortest) {
			shortest = rtt
		}
	}
	if shortest > 0 {
		c.Metrics = append(c.Metrics, result.Millis("handshake.rtt.min", shortest, 0))
	}
	splitTCP(c, shortest, n)

	switch {
	case interrupted && !gotDown:
		c.Status = result.Invalid
	case !gotDown && !gotUp:
		c.Status = result.Error
		c.Inferences = nil
		switch {
		case p.Download.Err != nil:
			c.Error = transferError("download", p.Download.Err)
		case p.Upload.Err != nil:
			c.Error = transferError("upload", p.Upload.Err)
		default:
			c.Error = &result.Message{Key: "ndt7.error.no_data"}
		}
	case interrupted || len(c.Inferences) > 0:
		c.Status = result.Warn
	default:
		c.Status = result.Pass
	}
}

func startError(p Pair, err error) *result.Message {
	var locate locateError
	switch {
	case errors.Is(err, ErrNoCapacity):
		return &result.Message{Key: "ndt7.error.no_capacity"}
	case errors.As(err, &locate):
		key := "ndt7.error.locate"
		if errors.Is(locate.error, errLocateDial) {
			key = "ndt7.error.locate_unreachable"
		}
		return &result.Message{Key: key, Params: map[string]any{"cause": diagnostic(locate.error)}}
	case p.Rejected > 1:
		return &result.Message{Key: "ndt7.error.refused_many", Params: map[string]any{
			"first_cause": diagnostic(p.firstRejection), "cause": diagnostic(err),
		}}
	default:
		return &result.Message{Key: "ndt7.error.refused", Params: map[string]any{"cause": diagnostic(err)}}
	}
}

func transferError(phase string, err error) *result.Message {
	return &result.Message{Key: "ndt7.error.transfer", Params: map[string]any{"phase": phase, "cause": diagnostic(err)}}
}

// An HTTP error or a peer's close reason may quote a signed request URL.
func diagnostic(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	text, _, _ := strings.Cut(err.Error(), "?")
	text, _, _ = strings.Cut(text, "access_token=")
	return text
}

func (v Int53) ptr() *int64 {
	if !v.Valid {
		return nil
	}
	return &v.Value
}

func (r Result) serverReport() *result.NDT7Direction {
	n := result.NDT7Direction{UUID: r.UUID}
	if m := r.LastMeasurement; m != nil && m.TCPInfo != nil {
		t := m.TCPInfo
		n.TCPElapsedUS, n.MinRTTUS, n.RTTUS, n.RTTVarUS = t.ElapsedTime.ptr(), t.MinRTT.ptr(), t.RTT.ptr(), t.RTTVar.ptr()
		n.BytesSent, n.BytesRetrans = t.BytesSent.ptr(), t.BytesRetrans.ptr()
		n.BytesAcked, n.BytesReceived = t.BytesAcked.ptr(), t.BytesReceived.ptr()
		n.RWndLimitedUS, n.SndBufLimitedUS, n.BusyTimeUS = t.RWndLimited.ptr(), t.SndBufLimited.ptr(), t.BusyTime.ptr()
	}
	if n == (result.NDT7Direction{}) {
		return nil
	}
	return &n
}

func (r Result) goodputInputs(upload bool, n *result.NDT7Direction) (int64, time.Duration, bool) {
	if !upload {
		span := r.Last - r.First
		return r.Bytes, span, r.Bytes > 0 && span > 0
	}
	maxReceived := r.Bytes + r.Bytes/100 + 64*1024
	if n == nil || n.BytesReceived == nil || *n.BytesReceived > maxReceived || n.TCPElapsedUS == nil || *n.TCPElapsedUS == 0 {
		return 0, 0, false
	}
	return *n.BytesReceived, time.Duration(*n.TCPElapsedUS) * time.Microsecond, true
}

func recordDirection(c *result.Check, phase string, r Result, n *result.NDT7Direction, h traffic.HostWindow, cpuMax float64) bool {
	pre := phase + "."
	up := phase == "upload"
	count, span, measured := r.goodputInputs(up, n)
	if !r.Handshake.IsZero() {
		if !up || measured {
			c.Metrics = append(c.Metrics, result.Bytes(pre+"bytes", uint64(count)), result.Millis(pre+"duration", span, 0))
		}
		c.Metrics = append(c.Metrics, result.Millis(pre+"transfer.duration", h.Elapsed, 0),
			result.Count(pre+"lag.ticks", h.Ticks), result.Count(pre+"lag.over_10ms", h.Late))
	}
	if r.ConnectRTT > 0 {
		c.Metrics = append(c.Metrics, result.Millis(pre+"handshake.rtt", r.ConnectRTT, 0))
	}
	if n != nil {
		serverMetrics(c, pre, n, up)
	}
	own, other, trafficKnown := h.Direction(up)
	if trafficKnown {
		c.Metrics = append(c.Metrics, counterShare(pre+"other_traffic.share", other, own))
	} else if !r.Handshake.IsZero() {
		c.NotProven = append(c.NotProven, result.Message{Key: "ndt7.note.traffic_unknown", Params: map[string]any{"phase": phase}})
	}
	if h.CPUOK && h.CPU >= cpuMax {
		c.NotProven = append(c.NotProven, result.Message{Key: "load.not_proven.host_cpu", Params: map[string]any{"phase": phase, "percent": math.Round(100 * h.CPU)}})
	}
	if r.End == EndCanceled && !measured {
		return false
	}

	lower := false
	infer := func(key string, bound bool, params map[string]any, basis ...string) {
		if params == nil {
			params = map[string]any{}
		}
		params["phase"] = phase
		for i := range basis {
			basis[i] = pre + basis[i]
		}
		c.Inferences = append(c.Inferences, result.Message{Key: "ndt7.inference." + key, Params: params, Basis: basis})
		lower = lower || bound
	}
	switch {
	case (r.End == EndError || r.End == EndCanceled) && measured && h.Elapsed < 5*time.Second:
		infer("cut_short", true, map[string]any{"cause": diagnostic(r.Err)}, "transfer.duration")
	case r.End == EndError:
		infer("failed", false, map[string]any{"cause": diagnostic(r.Err)})
	case !up && !measured && r.End != 0:
		infer("no_data", false, nil)
	}
	if up && !measured && !r.Handshake.IsZero() {
		infer("no_server_count", false, nil)
	}
	if r.End == EndBytes {
		var basis []string
		if !up {
			basis = []string{"bytes"}
		}
		infer("byte_limit", true, nil, basis...)
	}
	if h.Lagging() {
		infer("host_lag", true, map[string]any{"count": h.Late, "ticks": h.Ticks}, "lag.over_10ms", "lag.ticks")
	}
	if trafficKnown && float64(other) > traffic.Limit*float64(own) {
		infer("host_traffic", true, nil, "other_traffic.share")
	}
	if !up && n != nil && n.TCPElapsedUS != nil && *n.TCPElapsedUS > 0 {
		if n.RWndLimitedUS != nil && *n.RWndLimitedUS > *n.TCPElapsedUS/5 {
			infer("receive_window", true, nil, "server.rwnd_limited")
		}
		if n.SndBufLimitedUS != nil && *n.SndBufLimitedUS > *n.TCPElapsedUS/5 {
			infer("send_buffer", true, nil, "server.sndbuf_limited")
		}
	}
	if measured {
		m := result.Mbps(pre+"goodput", float64(count)*8/span.Seconds())
		m.AtLeast = lower
		c.Metrics = append(c.Metrics, m)
	}
	return measured
}

// splitTCP notes a proxy that may terminate TCP on the way: the shortest local
// handshake and the server's lowest minimum RTT at least a factor of two and over
// 10 ms apart. Minimums, because one handshake can carry an ARP lookup or a lost SYN.
func splitTCP(c *result.Check, local time.Duration, n result.NDT7Report) {
	var server time.Duration
	var basis []string
	for _, d := range []struct {
		phase string
		n     *result.NDT7Direction
	}{{"download", n.Download}, {"upload", n.Upload}} {
		if d.n == nil || d.n.MinRTTUS == nil || *d.n.MinRTTUS <= 0 {
			continue
		}
		if rtt := time.Duration(*d.n.MinRTTUS) * time.Microsecond; server == 0 || rtt < server {
			server = rtt
		}
		basis = append(basis, d.phase+".server.rtt.min")
	}
	short, gap := min(local, server), max(local, server)-min(local, server)
	if short > 0 && gap >= short && gap > 10*time.Millisecond {
		c.Inferences = append(c.Inferences, result.Message{Key: "ndt7.inference.split_tcp", Basis: append([]string{"handshake.rtt.min"}, basis...),
			Params: map[string]any{"local_ms": float64(local.Microseconds()) / 1000, "server_ms": float64(server.Microseconds()) / 1000}})
	}
}

// Bytes and microseconds are counter units. Their total is not a sample count.
func counterShare(id string, k, n uint64) result.Metric {
	m := result.Share(id, k, n)
	m.Samples = 0
	return m
}

func serverMetrics(c *result.Check, pre string, n *result.NDT7Direction, up bool) {
	for _, rtt := range []struct {
		id string
		us *int64
	}{{"server.rtt.min", n.MinRTTUS}, {"server.rtt", n.RTTUS}} {
		if rtt.us != nil {
			c.Metrics = append(c.Metrics, result.Millis(pre+rtt.id, time.Duration(*rtt.us)*time.Microsecond, 0))
		}
	}
	if up {
		return
	}
	if n.BytesRetrans != nil && n.BytesSent != nil {
		c.Metrics = append(c.Metrics, counterShare(pre+"server.retrans", uint64(*n.BytesRetrans), uint64(*n.BytesSent)))
	}
	if n.TCPElapsedUS == nil || *n.TCPElapsedUS == 0 {
		return
	}
	for _, part := range []struct {
		id string
		us *int64
	}{{"server.rwnd_limited", n.RWndLimitedUS}, {"server.sndbuf_limited", n.SndBufLimitedUS}, {"server.busy", n.BusyTimeUS}} {
		if part.us != nil {
			c.Metrics = append(c.Metrics, counterShare(pre+part.id, uint64(*part.us), uint64(*n.TCPElapsedUS)))
		}
	}
}
