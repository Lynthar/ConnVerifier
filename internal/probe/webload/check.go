package webload

import (
	"cmp"
	"context"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func evaluate(c *result.Check, down, up direction, discovery *result.Message, cause error, cpuMax float64) {
	c.NotProven = append(c.NotProven, result.Message{Key: "webload.note.scope", Params: map[string]any{
		"flows_down": c.Params["flows_down"], "flows_up": c.Params["flows_up"], "phase_time_ms": c.Params["phase_time_ms"]}})
	if c.ID == CloudflareID {
		c.NotProven = append(c.NotProven, result.Message{Key: "cloudflare.note.rtt"})
	}
	var status httpStatus
	fatal := errors.As(cause, &status) && status.stopsCloudflare()
	interrupted := cause != nil && !fatal
	if interrupted {
		c.Warnings = append(c.Warnings, result.Message{Key: "webload.warning.interrupted"})
	}
	if discovery != nil {
		c.Status, c.Error = result.Error, discovery
		if interrupted {
			c.Status, c.Error = result.Invalid, nil
		}
		return
	}

	gotDown, downErr := recordDirection(c, "download", down, cpuMax, interrupted)
	gotUp, upErr := recordDirection(c, "upload", up, cpuMax, interrupted)
	connectionMetrics(c, down, up)

	switch {
	case fatal:
		c.Status = result.Error
		c.Inferences = nil
		c.Error = &result.Message{Key: "cloudflare.error." + strconv.Itoa(int(status))}
	case interrupted && !gotDown:
		c.Status = result.Invalid
	case !gotDown && !gotUp:
		c.Status = result.Error
		c.Inferences = nil
		if err := cmp.Or(downErr, upErr); err != nil {
			c.Error = failed("webload.error.transfer", err)
		} else {
			c.Error = &result.Message{Key: "webload.error.no_data"}
		}
	case interrupted || len(c.Inferences) > 0:
		c.Status = result.Warn
	default:
		c.Status = result.Pass
	}
}

// Each flow contributes its last response once. A retransmission fraction needs
// both counters from that response, so sparse reports cannot dilute the share.
func connectionMetrics(c *result.Check, directions ...direction) {
	var handshake, rtt time.Duration
	var hasRTT bool
	var retrans, sent uint64
	var place location
	for _, d := range directions {
		for _, f := range d.flows {
			if f.handshake > 0 && (handshake == 0 || f.handshake < handshake) {
				handshake = f.handshake
			}
			if v := f.server.minRTT; f.server.hasRTT && (!hasRTT || v < rtt) {
				rtt, hasRTT = v, true
			}
			retrans += f.server.retrans
			sent += f.server.sent
			if place == (location{}) {
				place = f.place
			}
		}
	}
	if handshake > 0 {
		c.Metrics = append(c.Metrics, result.Millis("handshake.rtt.min", handshake, 0))
	}
	if hasRTT {
		c.Metrics = append(c.Metrics, result.Millis("server.rtt.min", rtt, 0))
	}
	short := min(handshake, rtt)
	gap := max(handshake, rtt) - short
	if short > 0 && gap >= short && gap > 10*time.Millisecond {
		c.Inferences = append(c.Inferences, result.Message{
			Key: "cloudflare.inference.split_tcp", Basis: []string{"handshake.rtt.min", "server.rtt.min"},
			Params: map[string]any{"local_ms": float64(handshake.Microseconds()) / 1000, "server_ms": float64(rtt.Microseconds()) / 1000},
		})
	}
	if sent > 0 {
		c.Metrics = append(c.Metrics, result.Share("server.retrans", retrans, sent))
	}
	for k, v := range map[string]string{"colo": place.colo, "city": place.city, "country": place.country} {
		if v != "" {
			c.Params[k] = v
		}
	}
	name, _ := c.Params["server_name"].(string)
	if v := cmp.Or(place.city, place.country, place.colo); v != "" {
		c.NotProven = append(c.NotProven, result.Message{Key: "cloudflare.note.location", Params: map[string]any{"place": v}})
	}
	if name != "" {
		c.NotProven = append(c.NotProven, result.Message{Key: "librespeed.note.server", Params: map[string]any{"place": name}})
	}
}

func recordDirection(c *result.Check, phase string, d direction, cpuMax float64, interrupted bool) (bool, error) {
	if len(d.flows) == 0 {
		return false, nil
	}
	var count, opened uint64
	var first, last, failedAt time.Time
	var firstErr error
	allFailed := true
	var tooLarge bool
	for _, f := range d.flows {
		count += f.bytes
		if f.opened {
			opened++
		}
		if !f.first.IsZero() && (first.IsZero() || f.first.Before(first)) {
			first = f.first
		}
		if f.last.After(last) {
			last = f.last
		}
		if f.err == nil {
			allFailed = false
		}
		if f.err != nil && (firstErr == nil || f.failedAt.Before(failedAt)) {
			firstErr, failedAt = f.err, f.failedAt
		}
		if errors.Is(f.err, httpStatus(413)) && phase == "upload" && c.ID == LibreSpeedID {
			tooLarge = true
		}
	}
	pre := phase + "."
	var span time.Duration
	if !first.IsZero() && last.After(first) {
		span = last.Sub(first)
	}
	measured := count > 0 && span > 0
	c.Metrics = append(c.Metrics, result.Bytes(pre+"bytes", count), result.Millis(pre+"duration", span, 0), result.Count(pre+"flows", opened))
	h := d.host
	c.Metrics = append(c.Metrics, result.Millis(pre+"transfer.duration", h.Elapsed, 0),
		result.Count(pre+"lag.ticks", h.Ticks), result.Count(pre+"lag.over_10ms", h.Late))
	if interrupted && !measured {
		return false, firstErr
	}
	cutShort := allFailed && h.Elapsed < 5*time.Second && measured
	lower := false
	infer := func(key string, bound bool, params map[string]any, basis ...string) {
		if params == nil {
			params = map[string]any{}
		}
		params["phase"] = phase
		c.Inferences = append(c.Inferences, result.Message{Key: key, Params: params, Basis: basis})
		lower = lower || bound
	}
	switch {
	case tooLarge:
		infer("librespeed.inference.upload_size", false, nil)
	case firstErr != nil && !errors.Is(firstErr, context.Canceled) && !cutShort:
		infer("webload.inference.failed", false, map[string]any{"cause": firstErr.Error()})
	}
	if cutShort {
		infer("webload.inference.cut_short", true, nil, pre+"transfer.duration")
	}
	if !measured {
		infer("webload.inference.no_"+phase, false, nil, pre+"bytes", pre+"duration")
	}
	if opened < uint64(len(d.flows)) {
		infer("webload.inference.flows", true, map[string]any{"opened": opened, "wanted": len(d.flows)}, pre+"flows")
	}
	if h.Lagging() {
		infer("webload.inference.host_lag", true, map[string]any{"count": h.Late, "ticks": h.Ticks}, pre+"lag.over_10ms", pre+"lag.ticks")
	}
	if own, other, known := h.Direction(phase == "upload"); known {
		m := result.Share(pre+"other_traffic.share", other, own)
		m.Samples = 0
		c.Metrics = append(c.Metrics, m)
		if float64(other) > traffic.Limit*float64(own) {
			infer("webload.inference.host_traffic", true, nil, m.ID)
		}
	} else if h.Elapsed > 0 {
		c.NotProven = append(c.NotProven, result.Message{Key: "webload.note.traffic_unknown", Params: map[string]any{"phase": phase}})
	}
	if h.CPUOK && h.CPU >= cpuMax {
		c.NotProven = append(c.NotProven, result.Message{Key: "load.not_proven.host_cpu", Params: map[string]any{"phase": phase, "percent": math.Round(100 * h.CPU)}})
	}
	if measured {
		m := result.Mbps(pre+"goodput", float64(count)*8/span.Seconds())
		m.AtLeast = lower
		c.Metrics = append(c.Metrics, m)
	}
	return measured, firstErr
}
