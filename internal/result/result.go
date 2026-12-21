// Package result is the versioned record a run produces. It holds structured values
// and message keys only; turning them into text is the report package's job, so
// every output format reads the same facts.
package result

import (
	"math"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/stats"
)

// Every field that is not itself a struct carries a share tag: what becomes of it
// in a copy made to give away. keep stays; drop goes; node and label, a node's
// address and name, become placeholders; params are a message's parameters.

// Schema names the JSON layout; v0 makes no compatibility promise between builds.
const Schema = "connverifier.result/v0"

// Status is a check's outcome. ERROR means no valid measurement was obtained and
// never means the network is poor; INVALID means data exists but must not be judged.
type Status string

const (
	Pass        Status = "PASS"
	Warn        Status = "WARN"
	Fail        Status = "FAIL"
	Skip        Status = "SKIP"
	Unsupported Status = "UNSUPPORTED"
	Error       Status = "ERROR"
	Invalid     Status = "INVALID"
)

// Unit values used by Metric. A UnitLevel value is a confidence: 1 low, 2 medium,
// 3 high (draft-ietf-ippm-responsiveness §5.4.1).
const (
	UnitCount   = "count"
	UnitMs      = "ms"
	UnitPercent = "%"
	UnitMbps    = "Mbit/s"
	UnitRPM     = "RPM"
	UnitBytes   = "B"
	UnitLevel   = "level"
	UnitStep    = "step" // a rung of a component's own ladder, 0 the lowest; its text names it
)

// Confidence levels for UnitLevel metrics.
const (
	Low    = 1
	Medium = 2
	High   = 3
)

type Run struct {
	Schema  string    `json:"schema" share:"keep"`
	Tool    Tool      `json:"tool"`
	RunID   string    `json:"run_id" share:"keep"`
	Started time.Time `json:"started" share:"keep"`
	Ended   time.Time `json:"ended" share:"keep"`
	// UTCOffsetS is this host's offset from UTC, in seconds, when the run started:
	// the local time of day of a run, which a shared copy does not reveal.
	UTCOffsetS *int    `json:"utc_offset_s,omitempty" share:"drop"`
	ElapsedMs  int64   `json:"elapsed_ms" share:"keep"`
	Host       *Host   `json:"host,omitempty"`
	Checks     []Check `json:"checks"`
	Uses       []Use   `json:"uses,omitempty"`
	// Notes are statements about the run as a whole, drawn from its checks and uses.
	Notes []Message `json:"notes,omitempty"`
	// Interrupted marks a run a signal ended: its checks hold what was measured
	// until then.
	Interrupted bool `json:"interrupted,omitempty" share:"keep"`
	// Shared marks a copy made to give to someone else: addresses and names are
	// gone from it.
	Shared bool `json:"shared,omitempty" share:"keep"`
}

// Use is what one kind of application can expect over one path, judged from the
// run's own metrics: one per use, endpoint and address family, never merged across
// them. SourceClass names the speed-test service when it supplied the download.
type Use struct {
	ID            string      `json:"id" share:"keep"`
	MethodVersion int         `json:"method_version" share:"keep"`
	Node          string      `json:"node" share:"node"`
	Family        string      `json:"family,omitempty" share:"keep"`
	SourceClass   string      `json:"source_class,omitempty" share:"keep"`
	Conditions    []Condition `json:"conditions"`
}

// Condition is a Use with the line otherwise idle, or loaded by something else.
// Check and Phase name the load phase a loaded Condition was read from.
type Condition struct {
	ID         string      `json:"id" share:"keep"`
	Status     Status      `json:"status" share:"keep"`
	Check      string      `json:"check,omitempty" share:"keep"`
	Phase      string      `json:"phase,omitempty" share:"keep"`
	Components []Component `json:"components"`
}

// Component is one quantity against its two lines: PASS at Good or better, FAIL
// worse than Bad, WARN between. SKIP and INVALID mean the run could not tell.
type Component struct {
	ID      string   `json:"id" share:"keep"`
	Status  Status   `json:"status" share:"keep"`
	Unit    string   `json:"unit" share:"keep"`
	Value   *float64 `json:"value,omitempty" share:"keep"`
	Upper   *float64 `json:"upper,omitempty" share:"keep"` // exclusive upper end of the measured interval
	AtLeast bool     `json:"at_least,omitempty" share:"keep"`
	Good    float64  `json:"good" share:"keep"`
	Bad     float64  `json:"bad" share:"keep"`
	Basis   []Ref    `json:"basis"`
}

// Ref names a metric of a check of the same run, on the Use's path.
type Ref struct {
	Check  string `json:"check" share:"keep"`
	Metric string `json:"metric" share:"keep"`
}

// Host holds what this machine tells about itself, apart from what any check
// measures: for each address family the checks ran on, the kind of interface its
// traffic leaves by. Names, addresses and SSIDs are never recorded.
type Host struct {
	Interfaces []Interface `json:"interfaces"`
}

// Routes an Interface can be the one of.
const (
	RouteNode    = "node"    // to the node the family's checks ran on
	RouteDefault = "default" // to the internet, where none ran on a node
)

// Interface is one family's route out: Family is "ipv4" or "ipv6"; Route is
// RouteNode or RouteDefault; Kind is wifi, wired, tunnel, ppp, other or unknown.
type Interface struct {
	Family string `json:"family" share:"keep"`
	Route  string `json:"route" share:"keep"`
	Kind   string `json:"kind" share:"keep"`
}

type Tool struct {
	Name    string `json:"name" share:"keep"`
	Version string `json:"version" share:"keep"`
	Go      string `json:"go" share:"keep"`
	OS      string `json:"os" share:"keep"`
	Arch    string `json:"arch" share:"keep"`
}

// Check is one check over one path; the same check over another node, address
// family or protocol is a separate Check, never merged into this one.
type Check struct {
	ID            string         `json:"id" share:"keep"`
	MethodVersion int            `json:"method_version" share:"keep"`
	Status        Status         `json:"status" share:"keep"`
	Path          Path           `json:"path"`
	Params        map[string]any `json:"params" share:"params"`
	ElapsedMs     int64          `json:"elapsed_ms" share:"keep"`
	Metrics       []Metric       `json:"metrics"`
	Events        []Event        `json:"events,omitempty"`
	Inferences    []Message      `json:"inferences,omitempty"`
	NotProven     []Message      `json:"not_proven,omitempty"`
	Warnings      []Message      `json:"warnings,omitempty"`
	Error         *Message       `json:"error,omitempty"`
	Node          *NodeReport    `json:"node,omitempty"`
}

// Event is a point or interval on a check's timeline. An open interval lasted
// through the end of observation. At is its UTC start.
type Event struct {
	At         time.Time      `json:"at" share:"keep"`
	Kind       string         `json:"kind" share:"keep"`
	DurationMs int64          `json:"duration_ms" share:"keep"`
	Open       bool           `json:"open" share:"keep"`
	Params     map[string]any `json:"params,omitempty" share:"params"`
}

// NodeReport holds what the node said about itself, kept apart from the client's
// own metrics. ObservedAddr is the client's public address: sensitive.
type NodeReport struct {
	Label        string      `json:"label" share:"label"`
	Version      string      `json:"version,omitempty" share:"keep"`
	ObservedAddr string      `json:"observed_addr,omitempty" share:"drop"`
	Granted      *Grant      `json:"granted,omitempty"`
	LoadStart    *NodeLoad   `json:"load_start,omitempty"`
	LoadEnd      *NodeLoad   `json:"load_end,omitempty"`
	FDLimit      int         `json:"fd_limit,omitempty" share:"keep"`
	ListenDrops  *uint64     `json:"listen_drops,omitempty" share:"keep"`
	Traffic      *Traffic    `json:"traffic,omitempty"`
	NDT7         *NDT7Report `json:"ndt7,omitempty"`
	// TCPCongestion is the node's TCP congestion control, when it told: what any
	// comparison of its TCP and QUIC goodput must be read against.
	TCPCongestion string `json:"tcp_congestion,omitempty" share:"keep"`
	// RefusedUnproven counts connections of a TCP capacity run that the node
	// closed before their HELLO at its per-address cap.
	RefusedUnproven *uint64 `json:"refused_unproven,omitempty" share:"keep"`
}

// NDT7Report keeps the server's counters and test identifier for each connection.
type NDT7Report struct {
	Download *NDT7Direction `json:"download,omitempty"`
	Upload   *NDT7Direction `json:"upload,omitempty"`
}

// NDT7Direction holds optional counters as reported, including explicit zeroes.
type NDT7Direction struct {
	UUID            string `json:"uuid,omitempty" share:"drop"`
	TCPElapsedUS    *int64 `json:"tcp_elapsed_us,omitempty" share:"keep"`
	MinRTTUS        *int64 `json:"min_rtt_us,omitempty" share:"keep"`
	RTTUS           *int64 `json:"rtt_us,omitempty" share:"keep"`
	RTTVarUS        *int64 `json:"rtt_var_us,omitempty" share:"keep"`
	BytesSent       *int64 `json:"bytes_sent,omitempty" share:"keep"`
	BytesRetrans    *int64 `json:"bytes_retrans,omitempty" share:"keep"`
	BytesAcked      *int64 `json:"bytes_acked,omitempty" share:"keep"`
	BytesReceived   *int64 `json:"bytes_received,omitempty" share:"keep"`
	RWndLimitedUS   *int64 `json:"rwnd_limited_us,omitempty" share:"keep"`
	SndBufLimitedUS *int64 `json:"sndbuf_limited_us,omitempty" share:"keep"`
	BusyTimeUS      *int64 `json:"busy_time_us,omitempty" share:"keep"`
}

// Traffic is what the node counted on its load endpoints: body bytes it sent and
// received, and how often its 10 ms timer woke more than 10 ms late (LagOver of
// LagTicks).
type Traffic struct {
	SentBytes     uint64 `json:"sent_bytes" share:"keep"`
	ReceivedBytes uint64 `json:"received_bytes" share:"keep"`
	LagTicks      uint64 `json:"lag_ticks" share:"keep"`
	LagOver       uint64 `json:"lag_over" share:"keep"`
}

type Grant struct {
	Connections     int   `json:"connections" share:"keep"`
	DialRate        int   `json:"dial_rate" share:"keep"`
	DurationS       int   `json:"duration_s" share:"keep"`
	IdleTimeoutS    int   `json:"idle_timeout_s" share:"keep"`
	StampRate       int   `json:"stamp_rate,omitempty" share:"keep"`
	LoadBytes       int64 `json:"load_bytes,omitempty" share:"keep"`
	LoadConnections int   `json:"load_connections,omitempty" share:"keep"`
	PortRate        int   `json:"port_rate,omitempty" share:"keep"`
}

type NodeLoad struct {
	Sessions       int   `json:"sessions" share:"keep"`
	Connections    int   `json:"connections" share:"keep"`
	MaxConnections int   `json:"max_connections" share:"keep"`
	UptimeS        int64 `json:"uptime_s" share:"keep"`
}

type Path struct {
	Node     string `json:"node" share:"node"`
	Family   string `json:"family,omitempty" share:"keep"`
	Protocol string `json:"protocol" share:"keep"`
}

// Metric is one observed value. An Insufficient metric has too few samples for its
// statistic and carries no Value, so it can never be read as zero. Low and High,
// when present, bound a 95% interval around Value. AtLeast marks Value as a lower
// bound: the run stopped before it could show the true value is not higher.
type Metric struct {
	ID           string   `json:"id" share:"keep"`
	Unit         string   `json:"unit" share:"keep"`
	Value        *float64 `json:"value,omitempty" share:"keep"`
	Low          *float64 `json:"low,omitempty" share:"keep"`
	High         *float64 `json:"high,omitempty" share:"keep"`
	Samples      uint64   `json:"samples,omitempty" share:"keep"`
	Insufficient bool     `json:"insufficient,omitempty" share:"keep"`
	AtLeast      bool     `json:"at_least,omitempty" share:"keep"`
}

// Message is a statement for the reader as a catalog key plus parameters; Basis
// lists the metric IDs that support it.
type Message struct {
	Key    string         `json:"key" share:"keep"`
	Params map[string]any `json:"params,omitempty" share:"params"`
	Basis  []string       `json:"basis,omitempty" share:"keep"`
}

// Count returns an exact count metric.
func Count(id string, n uint64) Metric {
	v := float64(n)
	return Metric{ID: id, Unit: UnitCount, Value: &v}
}

// Millis returns a duration metric in milliseconds at microsecond precision.
func Millis(id string, d time.Duration, samples uint64) Metric {
	v := float64(d.Microseconds()) / 1000
	return Metric{ID: id, Unit: UnitMs, Value: &v, Samples: samples}
}

// Mbps returns a rate given in bits per second as Mbit/s.
func Mbps(id string, bitsPerSecond float64) Metric {
	v := round4(bitsPerSecond / 1e6)
	return Metric{ID: id, Unit: UnitMbps, Value: &v}
}

// RPM returns round trips per minute, rounded to a whole number.
func RPM(id string, rpm float64, samples uint64) Metric {
	v := math.Round(rpm)
	return Metric{ID: id, Unit: UnitRPM, Value: &v, Samples: samples}
}

// Bytes returns a byte count.
func Bytes(id string, n uint64) Metric {
	v := float64(n)
	return Metric{ID: id, Unit: UnitBytes, Value: &v}
}

// Level returns a confidence: Low, Medium or High.
func Level(id string, level int) Metric {
	v := float64(level)
	return Metric{ID: id, Unit: UnitLevel, Value: &v}
}

// Ratio returns k of n as a percentage with its 95% Wilson interval; with n = 0
// it is insufficient. The n must be independent trials, or the interval is false.
func Ratio(id string, k, n uint64) Metric {
	m := Share(id, k, n)
	if n > 0 {
		lo, hi := stats.Wilson(k, n)
		l, h := round4(100*lo), round4(100*hi)
		m.Low, m.High = &l, &h
	}
	return m
}

// Share returns k of n as a percentage without an interval, for events that come
// in bursts; with n = 0 it is insufficient.
func Share(id string, k, n uint64) Metric {
	if n == 0 {
		return Metric{ID: id, Unit: UnitPercent, Insufficient: true}
	}
	v := round4(100 * float64(k) / float64(n))
	return Metric{ID: id, Unit: UnitPercent, Value: &v, Samples: n}
}

// round4 keeps four decimals. CPUs that fuse multiply-add compute the interval a
// few bits differently from those that do not, and a result must not depend on that.
func round4(x float64) float64 { return math.Round(x*1e4) / 1e4 }

// ExitCode is 1 when any check ended in ERROR and 0 otherwise: the exit status
// reports whether measurements were obtained, not how good the network is.
func (r Run) ExitCode() int {
	for _, c := range r.Checks {
		if c.Status == Error {
			return 1
		}
	}
	return 0
}
