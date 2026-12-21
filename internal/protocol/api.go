package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"
)

// PathSessions is where sessions are created (POST) and ended (DELETE …/{id}).
const PathSessions = "/v2/sessions"

// Load endpoints, under PathSessions/{id}: GET LoadSmall answers 1 byte, GET
// LoadLarge sends until the session's load budget is spent, POST LoadUpload
// discards what it reads.
const (
	LoadSmall  = "/load/small"
	LoadLarge  = "/load/large"
	LoadUpload = "/load/upload"
)

// LoadPath is the path of a load endpoint of the session with the given ID.
func LoadPath(sessionID, endpoint string) string { return PathSessions + "/" + sessionID + endpoint }

// PortsSeen, under PathSessions/{id}, answers GET with the node's PortsSeenLen-byte
// record of the session's UDP probes.
const PortsSeen = "/ports/udp"

// IdlePath, under PathSessions/{id}, answers GET with an IdleResponse.
const IdlePath = "/idle"

// CallbackPath, under PathSessions/{id}, takes a nat session's one CallbackRequest
// by POST and answers a CallbackResponse once the node has called back.
const CallbackPath = "/callback"

// LoadPhase is the query parameter that names a LoadLarge request's phase: the node
// adds what the download's connection sent to that phase's SenderCounts. A name is
// 1 to MaxPhaseName lowercase letters; a session's first MaxPhases names count.
const (
	LoadPhase    = "phase"
	MaxPhaseName = 16
	MaxPhases    = 4
)

// ValidPhase reports whether name may name a phase.
func ValidPhase(name string) bool {
	if name == "" || len(name) > MaxPhaseName {
		return false
	}
	for _, c := range []byte(name) {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

// MaxBody bounds every control-plane request and response body but an
// IdleResponse, which MaxIdleBody bounds: it lists up to 96 measurements.
const (
	MaxBody     = 4096
	MaxIdleBody = 16 << 10
)

// Checks a session can be opened for.
const (
	CheckTCPCapacity = "tcp-capacity"
	CheckUDPCapacity = "udp-capacity"
	CheckBaseline    = "baseline" // udp-baseline and tcp-baseline, side by side
	CheckLoad        = "load"     // tcp-load or quic-load: load endpoints, with STAMP and an echo connection beside them
	CheckPorts       = "ports"    // tcp-ports and udp-ports: a probe to every port
	CheckStability   = "stability"
	CheckNAT         = "nat" // pmtu, nat and inbound: NAT datagrams on the STAMP port and a callback
)

// Transports a load session may ask for; "" is TCP.
const (
	TransportTCP  = "tcp"  // HTTP/2 over TLS on the node's TCP port
	TransportQUIC = "quic" // HTTP/3 on the node's QUIC port
	TransportUDP  = "udp"  // UDP speed tests (RFC 9946) on the node's port for them
)

// Error reasons in an ErrorResponse.
const (
	ErrReasonBadRequest = "bad_request"
	ErrReasonAuth       = "auth"
	ErrReasonVersion    = "version"
	ErrReasonQuota      = "quota"
	ErrReasonBusy       = "busy"
)

// Bounds on Limits; a node grants at most these whatever it is configured to.
const (
	MaxConnections  = 1_000_000
	MaxDialRate     = 100_000
	MaxDurationS    = 7 * 24 * 3600
	MaxIdleTimeoutS = 24 * 3600
	MaxStampRate    = 10_000
	MaxLoadBytes    = 1 << 40
	MaxLoadConns    = 1024
	MaxPortRate     = 10_000
	MaxPortRanges   = 64 // in each of a ports grant's exclusion lists
)

const (
	maxShortString = 64
	maxMessage     = 256
)

// Limits are what a session asks for (want) or is allowed (granted); granted values
// are never 0. A udp-capacity session counts UDP mappings in Connections and echo
// packets per second in StampRate.
type Limits struct {
	Connections     int   `json:"connections"`
	DialRate        int   `json:"dial_rate"`
	DurationS       int   `json:"duration_s"` // 0 requests the node's maximum
	IdleTimeoutS    int   `json:"idle_timeout_s"`
	StampRate       int   `json:"stamp_rate,omitempty"` // STAMP or echo packets per second, 0 disables replies
	LoadBytes       int64 `json:"load_bytes,omitempty"` // load limits are requested here and granted in SessionResponse.Load
	LoadConnections int   `json:"load_connections,omitempty"`
	PortRate        int   `json:"port_rate,omitempty"` // port probes per second over both protocols
}

func (l Limits) validate(granted bool) error {
	minDuration := 0
	if granted {
		minDuration = 1
	}
	switch {
	case l.Connections < 1 || l.Connections > MaxConnections:
		return fmt.Errorf("connections must be 1 to %d", MaxConnections)
	case l.DialRate < 1 || l.DialRate > MaxDialRate:
		return fmt.Errorf("dial_rate must be 1 to %d", MaxDialRate)
	case l.DurationS < minDuration || l.DurationS > MaxDurationS:
		return fmt.Errorf("duration_s must be %d to %d", minDuration, MaxDurationS)
	case l.IdleTimeoutS < 1 || l.IdleTimeoutS > MaxIdleTimeoutS:
		return fmt.Errorf("idle_timeout_s must be 1 to %d", MaxIdleTimeoutS)
	case l.StampRate < 0 || l.StampRate > MaxStampRate:
		return fmt.Errorf("stamp_rate must be 0 to %d", MaxStampRate)
	case l.LoadBytes < 0 || l.LoadBytes > MaxLoadBytes:
		return fmt.Errorf("load_bytes must be 0 to %d", int64(MaxLoadBytes))
	case l.LoadConnections < 0 || l.LoadConnections > MaxLoadConns:
		return fmt.Errorf("load_connections must be 0 to %d", MaxLoadConns)
	case l.LoadBytes > 0 && l.LoadConnections == 0:
		return errors.New("load_bytes needs load_connections")
	case l.PortRate < 0 || l.PortRate > MaxPortRate:
		return fmt.Errorf("port_rate must be 0 to %d", MaxPortRate)
	}
	return nil
}

type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type SessionRequest struct {
	Client    ClientInfo `json:"client"`
	Check     string     `json:"check"`
	Transport string     `json:"transport,omitempty"` // of a load session
	Want      Limits     `json:"want"`
}

func (r *SessionRequest) Validate() error {
	if err := shortStrings(r.Client.Name, r.Client.Version, r.Check); err != nil {
		return err
	}
	switch {
	case r.Transport == "" || r.Transport == TransportTCP:
	case (r.Transport == TransportQUIC || r.Transport == TransportUDP) && r.Check == CheckLoad:
	default:
		return errors.New("transport must be tcp, or quic or udp for a load session")
	}
	return r.Want.validate(false)
}

type Load struct {
	Sessions       int   `json:"sessions"`
	Connections    int   `json:"connections"`
	MaxConnections int   `json:"max_connections"`
	UptimeS        int64 `json:"uptime_s"`
}

type NodeInfo struct {
	Version string `json:"version"`
	Load    Load   `json:"load"`
	FDLimit int    `json:"fd_limit,omitempty"` // process open-file limit, 0 when unknown or unlimited
}

func (n NodeInfo) validate() error {
	if err := shortStrings(n.Version); err != nil {
		return err
	}
	if n.FDLimit < 0 {
		return errors.New("fd_limit must be non-negative")
	}
	l := n.Load
	if l.Sessions < 0 || l.Connections < 0 || l.MaxConnections < 0 || l.UptimeS < 0 ||
		l.Connections > MaxConnections || l.MaxConnections > MaxConnections {
		return errors.New("node load out of range")
	}
	return nil
}

// SessionResponse grants a session. ObservedAddr is the client's address as the node
// saw it on the control connection, empty if unknown; sensitive, for local results only.
type SessionResponse struct {
	SessionID    string      `json:"session_id"`
	Secret       string      `json:"secret"`
	ExpiresAt    time.Time   `json:"expires_at"`
	ObservedAddr string      `json:"observed_addr"`
	Granted      Limits      `json:"granted"`
	Node         NodeInfo    `json:"node"`
	Stamp        *StampGrant `json:"stamp,omitempty"`
	Load         *LoadGrant  `json:"load,omitempty"`
	Ports        *PortsGrant `json:"ports,omitempty"`
	NAT          *NATGrant   `json:"nat,omitempty"`
}

// NATGrant is what a nat session may use besides the STAMP port, whose SSID is in
// the session's StampGrant. Port is a second UDP port on the same host and Alt an
// "ip:port" on another address of the node, of the session's family; 0 and "" when
// the node has none. MSS is the MSS option of the SYN of the connection the session
// was opened on as it reached the node, 0 when unknown. Downs is how many NATSizeDown
// the node sends, Filters how many NATFilterRequest it answers.
type NATGrant struct {
	Port    int    `json:"port,omitempty"`
	Alt     string `json:"alt,omitempty"`
	MSS     int    `json:"mss,omitempty"`
	Downs   int    `json:"downs"`
	Filters int    `json:"filters"`
}

func (g *NATGrant) validate() error {
	if g.Port < 0 || g.Port > 65535 || g.MSS < 0 || g.MSS > 65535 || g.Downs < 0 || g.Downs > MaxNATDowns ||
		g.Filters < 0 || g.Filters > MaxNATFilters {
		return errors.New("nat grant out of range")
	}
	if g.Alt != "" {
		if _, err := netip.ParseAddrPort(g.Alt); err != nil {
			return fmt.Errorf("nat grant: alt: %w", err)
		}
	}
	return nil
}

// Bounds on a nat session: NATSizeDown datagrams and NATFilterRequests answered.
const (
	MaxNATDowns   = 64
	MaxNATFilters = 4
)

// CallbackRequest asks the node to open a TCP connection and send UDP to Port on
// the IP the session was opened from; it carries NATToken on both.
type CallbackRequest struct {
	Port int `json:"port"`
}

func (r *CallbackRequest) Validate() error {
	if r.Port < 1 || r.Port > 65535 {
		return errors.New("port must be 1 to 65535")
	}
	return nil
}

// How a callback's TCP connection went at the node.
const (
	CallbackConnected   = "connected"   // it connected and sent the token
	CallbackRefused     = "refused"     // a reset answered the SYN
	CallbackTimeout     = "timeout"     // nothing answered
	CallbackUnreachable = "unreachable" // ICMP unreachable answered
	CallbackFailed      = "failed"      // anything else
)

// CallbackResponse is what the node did: TCP, one of the Callback outcomes, and
// UDP, how many token datagrams it sent.
type CallbackResponse struct {
	TCP string `json:"tcp"`
	UDP int    `json:"udp"`
}

func (r *CallbackResponse) Validate() error {
	switch r.TCP {
	case CallbackConnected, CallbackRefused, CallbackTimeout, CallbackUnreachable, CallbackFailed:
	default:
		return errors.New("unknown callback outcome")
	}
	if r.UDP < 0 || r.UDP > NATCallbackDatagrams {
		return errors.New("callback udp count out of range")
	}
	return nil
}

// NATCallbackDatagrams is how many UDP datagrams a callback sends.
const NATCallbackDatagrams = 3

// PortsGrant is where a ports session probes: Port, on the host the session was
// opened on, takes probes on TCP and UDP, and every other port of those protocols
// reaches it except the ranges listed, which the node cannot receive on.
type PortsGrant struct {
	Port       int      `json:"port"`
	ExcludeTCP [][2]int `json:"exclude_tcp,omitempty"`
	ExcludeUDP [][2]int `json:"exclude_udp,omitempty"`
}

func (g *PortsGrant) validate() error {
	if g.Port < 1 || g.Port > 65535 {
		return errors.New("ports grant: port out of range")
	}
	for _, list := range [][][2]int{g.ExcludeTCP, g.ExcludeUDP} {
		if len(list) > MaxPortRanges {
			return errors.New("ports grant: too many excluded ranges")
		}
		for _, r := range list {
			if r[0] < 1 || r[0] > r[1] || r[1] > 65535 {
				return errors.New("ports grant: excluded range out of order")
			}
		}
	}
	return nil
}

// LoadGrant is a session's allowance on the load endpoints: Bytes is its budget
// in both directions together, Connections how many load connections it may hold.
// QUIC is set when the grant is for HTTP/3 and UDP when it is for UDP speed tests;
// a node that ignores the asked transport grants TCP and omits both. TCPCongestion names the node's TCP
// congestion control where it can tell. A node that offers load but cannot grant
// it now sets only Refused (ErrReasonBusy or ErrReasonQuota) and RetryAfterS; a
// node that offers none omits the grant.
type LoadGrant struct {
	Bytes         int64      `json:"bytes,omitempty"`
	Connections   int        `json:"connections,omitempty"`
	QUIC          *QUICGrant `json:"quic,omitempty"`
	UDP           *UDPGrant  `json:"udp,omitempty"`
	TCPCongestion string     `json:"tcp_congestion,omitempty"`
	Refused       string     `json:"refused,omitempty"`
	RetryAfterS   int        `json:"retry_after_s,omitempty"`
}

// QUICGrant is where the node serves HTTP/3: Port, on the host of the address
// the session was opened on.
type QUICGrant struct {
	Port int `json:"port"`
}

// UDPGrant is where and how the node takes a session's UDP speed tests: Port, on
// the host of the address the session was opened on; KeyID, which its PDUs name,
// the key being UDPSTPKey of the session's secret; and Time, the node's clock in
// Unix seconds at the grant, for the PDUs' timestamps to follow.
type UDPGrant struct {
	Port  int   `json:"port"`
	KeyID int   `json:"key_id"`
	Time  int64 `json:"time"`
}

func (g *LoadGrant) validate() error {
	if err := shortStrings(g.TCPCongestion); err != nil {
		return err
	}
	switch g.Refused {
	case "":
		if g.Bytes < 1 || g.Bytes > MaxLoadBytes || g.Connections < 1 || g.Connections > MaxLoadConns {
			return errors.New("load grant out of range")
		}
		if g.QUIC != nil && (g.QUIC.Port < 1 || g.QUIC.Port > 65535) {
			return errors.New("load grant: quic port out of range")
		}
		if u := g.UDP; u != nil && (u.Port < 1 || u.Port > 65535 || u.KeyID < 0 || u.KeyID > 255 || u.Time < 1 || u.Time > 1<<32-1) {
			return errors.New("load grant: udp grant out of range")
		}
	case ErrReasonBusy, ErrReasonQuota:
		if g.Bytes != 0 || g.Connections != 0 || g.QUIC != nil || g.UDP != nil || g.RetryAfterS < 0 || g.RetryAfterS > 24*3600 {
			return errors.New("refused load grant carries a grant")
		}
	default:
		return errors.New("unknown load refusal")
	}
	return nil
}

// LoadCounts are what the node saw of a session's load: body bytes it sent and
// received on the load endpoints, and how many times its 10 ms timer woke during
// the session (LagTicks) and woke more than 10 ms late (LagOver).
// Download holds, by phase, what the node's downloads sent as SenderCounts; UDP,
// in order, the session's UDP speed tests.
type LoadCounts struct {
	Sent     uint64                  `json:"sent"`
	Received uint64                  `json:"received"`
	LagTicks uint64                  `json:"lag_ticks"`
	LagOver  uint64                  `json:"lag_over"`
	Download map[string]SenderCounts `json:"download,omitempty"`
	UDP      []UDPTest               `json:"udp,omitempty"`
}

// MaxUDPTests is how many UDP speed tests a session may run.
const MaxUDPTests = 8

// Why a UDP speed test ended at the node other than by its time (UDPTest.Ended).
const (
	UDPEndedBudget  = "budget"  // the session's load budget ran out
	UDPEndedTimeout = "timeout" // the client went quiet
	UDPEndedSession = "session" // the session ended first
)

// UDPTest is what the node saw of one UDP speed test. Bytes are IP packets'. A
// downstream test has the node as sender: Offered is what its rates asked for,
// Sent what left, Refused the datagrams its system would not take or made it wait
// for (on Linux the host's UDP send errors meanwhile, on any socket), Late the bursts
// that left over a millisecond late. An upstream test has it as receiver:
// Received, and Dropped, the datagrams the node's host dropped for full receive
// buffers meanwhile, on any socket, when DroppedKnown says it can count them.
type UDPTest struct {
	Upstream     bool   `json:"upstream,omitempty"`
	Offered      uint64 `json:"offered,omitempty"`
	Sent         uint64 `json:"sent,omitempty"`
	Refused      uint64 `json:"refused,omitempty"`
	Late         uint64 `json:"late,omitempty"`
	Received     uint64 `json:"received,omitempty"`
	Dropped      uint64 `json:"dropped,omitempty"`
	DroppedKnown bool   `json:"dropped_known,omitempty"`
	Ended        string `json:"ended,omitempty"`
}

// SenderCounts are what one phase's download connections sent and sent again,
// summed when each download ends: TCP data segments (Linux) or packets (macOS) as
// the kernel counts them, or QUIC packets sent and declared lost.
type SenderCounts struct {
	Sent   uint64 `json:"sent"`
	Resent uint64 `json:"resent"`
}

// StampGrant gives the nonzero SSID for STAMP (RFC 8972), udp-capacity echo or nat datagrams.
type StampGrant struct {
	SSID uint16 `json:"ssid"`
}

// StampCounts covers STAMP and udp-capacity echo. Received counts authenticated requests
// answered, OverRate counts rate-limited drops and OtherAddr counts wrong-source drops.
// Echo accepts any source port on the IP that opened the session.
type StampCounts struct {
	Received  uint64 `json:"received"`
	OverRate  uint64 `json:"over_rate"`
	OtherAddr uint64 `json:"other_addr"`
}

// Limits on idle measurements over the lifetime of a stability session.
const (
	MaxIdleTCP      = 64
	MaxIdleUDP      = 32
	MaxHoldRequests = 4 // the original and three retries per mapping
	HoldProbes      = 3 // per mapping, including after retries
)

// TCPIdle outcomes observed by the node.
const (
	IdlePending = "pending"
	IdleAcked   = "acked"
	IdleReset   = "reset"
	IdleSilent  = "silent"
	IdleClosed  = "closed"
)

// IdleResponse reports the source of this HTTPS request and the session's idle
// measurements in sequence order. Send times are Unix milliseconds, zero until sent.
type IdleResponse struct {
	Client string    `json:"client"`
	TCP    []TCPIdle `json:"tcp"`
	UDP    []UDPIdle `json:"udp"`
}

type TCPIdle struct {
	Seq         uint64 `json:"seq"`
	IdleMs      uint32 `json:"idle_ms"`
	ProbeSentMs int64  `json:"probe_sent_ms"`
	Outcome     string `json:"outcome"`
}

type UDPIdle struct {
	Seq         uint32 `json:"seq"`
	IdleMs      uint32 `json:"idle_ms"`
	Requests    int    `json:"requests"`
	ProbesSent  int    `json:"probes_sent"`
	FirstSentMs int64  `json:"first_sent_ms"`
	LastSentMs  int64  `json:"last_sent_ms"`
}

func (r *IdleResponse) Validate() error {
	if r.Client != "" {
		if _, err := netip.ParseAddrPort(r.Client); err != nil {
			return fmt.Errorf("client: %w", err)
		}
	}
	if len(r.TCP) > MaxIdleTCP || len(r.UDP) > MaxIdleUDP {
		return errors.New("too many idle measurements")
	}
	for _, p := range r.TCP {
		switch p.Outcome {
		case IdlePending, IdleAcked, IdleReset, IdleSilent, IdleClosed:
		default:
			return errors.New("unknown TCP idle outcome")
		}
	}
	for _, p := range r.UDP {
		if p.Requests < 1 || p.Requests > MaxHoldRequests || p.ProbesSent < 0 || p.ProbesSent > HoldProbes {
			return errors.New("HOLD counts out of range")
		}
	}
	return nil
}

func (r *SessionResponse) Validate() error {
	if _, err := r.ID(); err != nil {
		return fmt.Errorf("session_id: %w", err)
	}
	if _, err := r.SecretBytes(); err != nil {
		return fmt.Errorf("secret: %w", err)
	}
	if r.ObservedAddr != "" {
		if _, err := netip.ParseAddrPort(r.ObservedAddr); err != nil {
			return fmt.Errorf("observed_addr: %w", err)
		}
	}
	if err := r.Granted.validate(true); err != nil {
		return fmt.Errorf("granted: %w", err)
	}
	if r.Stamp != nil && r.Stamp.SSID == 0 {
		return errors.New("stamp: ssid must not be 0")
	}
	if r.Load != nil {
		if err := r.Load.validate(); err != nil {
			return err
		}
	}
	if r.NAT != nil {
		if err := r.NAT.validate(); err != nil {
			return err
		}
	}
	if r.Ports != nil {
		if err := r.Ports.validate(); err != nil {
			return err
		}
		if r.Granted.PortRate < 1 {
			return errors.New("ports grant without a port_rate")
		}
	}
	return r.Node.validate()
}

func (r *SessionResponse) ID() ([16]byte, error) {
	var id [16]byte
	return id, decodeFixed(r.SessionID, id[:])
}

func (r *SessionResponse) SecretBytes() ([]byte, error) {
	secret := make([]byte, 32)
	return secret, decodeFixed(r.Secret, secret)
}

// EncodeID renders a session ID or secret for the JSON fields above.
func EncodeID(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeID parses a session ID from a URL path segment or JSON field.
func DecodeID(s string) ([16]byte, error) {
	var id [16]byte
	return id, decodeFixed(s, id[:])
}

// SessionEnd answers DELETE with the node's current load and the counts for the
// session's grants. Stamp counts echo requests for udp-capacity and NAT requests
// for nat.
type SessionEnd struct {
	Node        NodeInfo     `json:"node"`
	Stamp       *StampCounts `json:"stamp,omitempty"`
	Load        *LoadCounts  `json:"load,omitempty"`
	Ports       *PortCounts  `json:"ports,omitempty"`
	ListenDrops *uint64      `json:"listen_drops,omitempty"` // host-wide TCP listen drops during tcp-capacity, when known
	// RefusedUnproven counts, for tcp-capacity, connections from the session's
	// address that the node closed at its cap on connections awaiting HELLO.
	RefusedUnproven *uint64 `json:"refused_unproven,omitempty"`
}

// PortCounts are what the node did with a ports session's probes: TCP and UDP
// ones it answered, ones it refused for exceeding the granted rate, and UDP ones
// it dropped for coming from another source address.
type PortCounts struct {
	TCPReplies uint64 `json:"tcp_replies"`
	UDPReplies uint64 `json:"udp_replies"`
	OverRate   uint64 `json:"over_rate"`
	OtherAddr  uint64 `json:"other_addr"`
}

func (r *SessionEnd) Validate() error {
	if l := r.Load; l != nil {
		if l.LagOver > l.LagTicks {
			return errors.New("load: lag_over above lag_ticks")
		}
		if len(l.Download) > MaxPhases {
			return errors.New("load: too many download phases")
		}
		if len(l.UDP) > MaxUDPTests {
			return errors.New("load: too many udp tests")
		}
		for _, u := range l.UDP {
			switch u.Ended {
			case "", UDPEndedBudget, UDPEndedTimeout, UDPEndedSession:
			default:
				return errors.New("load: unknown udp test ending")
			}
		}
		for name, c := range l.Download {
			switch {
			case !ValidPhase(name):
				return errors.New("load: bad download phase name")
			case c.Resent > c.Sent:
				return errors.New("load: download resent above sent")
			}
		}
	}
	return r.Node.validate()
}

// ErrorResponse explains a refused request. Message is for the reader only and
// never decides a status.
type ErrorResponse struct {
	Reason      string `json:"reason"`
	RetryAfterS int    `json:"retry_after_s,omitempty"`
	Message     string `json:"message,omitempty"`
}

func (e *ErrorResponse) Validate() error {
	if err := shortStrings(e.Reason); err != nil {
		return err
	}
	if e.RetryAfterS < 0 || e.RetryAfterS > 24*3600 || len(e.Message) > maxMessage {
		return errors.New("error response out of range")
	}
	return nil
}

func shortStrings(ss ...string) error {
	for _, s := range ss {
		if len(s) > maxShortString {
			return fmt.Errorf("string field longer than %d bytes", maxShortString)
		}
	}
	return nil
}

// DecodeJSON reads exactly one JSON value of at most MaxBody bytes from r into v
// and validates it. Larger bodies, trailing data and invalid values are refused.
func DecodeJSON(r io.Reader, v interface{ Validate() error }) error {
	return DecodeJSONUpTo(r, v, MaxBody)
}

// DecodeJSONUpTo is DecodeJSON with a limit of limit bytes.
func DecodeJSONUpTo(r io.Reader, v interface{ Validate() error }, limit int) error {
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return err
	}
	if len(data) > limit {
		return fmt.Errorf("%w: body over %d bytes", ErrMalformed, limit)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	return v.Validate()
}
