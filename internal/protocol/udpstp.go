package protocol

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strconv"
	"time"
)

// UDPSTP is the UDP Speed Test Protocol of RFC 9946, protocol version 20. A test
// connection is set up and activated by authenticated control PDUs; then one end
// sends Load PDUs and the other answers with Status PDUs. Integers are big-endian.
const (
	UDPSTPVersion       = 20
	UDPSTPSetupLen      = 56
	UDPSTPNullLen       = 48
	UDPSTPActivationLen = 104
	UDPSTPLoadLen       = 32 // the Load PDU's header; its payload follows
	UDPSTPStatusLen     = 204
)

// What a Setup Response says (cmdResponse); a request carries 0.
const (
	UDPSTPSetupOK           = 1
	UDPSTPSetupBadVersion   = 2
	UDPSTPSetupBadJumbo     = 3
	UDPSTPSetupNoAuth       = 4 // authentication is not configured
	UDPSTPSetupAuthRequired = 5
	UDPSTPSetupBadAuthMode  = 6
	UDPSTPSetupAuthFailure  = 7
	UDPSTPSetupAuthTime     = 8
	UDPSTPSetupNoBandwidth  = 9  // a maximum bandwidth is required
	UDPSTPSetupCapacity     = 10 // the server's capacity is exceeded
	UDPSTPSetupBadMTU       = 11
	UDPSTPSetupBadMulti     = 12
	UDPSTPSetupNoConnection = 13 // the server could not allocate the connection
)

// A Test Activation's command (cmdRequest) and what its response says (cmdResponse).
const (
	UDPSTPUpstream   = 1
	UDPSTPDownstream = 2

	UDPSTPActivationOK       = 1
	UDPSTPActivationBadParam = 2
)

// Bits and values of PDU fields.
const (
	UDPSTPJumbo          = 0x01 // Setup modifier: packets up to 9000 bytes above 1 Gbit/s
	UDPSTPTraditionalMTU = 0x02 // Setup modifier: packets up to 1500 bytes instead of 1250

	UDPSTPStartIndex    = 0x01 // Activation modifier: the index is where the search starts
	UDPSTPRandomPayload = 0x02 // Activation modifier: random payload content

	UDPSTPDefaultIndex = 0xFFFF // Activation index: search from the first row
	UDPSTPAlgorithmB   = 0

	UDPSTPAuthControl = 1 // control PDUs carry a digest
	UDPSTPAuthStatus  = 2 // Status PDUs carry one as well

	UDPSTPTest  = 0 // testAction: the test runs
	UDPSTPStop1 = 1 // the server's own state between its timer and its next PDU
	UDPSTPStop2 = 2 // the server stops, and the client confirms with the same

	UDPSTPNoDelay = 0xFFFFFFFF // a Status PDU's round-trip field with no value yet

	// UDPSTPRandomSize in a sending rate's Addon2 asks for a size drawn at random up
	// to the remaining bits. The reference implementation sets it; the RFC is silent.
	UDPSTPRandomSize = 0x80000000
)

// PDU IDs, the first two bytes of every PDU.
const (
	UDPSTPSetupID      = 0xACE1
	UDPSTPActivationID = 0xACE2
	UDPSTPNullID       = 0xDEAD
	UDPSTPLoadID       = 0xBEEF
	UDPSTPStatusID     = 0xFEED
)

const (
	// The authentication fields end every PDU but the Load PDU: mode (1), time (4),
	// digest (32), key ID (1), reserved (1), checksum (2).
	udpstpAuthLen = 41
	udpstpKeyInfo = "connverifier udpstp v1"
)

// ErrUDPSTP means a PDU has the wrong length, ID or version, or its digest does not
// verify; such PDUs are dropped unanswered.
var ErrUDPSTP = errors.New("udpstp: PDU length, header or digest invalid")

// UDPSTPKey derives a session's UDPSTP shared key from its secret, distinct from
// every other use of the secret.
func UDPSTPKey(secret []byte) []byte {
	key, _ := hkdf.Key(sha256.New, secret, nil, udpstpKeyInfo, 32)
	return key
}

// UDPSTPKeys are a test connection's two authentication keys: the client signs its
// PDUs with one, the server its own with the other.
type UDPSTPKeys struct{ Client, Server []byte }

// DeriveUDPSTPKeys derives a test connection's keys from the shared key and the
// time in its first Setup Request: RFC 9946's KDF, NIST SP 800-108 counter mode
// over HMAC-SHA-256 with the label "UDPSTP" and the time in decimal as context.
func DeriveUDPSTPKeys(shared []byte, setupUnixTime uint32) UDPSTPKeys {
	context := strconv.FormatUint(uint64(setupUnixTime), 10)
	var out []byte
	var n [4]byte
	for i := uint32(1); i <= 2; i++ {
		h := hmac.New(sha256.New, shared)
		binary.BigEndian.PutUint32(n[:], i)
		h.Write(n[:])
		h.Write([]byte("UDPSTP\x00" + context))
		binary.BigEndian.PutUint32(n[:], 512) // bits derived in all
		h.Write(n[:])
		out = h.Sum(out)
	}
	return UDPSTPKeys{Client: out[:32], Server: out[32:]}
}

// UDPSTPAuth is the authentication header of a PDU.
type UDPSTPAuth struct {
	Mode     uint8  // UDPSTPAuthControl or UDPSTPAuthStatus
	UnixTime uint32 // the sender's clock, seconds
	KeyID    uint8
}

// UDPSTPTime is a PDU timestamp: seconds cut to 32 bits, and nanoseconds.
type UDPSTPTime struct{ Sec, Nsec uint32 }

// UDPSTPTimeOf is t as a PDU timestamp.
func UDPSTPTimeOf(t time.Time) UDPSTPTime {
	return UDPSTPTime{Sec: uint32(t.Unix()), Nsec: uint32(t.Nanosecond())}
}

// Sub is t − u, right across a wrap of the seconds.
func (t UDPSTPTime) Sub(u UDPSTPTime) time.Duration {
	return time.Duration(int32(t.Sec-u.Sec))*time.Second + time.Duration(int64(t.Nsec)-int64(u.Nsec))
}

// UDPSTPSetup is a Test Setup Request or Response.
type UDPSTPSetup struct {
	Version  uint16 // a bad-version response names the version the server expects
	Response bool
	Result   uint8 // UDPSTPSetup…; 0 in a request
	McIndex  uint8 // this connection among the test's
	McCount  uint8 // connections the client sets up
	McIdent  uint16
	Upstream bool   // the direction the bandwidth is for
	MaxMbps  uint16 // bandwidth the client expects, at most 32767; 0: not stated
	TestPort uint16 // the server's port for the rest of the test, set in a response
	Modifier uint8  // UDPSTPJumbo, UDPSTPTraditionalMTU
	Auth     UDPSTPAuth
}

// Marshal returns the PDU signed with key: the client's for a request, the
// server's for a response.
func (p UDPSTPSetup) Marshal(key []byte) [UDPSTPSetupLen]byte {
	var b [UDPSTPSetupLen]byte
	be := binary.BigEndian
	be.PutUint16(b[0:], UDPSTPSetupID)
	be.PutUint16(b[2:], p.Version)
	b[4], b[5] = p.McIndex, p.McCount
	be.PutUint16(b[6:], p.McIdent)
	b[8], b[9] = 1, p.Result
	if p.Response {
		b[8] = 2
	}
	bw := p.MaxMbps &^ 0x8000
	if p.Upstream {
		bw |= 0x8000
	}
	be.PutUint16(b[10:], bw)
	be.PutUint16(b[12:], p.TestPort)
	b[14] = p.Modifier
	udpstpSeal(b[:], p.Auth, key)
	return b
}

// UDPSTPSetupAuth returns the authentication header of a Setup-shaped PDU before
// any verification, so the receiver can find the key and derive the connection's.
func UDPSTPSetupAuth(b []byte) (UDPSTPAuth, bool) {
	if !udpstpShape(b, UDPSTPSetupLen, UDPSTPSetupID) {
		return UDPSTPAuth{}, false
	}
	return udpstpAuth(b), true
}

// ParseUDPSTPSetup verifies b under key and decodes it. The version is the
// caller's to judge: a server answers a wrong one with the one it expects.
func ParseUDPSTPSetup(b, key []byte) (UDPSTPSetup, error) {
	if !udpstpShape(b, UDPSTPSetupLen, UDPSTPSetupID) || (b[8] != 1 && b[8] != 2) || !udpstpAuthentic(b, key) {
		return UDPSTPSetup{}, ErrUDPSTP
	}
	be := binary.BigEndian
	bw := be.Uint16(b[10:])
	return UDPSTPSetup{
		Version: be.Uint16(b[2:]), Response: b[8] == 2, Result: b[9],
		McIndex: b[4], McCount: b[5], McIdent: be.Uint16(b[6:]),
		Upstream: bw&0x8000 != 0, MaxMbps: bw &^ 0x8000,
		TestPort: be.Uint16(b[12:]), Modifier: b[14], Auth: udpstpAuth(b),
	}, nil
}

// UDPSTPNull is the Null Request a server sends from its test port after a Setup
// Response, to open its own firewall for the client. It has no answer.
type UDPSTPNull struct{ Auth UDPSTPAuth }

// Marshal returns the PDU signed with the server's key.
func (p UDPSTPNull) Marshal(key []byte) [UDPSTPNullLen]byte {
	var b [UDPSTPNullLen]byte
	binary.BigEndian.PutUint16(b[0:], UDPSTPNullID)
	binary.BigEndian.PutUint16(b[2:], UDPSTPVersion)
	b[4] = 1
	udpstpSeal(b[:], p.Auth, key)
	return b
}

// ParseUDPSTPNull verifies b under the server's key and decodes it.
func ParseUDPSTPNull(b, key []byte) (UDPSTPNull, error) {
	if !udpstpShape(b, UDPSTPNullLen, UDPSTPNullID) || !udpstpCurrent(b) || b[4] != 1 || !udpstpAuthentic(b, key) {
		return UDPSTPNull{}, ErrUDPSTP
	}
	return UDPSTPNull{Auth: udpstpAuth(b)}, nil
}

// UDPSTPRate is one row of sending parameters: two transmitters, each sending a
// burst of datagrams every interval, the second closing its burst with one more
// datagram of its own size. A zero interval is a transmitter not used.
type UDPSTPRate struct {
	Interval1 uint32 // microseconds
	Payload1  uint32 // UDP payload bytes of each datagram
	Burst1    uint32 // datagrams per interval
	Interval2 uint32
	Payload2  uint32
	Burst2    uint32
	Addon2    uint32 // UDP payload bytes of the closing datagram; 0: none
}

func (r UDPSTPRate) put(b []byte) {
	for i, v := range [...]uint32{r.Interval1, r.Payload1, r.Burst1, r.Interval2, r.Payload2, r.Burst2, r.Addon2} {
		binary.BigEndian.PutUint32(b[4*i:], v)
	}
}

func udpstpRate(b []byte) UDPSTPRate {
	v := func(i int) uint32 { return binary.BigEndian.Uint32(b[4*i:]) }
	return UDPSTPRate{v(0), v(1), v(2), v(3), v(4), v(5), v(6)}
}

// UDPSTPActivation is a Test Activation Request or Response. A response carries the
// parameters the test will use, which the server may have changed.
type UDPSTPActivation struct {
	Command        uint8  // UDPSTPUpstream or UDPSTPDownstream
	Result         uint8  // UDPSTPActivation…; 0 in a request
	LowThresh      uint16 // delay variation below which the rate goes up, ms
	UpperThresh    uint16 // delay variation above which it comes down, ms
	TrialInt       uint16 // feedback interval, ms
	TestIntTime    uint16 // test duration, s
	DSCPECN        uint8
	Index          uint16 // fixed or starting row of the server's table, or UDPSTPDefaultIndex
	UseOneWayDelay bool   // judge delay by one-way variation, not round-trip
	HighSpeedDelta uint8  // rows a fast step moves
	SlowAdjThresh  uint16 // consecutive bad feedbacks that confirm congestion
	SeqErrThresh   uint16 // sequence errors a feedback interval may have
	IgnoreOooDup   bool   // only loss counts as a sequence error
	Modifier       uint8  // UDPSTPStartIndex, UDPSTPRandomPayload
	Algorithm      uint8
	Rate           UDPSTPRate // what the client sends first, in an upstream response
	SubIntPeriod   uint16     // sub-interval, ms
	Auth           UDPSTPAuth
}

// Marshal returns the PDU signed with key: the client's for a request, the
// server's for a response.
func (p UDPSTPActivation) Marshal(key []byte) [UDPSTPActivationLen]byte {
	var b [UDPSTPActivationLen]byte
	be := binary.BigEndian
	be.PutUint16(b[0:], UDPSTPActivationID)
	be.PutUint16(b[2:], UDPSTPVersion)
	b[4], b[5] = p.Command, p.Result
	be.PutUint16(b[6:], p.LowThresh)
	be.PutUint16(b[8:], p.UpperThresh)
	be.PutUint16(b[10:], p.TrialInt)
	be.PutUint16(b[12:], p.TestIntTime)
	b[15] = p.DSCPECN
	be.PutUint16(b[16:], p.Index)
	b[18], b[19] = boolByte(p.UseOneWayDelay), p.HighSpeedDelta
	be.PutUint16(b[20:], p.SlowAdjThresh)
	be.PutUint16(b[22:], p.SeqErrThresh)
	b[24], b[25], b[26] = boolByte(p.IgnoreOooDup), p.Modifier, p.Algorithm
	p.Rate.put(b[28:])
	be.PutUint16(b[56:], p.SubIntPeriod)
	udpstpSeal(b[:], p.Auth, key)
	return b
}

// ParseUDPSTPActivation verifies b under key and decodes it.
func ParseUDPSTPActivation(b, key []byte) (UDPSTPActivation, error) {
	if !udpstpShape(b, UDPSTPActivationLen, UDPSTPActivationID) || !udpstpCurrent(b) || !udpstpAuthentic(b, key) {
		return UDPSTPActivation{}, ErrUDPSTP
	}
	be := binary.BigEndian
	return UDPSTPActivation{
		Command: b[4], Result: b[5],
		LowThresh: be.Uint16(b[6:]), UpperThresh: be.Uint16(b[8:]),
		TrialInt: be.Uint16(b[10:]), TestIntTime: be.Uint16(b[12:]),
		DSCPECN: b[15], Index: be.Uint16(b[16:]),
		UseOneWayDelay: b[18] != 0, HighSpeedDelta: b[19],
		SlowAdjThresh: be.Uint16(b[20:]), SeqErrThresh: be.Uint16(b[22:]),
		IgnoreOooDup: b[24] != 0, Modifier: b[25], Algorithm: b[26],
		Rate: udpstpRate(b[28:]), SubIntPeriod: be.Uint16(b[56:]), Auth: udpstpAuth(b),
	}, nil
}

// UDPSTPLoad is the header of a Load PDU. It carries no digest.
type UDPSTPLoad struct {
	Action     uint8 // UDPSTPTest or UDPSTPStop2
	RxStopped  bool  // the sender has received nothing for a while
	Seq        uint32
	Size       uint16     // the datagram's UDP payload, this header included
	StatusLost uint16     // Status PDUs the sender found missing
	StatusTime UDPSTPTime // the send time in the last Status PDU received
	Time       UDPSTPTime // when this PDU was sent
	HeldMs     uint16     // how long StatusTime waited at the sender before this PDU
}

// Put writes the header into b, which must hold UDPSTPLoadLen bytes.
func (p UDPSTPLoad) Put(b []byte) {
	be := binary.BigEndian
	be.PutUint16(b[0:], UDPSTPLoadID)
	b[2], b[3] = p.Action, boolByte(p.RxStopped)
	be.PutUint32(b[4:], p.Seq)
	be.PutUint16(b[8:], p.Size)
	be.PutUint16(b[10:], p.StatusLost)
	be.PutUint32(b[12:], p.StatusTime.Sec)
	be.PutUint32(b[16:], p.StatusTime.Nsec)
	be.PutUint32(b[20:], p.Time.Sec)
	be.PutUint32(b[24:], p.Time.Nsec)
	be.PutUint16(b[28:], p.HeldMs)
	b[30], b[31] = 0, 0
}

// ParseUDPSTPLoad decodes the header of a datagram at least that long.
func ParseUDPSTPLoad(b []byte) (UDPSTPLoad, error) {
	if len(b) < UDPSTPLoadLen || binary.BigEndian.Uint16(b) != UDPSTPLoadID || b[2] > UDPSTPStop2 {
		return UDPSTPLoad{}, ErrUDPSTP
	}
	be := binary.BigEndian
	return UDPSTPLoad{
		Action: b[2], RxStopped: b[3] != 0, Seq: be.Uint32(b[4:]),
		Size: be.Uint16(b[8:]), StatusLost: be.Uint16(b[10:]),
		StatusTime: UDPSTPTime{be.Uint32(b[12:]), be.Uint32(b[16:])},
		Time:       UDPSTPTime{be.Uint32(b[20:]), be.Uint32(b[24:])},
		HeldMs:     be.Uint16(b[28:]),
	}, nil
}

// UDPSTPCounts are what a receiver saw over a trial interval or a sub-interval.
// Delay variation is each Load PDU's one-way delay above the test's minimum.
type UDPSTPCounts struct {
	Lost, Reordered, Duplicated uint32
	DelayVarMin, DelayVarMax    uint32 // ms
	DelayVarSum, DelayVarCount  uint32 // ms and samples: the mean is their quotient
}

// UDPSTPSubInterval is a completed sub-interval as a Status PDU reports it.
type UDPSTPSubInterval struct {
	Datagrams uint32
	Bytes     uint64 // UDP payload bytes received
	Micros    uint32 // its exact duration
	Counts    UDPSTPCounts
	RTTVarMin uint32 // round-trip variation samples, ms
	RTTVarMax uint32
	AccumMs   uint32 // test time up to its end
}

// UDPSTPStatus is the feedback a Load PDU receiver sends every trial interval. From
// a server it also carries the rate the client must send at next.
type UDPSTPStatus struct {
	Action        uint8
	RxStopped     bool
	Seq           uint32
	Rate          UDPSTPRate
	SubIntSeq     uint32 // which sub-interval SubInt is, from 1
	SubInt        UDPSTPSubInterval
	Trial         UDPSTPCounts // the trial interval this PDU ends
	ClockDeltaMin int32        // least receive time minus send time so far, ms
	RTTMin        uint32       // least round trip so far, ms, or UDPSTPNoDelay
	RTTVarSample  uint32       // the latest round trip above RTTMin, ms, or UDPSTPNoDelay
	DelayMinUpd   bool         // a minimum changed in this trial interval
	TrialMicros   uint32
	TrialDatagram uint32
	TrialBytes    uint32
	Time          UDPSTPTime // when this PDU was sent
	Auth          UDPSTPAuth // Mode alone unless Status PDUs are authenticated
}

// Marshal returns the PDU, signed with key when key is not nil. Without a key the
// time and key ID stay zero, as the protocol asks of unauthenticated Status PDUs.
func (p UDPSTPStatus) Marshal(key []byte) [UDPSTPStatusLen]byte {
	var b [UDPSTPStatusLen]byte
	be := binary.BigEndian
	be.PutUint16(b[0:], UDPSTPStatusID)
	b[2], b[3] = p.Action, boolByte(p.RxStopped)
	be.PutUint32(b[4:], p.Seq)
	p.Rate.put(b[8:])
	be.PutUint32(b[36:], p.SubIntSeq)
	s := p.SubInt
	be.PutUint32(b[40:], s.Datagrams)
	be.PutUint64(b[44:], s.Bytes)
	be.PutUint32(b[52:], s.Micros)
	s.Counts.put(b[56:])
	be.PutUint32(b[84:], s.RTTVarMin)
	be.PutUint32(b[88:], s.RTTVarMax)
	be.PutUint32(b[92:], s.AccumMs)
	be.PutUint32(b[96:], p.Trial.Lost)
	be.PutUint32(b[100:], p.Trial.Reordered)
	be.PutUint32(b[104:], p.Trial.Duplicated)
	be.PutUint32(b[108:], uint32(p.ClockDeltaMin))
	be.PutUint32(b[112:], p.Trial.DelayVarMin)
	be.PutUint32(b[116:], p.Trial.DelayVarMax)
	be.PutUint32(b[120:], p.Trial.DelayVarSum)
	be.PutUint32(b[124:], p.Trial.DelayVarCount)
	be.PutUint32(b[128:], p.RTTMin)
	be.PutUint32(b[132:], p.RTTVarSample)
	b[136] = boolByte(p.DelayMinUpd)
	be.PutUint32(b[140:], p.TrialMicros)
	be.PutUint32(b[144:], p.TrialDatagram)
	be.PutUint32(b[148:], p.TrialBytes)
	be.PutUint32(b[152:], p.Time.Sec)
	be.PutUint32(b[156:], p.Time.Nsec)
	if key == nil {
		b[UDPSTPStatusLen-udpstpAuthLen] = p.Auth.Mode
		return b
	}
	udpstpSeal(b[:], p.Auth, key)
	return b
}

// ParseUDPSTPStatus decodes b, verifying it under key when key is not nil. Without
// a key only Auth.Mode is read: the reference implementation keeps counters of its
// own where the other authentication fields are.
func ParseUDPSTPStatus(b, key []byte) (UDPSTPStatus, error) {
	if !udpstpShape(b, UDPSTPStatusLen, UDPSTPStatusID) || b[2] > UDPSTPStop2 || (key != nil && !udpstpAuthentic(b, key)) {
		return UDPSTPStatus{}, ErrUDPSTP
	}
	be := binary.BigEndian
	p := UDPSTPStatus{
		Action: b[2], RxStopped: b[3] != 0, Seq: be.Uint32(b[4:]),
		Rate: udpstpRate(b[8:]), SubIntSeq: be.Uint32(b[36:]),
		SubInt: UDPSTPSubInterval{
			Datagrams: be.Uint32(b[40:]), Bytes: be.Uint64(b[44:]), Micros: be.Uint32(b[52:]),
			Counts:    udpstpCounts(b[56:]),
			RTTVarMin: be.Uint32(b[84:]), RTTVarMax: be.Uint32(b[88:]), AccumMs: be.Uint32(b[92:]),
		},
		Trial: UDPSTPCounts{
			Lost: be.Uint32(b[96:]), Reordered: be.Uint32(b[100:]), Duplicated: be.Uint32(b[104:]),
			DelayVarMin: be.Uint32(b[112:]), DelayVarMax: be.Uint32(b[116:]),
			DelayVarSum: be.Uint32(b[120:]), DelayVarCount: be.Uint32(b[124:]),
		},
		ClockDeltaMin: int32(be.Uint32(b[108:])),
		RTTMin:        be.Uint32(b[128:]), RTTVarSample: be.Uint32(b[132:]),
		DelayMinUpd: b[136] != 0, TrialMicros: be.Uint32(b[140:]),
		TrialDatagram: be.Uint32(b[144:]), TrialBytes: be.Uint32(b[148:]),
		Time: UDPSTPTime{be.Uint32(b[152:]), be.Uint32(b[156:])},
		Auth: UDPSTPAuth{Mode: b[UDPSTPStatusLen-udpstpAuthLen]},
	}
	if key != nil {
		p.Auth = udpstpAuth(b)
	}
	return p, nil
}

// put writes the seven counters as a sub-interval has them, 28 bytes in a row.
func (c UDPSTPCounts) put(b []byte) {
	for i, v := range [...]uint32{c.Lost, c.Reordered, c.Duplicated, c.DelayVarMin, c.DelayVarMax, c.DelayVarSum, c.DelayVarCount} {
		binary.BigEndian.PutUint32(b[4*i:], v)
	}
}

func udpstpCounts(b []byte) UDPSTPCounts {
	v := func(i int) uint32 { return binary.BigEndian.Uint32(b[4*i:]) }
	return UDPSTPCounts{v(0), v(1), v(2), v(3), v(4), v(5), v(6)}
}

func boolByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// UDPSTPID is the PDU ID b starts with, or 0 when b is too short to have one.
func UDPSTPID(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func udpstpShape(b []byte, length int, id uint16) bool {
	return len(b) == length && binary.BigEndian.Uint16(b) == id
}

func udpstpCurrent(b []byte) bool { return binary.BigEndian.Uint16(b[2:]) == UDPSTPVersion }

func udpstpAuth(b []byte) UDPSTPAuth {
	t := b[len(b)-udpstpAuthLen:]
	return UDPSTPAuth{Mode: t[0], UnixTime: binary.BigEndian.Uint32(t[1:]), KeyID: t[37]}
}

// udpstpSeal writes a into the end of the PDU b, then the digest: HMAC-SHA-256
// under key over all of b with the digest and the checksum zero.
func udpstpSeal(b []byte, a UDPSTPAuth, key []byte) {
	t := b[len(b)-udpstpAuthLen:]
	clear(t)
	t[0], t[37] = a.Mode, a.KeyID
	binary.BigEndian.PutUint32(t[1:], a.UnixTime)
	h := hmac.New(sha256.New, key)
	h.Write(b)
	copy(t[5:37], h.Sum(nil))
}

func udpstpAuthentic(b, key []byte) bool {
	var c [UDPSTPStatusLen]byte // the longest PDU
	n := copy(c[:], b)
	t := c[n-udpstpAuthLen : n]
	clear(t[5:37])
	t[39], t[40] = 0, 0
	h := hmac.New(sha256.New, key)
	h.Write(c[:n])
	return hmac.Equal(b[len(b)-udpstpAuthLen+5:len(b)-udpstpAuthLen+37], h.Sum(nil))
}
