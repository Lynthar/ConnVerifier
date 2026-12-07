package protocol

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
)

const (
	// InvitePrefix identifies an encoded invite, including in text that must hide it.
	InvitePrefix = "cvi1_"
	// MaxInviteLen bounds a pasted invite, prefix included.
	MaxInviteLen   = 2048
	maxInviteAddrs = 4
	maxLabelLen    = 64
)

// Invite carries a node's addresses, the pin of its key and an access token.
// It is a credential: never put it in results, logs or shared reports — use
// Label. String and GoString print only the label, so %v and %#v cannot leak it.
type Invite struct {
	Label   string
	Addrs   []string
	Pin     [32]byte
	Token   [32]byte
	UDPPort int // STAMP port on the same hosts as Addrs; 0 when the node offers none
}

type inviteJSON struct {
	Label   string   `json:"l"`
	Addrs   []string `json:"a"`
	Pin     string   `json:"p"`
	Token   string   `json:"t"`
	UDPPort int      `json:"u,omitempty"`
}

func (inv Invite) String() string   { return "invite " + strconv.Quote(inv.Label) }
func (inv Invite) GoString() string { return inv.String() }

// Encode returns the invite string to hand to a user.
func (inv Invite) Encode() string {
	data, _ := json.Marshal(inviteJSON{
		Label:   inv.Label,
		Addrs:   inv.Addrs,
		Pin:     base64.RawURLEncoding.EncodeToString(inv.Pin[:]),
		Token:   base64.RawURLEncoding.EncodeToString(inv.Token[:]),
		UDPPort: inv.UDPPort,
	})
	return InvitePrefix + base64.RawURLEncoding.EncodeToString(data)
}

// ParseInvite decodes and validates an invite string; surrounding whitespace from
// pasting is ignored. Unknown JSON fields are ignored so later versions can add
// optional ones.
func ParseInvite(s string) (Invite, error) {
	s = strings.TrimSpace(s)
	if len(s) > MaxInviteLen {
		return Invite{}, i18n.Errorf("config.protocol.invite_length", map[string]any{"max": MaxInviteLen})
	}
	body, ok := strings.CutPrefix(s, InvitePrefix)
	if !ok {
		return Invite{}, i18n.Errorf("config.protocol.invite_prefix", map[string]any{"prefix": strconv.Quote(InvitePrefix)})
	}
	data, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return Invite{}, i18n.Errorf("config.protocol.invite_data", map[string]any{"error": err})
	}
	var j inviteJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return Invite{}, i18n.Errorf("config.protocol.invite_data", map[string]any{"error": err})
	}
	inv := Invite{Label: j.Label, Addrs: j.Addrs, UDPPort: j.UDPPort}
	if err := decodeFixed(j.Pin, inv.Pin[:]); err != nil {
		return Invite{}, i18n.Errorf("config.protocol.invite_pin", map[string]any{"error": err})
	}
	if err := decodeFixed(j.Token, inv.Token[:]); err != nil {
		return Invite{}, i18n.Errorf("config.protocol.invite_token", map[string]any{"error": err})
	}
	if err := inv.Validate(); err != nil {
		return Invite{}, err
	}
	return inv, nil
}

// Validate checks the label and every address.
func (inv Invite) Validate() error {
	if err := ValidateLabel(inv.Label); err != nil {
		return err
	}
	if len(inv.Addrs) == 0 || len(inv.Addrs) > maxInviteAddrs {
		return i18n.Errorf("config.protocol.invite_addresses", map[string]any{"max": maxInviteAddrs, "count": len(inv.Addrs)})
	}
	for _, a := range inv.Addrs {
		if err := ValidateHostPort(a); err != nil {
			return err
		}
	}
	if inv.UDPPort < 0 || inv.UDPPort > 65535 {
		return i18n.Errorf("config.protocol.invite_udp_port", nil)
	}
	return nil
}

// UDPAddr is the STAMP address on the host of tcpAddr, one of inv.Addrs; ok is
// false when the invite names no UDP port.
func (inv Invite) UDPAddr(tcpAddr string) (addr string, ok bool) {
	host, _, err := net.SplitHostPort(tcpAddr)
	if err != nil || inv.UDPPort == 0 {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(inv.UDPPort)), true
}

// ValidateLabel accepts 1 to 64 bytes of printable UTF-8.
func ValidateLabel(l string) error {
	if l == "" || len(l) > maxLabelLen || !utf8.ValidString(l) {
		return i18n.Errorf("config.protocol.label", map[string]any{"max": maxLabelLen})
	}
	for _, r := range l {
		if unicode.IsControl(r) {
			return i18n.Errorf("config.protocol.label_control", nil)
		}
	}
	return nil
}

// ValidateHostPort accepts "host:port" where host is an IP literal or a DNS name.
func ValidateHostPort(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return i18n.Errorf("config.protocol.address", map[string]any{"addr": strconv.Quote(s), "error": err})
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return i18n.Errorf("config.protocol.port", map[string]any{"addr": strconv.Quote(s)})
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if !validHostname(host) {
		return i18n.Errorf("config.protocol.host", map[string]any{"addr": strconv.Quote(s)})
	}
	return nil
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// decodeFixed decodes unpadded base64url into dst, which it must fill exactly.
func decodeFixed(s string, dst []byte) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	if len(b) != len(dst) {
		return i18n.Errorf("config.protocol.decoded_length", map[string]any{"want": len(dst), "got": len(b)})
	}
	copy(dst, b)
	return nil
}
