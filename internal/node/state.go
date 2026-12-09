package node

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/privfile"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

const (
	keyFile     = "key.pem"
	certFile    = "cert.pem"
	invitesFile = "invites.json"
	// usageFile holds the load granted per invite on the current UTC day, so a
	// restart does not grant the day's allowance again.
	usageFile = "usage.json"
)

// DefaultStateDir is where a node keeps its key and invites unless told otherwise.
func DefaultStateDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return filepath.Join(".", "connverifier-node")
	}
	return filepath.Join(dir, "connverifier", "node")
}

// InviteLimits cap what one invite's holder may be granted.
type InviteLimits struct {
	MaxSessions     int `json:"max_sessions"`
	MaxConnections  int `json:"max_connections"`
	MaxDialRate     int `json:"max_dial_rate"`
	MaxDurationS    int `json:"max_duration_s"`
	MaxIdleTimeoutS int `json:"max_idle_timeout_s"`
	MaxStampRate    int `json:"max_stamp_rate"` // 0: no STAMP, as for invites made before it existed
	// Load budgets count body bytes in both directions; MaxLoadBytes 0 means no
	// load, as for invites made before it existed.
	MaxLoadBytes       int64 `json:"max_load_bytes"`
	MaxLoadBytesPerDay int64 `json:"max_load_bytes_per_day"`
	MaxLoadConnections int   `json:"max_load_connections"`
	MaxPortRate        int   `json:"max_port_rate"` // 0: no port checks, as for invites made before them
}

// DefaultInviteLimits are the per-invite caps when invite create is not told others.
// A session's load bytes let a 1 Gbit/s path run all four phase directions for the
// whole 20 s; a day holds ten such sessions.
var DefaultInviteLimits = InviteLimits{
	MaxSessions: 2, MaxConnections: 20000, MaxDialRate: 1000,
	MaxDurationS: 24 * 3600, MaxIdleTimeoutS: 3600, MaxStampRate: 100,
	MaxLoadBytes: 10_000_000_000, MaxLoadBytesPerDay: 100_000_000_000, MaxLoadConnections: 48,
	MaxPortRate: 500,
}

func (l InviteLimits) Validate() error {
	switch {
	case l.MaxSessions < 1:
		return i18n.Errorf("config.node.invite_sessions", nil)
	case l.MaxConnections < 1 || l.MaxConnections > protocol.MaxConnections:
		return i18n.Errorf("config.node.invite_connections", map[string]any{"max": protocol.MaxConnections})
	case l.MaxDialRate < 1 || l.MaxDialRate > protocol.MaxDialRate:
		return i18n.Errorf("config.node.invite_dial_rate", map[string]any{"max": protocol.MaxDialRate})
	case l.MaxDurationS < 1 || l.MaxDurationS > protocol.MaxDurationS:
		return i18n.Errorf("config.node.invite_duration", map[string]any{"max": protocol.MaxDurationS})
	case l.MaxIdleTimeoutS < 1 || l.MaxIdleTimeoutS > protocol.MaxIdleTimeoutS:
		return i18n.Errorf("config.node.invite_idle", map[string]any{"max": protocol.MaxIdleTimeoutS})
	case l.MaxStampRate < 0 || l.MaxStampRate > protocol.MaxStampRate:
		return i18n.Errorf("config.node.invite_stamp_rate", map[string]any{"max": protocol.MaxStampRate})
	case l.MaxLoadBytes < 0 || l.MaxLoadBytes > protocol.MaxLoadBytes:
		return i18n.Errorf("config.node.invite_load_bytes", map[string]any{"max": int64(protocol.MaxLoadBytes)})
	case l.MaxLoadBytes > 0 && l.MaxLoadBytesPerDay < 1:
		return i18n.Errorf("config.node.invite_daily_bytes", nil)
	case l.MaxLoadBytes > 0 && (l.MaxLoadConnections < 1 || l.MaxLoadConnections > protocol.MaxLoadConns):
		return i18n.Errorf("config.node.invite_load_connections", map[string]any{"max": protocol.MaxLoadConns})
	case l.MaxPortRate < 0 || l.MaxPortRate > protocol.MaxPortRate:
		return i18n.Errorf("config.node.invite_port_rate", map[string]any{"max": protocol.MaxPortRate})
	}
	return nil
}

// InviteRecord is what the node keeps of an invite: never the token, only its hash.
type InviteRecord struct {
	Label       string       `json:"label"`
	TokenSHA256 string       `json:"token_sha256"`
	Created     time.Time    `json:"created"`
	Limits      InviteLimits `json:"limits"`
}

type invitesDoc struct {
	Invites []InviteRecord `json:"invites"`
}

func tokenHash(token []byte) string {
	sum := sha256.Sum256(token)
	return hex.EncodeToString(sum[:])
}

// LoadIdentity returns the node's key and certificate, creating them on first use.
func LoadIdentity(dir string) (tls.Certificate, error) {
	if err := privfile.EnsureDir(dir); err != nil {
		return tls.Certificate{}, err
	}
	keyPath, certPath := filepath.Join(dir, keyFile), filepath.Join(dir, certFile)
	if _, err := os.Stat(keyPath); errors.Is(err, fs.ErrNotExist) {
		return newIdentity(keyPath, certPath)
	}
	if err := privfile.Check(keyPath); err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("load node identity: %w", err)
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return tls.Certificate{}, err
		}
	}
	return cert, nil
}

func newIdentity(keyPath, certPath string) (tls.Certificate, error) {
	cert, err := protocol.NewIdentity(time.Now())
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := privfile.Write(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	if err := privfile.Write(certPath, certPEM); err != nil {
		return tls.Certificate{}, err
	}
	return cert, nil
}

// loadInvites reads the invite list; a missing file is an empty list.
func loadInvites(dir string) ([]InviteRecord, error) {
	path := filepath.Join(dir, invitesFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := privfile.Check(path); err != nil {
		return nil, err
	}
	var doc invitesDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return doc.Invites, nil
}

type usageDoc struct {
	Day  time.Time        `json:"day"`  // a UTC midnight
	Used map[string]int64 `json:"used"` // load bytes granted, by invite token hash
}

// loadUsage reads what each invite was granted on day; a missing file, or one
// from another day, is nothing granted.
func loadUsage(path string, day time.Time) (map[string]int64, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := privfile.Check(path); err != nil {
		return nil, err
	}
	var doc usageDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !doc.Day.Equal(day) {
		return nil, nil
	}
	return doc.Used, nil
}

func saveUsage(path string, day time.Time, used map[string]int64) error {
	data, err := json.Marshal(usageDoc{Day: day, Used: used})
	if err != nil {
		return err
	}
	return privfile.Write(path, append(data, '\n'))
}

// inviteList is the invite list as last read and the file it was read from.
type inviteList struct {
	mu      sync.Mutex
	info    fs.FileInfo
	invites []InviteRecord
}

// get returns the invite list in dir, read again when its file changed, so a
// revocation takes effect for the next session. The list is shared: read only.
func (l *inviteList) get(dir string) ([]InviteRecord, error) {
	info, err := os.Stat(filepath.Join(dir, invitesFile))
	if err != nil {
		return loadInvites(dir) // missing is an empty list
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.info == nil || !unchanged(l.info, info) {
		invites, err := loadInvites(dir)
		if err != nil {
			return nil, err
		}
		l.info, l.invites = info, invites
	}
	return l.invites, nil
}

// unchanged reports whether b is the file a was: saveInvites replaces the file
// with a new one, and a chmod changes its mode, which loadInvites checks.
func unchanged(a, b fs.FileInfo) bool {
	return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size() && a.Mode() == b.Mode()
}

func saveInvites(dir string, invites []InviteRecord) error {
	data, err := json.MarshalIndent(invitesDoc{Invites: invites}, "", "  ")
	if err != nil {
		return err
	}
	return privfile.Write(filepath.Join(dir, invitesFile), append(data, '\n'))
}

// CreateInvite adds an invite under label and returns the invite string's
// contents. The token exists only in the returned value; the node keeps its hash.
func CreateInvite(dir, label string, addrs []string, udpPort int, limits InviteLimits) (protocol.Invite, error) {
	if err := limits.Validate(); err != nil {
		return protocol.Invite{}, err
	}
	cert, err := LoadIdentity(dir)
	if err != nil {
		return protocol.Invite{}, err
	}
	inv := protocol.Invite{Label: label, Addrs: addrs, Pin: protocol.Pin(cert.Leaf), UDPPort: udpPort}
	if _, err := rand.Read(inv.Token[:]); err != nil {
		return protocol.Invite{}, err
	}
	if err := inv.Validate(); err != nil {
		return protocol.Invite{}, err
	}
	invites, err := loadInvites(dir)
	if err != nil {
		return protocol.Invite{}, err
	}
	for _, r := range invites {
		if r.Label == label {
			return protocol.Invite{}, i18n.Errorf("config.node.invite_exists", map[string]any{"label": strconv.Quote(label)})
		}
	}
	invites = append(invites, InviteRecord{
		Label: label, TokenSHA256: tokenHash(inv.Token[:]), Created: time.Now().UTC(), Limits: limits,
	})
	if err := saveInvites(dir, invites); err != nil {
		return protocol.Invite{}, err
	}
	return inv, nil
}

// ListInvites returns the node's invites.
func ListInvites(dir string) ([]InviteRecord, error) { return loadInvites(dir) }

// RevokeInvite deletes the invite labelled label. Sessions it already holds run
// to their end; no new session can be created with it.
func RevokeInvite(dir, label string) error {
	invites, err := loadInvites(dir)
	if err != nil {
		return err
	}
	for i, r := range invites {
		if r.Label == label {
			return saveInvites(dir, append(invites[:i], invites[i+1:]...))
		}
	}
	return i18n.Errorf("config.node.invite_missing", map[string]any{"label": strconv.Quote(label)})
}
