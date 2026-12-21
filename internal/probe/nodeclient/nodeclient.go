// Package nodeclient opens and ends sessions on a node over its HTTPS control
// plane, for every check that runs against one.
package nodeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// InviteEnv names the variable read when -node is not given; an invite there stays
// out of shell history and process listings.
const InviteEnv = "CONNVERIFIER_NODE"

// ErrNoInvite is ResolveInvite's answer when neither -node nor InviteEnv is set.
var ErrNoInvite = i18n.Errorf("config.nodeclient.no_invite", map[string]any{"env": InviteEnv})

// ResolveInvite reads a -node value: an invite, @FILE holding one, or empty for
// the InviteEnv variable.
func ResolveInvite(s string) (protocol.Invite, error) {
	if s == "" {
		s = os.Getenv(InviteEnv)
	}
	if s == "" {
		return protocol.Invite{}, ErrNoInvite
	}
	if path, ok := strings.CutPrefix(s, "@"); ok {
		data, err := os.ReadFile(path)
		if err != nil {
			return protocol.Invite{}, err
		}
		s = string(data)
	}
	return protocol.ParseInvite(s)
}

// endTimeout bounds ending a session; it runs after the run's context has ended.
const endTimeout = 5 * time.Second

// DialFunc opens a connection; checks pass netx's dialer, tests an in-memory one.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// controlClient talks to one node address over HTTPS. Its connections come from
// the run's dialer, its TLS trusts only the invite's pin, and it follows no
// redirects and no proxy: a node cannot send the client anywhere else.
type controlClient struct {
	http  *http.Client
	tr    *http.Transport
	base  string
	token string
}

func newControl(addr string, inv protocol.Invite, dial DialFunc, timeout time.Duration) *controlClient {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, addr)
		},
		TLSClientConfig:        protocol.ClientTLS(inv.Pin),
		ForceAttemptHTTP2:      true,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 8 << 10,
		DisableCompression:     true,
	}
	return &controlClient{
		http: &http.Client{
			Transport:     tr,
			Timeout:       2 * timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		tr:    tr,
		base:  "https://" + addr,
		token: protocol.EncodeID(inv.Token[:]),
	}
}

func (c *controlClient) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.http.Do(req)
}

func (c *controlClient) close() { c.tr.CloseIdleConnections() }

// refusal reads a non-success response as the node's ErrorResponse; a body that
// does not decode still yields the HTTP status as the reason.
func refusal(resp *http.Response) *protocol.ErrorResponse {
	var e protocol.ErrorResponse
	if protocol.DecodeJSON(resp.Body, &e) != nil {
		e = protocol.ErrorResponse{Reason: fmt.Sprintf("http_%d", resp.StatusCode)}
	}
	return &e
}

// Session is a granted session on one node address. Local is this host's end of
// the connection the session was opened over, zero when it was not a TCP one.
type Session struct {
	Addr    string // the invite address that answered
	Resp    protocol.SessionResponse
	ID      [16]byte
	Secret  []byte
	Created time.Time
	Local   netip.AddrPort
	ctl     *controlClient
}

// Error kinds: why no session was granted.
const (
	KindUnreachable = "unreachable"
	KindIdentity    = "identity"
	KindRefused     = "refused"
	KindBusy        = "busy"
)

// Error explains why no session was granted; Kind selects the message.
type Error struct {
	Kind    string
	Refusal *protocol.ErrorResponse
	Err     error
}

func (e *Error) Error() string {
	if e.Refusal != nil {
		return e.Kind + ": " + e.Refusal.Reason
	}
	return e.Kind + ": " + e.Err.Error()
}

// Open asks each invite address in turn until one answers. A key that does not
// match the pin stops the search at once: that node is not the one invited.
func Open(ctx context.Context, inv protocol.Invite, dial DialFunc, timeout time.Duration, version string, req protocol.SessionRequest) (*Session, error) {
	req.Client = protocol.ClientInfo{Name: "connverifier", Version: version}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var last error
	for _, addr := range inv.Addrs {
		var local netip.AddrPort
		ctl := newControl(addr, inv, func(ctx context.Context, network, address string) (net.Conn, error) {
			c, err := dial(ctx, network, address)
			if err == nil && !local.IsValid() {
				if la, ok := c.LocalAddr().(*net.TCPAddr); ok {
					ap := la.AddrPort()
					local = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				}
			}
			return c, err
		}, timeout)
		created := time.Now()
		resp, err := ctl.do(ctx, http.MethodPost, protocol.PathSessions, body)
		if err != nil {
			ctl.close()
			if errors.Is(err, protocol.ErrPinMismatch) {
				return nil, &Error{Kind: KindIdentity, Err: err}
			}
			last = err
			continue
		}
		s, serr := readSession(resp, addr, ctl, created)
		resp.Body.Close()
		if serr != nil {
			ctl.close()
			return nil, serr
		}
		s.Local = local
		return s, nil
	}
	return nil, &Error{Kind: KindUnreachable, Err: last}
}

func readSession(resp *http.Response, addr string, ctl *controlClient, created time.Time) (*Session, error) {
	if resp.StatusCode != http.StatusCreated {
		r := refusal(resp)
		kind := KindRefused
		if r.Reason == protocol.ErrReasonBusy || r.Reason == protocol.ErrReasonQuota {
			kind = KindBusy
		}
		return nil, &Error{Kind: kind, Refusal: r}
	}
	s := &Session{Addr: addr, ctl: ctl, Created: created}
	if err := protocol.DecodeJSON(resp.Body, &s.Resp); err != nil {
		return nil, &Error{Kind: KindRefused, Err: err,
			Refusal: &protocol.ErrorResponse{Reason: protocol.ErrReasonBadRequest, Message: "unreadable session response"}}
	}
	s.ID, _ = s.Resp.ID()
	s.Secret, _ = s.Resp.SecretBytes()
	return s, nil
}

// End releases the session on the node and returns what the node reported, or
// nil. It uses its own deadline, so it still runs after the run's context ended.
func (s *Session) End() *protocol.SessionEnd {
	defer s.ctl.close()
	e, _ := s.end()
	return e
}

// EndWithin is End, asking again every endTimeout while the node cannot be
// reached, until wait has passed or ctx ends: a NAT whose table a check filled
// admits a new connection only as its mappings expire. err is the last failure.
func (s *Session) EndWithin(ctx context.Context, wait time.Duration) (*protocol.SessionEnd, error) {
	defer s.ctl.close()
	deadline := time.Now().Add(wait)
	for {
		e, err := s.end()
		if err == nil || ctx.Err() != nil || !time.Now().Add(endTimeout).Before(deadline) {
			return e, err
		}
		t := time.NewTimer(endTimeout)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, err
		case <-t.C:
		}
	}
}

// end asks the node once; err is set only when no answer came.
func (s *Session) end() (*protocol.SessionEnd, error) {
	ctx, cancel := context.WithTimeout(context.Background(), endTimeout)
	defer cancel()
	resp, err := s.ctl.do(ctx, http.MethodDelete, protocol.PathSessions+"/"+s.Resp.SessionID, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var e protocol.SessionEnd
	if resp.StatusCode != http.StatusOK || protocol.DecodeJSON(resp.Body, &e) != nil {
		return nil, nil
	}
	return &e, nil
}

// PortsSeen fetches the node's record of this session's UDP port probes,
// protocol.PortsSeenLen bytes.
func (s *Session) PortsSeen(ctx context.Context) ([]byte, error) {
	resp, err := s.ctl.do(ctx, http.MethodGet, protocol.PathSessions+"/"+s.Resp.SessionID+protocol.PortsSeen, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ports record: %s", refusal(resp).Reason)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, protocol.PortsSeenLen+1))
	if err != nil {
		return nil, err
	}
	if len(b) != protocol.PortsSeenLen {
		return nil, fmt.Errorf("ports record of %d bytes", len(b))
	}
	return b, nil
}

// Idle reads the node's idle-probe records and the source of this request.
// Each query opens its own connection so concurrent queries observe fresh routes.
func (s *Session) Idle(ctx context.Context) (protocol.IdleResponse, error) {
	s.ctl.close() // retire the session-opening connection before it goes stale
	ctl := *s.ctl
	client := *ctl.http
	ctl.tr = ctl.tr.Clone()
	client.Transport = ctl.tr
	ctl.http = &client
	defer ctl.close()
	var record protocol.IdleResponse
	resp, err := ctl.do(ctx, http.MethodGet, protocol.PathSessions+"/"+s.Resp.SessionID+protocol.IdlePath, nil)
	if err != nil {
		return record, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return record, fmt.Errorf("idle record: %s", refusal(resp).Reason)
	}
	err = protocol.DecodeJSONUpTo(resp.Body, &record, protocol.MaxIdleBody)
	return record, err
}

// callbackWait is how long the node may take to answer a callback: two
// connection attempts of 3 s each, toward a port that may not answer.
const callbackWait = 15 * time.Second

// Callback has the node connect back to this host's address, the one it sees,
// on port, and send the session's token over TCP and UDP; it answers once it has.
// It waits callbackWait for the answer, whatever the session's own timeout.
func (s *Session) Callback(ctx context.Context, port int) (protocol.CallbackResponse, error) {
	var out protocol.CallbackResponse
	body, _ := json.Marshal(protocol.CallbackRequest{Port: port})
	ctl := *s.ctl
	client := *ctl.http
	ctl.tr = ctl.tr.Clone()
	ctl.tr.ResponseHeaderTimeout = callbackWait
	client.Transport, client.Timeout = ctl.tr, callbackWait+ctl.tr.TLSHandshakeTimeout
	ctl.http = &client
	defer ctl.close()
	resp, err := ctl.do(ctx, http.MethodPost, protocol.PathSessions+"/"+s.Resp.SessionID+protocol.CallbackPath, body)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("callback: %s", refusal(resp).Reason)
	}
	err = protocol.DecodeJSON(resp.Body, &out)
	return out, err
}

// Failed records a check that never got a session: there is no measurement, so
// the status is ERROR, and the message names the cause.
func Failed(c *result.Check, e *Error) {
	c.Status = result.Error
	var m result.Message
	switch e.Kind {
	case KindIdentity:
		m.Key = "session.error.node_identity"
		m.Params = map[string]any{"addr": c.Path.Node}
	case KindUnreachable:
		m.Key = "session.error.node_unreachable"
		m.Params = map[string]any{"error": fmt.Sprint(e.Err)}
	case KindBusy:
		m.Key = "session.error.node_busy"
		m.Params = map[string]any{"reason": e.Refusal.Reason, "message": e.Refusal.Message, "retry_after_ms": e.Refusal.RetryAfterS * 1000}
	default:
		m.Key = "session.error.session_refused"
		m.Params = map[string]any{"reason": e.Refusal.Reason, "message": e.Refusal.Message}
	}
	c.Error = &m
}

// Load converts what the node reported about its load, or nil, for a result.
func Load(n *protocol.NodeInfo) *result.NodeLoad {
	if n == nil {
		return nil
	}
	l := n.Load
	return &result.NodeLoad{Sessions: l.Sessions, Connections: l.Connections, MaxConnections: l.MaxConnections, UptimeS: l.UptimeS}
}

// EndLoad is Load of what End returned.
func EndLoad(e *protocol.SessionEnd) *result.NodeLoad {
	if e == nil {
		return nil
	}
	return Load(&e.Node)
}

// Group is one address family's part of an invite: Invite holds that family's
// addresses only, as IP literals in the invite's order.
type Group struct {
	Family string
	Invite protocol.Invite
}

// Lookup resolves host to its addresses of network "ip", "ip4" or "ip6".
type Lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)

// Families splits inv by address family, IPv4 first. A host name counts in each
// family lookup finds addresses of; a family with none is left out, and err, the
// last lookup failure, is set only when every family is.
func Families(ctx context.Context, inv protocol.Invite, lookup Lookup) ([]Group, error) {
	addrs := map[string][]string{}
	add := func(family, a string) {
		if !slices.Contains(addrs[family], a) {
			addrs[family] = append(addrs[family], a)
		}
	}
	var last error
	for _, a := range inv.Addrs {
		if f := Family(a); f != "" {
			add(f, a)
			continue
		}
		host, port, _ := net.SplitHostPort(a) // a valid invite's addresses split
		for _, network := range []string{"ip4", "ip6"} {
			ips, err := lookup(ctx, network, host)
			if err == nil && len(ips) == 0 {
				err = fmt.Errorf("lookup %s: no %s address", host, network)
			}
			if err != nil {
				last = err
				continue
			}
			for _, ip := range ips {
				lit := net.JoinHostPort(ip.Unmap().String(), port)
				add(Family(lit), lit)
			}
		}
	}
	var groups []Group
	for _, f := range []string{"ipv4", "ipv6"} {
		if len(addrs[f]) > 0 {
			g := Group{Family: f, Invite: inv}
			g.Invite.Addrs = addrs[f]
			groups = append(groups, g)
		}
	}
	if len(groups) == 0 {
		return nil, last
	}
	return groups, nil
}

// Family is "ipv4" or "ipv6" for an IP-literal host:port, and "" for a host name.
func Family(hostPort string) string {
	ap, err := netip.ParseAddrPort(hostPort)
	switch {
	case err != nil:
		return ""
	case ap.Addr().Unmap().Is4():
		return "ipv4"
	}
	return "ipv6"
}
