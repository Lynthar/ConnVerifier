package portmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
)

const (
	upnpUnicastWait   = time.Second     // UDA 1.1 §1.3.3: a unicast search is answered within a second
	upnpMulticastWait = 2 * time.Second // MX 1, and the answer's way back
	upnpHTTPTimeout   = 3 * time.Second
	upnpMaxBody       = 64 << 10
	igdSearch         = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
)

// askUPnP searches for the gateway's Internet Gateway Device and asks it for its
// outside address. The search goes to the gateway alone first; UPnP devices older
// than UDA 1.1 need not answer that, so one multicast search on this link follows
// when it does not. Only answers from the gateway's address are taken, and only a
// description on the gateway's address is fetched.
func askUPnP(ctx context.Context, gw netip.Addr, p ports) (state string, ext netip.Addr) {
	loc, ok := search(ctx, gw, p)
	if !ok {
		return silent, netip.Addr{}
	}
	ext, err := externalAddress(ctx, gw, loc)
	if err != nil || !ext.Is4() || ext.IsUnspecified() { // a router without one may say 0.0.0.0
		return refused, netip.Addr{}
	}
	return answered, ext
}

func searchRequest(host string, mx bool) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nST: %s\r\n", host, igdSearch)
	if mx {
		b.WriteString("MX: 1\r\n")
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

// search returns the LOCATION of the gateway's answer.
func search(ctx context.Context, gw netip.Addr, p ports) (*url.URL, bool) {
	pc, err := netx.ListenPacket(ctx, "0.0.0.0:0")
	if err != nil {
		return nil, false
	}
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { pc.SetReadDeadline(time.Now()) })
	defer stop()
	unicast := netip.AddrPortFrom(gw, p.ssdp)
	for _, round := range []struct {
		to   netip.AddrPort
		mx   bool
		wait time.Duration
	}{{unicast, false, upnpUnicastWait}, {p.multicast, true, upnpMulticastWait}} {
		if _, err := pc.WriteTo(searchRequest(round.to.String(), round.mx), net.UDPAddrFromAddrPort(round.to)); err != nil {
			continue
		}
		pc.SetReadDeadline(time.Now().Add(round.wait))
		if loc, ok := readAnswer(pc, gw); ok {
			return loc, true
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, false
}

func readAnswer(pc net.PacketConn, gw netip.Addr) (*url.URL, bool) {
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
			return nil, false
		}
		if err != nil {
			continue
		}
		src, err := netip.ParseAddrPort(from.String())
		if err != nil || src.Addr().Unmap() != gw {
			continue // another device on the link answered the multicast search
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(buf[:n])), nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || loc.Scheme != "http" || !onGateway(loc, gw) {
			continue
		}
		return loc, true
	}
}

func onGateway(u *url.URL, gw netip.Addr) bool {
	host, err := netip.ParseAddr(u.Hostname())
	return err == nil && host.Unmap() == gw
}

// client fetches only from the gateway: no proxy, no redirect.
func client(gw netip.Addr) *http.Client {
	d := netx.Dialer(upnpHTTPTimeout, 0)
	return &http.Client{
		Timeout: upnpHTTPTimeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				ap, err := netip.ParseAddrPort(address)
				if err != nil || ap.Addr().Unmap() != gw {
					return nil, fmt.Errorf("not the gateway: %s", address)
				}
				return d.DialContext(ctx, network, address)
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// description is the part of a device description that names its services.
type description struct {
	URLBase string    `xml:"URLBase"`
	Service []service `xml:"device>deviceList>device>deviceList>device>serviceList>service"`
}

type service struct {
	Type    string `xml:"serviceType"`
	Control string `xml:"controlURL"`
}

// externalAddress reads the description at loc and calls GetExternalIPAddress on
// its WANIPConnection or WANPPPConnection service, an action that changes nothing.
func externalAddress(ctx context.Context, gw netip.Addr, loc *url.URL) (netip.Addr, error) {
	hc := client(gw)
	body, err := get(ctx, hc, http.MethodGet, loc.String(), nil, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	var d description
	if err := xml.Unmarshal(body, &d); err != nil {
		return netip.Addr{}, err
	}
	base := loc
	if d.URLBase != "" {
		if b, err := url.Parse(d.URLBase); err == nil {
			base = b
		}
	}
	for _, s := range d.Service {
		if !strings.Contains(s.Type, ":WANIPConnection:") && !strings.Contains(s.Type, ":WANPPPConnection:") {
			continue
		}
		ctl, err := base.Parse(s.Control)
		if err != nil || !onGateway(ctl, gw) {
			continue
		}
		envelope := `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" ` +
			`s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>` +
			`<u:GetExternalIPAddress xmlns:u="` + s.Type + `"/></s:Body></s:Envelope>`
		header := http.Header{
			"Content-Type": {`text/xml; charset="utf-8"`},
			"Soapaction":   {`"` + s.Type + `#GetExternalIPAddress"`},
		}
		resp, err := get(ctx, hc, http.MethodPost, ctl.String(), header, []byte(envelope))
		if err != nil {
			return netip.Addr{}, err
		}
		var r struct {
			Addr string `xml:"Body>GetExternalIPAddressResponse>NewExternalIPAddress"`
		}
		if err := xml.Unmarshal(resp, &r); err != nil {
			return netip.Addr{}, err
		}
		return netip.ParseAddr(strings.TrimSpace(r.Addr))
	}
	return netip.Addr{}, errors.New("no WAN connection service")
}

func get(ctx context.Context, hc *http.Client, method, u string, header http.Header, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, upnpMaxBody+1))
	if err == nil && len(b) > upnpMaxBody {
		err = errors.New("response too large")
	}
	return b, err
}
