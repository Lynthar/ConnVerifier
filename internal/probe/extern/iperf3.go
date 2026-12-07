package extern

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var iperf3 = tool{Iperf3ID, "iperf3", "iperf3", regexp.MustCompile(`(?m)^iperf (3(?:\.[0-9]+)+)\b`), 40 * time.Second}

// IperfServer is the host and optional port passed to the local iperf3 client.
type IperfServer struct{ host, port string }

func (s IperfServer) Host() string { return s.host }

func (s IperfServer) String() string {
	if s.host == "" {
		return ""
	}
	return net.JoinHostPort(s.host, cmp.Or(s.port, "5201"))
}

func (s *IperfServer) Set(addr string) error {
	if strings.ContainsFunc(addr, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return i18n.Errorf("config.extern.iperf_space", nil)
	}
	host, port := addr, ""
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		host = addr[1 : len(addr)-1]
	} else if _, err := netip.ParseAddr(addr); err != nil && strings.ContainsAny(addr, "[]:") {
		host, port, err = net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("%w: %w", i18n.Errorf("config.extern.iperf_address", nil), err)
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return i18n.Errorf("config.extern.iperf_port", nil)
		}
	}
	if host == "" || host[0] == '-' {
		return i18n.Errorf("config.extern.iperf_host", nil)
	}
	if strings.HasPrefix(addr, "[") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return i18n.Errorf("config.extern.iperf_ipv6", nil)
		}
	}
	*s = IperfServer{host, port}
	return nil
}

type iperfResult struct {
	Error string
	End   struct {
		Received *struct {
			Rate *measurement `json:"bits_per_second"`
		} `json:"sum_received"`
		Sent *struct{ Retransmits *uint64 } `json:"sum_sent"`
		CPU  *struct {
			Host   *measurement `json:"host_total"`
			Remote *measurement `json:"remote_total"`
		} `json:"cpu_utilization_percent"`
	}
}

func parseIperf3(b []byte) (iperfResult, error) {
	var r iperfResult
	if len(b) > maxStdout {
		return r, errLimit
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if d.Decode(&r) != nil || d.Decode(&struct{}{}) != io.EOF {
		return iperfResult{}, errResult
	}
	if r.Error == "" && r.End.Received == nil && r.End.Sent == nil && r.End.CPU == nil {
		return r, errResult
	}
	return r, nil
}

// RunIperf3 reports the receiver's rate for an upload followed by a reverse download.
func RunIperf3(ctx context.Context, server IperfServer, family string) (result.Check, error) {
	if server.host == "" || (family != "ipv4" && family != "ipv6") {
		return result.Check{}, i18n.Errorf("config.extern.iperf_family", nil)
	}
	path := result.Path{Node: server.String(), Protocol: "tcp", Family: family}
	c := iperf3.run(ctx, path, func(exe string, c *result.Check) error {
		args := []string{"-c", server.host}
		if server.port != "" {
			args = append(args, "-p", server.port)
		}
		args = append(args, "-J", "-"+strings.TrimPrefix(family, "ipv"))
		for _, phase := range []string{"upload", "download"} {
			if phase == "download" {
				args = append(args, "-R")
			}
			dirCtx, cancel := context.WithTimeout(ctx, iperf3.timeout)
			out, err := command(dirCtx, exe, args...)
			cancel()
			if err != nil {
				return err
			}
			r, err := parseIperf3(out.stdout)
			if r.Error == errBusy.Error() {
				return errBusy
			}
			if err := out.failure(r.Error, err); err != nil {
				return err
			}
			r.record(c, phase)
		}
		return nil
	})
	return c, nil
}

func (r iperfResult) record(c *result.Check, phase string) {
	pre := phase + "."
	if s := r.End.Received; s != nil {
		s.Rate.rate(c, pre+"goodput", 1e6)
	}
	if s := r.End.Sent; s != nil && s.Retransmits != nil {
		c.Metrics = append(c.Metrics, result.Count(pre+"retransmits", *s.Retransmits))
	}
	if cpu := r.End.CPU; cpu != nil {
		cpu.Host.record(c, pre+"cpu.host", result.UnitPercent)
		cpu.Remote.record(c, pre+"cpu.remote", result.UnitPercent)
		if (cpu.Host != nil || cpu.Remote != nil) && len(c.NotProven) == 0 {
			c.NotProven = []result.Message{{Key: "iperf3.note.cpu"}}
		}
	}
}
