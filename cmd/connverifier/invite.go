package main

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/node"
)

type addrList []string

func (a *addrList) String() string     { return strings.Join(*a, ",") }
func (a *addrList) Set(s string) error { *a = append(*a, s); return nil }

// runInvite manages invites in a node's state directory; it runs on the node host.
func runInvite(args []string) {
	if len(args) < 1 {
		fmt.Fprint(os.Stderr, detectedCatalog().Text("usage.invite", nil))
		exit(2)
	}
	sub, args := args[0], args[1:]
	var (
		stateDir, label, lang string
		addrs                 addrList
		lim                   = node.DefaultInviteLimits
		maxDuration, maxIdle  time.Duration
		udpPort               int
		loadMB, loadDayMB     = lim.MaxLoadBytes / 1e6, lim.MaxLoadBytesPerDay / 1e6
	)
	register := func(fs *flag.FlagSet) {
		fs.StringVar(&stateDir, "state-dir", node.DefaultStateDir(), "")
		fs.StringVar(&lang, "lang", "", "")
		if sub == "create" || sub == "revoke" {
			fs.StringVar(&label, "label", "", "")
		}
		if sub == "create" {
			fs.Var(&addrs, "addr", "")
			fs.IntVar(&lim.MaxSessions, "max-sessions", lim.MaxSessions, "")
			fs.IntVar(&lim.MaxConnections, "max-connections", lim.MaxConnections, "")
			fs.IntVar(&lim.MaxDialRate, "max-dial-rate", lim.MaxDialRate, "")
			fs.DurationVar(&maxDuration, "max-duration", time.Duration(lim.MaxDurationS)*time.Second, "")
			fs.DurationVar(&maxIdle, "max-idle", time.Duration(lim.MaxIdleTimeoutS)*time.Second, "")
			fs.IntVar(&lim.MaxStampRate, "max-stamp-rate", lim.MaxStampRate, "")
			fs.IntVar(&udpPort, "udp-port", 0, "")
			fs.Int64Var(&loadMB, "max-load-mb", loadMB, "")
			fs.Int64Var(&loadDayMB, "max-load-mb-per-day", loadDayMB, "")
			fs.IntVar(&lim.MaxLoadConnections, "max-load-connections", lim.MaxLoadConnections, "")
			fs.IntVar(&lim.MaxPortRate, "max-port-rate", lim.MaxPortRate, "")
		}
	}
	switch sub {
	case "create", "list", "revoke":
	default:
		cat := detectedCatalog()
		fmt.Fprintf(os.Stderr, "%s\n\n%s", cat.Text("usage.unknown_invite_command", map[string]any{"command": strconv.Quote(sub)}), cat.Text("usage.invite", nil))
		exit(2)
	}
	parse("invite "+sub, args, register)
	cat, err := catalogFor(lang)
	invalidIf(nil, err)

	switch sub {
	case "create":
		if label == "" {
			invalidIf(cat, i18n.Errorf("config.cmd.label", nil))
		}
		if len(addrs) == 0 {
			fmt.Fprintln(os.Stderr, cat.Text("invite.need_addr", map[string]any{"addrs": publicAddrs()}))
			exit(2)
		}
		lim.MaxDurationS = int(maxDuration / time.Second)
		lim.MaxIdleTimeoutS = int(maxIdle / time.Second)
		lim.MaxLoadBytes, lim.MaxLoadBytesPerDay = loadMB*1e6, loadDayMB*1e6
		if udpPort == 0 && lim.MaxStampRate > 0 {
			_, port, err := net.SplitHostPort(addrs[0])
			invalidIf(cat, err)
			udpPort, _ = strconv.Atoi(port)
		}
		if lim.MaxStampRate == 0 {
			udpPort = 0
		}
		inv, err := node.CreateInvite(stateDir, label, addrs, udpPort, lim)
		invalidIf(cat, err)
		fmt.Println(inv.Encode())
		fmt.Fprintln(os.Stderr, cat.Text("invite.created_note", map[string]any{"label": label}))
	case "list":
		invites, err := node.ListInvites(stateDir)
		invalidIf(cat, err)
		if len(invites) == 0 {
			fmt.Println(cat.Text("invite.list_empty", nil))
		}
		for _, r := range invites {
			fmt.Println(cat.Text("invite.list_row", map[string]any{
				"label": r.Label, "created": r.Created.Format(time.DateOnly),
				"sessions": r.Limits.MaxSessions, "connections": r.Limits.MaxConnections,
				"rate": r.Limits.MaxDialRate, "duration": shortDuration(r.Limits.MaxDurationS),
				"idle":    shortDuration(r.Limits.MaxIdleTimeoutS),
				"load_mb": r.Limits.MaxLoadBytes / 1e6, "load_day_mb": r.Limits.MaxLoadBytesPerDay / 1e6,
				"port_rate": r.Limits.MaxPortRate,
			}))
		}
	case "revoke":
		if label == "" {
			invalidIf(cat, i18n.Errorf("config.cmd.label", nil))
		}
		invalidIf(cat, node.RevokeInvite(stateDir, label))
	}
}

// publicAddrs lists this host's globally routable, non-private addresses; the
// operator confirms which of them clients can actually reach.
func publicAddrs() string {
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return "-"
	}
	var out []string
	for _, a := range ifaddrs {
		prefix, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr()
		if ip.IsGlobalUnicast() && !ip.IsPrivate() {
			out = append(out, ip.String())
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ", ")
}

// shortDuration prints whole hours or minutes without the trailing zero units.
func shortDuration(seconds int) string {
	d := time.Duration(seconds) * time.Second
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}
