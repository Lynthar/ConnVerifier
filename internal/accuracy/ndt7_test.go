//go:build accuracy && linux

package accuracy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/ndt7"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	ndtPort = "18080"
	ndtURL  = "ws://" + nodeIP + ":" + ndtPort

	// The receive-window and split-TCP cutoffs the check applies.
	windowLimitPercent = 20
	splitRTTFactor     = 2
	splitGapMS         = 10
)

func ndtTool(t *testing.T, env, name string) string {
	t.Helper()
	path := cmp.Or(os.Getenv(env), "/var/tmp/wp10/bin/"+name)
	exe, err := exec.LookPath(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound) {
		t.Skipf("%s missing at %s (set %s to override)", name, path, env)
	}
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func startNDTServer(t *testing.T, exe, ns, ip string) *os.Process {
	t.Helper()
	return startListener(t, ns, ndtPort, exe,
		"-ndt7_addr_cleartext", ip+":"+ndtPort, "-ndt7_addr", "",
		"-ndt5_addr", ip+":18001", "-ndt5_ws_addr", ip+":18002",
		"-prometheusx.listen-address", ip+":18003", "-datadir", t.TempDir())
}

func ndtLab(t *testing.T, delay string) (*lab, *os.Process) {
	t.Helper()
	server := ndtTool(t, "NDT_SERVER", "ndt-server")
	l := newVethLab(t)
	l.shapeOpen(delay)
	return l, startNDTServer(t, server, nodeNS, nodeIP)
}

func compareNDT7(t *testing.T, delay string, downTol, upTol float64) (down, up float64) {
	t.Helper()
	client := ndtTool(t, "NDT7_CLIENT", "ndt7-client")
	l, _ := ndtLab(t, delay)
	c := l.openCheck(ndt7.ID, result.Pass, "-ndt7-server", ndtURL)
	down, up = goodput(t, c, "download", false), goodput(t, c, "upload", false)

	out := bytes.TrimSpace(referenceOutput(t, client, "-server", nodeIP+":"+ndtPort, "-scheme", "ws", "-format", "json"))
	last := out[bytes.LastIndexByte(out, '\n')+1:]
	var ref struct {
		Download, Upload struct {
			Throughput struct {
				Value float64
				Unit  string
			}
		}
	}
	if err := json.Unmarshal(last, &ref); err != nil {
		t.Fatalf("ndt7-client summary: %v\n%s", err, last)
	}
	if ref.Download.Throughput.Unit != "Mbit/s" || ref.Upload.Throughput.Unit != "Mbit/s" {
		t.Fatalf("unexpected ndt7-client throughput units in %s", last)
	}
	compareGoodput(t, "download", down, ref.Download.Throughput.Value, downTol)
	compareGoodput(t, "upload", up, ref.Upload.Throughput.Value, upTol)
	return down, up
}

func TestN1NDT7Goodput(t *testing.T) {
	down, up := compareNDT7(t, "10ms", cleanTolerance, cleanTolerance)
	if down < downMbit*rateFloor || up < upMbit*rateFloor {
		t.Errorf("down/up %.3f/%.3f Mbit/s, want at least %.0f%% of %d/%d", down, up, 100*rateFloor, downMbit, upMbit)
	}
}

func TestN2NDT7Loss(t *testing.T) {
	// The upload is this host's CUBIC under random loss: from one run to the next it
	// moved by up to a quarter for the reference client too, so it is only logged.
	compareNDT7(t, "10ms loss 1%", lossTolerance, 0)
}

func ndtInference(c result.Check, name, phase string) bool {
	return slices.ContainsFunc(c.Inferences, func(m result.Message) bool {
		return m.Key == "ndt7.inference."+name && m.Params["phase"] == phase
	})
}

func TestN3NDT7ReceiveWindow(t *testing.T) {
	l, _ := ndtLab(t, "25ms")
	sh(t, "ip", "netns", "exec", clientNS, "sysctl", "-qw", "net.ipv4.tcp_rmem=4096 65536 65536")
	c := l.openCheck(ndt7.ID, result.Warn, "-ndt7-server", ndtURL)
	goodput(t, c, "download", true)
	if c.Node == nil || c.Node.NDT7 == nil || c.Node.NDT7.Download == nil {
		t.Fatal("missing ndt7 server download report")
	}
	d := c.Node.NDT7.Download
	if d.RWndLimitedUS == nil || d.TCPElapsedUS == nil || *d.TCPElapsedUS <= 0 {
		t.Fatal("missing server RWndLimited or elapsed time")
	}
	pct := 100 * float64(*d.RWndLimitedUS) / float64(*d.TCPElapsedUS)
	t.Logf("download RWndLimited %d / %d µs = %.2f%%", *d.RWndLimitedUS, *d.TCPElapsedUS, pct)
	if pct <= windowLimitPercent || !ndtInference(c, "receive_window", "download") {
		t.Errorf("want download receive_window above %d%%, got %.2f%% and %v", windowLimitPercent, pct, c.Inferences)
	}
}

const tcpRelay = `import socket, sys, threading

def copy(src, dst):
    try:
        while data := src.recv(65536):
            dst.sendall(data)
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass

def relay(client):
    with client, socket.create_connection((sys.argv[2], port)) as node:
        upload = threading.Thread(target=copy, args=(client, node))
        upload.start()
        copy(node, client)
        upload.join()

port = int(sys.argv[3])
with socket.create_server((sys.argv[1], port)) as listener:
    while True:
        client, _ = listener.accept()
        threading.Thread(target=relay, args=(client,), daemon=True).start()
`

func TestN4NDT7SplitTCP(t *testing.T) {
	server := ndtTool(t, "NDT_SERVER", "ndt-server")
	l := newRoutedLab(t)
	for _, s := range []struct {
		ns, dev string
		mbit    int
	}{{pRouterNS, "cvp-rn", upMbit}, {pNodeNS, "cvp-n", downMbit}} {
		sh(t, "ip", "netns", "exec", s.ns, "ethtool", "-K", s.dev, "tso", "off", "gso", "off")
		l.shapeDev(s.ns, s.dev, "20ms", fmt.Sprintf("%dmbit", s.mbit), "50ms", false)
	}
	startNDTServer(t, server, pNodeNS, pNode4)
	startListener(t, pRouterNS, ndtPort, "python3", "-c", tcpRelay, pRouter4c, pNode4, ndtPort)
	c := l.openCheck(ndt7.ID, result.Warn, "-ndt7-server", "ws://"+pRouter4c+":"+ndtPort)
	goodput(t, c, "download", false)
	goodput(t, c, "upload", false)
	local, _ := value(c, "handshake.rtt.min")
	serverRTT := math.Inf(1)
	for _, phase := range []string{"download", "upload"} {
		if v, _ := value(c, phase+".server.rtt.min"); v > 0 {
			serverRTT = min(serverRTT, v)
		}
	}
	gap, ratio := serverRTT-local, serverRTT/local
	t.Logf("shortest handshake %.3f ms, lowest server minimum %.3f ms, gap %.3f ms, ratio %.2f", local, serverRTT, gap, ratio)
	split := slices.ContainsFunc(c.Inferences, func(m result.Message) bool { return m.Key == "ndt7.inference.split_tcp" })
	if ratio < splitRTTFactor || gap <= splitGapMS || !split {
		t.Errorf("want split_tcp with the server minimum ≥ %d × the handshake and over %d ms apart; inferences %v", splitRTTFactor, splitGapMS, c.Inferences)
	}
}

func TestN5NDT7HostTraffic(t *testing.T) {
	l, _ := ndtLab(t, "10ms")
	startIperfServer(t)
	startIperfUpload(t, 40)
	c := l.openCheck(ndt7.ID, result.Warn, "-ndt7-server", ndtURL)
	t.Logf("other traffic: %s", shares(c))
	goodput(t, c, "upload", true)
	if !ndtInference(c, "host_traffic", "upload") {
		t.Errorf("missing upload host_traffic: %v", c.Inferences)
	}
}

func TestN6NDT7CutShort(t *testing.T) {
	l, server := ndtLab(t, "10ms")
	wait := l.startOpenCheck(ndt7.ID, result.Warn, "-ndt7-server", ndtURL)
	waitTCP(t, nodeNS, ndtPort, "established", uploadStarted)
	time.Sleep(3 * time.Second)
	if err := server.Kill(); err != nil {
		t.Fatalf("kill ndt-server: %v", err)
	}
	c := wait()
	goodput(t, c, "download", false)
	goodput(t, c, "upload", true)
	elapsed, _ := value(c, "upload.transfer.duration")
	t.Logf("upload ran %.0f ms before the disconnect", elapsed)
	if !ndtInference(c, "cut_short", "upload") {
		t.Errorf("missing upload cut_short: %v", c.Inferences)
	}
}
