//go:build accuracy && linux

package accuracy

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/probe/extern"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func startIperfServer(t *testing.T) {
	t.Helper()
	startListener(t, nodeNS, iperfPorts[0], "iperf3", "-s", "-B", nodeIP)
}

func startIperfUpload(t *testing.T, seconds int) {
	t.Helper()
	startProcess(t, nsCommand(t.Context(), clientNS, "iperf3", "-c", nodeIP, "-t", strconv.Itoa(seconds)))
	waitTCP(t, nodeNS, iperfPorts[0], "established", uploadStarted)
}

func TestI1Iperf3(t *testing.T) {
	l := newVethLab(t)
	l.shapeOpen("10ms")
	startIperfServer(t)
	c := l.openCheck(extern.Iperf3ID, result.Pass, "-iperf3", nodeIP)
	for _, phase := range []string{"upload", "download"} {
		args := []string{"iperf3", "-4", "-c", nodeIP, "-J"}
		if phase == "download" {
			args = append(args, "-R")
		}
		out := referenceOutput(t, args...)
		var ref struct {
			End struct {
				Received struct {
					BitsPerSecond float64 `json:"bits_per_second"`
				} `json:"sum_received"`
			}
			Error string
		}
		if err := json.Unmarshal(out, &ref); err != nil || ref.Error != "" {
			t.Fatalf("iperf3 %s reference: %v %s\n%s", phase, err, ref.Error, out)
		}
		// Two separate iperf3 runs: the transcription itself is checked against real output in extern's tests.
		compareGoodput(t, phase, goodput(t, c, phase, false), ref.End.Received.BitsPerSecond/1e6, lossTolerance)
	}

	startIperfUpload(t, 30)
	busy := l.openCheck(extern.Iperf3ID, result.Error, "-iperf3", nodeIP)
	wantError(t, busy, "iperf3.error.busy")
}
