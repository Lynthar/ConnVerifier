package extern

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"regexp"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var ookla = tool{OoklaID, "Ookla Speedtest", "speedtest", regexp.MustCompile(`Speedtest by Ookla\s+([0-9]+(?:\.[0-9]+)+)`), 120 * time.Second}
var license = regexp.MustCompile(`(?i)license`)

type ooklaDirection struct {
	Bandwidth *measurement
	Latency   struct{ IQM *measurement }
}

type ooklaResult struct {
	Type, Error      string
	Download, Upload ooklaDirection
	Ping             struct{ Latency, Jitter *measurement }
	PacketLoss       *measurement
	Interface        struct{ ExternalIP string }
	Server           struct{ Name, Location, Country string }
	Result           struct{ URL string }
}

func parseOokla(b []byte) (ooklaResult, error) {
	var r ooklaResult
	if len(b) > maxStdout {
		return r, errLimit
	}
	d := json.NewDecoder(bytes.NewReader(b))
	for {
		var raw json.RawMessage
		err := d.Decode(&raw)
		if err == io.EOF {
			break
		}
		if err != nil {
			return r, errResult
		}
		var header struct{ Type, Error string }
		if json.Unmarshal(raw, &header) != nil {
			return r, errResult
		}
		if header.Type == "result" {
			r = ooklaResult{Type: header.Type}
			if json.Unmarshal(raw, &r) != nil {
				return r, errResult
			}
		} else if header.Error != "" {
			r.Error = header.Error
		}
	}
	if r.Type != "result" && r.Error == "" {
		return r, errResult
	}
	return r, nil
}

// RunOokla reports one test on the address family the installed CLI chooses.
func RunOokla(ctx context.Context) (result.Check, error) {
	ctx, cancel := context.WithTimeout(ctx, ookla.timeout)
	defer cancel()
	c := ookla.run(ctx, result.Path{Protocol: "tcp"}, func(exe string, c *result.Check) error {
		out, err := command(ctx, exe, "--format=json", "--progress=no")
		if err != nil {
			return err
		}
		r, err := parseOokla(out.stdout)
		if r.Type != "result" && (license.Match(out.stdout) || license.Match(out.stderr)) {
			return errLicense
		}
		if err := out.failure(r.Error, err); err != nil {
			return err
		}
		r.record(c)
		return nil
	})
	return c, nil
}

func (r ooklaResult) record(c *result.Check) {
	c.Path.Family = nodeclient.Family(net.JoinHostPort(r.Interface.ExternalIP, "0"))
	c.Path.Node = printable(r.Server.Name)
	for k, v := range map[string]string{"server_name": r.Server.Name, "server_location": r.Server.Location,
		"server_country": r.Server.Country, "result_url": r.Result.URL} {
		if v != "" {
			c.Params[k] = printable(v)
		}
	}
	r.Download.Bandwidth.rate(c, "download.goodput", 1e6/8)
	r.Upload.Bandwidth.rate(c, "upload.goodput", 1e6/8)
	r.Ping.Latency.record(c, "idle.latency", result.UnitMs)
	r.Ping.Jitter.record(c, "idle.jitter", result.UnitMs)
	r.Download.Latency.IQM.record(c, "download.latency.iqm", result.UnitMs)
	r.Upload.Latency.IQM.record(c, "upload.latency.iqm", result.UnitMs)
	r.PacketLoss.record(c, "loss", result.UnitPercent)
}
