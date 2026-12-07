// Package extern reports measurements from locally installed speed-test tools.
package extern

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	OoklaID       = "ookla"
	Iperf3ID      = "iperf3"
	MethodVersion = 1
	maxStdout     = 4 << 20
	maxStderr     = 64 << 10
)

var (
	errMissing = errors.New("tool unavailable")
	errLimit   = errors.New("tool output exceeded its limit")
	errResult  = errors.New("invalid tool result")
	errLicense = errors.New("Ookla license not accepted")
	errBusy    = errors.New("the server is busy running a test. try again later")
)

type tool struct {
	id, name, binary string
	version          *regexp.Regexp
	timeout          time.Duration
}

type output struct {
	stdout, stderr []byte
	exit           *exec.ExitError
}

func (o output) failure(diagnostic string, parseErr error) error {
	if diagnostic != "" {
		return errors.New(diagnostic)
	}
	if o.exit != nil {
		return o.exit
	}
	return parseErr
}

type boundedOutput struct {
	buf    bytes.Buffer
	limit  int
	cancel context.CancelCauseFunc
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		b.cancel(errLimit)
		return 0, errLimit
	}
	return b.buf.Write(p)
}

// command keeps a normal nonzero exit with its output: both tools can explain
// failures in JSON. Cancellation and oversized output take precedence.
func command(ctx context.Context, path string, args ...string) (output, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = slices.DeleteFunc(os.Environ(), func(entry string) bool {
		key, _, _ := strings.Cut(entry, "=")
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(key)
		}
		return key == nodeclient.InviteEnv || key == webload.CloudflareTokenEnv
	})
	stdout := boundedOutput{limit: maxStdout, cancel: cancel}
	stderr := boundedOutput{limit: maxStderr, cancel: cancel}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second // bound the wait if a descendant holds an output pipe open
	err := cmd.Run()
	if cause := context.Cause(ctx); cause != nil {
		return output{}, cause
	}
	out := output{stdout: stdout.buf.Bytes(), stderr: stderr.buf.Bytes()}
	if errors.As(err, &out.exit) {
		err = nil
	}
	return out, err
}

func (t tool) run(ctx context.Context, path result.Path, measure func(string, *result.Check) error) result.Check {
	start := time.Now()
	c := result.Check{ID: t.id, MethodVersion: MethodVersion, Path: path,
		Params: map[string]any{"tool": t.name}, Metrics: []result.Metric{}}
	exe, err := t.find(ctx, &c)
	if err == nil {
		err = measure(exe, &c)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	evaluate(&c, err)
	c.ElapsedMs = time.Since(start).Milliseconds()
	return c
}

func (t tool) find(ctx context.Context, c *result.Check) (string, error) {
	exe, err := exec.LookPath(t.binary)
	if errors.Is(err, exec.ErrNotFound) {
		return "", errMissing
	}
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()
	out, err := command(ctx, exe, "--version")
	if err != nil {
		return "", err
	}
	if out.exit != nil {
		return "", out.exit
	}
	for _, b := range [][]byte{out.stdout, out.stderr} {
		if m := t.version.FindSubmatch(b); m != nil {
			c.Params["tool_version"] = string(m[1])
			return exe, nil
		}
	}
	return "", errMissing
}

func evaluate(c *result.Check, err error) {
	var m result.Message
	switch err {
	case nil:
		c.Status = result.Pass
		return
	case errMissing:
		c.Status, m.Key = result.Skip, c.ID+".skip.missing"
	case errLicense:
		c.Status, m.Key = result.Skip, "ookla.skip.license"
	case context.Canceled:
		c.Status, m.Key = result.Invalid, "extern.warning.interrupted"
	case context.DeadlineExceeded:
		c.Status, m.Key = result.Error, "extern.error.timeout"
	case errLimit:
		c.Status, m.Key = result.Error, "extern.error.output_limit"
	case errResult:
		c.Status, m.Key = result.Error, "extern.error.result"
	case errBusy:
		c.Status, m.Key = result.Error, "iperf3.error.busy"
		m.Params = map[string]any{"error": err.Error()}
	default:
		c.Status, m.Key = result.Error, "extern.error.process"
		m.Params = map[string]any{"error": printable(err.Error())}
	}
	if c.Status == result.Error {
		c.Error = &m
	} else {
		c.Warnings = []result.Message{m}
	}
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}
