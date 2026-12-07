package extern

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const modeEnv = "CV_TEST_EXTERN_MODE"

func TestMain(m *testing.M) {
	if mode := os.Getenv(modeEnv); mode != "" {
		os.Exit(fakeCLI(mode))
	}
	os.Exit(m.Run())
}

func fakeCLI(mode string) int {
	for _, key := range []string{"CONNVERIFIER_NODE", "CONNVERIFIER_CLOUDFLARE_TOKEN"} {
		if _, ok := os.LookupEnv(key); ok {
			return 90
		}
	}
	if b, err := io.ReadAll(os.Stdin); err != nil || len(b) != 0 {
		return 91
	}
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	args := os.Args[1:]
	log, err := os.OpenFile(os.Getenv("CV_TEST_EXTERN_CALLS"), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return 92
	}
	err = json.NewEncoder(log).Encode(os.Args[1:])
	if log.Close() != nil || err != nil || slices.Contains(args, "--accept-license") || slices.Contains(args, "--accept-gdpr") {
		return 93
	}
	if slices.Equal(args, []string{"--version"}) {
		switch {
		case mode == "wrong-version":
			fmt.Println("speedtest-cli 2.1.3")
		case name == "speedtest":
			fmt.Println("Speedtest by Ookla 1.0.0")
		default:
			fmt.Println("iperf 3.22 (cJSON 1.7.15)")
		}
		return 0
	}
	file := "ookla-1.0-sample.json"
	if name == "iperf3" {
		file = "iperf3-up.json"
		if slices.Contains(args, "-R") {
			file = "iperf3-down.json"
		}
	}
	switch mode {
	case "license-stdout":
		fmt.Println("Review the LICENSE")
		return 1
	case "license-stderr":
		fmt.Fprintln(os.Stderr, "Review the license")
		return 1
	case "license-with-result":
		fmt.Fprintln(os.Stderr, "License accepted")
	case "license-with-invalid-result":
		fmt.Fprintln(os.Stderr, "License accepted")
		fmt.Println(`{"ping":{"latency":-1},"type":"result"}`)
		return 0
	case "log":
		fmt.Println(`{"type":"log","message":"preparing"}`)
	case "bad-json":
		fmt.Println("{")
		return 0
	case "not-result":
		fmt.Println(`{"type":"log"}`)
		return 0
	case "nonzero":
		return 1
	case "tool-error":
		fmt.Println(`{"error":"measurement failed"}`)
		return 1
	case "wait":
		time.Sleep(30 * time.Second)
	case "wait-download":
		if slices.Contains(args, "-R") {
			time.Sleep(30 * time.Second)
		}
	case "long-stdout":
		os.Stdout.Write(bytes.Repeat([]byte{'x'}, maxStdout+1))
		time.Sleep(30 * time.Second)
	case "long-stderr":
		os.Stderr.Write(bytes.Repeat([]byte{'x'}, maxStderr+1))
		time.Sleep(30 * time.Second)
	case "busy", "refused":
		file = "iperf3-" + mode + ".json"
	}
	b, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		return 94
	}
	if mode == "exact-limits" {
		os.Stdout.Write(bytes.Repeat([]byte{' '}, maxStdout-len(b)))
		os.Stderr.Write(bytes.Repeat([]byte{' '}, maxStderr))
	}
	os.Stdout.Write(b)
	if mode == "busy" || mode == "refused" {
		return 1
	}
	return 0
}

func fakeTools(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	b, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, exe := range []string{"speedtest", "iperf3"} {
		if runtime.GOOS == "windows" {
			exe += ".exe"
		}
		if err := os.WriteFile(filepath.Join(dir, exe), b, 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv(modeEnv, "ok")
	t.Setenv("CV_TEST_EXTERN_CALLS", filepath.Join(dir, "calls"))
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	t.Setenv("CONNVERIFIER_NODE", "test-invite")
	t.Setenv("CONNVERIFIER_CLOUDFLARE_TOKEN", "test-token")
}

func runFixture(ctx context.Context, id string) (result.Check, error) {
	if id == OoklaID {
		return RunOokla(ctx)
	}
	var s IperfServer
	if err := s.Set("speed.example:15201"); err != nil {
		return result.Check{}, err
	}
	return RunIperf3(ctx, s, "ipv4")
}

// The rows follow the two method documents. Runner tests cover selection and routes.
func TestStatusRules(t *testing.T) {
	fakeTools(t)
	for _, tc := range []struct {
		id, mode string
		status   result.Status
		key      string
	}{
		{OoklaID, "ok", result.Pass, ""}, {Iperf3ID, "ok", result.Pass, ""},
		{OoklaID, "missing", result.Skip, "ookla.skip.missing"}, {Iperf3ID, "missing", result.Skip, "iperf3.skip.missing"},
		{OoklaID, "wrong-version", result.Skip, "ookla.skip.missing"}, {Iperf3ID, "wrong-version", result.Skip, "iperf3.skip.missing"},
		{OoklaID, "license-stdout", result.Skip, "ookla.skip.license"}, {OoklaID, "license-stderr", result.Skip, "ookla.skip.license"},
		{OoklaID, "license-with-result", result.Pass, ""}, {OoklaID, "log", result.Pass, ""},
		{OoklaID, "license-with-invalid-result", result.Error, "extern.error.result"},
		{OoklaID, "not-result", result.Error, "extern.error.result"}, {Iperf3ID, "not-result", result.Error, "extern.error.result"},
		{OoklaID, "bad-json", result.Error, "extern.error.result"}, {Iperf3ID, "bad-json", result.Error, "extern.error.result"},
		{OoklaID, "tool-error", result.Error, "extern.error.process"}, {Iperf3ID, "nonzero", result.Error, "extern.error.process"},
		{Iperf3ID, "busy", result.Error, "iperf3.error.busy"}, {Iperf3ID, "refused", result.Error, "extern.error.process"},
		{OoklaID, "long-stdout", result.Error, "extern.error.output_limit"}, {Iperf3ID, "long-stderr", result.Error, "extern.error.output_limit"},
		{OoklaID, "exact-limits", result.Pass, ""},
	} {
		t.Run(tc.id+"/"+tc.mode, func(t *testing.T) {
			t.Setenv(modeEnv, tc.mode)
			if tc.mode == "missing" {
				t.Setenv("PATH", t.TempDir())
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			c, err := runFixture(ctx, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			assertStatus(t, c, tc.status, tc.key)
			if tc.mode == "refused" && !strings.Contains(c.Error.Params["error"].(string), "Connection refused") {
				t.Errorf("lost iperf3 diagnostic: %+v", c.Error)
			}
			if tc.mode == "tool-error" && c.Error.Params["error"] != "measurement failed" {
				t.Errorf("lost tool diagnostic: %+v", c.Error)
			}
			if tc.mode == "busy" && c.Error.Params["error"] != "the server is busy running a test. try again later" {
				t.Errorf("lost busy diagnostic: %+v", c.Error)
			}
		})
	}
}

func assertStatus(t *testing.T, c result.Check, status result.Status, key string) {
	t.Helper()
	if c.Status != status {
		t.Fatalf("got %s (%v, %v), want %s", c.Status, c.Error, c.Warnings, status)
	}
	var got string
	if c.Error != nil {
		got = c.Error.Key
	} else if len(c.Warnings) == 1 {
		got = c.Warnings[0].Key
	}
	if got != key || (c.Error != nil) != (status == result.Error) {
		t.Fatalf("got %s %q, want %s %q", c.Status, got, status, key)
	}
	for _, lang := range i18n.Supported {
		cat, _ := i18n.Load(lang)
		if key != "" && !cat.Has(key) {
			t.Errorf("%s lacks %s", lang, key)
		}
	}
}

func TestTimeoutAndInterrupt(t *testing.T) {
	fakeTools(t)
	for _, id := range []string{OoklaID, Iperf3ID} {
		t.Run(id+"/timeout", func(t *testing.T) {
			tool := &ookla
			if id == Iperf3ID {
				tool = &iperf3
			}
			was := tool.timeout
			tool.timeout = time.Second
			t.Cleanup(func() { tool.timeout = was })
			t.Setenv(modeEnv, "wait")
			c, err := runFixture(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			assertStatus(t, c, result.Error, "extern.error.timeout")
		})
		t.Run(id+"/interrupt", func(t *testing.T) {
			mode, lastArg := "wait", "--progress=no"
			if id == Iperf3ID {
				mode, lastArg = "wait-download", "-R"
			}
			t.Setenv(modeEnv, mode)
			trace := filepath.Join(t.TempDir(), "calls")
			t.Setenv("CV_TEST_EXTERN_CALLS", trace)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				for ctx.Err() == nil {
					b, _ := os.ReadFile(trace)
					if bytes.Contains(b, []byte(lastArg)) {
						cancel()
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()
			c, err := runFixture(ctx, id)
			cancel()
			<-done
			if err != nil {
				t.Fatal(err)
			}
			assertStatus(t, c, result.Invalid, "extern.warning.interrupted")
			if id == Iperf3ID && (len(c.Metrics) == 0 || c.Metrics[0].ID != "upload.goodput") {
				t.Error("lost the completed upload")
			}
		})
	}
}

func TestArguments(t *testing.T) {
	fakeTools(t)
	if c, err := RunOokla(t.Context()); err != nil || c.Status != result.Pass {
		t.Fatalf("Ookla: %+v, %v", c, err)
	}
	_, err := runFixture(t.Context(), Iperf3ID)
	if err != nil {
		t.Fatal(err)
	}
	var s IperfServer
	if err := s.Set("[2001:db8::2]"); err != nil {
		t.Fatal(err)
	}
	c, err := RunIperf3(t.Context(), s, "ipv6")
	if err != nil || c.Status != result.Pass || c.Path != (result.Path{Node: "[2001:db8::2]:5201", Family: "ipv6", Protocol: "tcp"}) {
		t.Fatalf("IPv6: %+v, %v", c, err)
	}
	file, err := os.Open(os.Getenv("CV_TEST_EXTERN_CALLS"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	d := json.NewDecoder(file)
	for _, want := range [][]string{
		{"--version"}, {"--format=json", "--progress=no"},
		{"--version"}, {"-c", "speed.example", "-p", "15201", "-J", "-4"}, {"-c", "speed.example", "-p", "15201", "-J", "-4", "-R"},
		{"--version"}, {"-c", "2001:db8::2", "-J", "-6"}, {"-c", "2001:db8::2", "-J", "-6", "-R"},
	} {
		var got []string
		if err := d.Decode(&got); err != nil || !slices.Equal(got, want) {
			t.Fatalf("arguments %q, %v; want %q", got, err, want)
		}
	}
	if err := d.Decode(new([]string)); !errors.Is(err, io.EOF) {
		t.Fatalf("unexpected extra invocation: %v", err)
	}
}
