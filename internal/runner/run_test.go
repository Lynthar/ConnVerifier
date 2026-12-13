package runner

import (
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestNewRun(t *testing.T) {
	started := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("UTC+8", 8*3600))
	ended := started.Add(1500 * time.Millisecond)
	checks := []result.Check{{ID: baseline.UDPID, Status: result.Warn, Path: result.Path{Node: "127.0.0.1:7443", Family: "ipv4"}}}
	run := NewRun(started, ended, []string{"ipv4"}, "test", checks...)
	tool := result.Tool{Name: "connverifier", Version: "test", Go: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
	if run.Schema != result.Schema || run.Tool != tool {
		t.Errorf("schema %q, tool %+v", run.Schema, run.Tool)
	}
	if run.Started != started.UTC() || run.Ended != ended.UTC() || run.ElapsedMs != 1500 {
		t.Errorf("run spans %v to %v, elapsed %d ms", run.Started, run.Ended, run.ElapsedMs)
	}
	if run.UTCOffsetS == nil || *run.UTCOffsetS != 8*3600 {
		t.Errorf("UTC offset %v, want 28800", run.UTCOffsetS)
	}
	if run.RunID == "" || run.RunID == NewRun(started, ended, nil, "test").RunID {
		t.Errorf("expected a distinct ID for each run, got %q", run.RunID)
	}
	if !reflect.DeepEqual(run.Checks, checks) || len(run.Uses) == 0 || len(run.Notes) == 0 {
		t.Errorf("checks, uses and notes: %+v, %+v, %+v", run.Checks, run.Uses, run.Notes)
	}
	if run.Host == nil || len(run.Host.Interfaces) != 1 || run.Host.Interfaces[0].Family != "ipv4" || run.Host.Interfaces[0].Route != result.RouteNode {
		t.Errorf("host for the IPv4 node path: %+v", run.Host)
	}
}

func TestFailOn(t *testing.T) {
	if _, err := FailStatuses("warn,ERROR"); err == nil {
		t.Error("-fail-on accepted ERROR, which has an exit status of its own")
	}
	run := func(check result.Status, use ...result.Status) result.Run {
		r := result.Run{Checks: []result.Check{{Status: check}}}
		for _, st := range use {
			r.Uses = append(r.Uses, result.Use{Conditions: []result.Condition{{Status: result.Pass}, {Status: st}}})
		}
		return r
	}
	for _, tc := range []struct {
		name, failOn string
		run          result.Run
		want         int
	}{
		{"nothing named, whatever the result", "", run(result.Warn, result.Fail), 0},
		{"a check with a named status", "WARN", run(result.Warn), 3},
		{"a use with a named status under one condition", "fail", run(result.Pass, result.Fail), 3},
		{"names are a set, spaces and case aside", " invalid , Fail", run(result.Invalid), 3},
		{"no status named occurs", "FAIL,INVALID", run(result.Warn, result.Warn), 0},
		{"a check without a measurement keeps its own status", "WARN", run(result.Error, result.Warn), 1},
	} {
		set, err := FailStatuses(tc.failOn)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := ExitCode(tc.run, set); got != tc.want {
			t.Errorf("%s: exit %d, want %d", tc.name, got, tc.want)
		}
	}
}
