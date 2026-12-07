package main

import (
	"bufio"
	"strings"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

func TestAskInvite(t *testing.T) {
	cat, err := i18n.Load("en")
	if err != nil {
		t.Fatal(err)
	}
	invite := protocol.Invite{Label: "home", Addrs: []string{"192.0.2.10:7443"}}.Encode()
	for _, tc := range []struct {
		name, typed, want, left string
	}{
		{"an invite", invite + "\ny\n", invite, "y\n"},
		{"an invite with spaces round it", "  " + invite + " \n", invite, ""},
		{"Enter alone", "\ny\n", "", "y\n"},
		{"a wrong paste, then the invite", "hello\n" + invite + "\n", invite, ""},
		{"three wrong pastes", "a\nb\nc\nd\n", "", "d\n"},
		{"the input ends", "", "", ""},
	} {
		in := bufio.NewReader(strings.NewReader(tc.typed))
		var out strings.Builder
		if got := askInvite(in, &out, cat); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		rest, _ := in.ReadString(0)
		if rest != tc.left {
			t.Errorf("%s: %q left unread, want %q: the next prompt reads from there", tc.name, rest, tc.left)
		}
		for _, key := range []string{"invite.ask", "invite.invalid", "invite.none"} {
			if strings.Contains(out.String(), key) {
				t.Errorf("%s: raw key in %q", tc.name, out.String())
			}
		}
	}
}

func TestMLabOfferAfterEmptyInvite(t *testing.T) {
	notices := []result.Message{
		{Key: "load.notice", Params: map[string]any{"mb": 12000, "gbit_mb": 6500}},
		{Key: "mlab.notice", Params: map[string]any{"mb": 6000, "gbit_mb": 3250}},
	}
	for _, lang := range i18n.Supported {
		cat, err := i18n.Load(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, answer := range []string{"y", "n", ""} {
			in := bufio.NewReader(strings.NewReader("\n" + answer + "\n"))
			var out strings.Builder
			if invite := askInvite(in, &out, cat); invite != "" {
				t.Fatalf("unexpected invite %q", invite)
			}
			out.Reset()
			if got := askMLab(in, &out, cat, notices); got != (answer == "y") {
				t.Errorf("%s: M-Lab answer %q gave %v", lang, answer, got)
			}
			lines := strings.Split(out.String(), "\n")
			if len(lines) != 3 || !strings.Contains(lines[0], "6500") || !strings.Contains(lines[0], "12000") || lines[2] != cat.Text("mlab.ask", nil) {
				t.Fatalf("%s: traffic and disclosure must precede the question: %s", lang, out.String())
			}
			for _, want := range []string{"3250", "6000", "CC0", "https://www.measurementlab.net/privacy/", "https://github.com/Lynthar/ConnVerifier/blob/main/PRIVACY.md"} {
				if !strings.Contains(lines[1], want) {
					t.Errorf("%s: M-Lab disclosure lacks %q", lang, want)
				}
			}
		}
	}
}

func TestFailOn(t *testing.T) {
	if _, err := failStatuses("warn,ERROR"); err == nil {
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
		set, err := failStatuses(tc.failOn)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := exitCode(tc.run, set); got != tc.want {
			t.Errorf("%s: exit %d, want %d", tc.name, got, tc.want)
		}
	}
}
