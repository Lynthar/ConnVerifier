package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/runner"
)

// useSavedInvite makes a remembered invite the one of this run, unless the
// environment names one already; -node still comes before either.
func useSavedInvite() {
	if os.Getenv(nodeclient.InviteEnv) != "" {
		return
	}
	path, err := nodeclient.SavedInvitePath()
	if err != nil {
		return
	}
	invite, err := nodeclient.SavedInvite(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return
	}
	if invite != "" {
		os.Setenv(nodeclient.InviteEnv, invite)
	}
}

// askInvite asks on out for an invite and reads lines from in until one is an
// invite, one is empty, or three were not. It returns the invite, or "" to go on
// without a node.
func askInvite(in *bufio.Reader, out io.Writer, cat *i18n.Catalog) string {
	fmt.Fprint(out, cat.Text("invite.ask", nil))
	for range 3 {
		line, err := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		if _, perr := protocol.ParseInvite(line); perr == nil {
			return line
		}
		if err != nil {
			break
		}
		fmt.Fprint(out, cat.Text("invite.invalid", nil))
	}
	fmt.Fprintln(out, cat.Text("invite.none", nil))
	return ""
}

// askMLab requires a fresh answer to the optional test, including on a run with -yes.
func askMLab(in *bufio.Reader, out io.Writer, cat *i18n.Catalog, notices []result.Message) bool {
	return runner.Confirm(in, out, true, false, noticeText(cat, notices), cat.Text("mlab.ask", nil)) == nil
}

// rememberInvite asks whether to keep invite for later runs and, unless the
// answer is no, saves it where only this user can read it.
func rememberInvite(in *bufio.Reader, out io.Writer, cat *i18n.Catalog, invite string) {
	fmt.Fprint(out, cat.Text("invite.remember", nil))
	line, _ := in.ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "n", "no", "否", "不":
		return
	}
	path, err := nodeclient.SavedInvitePath()
	if err == nil {
		err = nodeclient.SaveInvite(path, invite)
	}
	if err != nil {
		fmt.Fprintln(out, cat.Text("invite.not_saved", map[string]any{"error": err}))
		return
	}
	fmt.Fprintln(out, cat.Text("invite.saved", map[string]any{"path": path}))
}
