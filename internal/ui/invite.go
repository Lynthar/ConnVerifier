package ui

import (
	"net/http"
	"os"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

type nodeView struct {
	Label  string `json:"label"`
	Source string `json:"source"`
}

// activeInvite takes a snapshot for the plan, including when the environment names an @file.
func (s *server) activeInvite() (string, *nodeView, error) {
	s.inviteMu.Lock()
	raw, source := s.session, s.source
	if raw == "" {
		raw, source = os.Getenv(nodeclient.InviteEnv), "env"
		if raw == "" || raw == s.saved {
			raw, source = s.saved, "saved"
		}
	}
	s.inviteMu.Unlock()
	if raw == "" {
		return "", nil, nil
	}
	inv, err := nodeclient.ResolveInvite(raw)
	if err != nil {
		return "", nil, err
	}
	return inv.Encode(), &nodeView{Label: inv.Label, Source: source}, nil
}

func (s *server) state(q request) {
	_, node, _ := s.activeInvite() // an invite that does not resolve shows as none, so another can be pasted
	var state *runState
	if r := s.currentRun(); r != nil {
		v := r.state()
		state = &v
	}
	q.json(http.StatusOK, map[string]any{"version": s.opts.Version, "lang": q.cat.Lang(), "langs": i18n.Supported, "node": node, "run": state})
}

func (s *server) invite(q request) {
	if q.Method == http.MethodDelete {
		if !q.body(&struct{}{}, true) {
			return
		}
		s.inviteMu.Lock()
		_, err := nodeclient.ForgetInvite(s.invitePath)
		if err == nil {
			if s.saved != "" && os.Getenv(nodeclient.InviteEnv) == s.saved {
				os.Unsetenv(nodeclient.InviteEnv) // cmd put the remembered invite there at startup
			}
			s.session, s.source, s.saved = "", "", ""
		}
		s.inviteMu.Unlock()
		if err != nil {
			q.fail(http.StatusInternalServerError, "ui.error.forget_invite")
			return
		}
		q.json(http.StatusOK, struct{}{})
		return
	}
	var in struct {
		Invite   string `json:"invite"`
		Remember bool   `json:"remember"`
	}
	if !q.body(&in, false) {
		return
	}
	raw := strings.TrimSpace(in.Invite)
	inv, err := protocol.ParseInvite(raw)
	if err != nil {
		q.fail(http.StatusBadRequest, "ui.error.invite")
		return
	}
	source := "session"
	s.inviteMu.Lock()
	if in.Remember {
		if err := nodeclient.SaveInvite(s.invitePath, raw); err != nil {
			s.inviteMu.Unlock()
			q.fail(http.StatusInternalServerError, "ui.error.save_invite")
			return
		}
		s.saved, source = raw, "saved"
	}
	s.session, s.source = raw, source
	s.inviteMu.Unlock()
	q.json(http.StatusOK, nodeView{Label: inv.Label, Source: source})
}
