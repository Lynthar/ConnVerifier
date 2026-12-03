package nodeclient

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Lynthar/ConnVerifier/internal/privfile"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// SavedInvitePath is the file an invite the user asked to remember is kept in,
// under the user's configuration directory.
func SavedInvitePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "connverifier", "invite"), nil
}

// SaveInvite keeps invite in path, a file only its owner may read: an invite works
// like a password. It refuses text that is not an invite.
func SaveInvite(path, invite string) error {
	invite = strings.TrimSpace(invite)
	if _, err := protocol.ParseInvite(invite); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return privfile.Write(path, []byte(invite+"\n"))
}

// SavedInvite returns the invite kept in path, or "" when there is none. A file
// that other users can read is refused: whoever read it holds the invite too.
func SavedInvite(path string) (string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if err := privfile.Check(path); err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// ForgetInvite removes the invite kept in path and reports whether there was one.
func ForgetInvite(path string) (bool, error) {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
