package nodeclient

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

func testInvite() string {
	return protocol.Invite{Label: "home", Addrs: []string{"192.0.2.10:7443"}}.Encode()
}

func TestSavedInvite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "connverifier", "invite")
	if got, err := SavedInvite(path); got != "" || err != nil {
		t.Fatalf("before anything is saved: %q, %v", got, err)
	}
	if err := SaveInvite(path, "not an invite"); err == nil {
		t.Error("text that is not an invite was saved")
	}
	want := testInvite()
	if err := SaveInvite(path, "  "+want+"\n"); err != nil {
		t.Fatal(err)
	}
	if got, err := SavedInvite(path); got != want || err != nil {
		t.Fatalf("read back %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("the saved invite has mode %v: others can read it", fi.Mode().Perm())
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := SavedInvite(path); err == nil {
			t.Errorf("an invite others can read was used: %q", got)
		}
	}
	if had, err := ForgetInvite(path); !had || err != nil {
		t.Errorf("forget: %v, %v", had, err)
	}
	if had, err := ForgetInvite(path); had || err != nil {
		t.Errorf("forget with nothing saved: %v, %v", had, err)
	}
}
