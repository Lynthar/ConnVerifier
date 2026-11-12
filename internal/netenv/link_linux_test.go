package netenv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSysfsLink(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "eth0", "statistics")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "rx_bytes"), []byte("18446744073709551000\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "tx_bytes"), []byte("42\n"), 0o644)
	if got, ok := sysfsLink(root, "eth0"); !ok || got != (LinkCounts{Received: 18446744073709551000, Sent: 42}) {
		t.Fatalf("sysfsLink = %+v, %v", got, ok)
	}
	if _, ok := sysfsLink(root, "wlan0"); ok {
		t.Fatal("an interface without counters read as known")
	}
	if _, ok := Link("lo"); !ok {
		t.Fatal("the loopback interface's counters did not read")
	}
}
