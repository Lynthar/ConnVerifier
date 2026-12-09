package privfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenAppend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	for _, line := range []string{"1\n", "2\n"} {
		f, err := OpenAppend(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "1\n2\n" {
		t.Fatalf("appended file: %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		if err := Check(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if f, err := OpenAppend(path); err == nil {
			f.Close()
			t.Fatal("opened a file other users could read")
		}
	}
}
