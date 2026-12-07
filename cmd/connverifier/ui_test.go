package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBrowserRedirect(t *testing.T) {
	const url = "http://127.0.0.1:43210/#t=sample-token"
	var redirect browserRedirect
	t.Cleanup(redirect.remove)
	path, err := redirect.write(url)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if filepath.Base(path) != "connverifier.html" || strings.Contains(path, "sample-token") {
		t.Fatalf("unexpected redirect path: %q", path)
	}
	if runtime.GOOS != "windows" {
		for name, want := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
			info, err := os.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Errorf("%s permissions = %o, want %o", name, got, want)
			}
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	page := string(data)
	if strings.Count(page, url) != 2 ||
		!strings.Contains(page, `<meta http-equiv="refresh" content="0;url=`+url+`">`) ||
		!strings.Contains(page, `<a href="`+url+`">`) {
		t.Errorf("expected the URL only in the refresh and link, got %s", page)
	}
	redirect.remove()
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("redirect directory after cleanup: stat %q returned %v", dir, err)
	}
}
