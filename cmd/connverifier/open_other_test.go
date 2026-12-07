//go:build !darwin && !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenBrowserWithoutDisplay(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "xdg-open"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if openBrowser("connverifier.html") {
		t.Fatal("started the opener without a display")
	}
}
