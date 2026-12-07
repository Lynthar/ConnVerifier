//go:build !darwin && !windows

package main

import "os"

func openBrowser(path string) bool {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	return startOpener("xdg-open", path)
}
