package main

import (
	"context"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/privfile"
	"github.com/Lynthar/ConnVerifier/internal/ui"
)

func serveUI(ctx context.Context, cat *i18n.Catalog, noBrowser bool) error {
	var redirect browserRedirect
	defer redirect.remove()
	return ui.Serve(ctx, ui.Options{Lang: cat.Lang(), Version: buildVersion()}, func(url string) {
		fmt.Fprintln(os.Stderr, cat.Text("ui.console.address", map[string]any{"url": url}))
		if noBrowser {
			fmt.Fprintln(os.Stderr, cat.Text("ui.console.copy", nil))
		} else if path, err := redirect.write(url); err != nil || !openBrowser(path) {
			fmt.Fprintln(os.Stderr, cat.Text("ui.console.copy", nil))
		}
		fmt.Fprintln(os.Stderr, cat.Text("ui.console.quit", nil))
		fmt.Fprintln(os.Stderr, cat.Text("ui.console.unsaved", nil))
	})
}

type browserRedirect struct {
	dir string
}

// write keeps the URL's token in a private file so only its path goes on the
// opener's command line. Serve calls ready once, so there is one file to remove.
func (r *browserRedirect) write(url string) (string, error) {
	var err error
	r.dir, err = os.MkdirTemp("", "connverifier-")
	if err != nil {
		return "", err
	}
	path := filepath.Join(r.dir, "connverifier.html")
	page := fmt.Sprintf(`<!doctype html>
<meta http-equiv="refresh" content="0;url=%[1]s">
<a href="%[1]s">ConnVerifier</a>
`, html.EscapeString(url))
	return path, privfile.Write(path, []byte(page))
}

func (r *browserRedirect) remove() {
	if r.dir != "" {
		os.RemoveAll(r.dir)
	}
}

func startOpener(name, path string) bool {
	cmd := exec.Command(name, path)
	if err := cmd.Start(); err != nil {
		return false
	}
	go cmd.Wait()
	return true
}
