// Package store keeps the results of past runs on this host, in files only their
// owner may read: a result holds the node's address and this host's public one.
package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/privfile"
	"github.com/Lynthar/ConnVerifier/internal/report"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Keep is how many results stay; saving one more removes the oldest.
const Keep = 200

const fileTime = "20060102T150405Z"

// ErrNone is Latest's answer when no result has been saved.
var ErrNone = errors.New("no saved result")

// name is a saved result's file name: when its run started, UTC, then the first
// characters of its run ID. Only files so named are listed or removed.
var name = regexp.MustCompile(`^\d{8}T\d{6}Z-[a-z0-9]{4}\.json$`)

// Dir is where results are kept, by each platform's convention for data a program
// keeps for its user: under XDG_STATE_HOME, Application Support, or LocalAppData.
func Dir() (string, error) {
	var base string
	var err error
	switch runtime.GOOS {
	case "windows":
		base, err = os.UserCacheDir()
	case "darwin", "ios":
		base, err = os.UserConfigDir()
	default:
		if base = os.Getenv("XDG_STATE_HOME"); !filepath.IsAbs(base) {
			var home string
			home, err = os.UserHomeDir()
			base = filepath.Join(home, ".local", "state")
		}
	}
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "connverifier", "results"), nil
}

// Save writes run into dir as the JSON report.JSON gives, and returns the file.
// It then removes the oldest results beyond Keep.
func Save(dir string, run result.Run) (string, error) {
	var b bytes.Buffer
	if err := report.JSON(&b, run); err != nil {
		return "", err
	}
	if err := privfile.EnsureDir(dir); err != nil {
		return "", err
	}
	id := strings.ToLower(run.RunID)
	if len(id) > 4 {
		id = id[:4]
	}
	path := filepath.Join(dir, run.Started.UTC().Format(fileTime)+"-"+id+".json")
	if !name.MatchString(filepath.Base(path)) {
		return "", errors.New("the run has no usable ID to name its file by")
	}
	if err := privfile.Write(path, b.Bytes()); err != nil {
		return "", err
	}
	saved, err := List(dir)
	if err != nil {
		return path, err
	}
	for _, old := range saved[min(Keep, len(saved)):] {
		os.Remove(old)
	}
	return path, nil
}

// List returns the saved results in dir, newest first. A directory that does not
// exist holds none.
func List(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		if e.Type().IsRegular() && name.MatchString(e.Name()) {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	slices.Sort(paths)
	slices.Reverse(paths)
	return paths, nil
}

// Since returns readable results whose runs started at or after since.
func Since(dir string, since time.Time) ([]result.Run, error) {
	paths, err := List(dir)
	if err != nil {
		return nil, err
	}
	firstSecond := since.UTC().Format(fileTime)
	var runs []result.Run
	for _, path := range paths {
		if filepath.Base(path) < firstSecond {
			break
		}
		// Names order runs only to the second. Check each run in the boundary second.
		if run, err := Load(path); err == nil && !run.Started.Before(since) {
			runs = append(runs, run)
		}
	}
	return runs, nil
}

// Latest returns the newest saved result in dir, or ErrNone.
func Latest(dir string) (string, error) {
	saved, err := List(dir)
	if err != nil {
		return "", err
	}
	if len(saved) == 0 {
		return "", ErrNone
	}
	return saved[0], nil
}

// Load reads a result from a file Save wrote, or any file holding a result's JSON.
func Load(path string) (result.Run, error) {
	f, err := os.Open(path)
	if err != nil {
		return result.Run{}, err
	}
	defer f.Close()
	return report.Parse(f)
}
