// Package store keeps the results of past runs on this host, in files only their
// owner may read: a result holds the node's address and this host's public one.
package store

import (
	"bytes"
	"cmp"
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

// runBase matches the UTC start and ID prefix shared by a result and its recording.
var runBase = regexp.MustCompile(`^\d{8}T\d{6}Z-[a-z0-9]{4}$`)

func resultBase(started time.Time, runID string) (string, error) {
	id := strings.ToLower(runID)
	base := started.UTC().Format(fileTime) + "-" + id[:min(4, len(id))]
	if !runBase.MatchString(base) {
		return "", errors.New("the run has no usable ID to name its file by")
	}
	return base, nil
}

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
	base, err := resultBase(run.Started, run.RunID)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, base+".json")
	if err := privfile.Write(path, b.Bytes()); err != nil {
		return "", err
	}
	saved, err := ListRuns(dir)
	if err != nil {
		return path, err
	}
	for _, old := range saved[min(Keep, len(saved)):] {
		if old.Recording != "" {
			if err := os.RemoveAll(old.Recording); err != nil {
				return path, err
			}
		}
		if old.Result != "" {
			if err := os.Remove(old.Result); err != nil && !errors.Is(err, os.ErrNotExist) {
				return path, err
			}
		}
	}
	return path, nil
}

// List returns the saved results in dir, newest first. A directory that does not
// exist holds none.
func List(dir string) ([]string, error) {
	runs, err := ListRuns(dir)
	var paths []string
	for _, r := range runs {
		if r.Result != "" {
			paths = append(paths, r.Result)
		}
	}
	return paths, err
}

// Interrupted lists recording directories without a final result, newest first.
func Interrupted(dir string) ([]string, error) {
	runs, err := ListRuns(dir)
	var paths []string
	for _, r := range runs {
		if r.Recording != "" && r.Result == "" {
			paths = append(paths, r.Recording)
		}
	}
	return paths, err
}

// RunFiles pairs a final JSON result with its recording directory when present.
type RunFiles struct{ Result, Recording string }

// Path returns the file or recording directory that Load can open for this run.
func (f RunFiles) Path() string { return cmp.Or(f.Result, f.Recording) }

// ListRuns returns saved results and interrupted recordings together, newest first.
func ListRuns(dir string) ([]RunFiles, error) {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	entries, err := os.ReadDir(dir) // on Windows ErrNotExist for a file too, which is no empty list
	if err != nil {
		return nil, err
	}
	var runs []RunFiles
	var previous string
	for _, e := range slices.Backward(entries) {
		ext := filepath.Ext(e.Name())
		base := strings.TrimSuffix(e.Name(), ext)
		file := ext == ".json" && e.Type().IsRegular()
		recording := ext == ".d" && e.IsDir()
		if (!file && !recording) || !runBase.MatchString(base) {
			continue
		}
		if base != previous {
			runs = append(runs, RunFiles{})
			previous = base
		}
		r := &runs[len(runs)-1]
		if recording {
			r.Recording = filepath.Join(dir, e.Name())
		} else {
			r.Result = filepath.Join(dir, e.Name())
		}
	}
	return runs, nil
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

// Load reads a result's JSON or replays the finalized contents of a recording directory.
func Load(path string) (result.Run, error) {
	f, err := os.Open(path)
	if err != nil {
		return result.Run{}, err
	}
	defer f.Close()
	if filepath.Ext(filepath.Clean(path)) == ".d" {
		info, err := f.Stat()
		if err != nil {
			return result.Run{}, err
		}
		if info.IsDir() {
			return replay(filepath.Clean(path))
		}
	}
	return report.Parse(f)
}
