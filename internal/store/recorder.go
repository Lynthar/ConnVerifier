package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/privfile"
	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	segmentTime   = 10 * time.Minute
	segmentBytes  = 1 << 20
	windowBudget  = 64 << 20
	truncatedFile = "windows.truncated"
)

type windowRow struct {
	Family string `json:"family"`
	stability.Window
}

type eventRow struct {
	Family string `json:"family"`
	result.Event
}

// Recorder journals the windows and events of every family in one run.
// Close returns any error from their writes.
type Recorder struct {
	mu                   sync.Mutex
	dir                  string
	events, part         *os.File
	start                time.Time
	segment, size, total int
	truncated            bool
	windowErr, eventErr  error
}

// Dir is the recording directory alongside the eventual result.
func (r *Recorder) Dir() string { return r.dir }

// Begin creates an owner-only recording directory alongside the eventual result.
func Begin(dir string, started time.Time, runID string) (*Recorder, error) {
	base, err := resultBase(started, runID)
	if err != nil {
		return nil, err
	}
	if err := privfile.EnsureDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, base+".d")
	if err := os.Mkdir(path, 0o700); err != nil {
		return nil, err
	}
	f, err := privfile.OpenAppend(filepath.Join(path, "events.jsonl"))
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	if err := errors.Join(syncDir(path), syncDir(dir)); err != nil {
		f.Close()
		os.Remove(f.Name())
		os.Remove(path)
		return nil, err
	}
	return &Recorder{dir: path, events: f, start: started}, nil
}

// Annotate adds the recording's relative path and any truncation warning to a
// stability check. Call it after Close so it sees both families' writes.
func (r *Recorder) Annotate(c *result.Check) {
	recordingDetails(c, r.dir, r.truncated)
}

func recordingDetails(c *result.Check, dir string, truncated bool) {
	if c.Params == nil {
		c.Params = map[string]any{}
	}
	c.Params["windows"] = filepath.Base(dir)
	if truncated {
		c.Warnings = append(c.Warnings, result.Message{Key: "stability.warning.windows_truncated"})
	}
}

// Window adds a resolved window to the current segment.
func (r *Recorder) Window(family string, w stability.Window) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.windowErr == nil && !r.truncated {
		r.windowErr = r.writeWindow(windowRow{family, w})
	}
}

func (r *Recorder) writeWindow(row windowRow) error {
	b, err := json.Marshal(row)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if r.total+len(b) > windowBudget {
		r.truncated = true
		if err := r.seal(); err != nil {
			return err
		}
		if err := privfile.Write(filepath.Join(r.dir, truncatedFile), nil); err != nil {
			return err
		}
		return syncDir(r.dir)
	}
	if r.size+len(b) > segmentBytes {
		if err := r.seal(); err != nil {
			return err
		}
		r.start = row.Start
	}
	if r.part == nil {
		r.segment++
		path := filepath.Join(r.dir, fmt.Sprintf(".windows-%04d.jsonl.part", r.segment))
		r.part, err = privfile.OpenAppend(path)
		if err != nil {
			return err
		}
	}
	if _, err := r.part.Write(b); err != nil {
		return err
	}
	r.size += len(b)
	r.total += len(b)
	if row.End.Sub(r.start) >= segmentTime || r.size >= segmentBytes || r.total == windowBudget {
		r.start = row.End
		return r.seal()
	}
	return nil
}

func (r *Recorder) seal() error {
	f := r.part
	if f == nil {
		return nil
	}
	r.part, r.size = nil, 0
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	final := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f.Name()), "."), ".part")
	if err := os.Rename(f.Name(), filepath.Join(r.dir, final)); err != nil {
		return err
	}
	return syncDir(r.dir)
}

// Event appends and syncs one timeline update independently of the window budget.
func (r *Recorder) Event(family string, e result.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.eventErr == nil {
		r.eventErr = json.NewEncoder(r.events).Encode(eventRow{family, e})
		if r.eventErr == nil {
			r.eventErr = r.events.Sync()
		}
	}
}

// Close finalizes the last segment after all callbacks have returned.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.windowErr == nil {
		r.windowErr = r.seal()
	} else if r.part != nil {
		r.part.Close() // a failed write leaves only a .part
	}
	return errors.Join(r.windowErr, r.eventErr, r.events.Close())
}

// Sync the directory entry as well as the file it names. Windows does not
// support flushing a directory through os.File.Sync.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
