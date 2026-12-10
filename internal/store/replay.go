package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/stability"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

var segmentName = regexp.MustCompile(`^windows-[0-9]{4}\.jsonl$`)

type recordedFamily struct {
	windows []stability.Window
	events  []result.Event
}

type recording struct {
	started   time.Time
	id        string
	segments  []string
	truncated bool
	families  map[string]*recordedFamily
}

func (r *recording) family(family string) *recordedFamily {
	f := r.families[family]
	if f == nil {
		f = &recordedFamily{}
		r.families[family] = f
	}
	return f
}

func readRows[T any](path string, take func(T) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	for {
		var row T
		if err := dec.Decode(&row); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := take(row); err != nil {
			return err
		}
	}
}

func recordingFiles(dir string) (*recording, error) {
	base := strings.TrimSuffix(filepath.Base(dir), ".d")
	if !runBase.MatchString(base) {
		return nil, fmt.Errorf("invalid recording directory name %q", filepath.Base(dir))
	}
	stamp, id, _ := strings.Cut(base, "-")
	started, err := time.Parse(fileTime, stamp)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	r := &recording{started: started, id: id, families: map[string]*recordedFamily{}}
	for _, e := range entries {
		if e.Type().IsRegular() && segmentName.MatchString(e.Name()) {
			r.segments = append(r.segments, filepath.Join(dir, e.Name()))
		}
		if e.Name() == truncatedFile {
			r.truncated = true
		}
	}
	return r, nil
}

func readRecording(dir string) (*recording, error) {
	r, err := recordingFiles(dir)
	if err != nil {
		return nil, err
	}
	type eventKey struct {
		family, kind string
		at           time.Time
	}
	index := map[eventKey]int{}
	err = readRows(filepath.Join(dir, "events.jsonl"), func(row eventRow) error {
		row.At = row.At.UTC()
		key := eventKey{row.Family, row.Kind, row.At}
		f := r.family(row.Family)
		if i, ok := index[key]; ok {
			f.events[i] = row.Event
		} else {
			index[key] = len(f.events)
			f.events = append(f.events, row.Event)
		}
		return nil
	})
	// A crash can cut the last append short. Earlier events were each synced.
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return r, nil
}

// ReadWindows visits only sealed segments and reports whether the recorder hit
// its window budget. Returning an error from visit stops reading immediately.
func ReadWindows(dir string, visit func(string, stability.Window) error) (bool, error) {
	r, err := recordingFiles(dir)
	if err != nil {
		return false, err
	}
	return r.truncated, r.readWindows(visit)
}

func (r *recording) readWindows(visit func(string, stability.Window) error) error {
	for _, segment := range r.segments {
		if err := readRows(segment, func(row windowRow) error { return visit(row.Family, row.Window) }); err != nil {
			return err
		}
	}
	return nil
}

// InterruptedCounts reads the start time and counts distinct events and sealed
// segments without reading the window rows.
func InterruptedCounts(dir string) (time.Time, int, int, error) {
	r, err := readRecording(dir)
	if err != nil {
		return time.Time{}, 0, 0, err
	}
	var events int
	for _, f := range r.families {
		events += len(f.events)
	}
	return r.started, events, len(r.segments), nil
}

func replay(dir string) (result.Run, error) {
	r, err := readRecording(dir)
	if err != nil {
		return result.Run{}, err
	}
	if err := r.readWindows(func(family string, w stability.Window) error {
		f := r.family(family)
		f.windows = append(f.windows, w)
		return nil
	}); err != nil {
		return result.Run{}, err
	}
	run := result.Run{Schema: result.Schema, Tool: result.Tool{Name: "connverifier"}, RunID: r.id,
		Started: r.started, Ended: r.started, Interrupted: true, Checks: []result.Check{}}
	for _, family := range slices.Sorted(maps.Keys(r.families)) {
		f := r.families[family]
		c, end := stability.Replay(family, f.windows, f.events)
		recordingDetails(&c, dir, r.truncated)
		run.Checks = append(run.Checks, c)
		if end.After(run.Ended) {
			run.Ended = end
		}
	}
	run.ElapsedMs = run.Ended.Sub(run.Started).Milliseconds()
	return run, nil
}
