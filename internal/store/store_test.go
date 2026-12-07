package store

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

func run(at time.Time, id string) result.Run {
	return result.Run{Schema: result.Schema, RunID: id, Started: at, Ended: at.Add(time.Minute), ElapsedMs: 60_000,
		Checks: []result.Check{{ID: "gateway", Status: result.Pass, Params: map[string]any{}, Metrics: []result.Metric{}}}}
}

var start = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// A saved result reads back as the run it was, from a file and a directory only
// its owner may read.
func TestSaveAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")
	want := run(start, "ABCDEFGH")
	path, err := Save(dir, want)
	if err != nil {
		t.Fatal(err)
	}
	if got := filepath.Base(path); got != "20260102T030405Z-abcd.json" {
		t.Errorf("file name %q", got)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.RunID != want.RunID || !got.Started.Equal(want.Started) || len(got.Checks) != 1 || got.Checks[0].ID != "gateway" {
		t.Errorf("read back %+v", got)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{dir, path} {
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s has mode %v: others can read it", p, fi.Mode().Perm())
			}
		}
	}
	if latest, err := Latest(dir); err != nil || latest != path {
		t.Errorf("latest %q, %v; want %q", latest, err, path)
	}
}

// Results beyond Keep go, oldest first; files not named as results are not touched.
func TestSaveKeepsTheNewest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stray := filepath.Join(dir, "notes.json")
	if err := os.WriteFile(stray, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range Keep + 3 {
		if _, err := Save(dir, run(start.Add(time.Duration(i)*time.Second), fmt.Sprintf("r%03dxxxx", i))); err != nil {
			t.Fatal(err)
		}
	}
	saved, err := List(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != Keep {
		t.Fatalf("%d results kept, want %d", len(saved), Keep)
	}
	newest, oldest := filepath.Base(saved[0]), filepath.Base(saved[len(saved)-1])
	if newest != "20260102T030727Z-r202.json" || oldest != "20260102T030408Z-r003.json" {
		t.Errorf("kept %s … %s", newest, oldest)
	}
	if _, err := os.Stat(stray); err != nil {
		t.Errorf("a file that is not a result was removed: %v", err)
	}
}

func TestNothingSaved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "never-made")
	if saved, err := List(dir); err != nil || len(saved) != 0 {
		t.Errorf("list of a missing directory: %v, %v", saved, err)
	}
	if _, err := Latest(dir); err != ErrNone {
		t.Errorf("latest of a missing directory: %v", err)
	}
}

func TestSince(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")
	cutoff := start.Add(500 * time.Millisecond)
	if got, err := Since(dir, cutoff); err != nil || len(got) != 0 {
		t.Fatalf("missing directory: %v, %v", got, err)
	}
	for _, r := range []result.Run{
		run(start.Add(-time.Hour), "old1"), run(cutoff.Add(-time.Nanosecond), "zzzz"),
		run(cutoff, "aaaa"), run(cutoff.Add(time.Hour), "new1"),
	} {
		if _, err := Save(dir, r); err != nil {
			t.Fatal(err)
		}
	}
	bad := filepath.Join(dir, "20260102T050000Z-bad1.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	runs, err := Since(dir, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range runs {
		ids = append(ids, r.RunID)
	}
	if !slices.Equal(ids, []string{"new1", "aaaa"}) {
		t.Errorf("results since %v: %v", cutoff, ids)
	}
	if _, err := Since(bad, cutoff); err == nil {
		t.Error("a regular file in place of the results directory must report an error")
	}
}

// A directory others can read is refused rather than written into.
func TestSaveRefusesASharedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no permission bits on Windows")
	}
	dir := filepath.Join(t.TempDir(), "results")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Save(dir, run(start, "ABCDEFGH")); err == nil {
		t.Error("saved into a directory others can read")
	}
}
