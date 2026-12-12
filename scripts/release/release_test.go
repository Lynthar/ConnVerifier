package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTargetsAreTheCrossbuildTargets(t *testing.T) {
	script, err := os.ReadFile("../crossbuild.sh")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, m := range regexp.MustCompile(`(?m)^build (.+)$`).FindAllStringSubmatch(string(script), -1) {
		want = append(want, m[1])
	}
	var got []string
	for _, tg := range targets {
		got = append(got, strings.Join(append([]string{"GOOS=" + tg.goos, "GOARCH=" + tg.goarch}, tg.env...), " "))
	}
	if !slices.Equal(got, want) {
		t.Errorf("release targets\n%q\ncrossbuild.sh\n%q", got, want)
	}
}

var stamp = time.Date(2026, 12, 12, 6, 28, 18, 0, time.UTC)

var files = []file{{"connverifier", 0o755, []byte("\x7fELF program")}, {"LICENSE", 0o644, []byte("MIT License\n")}}

func TestTarGzIsTheSameEachTime(t *testing.T) {
	a, err := tarGz(files, stamp)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := tarGz(files, stamp); !bytes.Equal(a, b) {
		t.Fatal("two runs differ")
	}
	gz, err := gzip.NewReader(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	if !gz.ModTime.IsZero() || gz.Name != "" {
		t.Errorf("gzip header carries %v %q", gz.ModTime, gz.Name)
	}
	tr := tar.NewReader(gz)
	for _, f := range files {
		h, err := tr.Next()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		if h.Name != f.name || h.FileInfo().Mode().Perm() != f.mode || !h.ModTime.Equal(stamp) ||
			h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || !bytes.Equal(data, f.data) {
			t.Errorf("entry %+v, data %q; want %s %v", h, data, f.name, f.mode)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Errorf("after the files: %v", err)
	}
}

func TestZipIsTheSameEachTime(t *testing.T) {
	a, err := zipOf(files, stamp)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := zipOf(files, stamp); !bytes.Equal(a, b) {
		t.Fatal("two runs differ")
	}
	zr, err := zip.NewReader(bytes.NewReader(a), int64(len(a)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != len(files) {
		t.Fatalf("%d entries", len(zr.File))
	}
	for i, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		f := files[i]
		if zf.Name != f.name || zf.Mode().Perm() != f.mode || !zf.Modified.Equal(stamp) || !bytes.Equal(data, f.data) {
			t.Errorf("entry %s %v %v, data %q; want %s %v", zf.Name, zf.Mode(), zf.Modified, data, f.name, f.mode)
		}
	}
}

func TestAgree(t *testing.T) {
	info := func(version string, deps ...string) *debug.BuildInfo {
		bi := &debug.BuildInfo{Main: debug.Module{Version: version}, Settings: []debug.BuildSetting{{Key: "vcs.time", Value: "2026-12-12T06:28:18Z"}}}
		for _, d := range deps {
			path, ver, _ := strings.Cut(d, "@")
			bi.Deps = append(bi.Deps, &debug.Module{Path: path, Version: ver})
		}
		return bi
	}
	version, got, err := agree([]*debug.BuildInfo{info("v0.1.0", "golang.org/x/sys@v0.48.0"), info("v0.1.0", "golang.org/x/sys@v0.48.0")})
	if err != nil || version != "v0.1.0" || !got.Equal(stamp) {
		t.Errorf("agree = %q, %v, %v", version, got, err)
	}
	for name, infos := range map[string][]*debug.BuildInfo{
		"no version":      {info("(devel)")},
		"dirty":           {info("v0.1.0+dirty")},
		"other version":   {info("v0.1.0"), info("v0.1.1")},
		"other modules":   {info("v0.1.0", "golang.org/x/sys@v0.48.0"), info("v0.1.0", "golang.org/x/net@v0.56.0")},
		"other module at": {info("v0.1.0", "golang.org/x/sys@v0.48.0"), info("v0.1.0", "golang.org/x/sys@v0.47.0")},
	} {
		if _, _, err := agree(infos); err == nil {
			t.Errorf("%s: agreed", name)
		}
	}
	noTime := info("v0.1.0")
	noTime.Settings = nil
	if _, _, err := agree([]*debug.BuildInfo{noTime}); err == nil {
		t.Error("agreed without a commit time")
	}
}

func TestLicenseIn(t *testing.T) {
	dir := func(names ...string) string {
		d := t.TempDir()
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(d, n), []byte(n), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	if text, err := licenseIn(dir("LICENSE.md", "README.md", "PATENTS")); err != nil || string(text) != "LICENSE.md" {
		t.Errorf("licenseIn = %q, %v", text, err)
	}
	for name, d := range map[string]string{"none": dir("README.md"), "two": dir("LICENSE", "COPYING")} {
		if _, err := licenseIn(d); err == nil {
			t.Errorf("%s: found one", name)
		}
	}
}
