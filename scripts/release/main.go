// Command release builds the release archives from a clean git checkout:
//
//	go run ./scripts/release [-out dist]
//
// It builds connverifier for every release target with the Go version it pins,
// packs each with LICENSE and the licenses of what it links, and writes
// SHA256SUMS. The output depends only on the commit: run it on the same tag on
// any host and the files match the release byte for byte.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

// goVersion builds every release, and runs this program so that its archives
// compress the same way on every host.
const goVersion = "go1.27.5"

type target struct {
	goos, goarch string
	env          []string // GOARM or GOMIPS
	name         string   // in the archive's name
}

// targets must list what scripts/crossbuild.sh compiles; a test holds them together.
var targets = []target{
	{"linux", "amd64", nil, "linux_amd64"},
	{"linux", "arm64", nil, "linux_arm64"},
	{"linux", "arm", []string{"GOARM=7"}, "linux_armv7"},
	{"linux", "arm", []string{"GOARM=5"}, "linux_armv5"},
	{"linux", "mips", []string{"GOMIPS=softfloat"}, "linux_mips"},
	{"linux", "mipsle", []string{"GOMIPS=softfloat"}, "linux_mipsle"},
	{"windows", "amd64", nil, "windows_amd64"},
	{"windows", "arm64", nil, "windows_arm64"},
	{"darwin", "amd64", nil, "macos_amd64"},
	{"darwin", "arm64", nil, "macos_arm64"},
}

func main() {
	out := flag.String("out", "dist", "directory to write the release files to; must not exist")
	flag.Parse()
	if runtime.Version() != goVersion {
		reexec()
		return
	}
	if err := release(*out); err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

// reexec runs this program again under the pinned Go version, which the go
// command downloads if this host does not have it.
func reexec() {
	if os.Getenv("GOTOOLCHAIN") == goVersion {
		fmt.Fprintf(os.Stderr, "release: running under %s with GOTOOLCHAIN=%s\n", runtime.Version(), goVersion)
		os.Exit(1)
	}
	cmd := exec.Command("go", append([]string{"run", "./scripts/release"}, os.Args[1:]...)...)
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN="+goVersion)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func release(out string) error {
	if status, err := command("git", "status", "--porcelain"); err != nil {
		return err
	} else if status != "" {
		return fmt.Errorf("the tree has changes or untracked files, which a build would mark +dirty:\n%s", status)
	}
	if _, err := os.Stat(out); err == nil {
		return fmt.Errorf("%s exists; remove it first", out)
	}
	license, err := os.ReadFile("LICENSE")
	if err != nil {
		return err
	}
	build, err := os.MkdirTemp("", "connverifier-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(build)

	var infos []*debug.BuildInfo
	for _, t := range targets {
		bin := filepath.Join(build, t.name, t.binary())
		if err := t.build(bin); err != nil {
			return err
		}
		info, err := buildinfo.ReadFile(bin)
		if err != nil {
			return fmt.Errorf("%s: %w", bin, err)
		}
		infos = append(infos, info)
	}
	version, stamp, err := agree(infos)
	if err != nil {
		return err
	}
	notices, err := thirdParty(infos[0])
	if err != nil {
		return err
	}

	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	var sums strings.Builder
	for _, t := range targets {
		bin, err := os.ReadFile(filepath.Join(build, t.name, t.binary()))
		if err != nil {
			return err
		}
		files := []file{{t.binary(), 0o755, bin}, {"LICENSE", 0o644, license}, {"THIRD_PARTY_LICENSES.txt", 0o644, notices}}
		name := "connverifier_" + version + "_" + t.name
		var data []byte
		if t.goos == "windows" {
			name += ".zip"
			data, err = zipOf(files, stamp)
		} else {
			name += ".tar.gz"
			data, err = tarGz(files, stamp)
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(sum[:]), name)
		fmt.Printf("%-48s %5.1f MB\n", name, float64(len(data))/(1<<20))
	}
	return os.WriteFile(filepath.Join(out, "SHA256SUMS"), []byte(sums.String()), 0o644)
}

func (t target) binary() string {
	if t.goos == "windows" {
		return "connverifier.exe"
	}
	return "connverifier"
}

// build compiles the program with every setting that shapes its bytes stated,
// whatever this shell's environment says.
func (t target) build(bin string) error {
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", bin, "./cmd/connverifier")
	cmd.Env = append(os.Environ(),
		"GOTOOLCHAIN="+goVersion, "CGO_ENABLED=0", "GOFLAGS=", "GOEXPERIMENT=",
		"GOOS="+t.goos, "GOARCH="+t.goarch, "GOAMD64=v1", "GOARM64=v8.0", "GOARM=", "GOMIPS=")
	cmd.Env = append(cmd.Env, t.env...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("building %s: %w", t.name, err)
	}
	return nil
}

// agree returns the version and commit time every build carries, and fails
// unless all of them link the same modules: one notice file and one SBOM cover
// every archive.
func agree(infos []*debug.BuildInfo) (version string, stamp time.Time, err error) {
	first := infos[0]
	version = first.Main.Version
	if version == "" || version == "(devel)" || strings.HasSuffix(version, "+dirty") {
		return "", time.Time{}, fmt.Errorf("the build carries version %q, not one from a clean git checkout", version)
	}
	for _, s := range first.Settings {
		if s.Key == "vcs.time" {
			stamp, err = time.Parse(time.RFC3339, s.Value)
		}
	}
	if stamp.IsZero() || err != nil {
		return "", time.Time{}, fmt.Errorf("the build carries no commit time")
	}
	for _, info := range infos[1:] {
		if info.Main.Version != version || !slices.EqualFunc(info.Deps, first.Deps, sameModule) {
			return "", time.Time{}, fmt.Errorf("the targets link different modules or versions")
		}
	}
	return version, stamp.UTC(), nil
}

func sameModule(a, b *debug.Module) bool {
	return a.Path == b.Path && a.Version == b.Version && a.Sum == b.Sum && (a.Replace == nil) == (b.Replace == nil)
}

// thirdParty is the license text of Go and of every module the program links,
// in the order the build lists them.
func thirdParty(info *debug.BuildInfo) ([]byte, error) {
	goroot, err := command("go", "env", "GOROOT")
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("connverifier is built with Go and links the modules below. Their licenses follow.\n")
	if err := notice(&b, info.GoVersion+" (https://go.dev)", goroot); err != nil {
		return nil, err
	}
	for _, m := range info.Deps {
		if m.Replace != nil {
			return nil, fmt.Errorf("%s is replaced; its license would come from elsewhere", m.Path)
		}
		dir, err := moduleDir(m.Path + "@" + m.Version)
		if err != nil {
			return nil, err
		}
		if err := notice(&b, m.Path+" "+m.Version, dir); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}

func notice(b *bytes.Buffer, title, dir string) error {
	text, err := licenseIn(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", title, err)
	}
	fmt.Fprintf(b, "\n%s\n%s\n%s\n\n%s", strings.Repeat("=", 72), title, strings.Repeat("-", 72), text)
	if !bytes.HasSuffix(text, []byte("\n")) {
		b.WriteByte('\n')
	}
	return nil
}

// licenseIn reads the one license file at the root of a module or GOROOT.
func licenseIn(dir string) ([]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var found []string
	for _, e := range entries {
		base := strings.ToUpper(strings.TrimSuffix(e.Name(), filepath.Ext(e.Name())))
		if !e.IsDir() && (base == "LICENSE" || base == "LICENCE" || base == "COPYING") {
			found = append(found, e.Name())
		}
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("want one license file in %s, found %q", dir, found)
	}
	return os.ReadFile(filepath.Join(dir, found[0]))
}

func moduleDir(mod string) (string, error) {
	text, err := command("go", "mod", "download", "-json", mod)
	if err != nil {
		return "", err
	}
	var m struct{ Dir, Error string }
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		return "", err
	}
	if m.Error != "" || m.Dir == "" {
		return "", fmt.Errorf("%s: %s", mod, m.Error)
	}
	return m.Dir, nil
}

func command(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN="+goVersion)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out)), nil
}

type file struct {
	name string
	mode os.FileMode
	data []byte
}

// tarGz packs files with every header field fixed: the commit time, no owner.
func tarGz(files []file, stamp time.Time) ([]byte, error) {
	var b bytes.Buffer
	gz, err := gzip.NewWriterLevel(&b, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	for _, f := range files {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: f.name, Mode: int64(f.mode), Size: int64(len(f.data)), ModTime: stamp, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func zipOf(files []file, stamp time.Time) ([]byte, error) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(w, flate.BestCompression)
	})
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: stamp}
		h.SetMode(f.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
