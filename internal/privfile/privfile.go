// Package privfile keeps files only their owner may read: a node's key and
// invites, a saved invite, the results of past runs.
package privfile

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// EnsureDir creates dir owner-only, or refuses one that others can read.
func EnsureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return Check(dir)
}

// Check refuses a file or directory with group or other permission bits.
// Windows has no such bits, so the check does not apply there.
func Check(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return checkMode(path, fi)
}

func checkMode(path string, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible to other users (mode %v); restrict it to the owner", path, fi.Mode().Perm())
	}
	return nil
}

// OpenAppend opens an owner-only file for appending, creating it if needed.
func OpenAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		fi, err := f.Stat()
		if err == nil {
			err = checkMode(path, fi)
		}
		if err != nil {
			f.Close()
			return nil, err
		}
	}
	return f, nil
}

// Write replaces path atomically with an owner-only file, so a reader never sees
// it half written.
func Write(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
