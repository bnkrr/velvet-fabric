// Package runtimefile stores process-restart timestamps on the runtime filesystem.
package runtimefile

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Touch records the observation time, even if the helper runs later.
func Touch(path string, at time.Time) error {
	if err := os.Chtimes(path, at, at); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chtimes(path, at, at)
}
