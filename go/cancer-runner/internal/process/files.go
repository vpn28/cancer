package process

import (
	"fmt"
	"os"
	"path/filepath"
)

// EnsureDir creates a directory (including parents) with mode 0755.
func EnsureDir(path string) error {
	if err := os.MkdirAll(path, 0o755); err != nil {
		return fmt.Errorf("cannot create directory %s: %w", path, err)
	}
	return nil
}

// EnsureParentDir creates the parent directory of path if it does not exist.
func EnsureParentDir(path string) error {
	if path == "" {
		return nil
	}
	return EnsureDir(filepath.Dir(path))
}

// OpenOrCreate opens a file for appending, creating it (and its parents) if needed.
func OpenOrCreate(path string) (*os.File, error) {
	if err := EnsureParentDir(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot open file %s: %w", path, err)
	}
	return f, nil
}
