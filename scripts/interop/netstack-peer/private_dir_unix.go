//go:build !windows

package main

import (
	"fmt"
	"os"
)

// mkdirPrivate creates dir with mode 0700, failing if it exists. The client refuses a
// profile directory that group or others can write.
func mkdirPrivate(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	// The umask can only clear bits, but make the mode exact.
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("restrict %s: %w", dir, err)
	}
	return nil
}
