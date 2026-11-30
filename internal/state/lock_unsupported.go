//go:build !unix && !windows

package state

import (
	"errors"
	"os"
)

type fileLock struct{}

func lockState(string) (*fileLock, error) {
	return nil, errors.New("persistent state locks require Unix or Windows")
}
func (*fileLock) close() error                  { return nil }
func syncDirectory(string) error                { return nil }
func replaceFile(oldPath, newPath string) error { return os.Rename(oldPath, newPath) }
