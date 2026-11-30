//go:build !windows

package upgrade

import (
	"os"
	"os/exec"
	"syscall"
)

func replaceFile(from, to string) error { return os.Rename(from, to) }
func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func stopWorker(cmd *exec.Cmd) error { return cmd.Process.Signal(syscall.SIGTERM) }
