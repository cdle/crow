//go:build windows

package upgrade

import (
	"golang.org/x/sys/windows"
	"os/exec"
)

func replaceFile(from, to string) error {
	f, e := windows.UTF16PtrFromString(from)
	if e != nil {
		return e
	}
	t, e := windows.UTF16PtrFromString(to)
	if e != nil {
		return e
	}
	return windows.MoveFileEx(f, t, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
func syncDir(string) error           { return nil }
func stopWorker(cmd *exec.Cmd) error { return cmd.Process.Kill() }
