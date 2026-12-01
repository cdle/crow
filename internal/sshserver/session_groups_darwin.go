package sshserver

import "golang.org/x/sys/unix"

func terminalSessionGroups(session int) map[int]int {
	groups := make(map[int]int)
	processes, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return groups
	}
	for _, process := range processes {
		pid, group := int(process.Proc.P_pid), int(process.Eproc.Pgid)
		if pid <= 1 || group <= 1 {
			continue
		}
		if sid, err := unix.Getsid(pid); err == nil && sid == session {
			groups[group] = pid
		}
	}
	return groups
}
