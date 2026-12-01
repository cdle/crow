package sshserver

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A PTY's session ID is the login shell PID, established by pty.StartWithSize.
// /proc enumerates jobs without launching a helper under the Crow service user.
func terminalSessionGroups(session int) map[int]int {
	groups := make(map[int]int)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return groups
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			continue
		}
		end := strings.LastIndexByte(string(data), ')')
		if end < 0 {
			continue
		}
		fields := strings.Fields(string(data[end+1:]))
		if len(fields) < 4 {
			continue
		}
		sid, err := strconv.Atoi(fields[3])
		if err != nil || sid != session {
			continue
		}
		group, err := strconv.Atoi(fields[2])
		if err == nil && group > 1 {
			groups[group] = pid
		}
	}
	return groups
}
