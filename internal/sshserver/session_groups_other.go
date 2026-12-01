//go:build unix && !linux && !darwin

package sshserver

func terminalSessionGroups(int) map[int]int { return nil }
