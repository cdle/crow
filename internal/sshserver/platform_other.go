//go:build !unix

package sshserver

func platformSupported() bool { return false }
