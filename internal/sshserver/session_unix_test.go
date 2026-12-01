//go:build unix

package sshserver

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInteractiveShellSelection(t *testing.T) {
	for _, test := range []struct {
		name       string
		bashMode   os.FileMode
		bashDir    bool
		configured string
		wantBash   bool
		wantCustom bool
	}{
		{name: "bash overrides service shell", bashMode: 0755, configured: "custom", wantBash: true},
		{name: "no bash uses configured shell", configured: "custom", wantCustom: true},
		{name: "nonexecutable bash uses configured shell", bashMode: 0644, configured: "custom", wantCustom: true},
		{name: "bash directory is ignored", bashDir: true, configured: "custom", wantCustom: true},
		{name: "missing configured shell uses sh", configured: "missing"},
		{name: "relative configured shell uses sh", configured: "relative"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			bash := filepath.Join(directory, "bash")
			if test.bashDir {
				if err := os.Mkdir(bash, 0755); err != nil {
					t.Fatal(err)
				}
			} else if test.bashMode != 0 {
				if err := os.WriteFile(bash, []byte("#!/bin/sh\n"), test.bashMode); err != nil {
					t.Fatal(err)
				}
			}
			configured := filepath.Join(directory, test.configured)
			if test.configured == "custom" {
				if err := os.WriteFile(configured, []byte("#!/bin/sh\n"), 0755); err != nil {
					t.Fatal(err)
				}
			} else if test.configured == "relative" {
				configured = "sh"
			}
			want := "/bin/sh"
			if test.wantBash {
				want = bash
			} else if test.wantCustom {
				want = configured
			}
			if got := interactiveShell(configured, directory); got != want {
				t.Fatalf("interactive shell = %q, want %q", got, want)
			}
		})
	}
}
