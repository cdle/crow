//go:build unix

package sshserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func testServer(t *testing.T) *Server {
	t.Helper()
	s, err := New(filepath.Join(t.TempDir(), "ssh_host_ed25519_key"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func testClient(t *testing.T, s *Server, key ssh.Signer, port uint16) (*ssh.Client, error) {
	t.Helper()
	conn, err := s.Dial(context.Background(), port)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	client, channels, requests, err := ssh.NewClientConn(conn, "virtual:22", &ssh.ClientConfig{
		User: s.Status().User, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != s.Status().HostKeyFingerprint {
				return errors.New("unexpected SSH host identity")
			}
			return nil
		},
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(client, channels, requests), nil
}

func TestDefaultOffAndMultipleKeys(t *testing.T) {
	s := testServer(t)
	if _, err := s.Dial(context.Background(), 22); !errors.Is(err, ErrDisabled) {
		t.Fatalf("default SSH dial: %v", err)
	}
	if _, err := os.Stat(s.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled SSH created a host key: %v", err)
	}
	first, firstPublic := testKey(t)
	second, secondPublic := testKey(t)
	stranger, _ := testKey(t)
	if err := s.Apply(Policy{Enabled: true, Port: 2222, AuthorizedKeys: []string{firstPublic, secondPublic}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Dial(context.Background(), 22); !errors.Is(err, ErrDisabled) {
		t.Fatalf("old port accepted: %v", err)
	}
	if client, err := testClient(t, s, stranger, 2222); err == nil {
		client.Close()
		t.Fatal("untrusted key was accepted")
	}
	for _, key := range []ssh.Signer{first, second} {
		client, err := testClient(t, s, key, 2222)
		if err != nil {
			t.Fatal(err)
		}
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		output, err := session.Output("printf crow-ssh; printf err >&2")
		if err != nil || string(output) != "crow-ssh" {
			t.Fatalf("exec: %q, %v", output, err)
		}
		client.Close()
	}
	info, err := os.Stat(s.path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("host key permissions: %v, %v", info, err)
	}
}

func TestKeyRotationPortChangeAndDisableRevokeSessions(t *testing.T) {
	s := testServer(t)
	first, firstPublic := testKey(t)
	second, secondPublic := testKey(t)
	p := Policy{Enabled: true, Port: 2222, AuthorizedKeys: []string{firstPublic, secondPublic}}
	if err := s.Apply(p); err != nil {
		t.Fatal(err)
	}
	client, err := testClient(t, s, first, 2222)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- client.Wait() }()
	p.AuthorizedKeys = []string{secondPublic}
	if err := s.Apply(p); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("revoked key retained an existing SSH connection")
	}
	if client, err := testClient(t, s, first, 2222); err == nil {
		client.Close()
		t.Fatal("revoked key still authenticates")
	}
	p.Port = 2022
	if err := s.Apply(p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Dial(context.Background(), 2222); !errors.Is(err, ErrDisabled) {
		t.Fatalf("old SSH port still selected: %v", err)
	}
	client, err = testClient(t, s, second, 2022)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	closed = make(chan error, 1)
	go func() { closed <- client.Wait() }()
	p.Enabled = false
	if err := s.Apply(p); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("disabled SSH retained an existing connection")
	}
	if _, err := s.Dial(context.Background(), 2022); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled port accepted: %v", err)
	}
}

func TestHostIdentityPersistsAndCorruptionFails(t *testing.T) {
	s := testServer(t)
	_, public := testKey(t)
	p := Policy{Enabled: true, AuthorizedKeys: []string{public}}
	if err := s.Apply(p); err != nil {
		t.Fatal(err)
	}
	fingerprint := s.Status().HostKeyFingerprint
	if fingerprint == "" {
		t.Fatal("missing host fingerprint")
	}
	_ = s.Close()
	restarted, err := New(s.path, s.log)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if restarted.Status().Enabled {
		t.Fatal("restart enabled SSH before receiving B policy")
	}
	if err := restarted.Apply(p); err != nil || restarted.Status().HostKeyFingerprint != fingerprint {
		t.Fatalf("host identity changed: %v", err)
	}
	_ = restarted.Apply(Policy{})
	if err := os.WriteFile(s.path, []byte("corrupted host key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Apply(p); err == nil {
		t.Fatal("corrupt existing host key silently replaced")
	}
	raw, _ := os.ReadFile(s.path)
	if string(raw) != "corrupted host key" {
		t.Fatal("corrupt existing host key was overwritten")
	}
}

func TestFailedPolicyApplicationRevokesPreviousAccess(t *testing.T) {
	s := testServer(t)
	key, public := testKey(t)
	policy := Policy{Enabled: true, Port: 2222, AuthorizedKeys: []string{public}}
	if err := s.Apply(policy); err != nil {
		t.Fatal(err)
	}
	client, err := testClient(t, s, key, 2222)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	closed := make(chan error, 1)
	go func() { closed <- client.Wait() }()
	if err := os.WriteFile(s.path, []byte("corrupted host key"), 0600); err != nil {
		t.Fatal(err)
	}
	policy.Port = 2223
	if err := s.Apply(policy); err == nil {
		t.Fatal("activating a corrupt host key succeeded")
	}
	if status := s.Status(); status.Enabled || status.Error == "" {
		t.Fatalf("failed policy kept SSH active: %+v", status)
	}
	if _, err := s.Dial(context.Background(), 2222); !errors.Is(err, ErrDisabled) {
		t.Fatalf("previous policy still accepted connections: %v", err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("failed policy retained an existing SSH connection")
	}
}

func TestInteractivePTYAndResize(t *testing.T) {
	t.Setenv("SHELL", "/bin/sh")
	s := testServer(t)
	key, public := testKey(t)
	if err := s.Apply(Policy{Enabled: true, AuthorizedKeys: []string{public}}); err != nil {
		t.Fatal(err)
	}
	client, err := testClient(t, s, key, 22)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := session.WindowChange(42, 100); err != nil {
		t.Fatal(err)
	}
	output, err := session.CombinedOutput("stty size; printf pty-ready; printf ' exec-shell-%s' \"$SHELL\"")
	if err != nil || !strings.Contains(string(output), "42 100") || !strings.Contains(string(output), "pty-ready") || !strings.Contains(string(output), "exec-shell-/bin/sh") {
		t.Fatalf("PTY output %q: %v", output, err)
	}
}

func TestInteractiveShell(t *testing.T) {
	t.Setenv("SHELL", "/bin/sh")
	s := testServer(t)
	key, public := testKey(t)
	if err := s.Apply(Policy{Enabled: true, AuthorizedKeys: []string{public}}); err != nil {
		t.Fatal(err)
	}
	client, err := testClient(t, s, key, 22)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	session.Stdout = &output
	session.Stderr = &output
	session.Stdin = strings.NewReader("printf 'shell-%s\\n' ready\nprintf 'bash-version-%s\\n' \"${BASH_VERSION:-missing}\"\nprintf 'shell-env-%s\\n' \"$SHELL\"\nexit\n")
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := session.Wait(); err != nil || !strings.Contains(output.String(), "shell-ready") {
		t.Fatalf("interactive shell: %q, %v", output.String(), err)
	}
	if info, err := os.Stat("/bin/bash"); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
		if strings.Contains(output.String(), "bash-version-missing") || !strings.Contains(output.String(), "bash-version-") || !strings.Contains(output.String(), "/bash\r\n") {
			t.Fatalf("interactive SSH did not default to Bash with matching SHELL: %q", output.String())
		}
	}
}

func processAlive(pid int) bool {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return false
	}
	if runtime.GOOS == "linux" {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		if end := strings.LastIndexByte(string(raw), ')'); end >= 0 {
			fields := strings.Fields(string(raw[end+1:]))
			if len(fields) > 0 && fields[0] == "Z" {
				return false
			}
		}
	}
	return true
}

func TestSessionCloseAndDisableTerminateCommands(t *testing.T) {
	t.Setenv("SHELL", "/bin/sh")
	for _, action := range []string{"session-close", "disable"} {
		t.Run(action, func(t *testing.T) {
			s := testServer(t)
			key, public := testKey(t)
			if err := s.Apply(Policy{Enabled: true, AuthorizedKeys: []string{public}}); err != nil {
				t.Fatal(err)
			}
			client, err := testClient(t, s, key, 22)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			pidPath := filepath.Join(t.TempDir(), "child.pid")
			if err := session.Start(fmt.Sprintf("sleep 60 & child=$!; printf '%%s' \"$child\" > '%s'; wait", pidPath)); err != nil {
				t.Fatal(err)
			}
			var pid int
			for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
				raw, _ := os.ReadFile(pidPath)
				pid, _ = strconv.Atoi(string(raw))
				if pid > 0 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if pid <= 0 {
				t.Fatal("SSH command did not publish child PID")
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			if action == "disable" {
				if err := s.Apply(Policy{}); err != nil {
					t.Fatal(err)
				}
			} else {
				_ = session.Close()
			}
			for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
				if !processAlive(pid) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("SSH child process %d survived %s", pid, action)
		})
	}
}

func TestPolicyValidationAndUnsupportedChannels(t *testing.T) {
	s := testServer(t)
	key, public := testKey(t)
	for _, p := range []Policy{
		{Enabled: true},
		{Enabled: true, AuthorizedKeys: []string{"not-a-key"}},
		{Enabled: true, AuthorizedKeys: []string{"command=\"id\" " + public}},
		{Enabled: true, AuthorizedKeys: []string{public + "\n" + public}},
	} {
		if err := s.Apply(p); err == nil {
			t.Fatal("invalid SSH policy accepted")
		}
	}
	if err := s.Apply(Policy{Enabled: true, AuthorizedKeys: []string{public}}); err != nil {
		t.Fatal(err)
	}
	client, err := testClient(t, s, key, 22)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if channel, _, err := client.OpenChannel("direct-tcpip", nil); err == nil {
		channel.Close()
		t.Fatal("SSH TCP forwarding unexpectedly accepted")
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := session.Setenv("CROW_SECRET", "value"); err == nil {
		t.Fatal("arbitrary environment unexpectedly accepted")
	}
	output, err := session.Output("printf '%s' \"${CROW_SECRET-unset}\"; exit 7")
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 7 || string(output) != "unset" {
		t.Fatalf("SSH exit code/environment: %q, %v", output, err)
	}
}
