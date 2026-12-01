//go:build unix

package sshserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func webTestClient(t *testing.T, server *Server, key ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	conn, err := server.DialWebShell(context.Background())
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	transport, channels, requests, err := ssh.NewClientConn(conn, "internal-shell", &ssh.ClientConfig{
		User: server.Status().User, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != server.Status().HostKeyFingerprint {
				return errors.New("wrong host key")
			}
			return nil
		},
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(transport, channels, requests), nil
}

func TestWebShellKeyIsolationRotationAndRevocation(t *testing.T) {
	server := testServer(t)
	first, firstPublic := testKey(t)
	second, secondPublic := testKey(t)
	stranger, strangerPublic := testKey(t)
	if _, err := server.DialWebShell(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("web shell should start disabled: %v", err)
	}
	if err := server.SetWebShellKey(firstPublic); err != nil {
		t.Fatal(err)
	}
	if server.Status().Enabled || !server.Status().WebShellEnabled {
		t.Fatal("web shell enabled virtual-port SSH")
	}
	if _, err := server.Dial(context.Background(), 22); !errors.Is(err, ErrDisabled) {
		t.Fatalf("web key opened virtual SSH port: %v", err)
	}
	if client, err := webTestClient(t, server, stranger); err == nil {
		client.Close()
		t.Fatal("untrusted key accessed internal shell")
	}
	client, err := webTestClient(t, server, first)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	closed := make(chan error, 1)
	go func() { closed <- client.Wait() }()
	if err := server.Apply(Policy{Enabled: true, Port: 2222, AuthorizedKeys: []string{strangerPublic}}); err != nil {
		t.Fatal(err)
	}
	if ordinary, err := testClient(t, server, first, 2222); err == nil {
		ordinary.Close()
		t.Fatal("web key accessed ordinary SSH")
	}
	if internal, err := webTestClient(t, server, stranger); err == nil {
		internal.Close()
		t.Fatal("ordinary SSH key accessed internal shell")
	}
	if err := server.Apply(Policy{}); err != nil {
		t.Fatal(err)
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal("ordinary SSH changes revoked web shell:", err)
	}
	output, err := session.Output("printf isolated-web-shell")
	if err != nil || string(output) != "isolated-web-shell" {
		t.Fatalf("internal shell: %q %v", output, err)
	}
	if err := server.SetWebShellKey(secondPublic); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("key rotation did not revoke existing web session")
	}
	if old, err := webTestClient(t, server, first); err == nil {
		old.Close()
		t.Fatal("rotated key still accesses internal shell")
	}
	newClient, err := webTestClient(t, server, second)
	if err != nil {
		t.Fatal(err)
	}
	defer newClient.Close()
	if err := server.SetWebShellKey("malformed"); err == nil {
		t.Fatal("malformed browser key accepted")
	}
	if _, err := server.DialWebShell(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("failed key change retained old authorization: %v", err)
	}
	if err := server.SetWebShellKey(secondPublic); err != nil {
		t.Fatal(err)
	}
	if err := server.SetWebShellKey(""); err != nil {
		t.Fatal(err)
	}
	if _, err := server.DialWebShell(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("cleared control key retained web shell: %v", err)
	}
}

// Interactive Bash jobs have process groups separate from the login shell.
// Revoking a terminal must end these jobs as well as the shell itself.
func TestWebShellClosesPTYBackgroundJobs(t *testing.T) {
	for _, action := range []string{"close", "revoke", "exit"} {
		t.Run(action, func(t *testing.T) {
			server := testServer(t)
			key, public := testKey(t)
			if err := server.SetWebShellKey(public); err != nil {
				t.Fatal(err)
			}
			client, err := webTestClient(t, server, key)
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
			input, err := session.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			var output, errorOutput bytes.Buffer
			session.Stdout, session.Stderr = &output, &errorOutput
			if err := session.Shell(); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "child.pid")
			if _, err := fmt.Fprintf(input, "sleep 120 & printf '%%s' $! > '%s'\n", file); err != nil {
				t.Fatal(err)
			}
			var pid int
			for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
				data, _ := os.ReadFile(file)
				pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
				if pid > 1 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if pid <= 1 {
				_ = session.Close()
				_ = session.Wait()
				t.Fatalf("missing background job PID: %s", output.String())
			}
			t.Cleanup(func() {
				if processAlive(pid) {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			})
			switch action {
			case "close":
				_ = session.Close()
				_ = client.Close()
			case "revoke":
				if err := server.SetWebShellKey(""); err != nil {
					t.Fatal(err)
				}
			case "exit":
				if _, err := io.WriteString(input, "exit\n"); err != nil {
					t.Fatal(err)
				}
			}
			for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
				if !processAlive(pid) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("PTY background job %d survived %s", pid, action)
		})
	}
}
