package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crow/internal/config"
	"crow/internal/dashboard"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/ssh"
)

func TestLiveSSHPolicyAndRealPeerEcho(t *testing.T) {
	dir := t.TempDir()
	credential := filepath.Join(dir, "credential")
	if err := os.WriteFile(credential, []byte("test-control-credential-long"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Mode: "server", Listen: "127.0.0.1:0", JoinKey: "test-control-join-key", StateFile: filepath.Join(dir, "leases.json"), TLS: config.TLS{InsecurePlaintext: true}, Dashboard: config.Dashboard{Listen: "127.0.0.1:0", PasswordFile: credential, StateFile: filepath.Join(dir, "dashboard.json")}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewServer(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	client, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(), JoinKey: cfg.JoinKey, StateFile: filepath.Join(dir, "identity.json"), TLS: cfg.TLS}, log)
	if err != nil {
		server.Close()
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() { done <- server.Serve(ctx) }()
	go func() { done <- client.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		client.Close()
		server.Close()
		for i := 0; i < 2; i++ {
			select {
			case <-done:
			case <-time.After(4 * time.Second):
				t.Error("control did not stop")
			}
		}
	})
	waitNode := func(check func(dashboard.Node) bool) dashboard.Node {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			s := server.dashboard.Snapshot()
			if len(s.Nodes) == 1 && check(s.Nodes[0]) {
				return s.Nodes[0]
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("control state timeout: %+v", server.dashboard.Snapshot())
		return dashboard.Node{}
	}
	node := waitNode(func(n dashboard.Node) bool { return n.Online && n.SSHStatus == "applied" })
	if node.SSH.Enabled || client.ssh.Status().Enabled {
		t.Fatal("SSH enabled by default")
	}
	ip := netip.MustParseAddr(node.VirtualIP)
	body := []byte{1, 2, 3, 4, 0, 255, 'p', 'i', 'n', 'g'}
	echoed, err := server.Echo(ctx, ip, body)
	if err != nil || !bytes.Equal(echoed, body) {
		t.Fatalf("peer echo: %x %v", echoed, err)
	}
	if _, err := server.Echo(ctx, netip.MustParseAddr("10.253.240.254"), body); err == nil {
		t.Fatal("unallocated address echoed")
	}
	makeKey := func() (ssh.Signer, string) {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	}
	key1, pub1 := makeKey()
	key2, pub2 := makeKey()
	bad, _ := makeKey()
	set := func(enabled bool, port uint16, keys []string) {
		t.Helper()
		if err := server.dashboard.SetSSHPolicy(node.ID, dashboard.SSHPolicy{Enabled: enabled, Port: port, AuthorizedKeys: keys}); err != nil {
			t.Fatal(err)
		}
		policy, _ := server.dashboard.SSHPolicy(node.ID)
		waitNode(func(n dashboard.Node) bool { return n.SSH.Revision == policy.Revision && n.SSHStatus == "applied" })
	}
	connect := func(key ssh.Signer, port uint16) (*ssh.Client, error) {
		dialCtx, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		conn, err := server.DialContext(dialCtx, "tcp", M.Socksaddr{Addr: ip, Port: port})
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		sshConn, channels, requests, err := ssh.NewClientConn(conn, "virtual-crow", &ssh.ClientConfig{User: "crow", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second})
		if err != nil {
			conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		return ssh.NewClient(sshConn, channels, requests), nil
	}
	set(true, 22442, []string{pub1, pub2})
	for _, key := range []ssh.Signer{key1, key2} {
		sc, err := connect(key, 22442)
		if err != nil {
			t.Fatal(err)
		}
		session, err := sc.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := session.CombinedOutput("printf crow-control-ok")
		session.Close()
		sc.Close()
		if err != nil || string(out) != "crow-control-ok" {
			t.Fatalf("SSH command: %s %v", out, err)
		}
	}
	if sc, err := connect(bad, 22442); err == nil {
		sc.Close()
		t.Fatal("untrusted key authenticated")
	}
	active, err := connect(key1, 22442)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	set(true, 22443, []string{pub2})
	if session, err := active.NewSession(); err == nil {
		session.Close()
		t.Fatal("key rotation retained connection")
	}
	if sc, err := connect(key1, 22443); err == nil {
		sc.Close()
		t.Fatal("revoked key authenticated")
	}
	if sc, err := connect(key2, 22442); err == nil {
		sc.Close()
		t.Fatal("old SSH port remained open")
	}
	sc, err := connect(key2, 22443)
	if err != nil {
		t.Fatal(err)
	}
	set(false, 22443, []string{pub2})
	if session, err := sc.NewSession(); err == nil {
		session.Close()
		t.Fatal("disable retained session")
	}
	sc.Close()
	if sc, err := connect(key2, 22443); err == nil {
		sc.Close()
		t.Fatal("disabled SSH accepted")
	}
	set(true, 22443, []string{pub2})
	sc, err = connect(key2, 22443)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	// Simulate control loss independently of the carrier. The A must fail closed.
	server.cancel()
	deadline := time.Now().Add(3 * time.Second)
	for client.ssh.Status().Enabled && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if client.ssh.Status().Enabled {
		t.Fatal("control disconnect left SSH enabled")
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
	defer probeCancel()
	if _, err := server.Echo(probeCtx, ip, body); err == nil {
		t.Fatal("stopped server echoed")
	}
	// No physical listener was created on any policy port.
	for _, port := range []string{"22442", "22443"} {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			t.Fatal("embedded SSH opened physical listener")
		}
	}
}
