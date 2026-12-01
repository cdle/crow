package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"crow/internal/control"
	"crow/internal/dashboard"
	"crow/internal/wire"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/ssh"
)

func (s *Server) initWebShellKey() error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate browser shell key: %w", err)
	}
	s.shellSigner, err = ssh.NewSignerFromKey(key)
	return err
}

func (s *Server) webShellPublicKey() string {
	if s.shellSigner == nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.shellSigner.PublicKey())))
}

// openWebShell deliberately addresses a peer by UUID, never a browser-supplied
// host or port. SSH proves the ephemeral B key and pins A's control-reported
// host identity before requesting a PTY on the internal reverse stream.
func (s *Server) openWebShell(parent context.Context, id string, cols, rows int) (dashboard.ShellSession, error) {
	if s.ctx.Err() != nil || s.shellSigner == nil || s.dashboard == nil {
		return nil, net.ErrClosed
	}
	uuid, err := wire.ParseUUID(id)
	if err != nil || uuid.String() != id {
		return nil, errors.New("invalid node identity")
	}
	node, known := s.dashboard.Node(id)
	if !known || !node.Online || node.ReverseCarriers == 0 || !node.ShellSupported || node.SSHHostKeyFingerprint == "" {
		return nil, errors.New("node is not ready for browser shell")
	}
	if cols < 2 || cols > 500 || rows < 1 || rows > 300 {
		return nil, errors.New("invalid terminal size")
	}
	ip, err := netip.ParseAddr(node.VirtualIP)
	if err != nil {
		return nil, errors.New("invalid node virtual address")
	}
	s.peerMu.RLock()
	p := s.byIP[ip.Unmap()]
	s.peerMu.RUnlock()
	if p == nil || p.id != uuid {
		return nil, errors.New("node reverse connection is unavailable")
	}
	ctx, cancel := context.WithCancel(parent)
	stopServer := context.AfterFunc(s.ctx, cancel)
	setupCtx, setupCancel := context.WithTimeout(ctx, 10*time.Second)
	defer setupCancel()
	conn, err := (muxDialer{p.mux}).DialContext(setupCtx, "tcp", M.Socksaddr{Fqdn: control.ShellHost, Port: control.ShellPort})
	if err != nil {
		stopServer()
		cancel()
		return nil, err
	}
	stopConnection := context.AfterFunc(ctx, func() { _ = conn.Close() })
	failed := true
	defer func() {
		if failed {
			stopConnection()
			stopServer()
			cancel()
			_ = conn.Close()
		}
	}()
	deadline, _ := setupCtx.Deadline()
	_ = conn.SetDeadline(deadline)
	config := &ssh.ClientConfig{
		User: node.SSHUser, Auth: []ssh.AuthMethod{ssh.PublicKeys(s.shellSigner)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != node.SSHHostKeyFingerprint {
				return errors.New("browser shell host key changed")
			}
			return nil
		},
	}
	if config.User == "" {
		config.User = "crow"
	}
	transport, channels, requests, err := ssh.NewClientConn(conn, "crow-node:"+id, config)
	if err != nil {
		return nil, err
	}
	client := ssh.NewClient(transport, channels, requests)
	session, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	reader, writer := io.Pipe()
	session.Stdout, session.Stderr = writer, writer
	stdin, err := session.StdinPipe()
	if err == nil {
		err = session.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400})
	}
	if err == nil {
		err = session.Shell()
	}
	if err != nil {
		_ = reader.Close()
		_ = writer.Close()
		_ = session.Close()
		_ = client.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	value := &webShellSession{session: session, client: client, reader: reader, writer: writer, stdin: stdin, done: make(chan struct{})}
	value.release = func() { stopConnection(); stopServer(); cancel() }
	go func() {
		value.err = session.Wait()
		_ = writer.Close()
		close(value.done)
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = value.Close()
		case <-value.done:
		}
	}()
	failed = false
	return value, nil
}

type webShellSession struct {
	session *ssh.Session
	client  *ssh.Client
	reader  *io.PipeReader
	writer  *io.PipeWriter
	stdin   io.WriteCloser
	done    chan struct{}
	err     error
	close   sync.Once
	release func()
}

func (s *webShellSession) Read(p []byte) (int, error)  { return s.reader.Read(p) }
func (s *webShellSession) Write(p []byte) (int, error) { return s.stdin.Write(p) }
func (s *webShellSession) Resize(cols, rows int) error {
	if cols < 2 || cols > 500 || rows < 1 || rows > 300 {
		return errors.New("invalid terminal size")
	}
	return s.session.WindowChange(rows, cols)
}
func (s *webShellSession) Wait() error { <-s.done; return s.err }
func (s *webShellSession) Close() error {
	s.close.Do(func() {
		_ = s.reader.Close()
		_ = s.writer.Close()
		_ = s.stdin.Close()
		_ = s.session.Close()
		_ = s.client.Close()
		s.release()
	})
	return nil
}
