// Package sshserver provides an SSH endpoint on in-process connections only.
// It never binds a physical address and executes as the existing Crow user.
package sshserver

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/user"
	"reflect"
	"strings"
	"sync"
	"time"

	"crow/internal/state"

	"golang.org/x/crypto/ssh"
)

var ErrDisabled = errors.New("embedded SSH is disabled or uses a different port")

const maxConnections = 32

type Policy struct {
	Enabled        bool
	Port           uint16
	AuthorizedKeys []string
}

type Status struct {
	Enabled            bool
	Port               uint16
	HostKeyFingerprint string
	User               string
	Error              string
	WebShellEnabled    bool
}

type activeConn struct {
	conn   net.Conn
	cancel context.CancelFunc
	web    bool
}

type Server struct {
	mu        sync.Mutex
	path      string
	log       *slog.Logger
	policy    Policy
	status    Status
	config    *ssh.ServerConfig
	webKey    string
	webConfig *ssh.ServerConfig
	closed    bool
	active    map[*activeConn]struct{}
	wg        sync.WaitGroup
}

// New starts disabled. Host identity is created lazily on the first enable.
func New(hostKeyPath string, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	current, err := user.Current()
	if err != nil {
		return nil, fmt.Errorf("determine SSH process user: %w", err)
	}
	return &Server{
		path: hostKeyPath, log: logger, policy: Policy{Port: 22},
		status: Status{Port: 22, User: current.Username}, active: make(map[*activeConn]struct{}),
	}, nil
}

func normalize(p Policy) (Policy, []ssh.PublicKey, error) {
	if p.Port == 0 {
		p.Port = 22
	}
	if len(p.AuthorizedKeys) > 64 {
		return p, nil, errors.New("at most 64 SSH public keys are allowed")
	}
	var keys []ssh.PublicKey
	canonical := make([]string, 0, len(p.AuthorizedKeys))
	seen := make(map[string]bool)
	for _, line := range p.AuthorizedKeys {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > 16<<10 || strings.ContainsAny(strings.TrimSpace(line), "\r\n") {
			return p, nil, errors.New("each SSH public key must be one authorized_keys line, at most 16 KiB")
		}
		key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || len(bytes.TrimSpace(rest)) != 0 || len(options) != 0 {
			return p, nil, errors.New("invalid SSH public key; authorized_keys options are unsupported")
		}
		if _, certificate := key.(*ssh.Certificate); certificate || key.Type() == ssh.InsecureKeyAlgoDSA {
			return p, nil, errors.New("SSH certificates and DSA keys are unsupported")
		}
		if cryptoKey, ok := key.(ssh.CryptoPublicKey); ok {
			if rsaKey, ok := cryptoKey.CryptoPublicKey().(*rsa.PublicKey); ok && rsaKey.N.BitLen() < 2048 {
				return p, nil, errors.New("RSA public keys must be at least 2048 bits")
			}
		}
		encoded := string(ssh.MarshalAuthorizedKey(key))
		if !seen[encoded] {
			seen[encoded] = true
			keys = append(keys, key)
			canonical = append(canonical, strings.TrimSpace(encoded))
		}
	}
	p.AuthorizedKeys = canonical
	if p.Enabled && len(keys) == 0 {
		return p, nil, errors.New("enabling SSH requires at least one trusted public key")
	}
	return p, keys, nil
}

// Apply takes effect atomically. A change revokes existing sessions, including
// sessions authenticated using a key removed by the new policy.
func (s *Server) Apply(p Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	p, keys, err := normalize(p)
	if err != nil {
		s.failClosedLocked(err, p.Port)
		return err
	}
	if reflect.DeepEqual(p, s.policy) {
		s.status.Error = ""
		return nil
	}
	var config *ssh.ServerConfig
	if p.Enabled {
		if !platformSupported() {
			err := errors.New("embedded SSH requires Linux or macOS")
			s.failClosedLocked(err, p.Port)
			return err
		}
		signer, err := state.LoadOrCreateSSHHostKey(s.path)
		if err != nil {
			s.failClosedLocked(err, p.Port)
			return err
		}
		allowed := make(map[string]bool, len(keys))
		for _, key := range keys {
			allowed[string(key.Marshal())] = true
		}
		config = &ssh.ServerConfig{
			MaxAuthTries:  3,
			ServerVersion: "SSH-2.0-Crow",
			PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				if !allowed[string(key.Marshal())] {
					return nil, errors.New("untrusted SSH public key")
				}
				return &ssh.Permissions{}, nil
			},
		}
		config.AddHostKey(signer)
		s.status.HostKeyFingerprint = ssh.FingerprintSHA256(signer.PublicKey())
	}
	for connection := range s.active {
		if connection.web {
			continue
		}
		connection.cancel()
		connection.conn.Close()
	}
	s.config = config
	s.policy = p
	s.status.Enabled = p.Enabled
	s.status.Port = p.Port
	s.status.Error = ""
	s.log.Info("embedded SSH policy applied", "enabled", p.Enabled, "virtual_port", p.Port, "trusted_keys", len(keys))
	return nil
}

// A desired policy that cannot be validated or activated must not leave a
// previous key set serving. This is especially important during key rotation:
// B may have removed an old key even though A cannot apply the new revision.
func (s *Server) failClosedLocked(err error, port uint16) {
	if port == 0 {
		port = 22
	}
	for connection := range s.active {
		if connection.web {
			continue
		}
		connection.cancel()
		_ = connection.conn.Close()
	}
	s.config = nil
	s.policy = Policy{Port: port}
	s.status.Enabled = false
	s.status.Port = port
	s.status.Error = err.Error()
}

func (s *Server) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Dial returns the client side of a bounded, buffered in-memory connection.
// The TCP port is a virtual selector; no OS listening socket is created.
func (s *Server) Dial(ctx context.Context, port uint16) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if !s.policy.Enabled || port != s.policy.Port || s.config == nil {
		return nil, ErrDisabled
	}
	return s.dialLocked(s.config, false)
}

// SetWebShellKey trusts an ephemeral B key only for the internal shell stream.
// It does not enable public-key SSH at a virtual port or change its key list.
// Clearing the key revokes every browser shell when the control stream ends.
func (s *Server) SetWebShellKey(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	key = strings.TrimSpace(key)
	if key == s.webKey {
		return nil
	}
	// Revoke first: failed key changes must not keep an old B authenticated.
	for connection := range s.active {
		if connection.web {
			connection.cancel()
			_ = connection.conn.Close()
		}
	}
	s.webKey, s.webConfig, s.status.WebShellEnabled = "", nil, false
	if key == "" {
		return nil
	}
	if !platformSupported() {
		return errors.New("browser shell requires Linux or macOS")
	}
	_, keys, err := normalize(Policy{Enabled: true, AuthorizedKeys: []string{key}})
	if err != nil {
		return err
	}
	signer, err := state.LoadOrCreateSSHHostKey(s.path)
	if err != nil {
		return err
	}
	allowed := string(keys[0].Marshal())
	config := &ssh.ServerConfig{
		MaxAuthTries: 3, ServerVersion: "SSH-2.0-Crow",
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) != allowed {
				return nil, errors.New("untrusted browser shell key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	config.AddHostKey(signer)
	s.webKey, s.webConfig, s.status.WebShellEnabled = key, config, true
	s.status.HostKeyFingerprint = ssh.FingerprintSHA256(signer.PublicKey())
	return nil
}

// DialWebShell serves SSH only on an in-process connection. The caller must
// prove possession of the B key before any session can start.
func (s *Server) DialWebShell(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.webConfig == nil {
		return nil, ErrDisabled
	}
	return s.dialLocked(s.webConfig, true)
}

func (s *Server) dialLocked(config *ssh.ServerConfig, web bool) (net.Conn, error) {
	if len(s.active) >= maxConnections {
		return nil, errors.New("embedded SSH connection limit reached")
	}
	local, remote := memoryPipe()
	connectionContext, cancel := context.WithCancel(context.Background())
	connection := &activeConn{conn: remote, cancel: cancel, web: web}
	s.active[connection] = struct{}{}
	s.wg.Add(1)
	go s.serve(connectionContext, connection, config)
	return local, nil
}

func (s *Server) serve(ctx context.Context, connection *activeConn, config *ssh.ServerConfig) {
	defer s.wg.Done()
	defer func() {
		connection.cancel()
		connection.conn.Close()
		s.mu.Lock()
		delete(s.active, connection)
		s.mu.Unlock()
	}()
	connection.conn.SetDeadline(time.Now().Add(10 * time.Second))
	server, channels, requests, err := ssh.NewServerConn(connection.conn, config)
	if err != nil {
		return
	}
	defer server.Close()
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	connection.conn.SetDeadline(time.Time{})
	go ssh.DiscardRequests(requests)
	var sessions sync.WaitGroup
	defer sessions.Wait()
	defer connection.cancel()
	limit := make(chan struct{}, 8)
	for channel := range channels {
		if channel.ChannelType() != "session" {
			channel.Reject(ssh.UnknownChannelType, "only SSH sessions are supported")
			continue
		}
		select {
		case limit <- struct{}{}:
		default:
			channel.Reject(ssh.ResourceShortage, "SSH session limit reached")
			continue
		}
		accepted, requests, err := channel.Accept()
		if err != nil {
			<-limit
			continue
		}
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			defer func() { <-limit }()
			s.serveSession(ctx, accepted, requests)
		}()
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.status.Enabled = false
	s.status.WebShellEnabled = false
	for connection := range s.active {
		connection.cancel()
		connection.conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}
