package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"time"

	"crow/internal/control"
	"crow/internal/netx"
	"crow/internal/sshserver"
	"crow/internal/updater"
	M "github.com/sagernet/sing/common/metadata"
)

type clientReverseDialer struct {
	client *Client
	direct *netx.Direct
	ip     netip.Addr
}

func (d *clientReverseDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if network == "tcp" && dest.Fqdn == control.Host && dest.Port == control.Port {
		if !d.client.controlMu.TryLock() {
			return nil, errors.New("control session already active")
		}
		left, right := net.Pipe()
		go d.client.serveControl(right)
		return left, nil
	}
	if network == "tcp" && dest.Fqdn == control.EchoHost && dest.Port == control.EchoPort {
		left, right := net.Pipe()
		go func() {
			defer right.Close()
			stop := context.AfterFunc(d.client.ctx, func() { right.Close() })
			defer stop()
			_ = right.SetDeadline(time.Now().Add(5 * time.Second))
			payload, err := control.ReadEcho(right)
			if err == nil {
				_ = control.WriteEcho(right, payload)
			}
		}()
		return left, nil
	}
	if dest.Fqdn == control.ShellHost {
		if network != "tcp" || dest.Port != control.ShellPort {
			return nil, errors.New("invalid internal shell destination")
		}
		return d.client.ssh.DialWebShell(ctx)
	}
	status := d.client.ssh.Status()
	if network == "tcp" && dest.Addr.Unmap() == d.ip && status.Enabled && dest.Port == status.Port {
		return d.client.ssh.Dial(ctx, dest.Port)
	}
	return d.direct.DialContext(ctx, network, dest)
}
func (d *clientReverseDialer) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	return d.direct.ListenPacket(ctx, dest)
}

func (c *Client) serveControl(conn net.Conn) {
	defer c.controlMu.Unlock()
	defer conn.Close()
	defer c.ssh.Apply(sshserver.Policy{})
	defer c.ssh.SetWebShellKey("")
	stop := context.AfterFunc(c.ctx, func() { conn.Close() })
	defer stop()
	var revision uint64
	var applied bool
	var applyErr string
	for c.ctx.Err() == nil {
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
		var request control.Request
		if err := control.Read(conn, &request); err != nil {
			return
		}
		if request.Version != 1 {
			return
		}
		if !applied || request.SSH.Revision != revision {
			err := c.ssh.Apply(sshserver.Policy{Enabled: request.SSH.Enabled, Port: request.SSH.Port, AuthorizedKeys: request.SSH.AuthorizedKeys})
			applyErr = ""
			if err != nil {
				applyErr = err.Error()
				_ = c.ssh.Apply(sshserver.Policy{})
			}
			revision = request.SSH.Revision
			applied = true
		}
		// This key comes exclusively from the authenticated B control stream.
		// An old B sends no key, so browser shell access stays disabled.
		_ = c.ssh.SetWebShellKey(request.WebShellKey)
		var upgradeErr error
		if c.upgrade != nil {
			upgradeErr = c.upgrade.Handle(c.ctx, request.Upgrade, request.ConfirmUpgrade)
			if upgradeErr != nil {
				c.log.Warn("handle upgrade request", "error", upgradeErr)
			}
		}
		status := c.ssh.Status()
		response := control.Response{Version: 1, Revision: revision, Error: applyErr, User: status.User, HostKeyFingerprint: status.HostKeyFingerprint, BuildVersion: c.cfg.BuildVersion, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, ShellSupported: status.WebShellEnabled}
		if c.upgrade != nil {
			value := c.upgrade.Snapshot()
			if upgradeErr != nil && request.Upgrade != nil && request.Upgrade.ID != value.ID {
				// A rejected command must become actionable on B, even when A
				// could not create its initial journal. Retrying the same command
				// after a transient write failure remains possible on A.
				value = updater.Result{ID: request.Upgrade.ID, Version: request.Upgrade.Version, Status: "failed", Error: upgradeErr.Error()}
			}
			response.UpgradeSupported = true
			if value.ID != "" {
				response.Upgrade = &value
			}
		}
		if err := control.Write(conn, response); err != nil {
			return
		}
		if response.Upgrade != nil && response.Upgrade.Status == "restarting" {
			c.cancel()
			return
		}
	}
}

func (s *Server) managePeer(p *peer) {
	for s.ctx.Err() == nil {
		err := s.controlPeer(p)
		if s.ctx.Err() != nil {
			return
		}
		policy, known := s.dashboard.SSHPolicy(p.id.String())
		if known {
			s.dashboard.SetSSHDelivery(p.id.String(), policy.Revision, "offline", err.Error())
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
func (s *Server) controlPeer(p *peer) error {
	defer s.dashboard.SetShellRuntime(p.id.String(), false)
	ctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
	conn, err := (muxDialer{p.mux}).DialContext(ctx, "tcp", M.Socksaddr{Fqdn: control.Host, Port: control.Port})
	cancel()
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(s.ctx, func() { conn.Close() })
	defer stop()
	for s.ctx.Err() == nil {
		policy, known := s.dashboard.SSHPolicy(p.id.String())
		if !known {
			return errors.New("node is not in dashboard")
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		request := control.Request{Version: 1, SSH: control.SSHPolicy{Enabled: policy.Enabled, Port: policy.Port, AuthorizedKeys: policy.AuthorizedKeys, Revision: policy.Revision}}
		request.WebShellKey = s.webShellPublicKey()
		request.Upgrade = s.dashboard.UpgradeCommand(p.id.String())
		if node, ok := s.dashboard.Node(p.id.String()); ok && node.Upgrade.Status == "starting" && node.BuildVersion == node.Upgrade.Version {
			request.ConfirmUpgrade = node.Upgrade.ID
		}
		if err := control.Write(conn, request); err != nil {
			return err
		}
		var response control.Response
		if err := control.Read(conn, &response); err != nil {
			return err
		}
		if response.Version != 1 || response.Revision != policy.Revision {
			return errors.New("invalid control acknowledgement")
		}
		if response.Error != "" {
			s.dashboard.SetSSHDelivery(p.id.String(), policy.Revision, "error", response.Error)
		} else {
			s.dashboard.SetSSHDelivery(p.id.String(), policy.Revision, "applied", "")
		}
		// Runtime identity is reported by the authenticated A, never by policy input.
		s.dashboard.SetSSHRuntime(p.id.String(), response.HostKeyFingerprint, response.User)
		s.dashboard.SetShellRuntime(p.id.String(), response.ShellSupported)
		s.dashboard.SetNodeRuntime(p.id.String(), response.BuildVersion, response.GOOS, response.GOARCH, response.UpgradeSupported)
		if response.Upgrade != nil {
			if err := s.dashboard.SetUpgradeResult(p.id.String(), *response.Upgrade); err != nil {
				s.log.Error("persist upgrade response", "peer", p.id.String(), "error", err)
			}
		}
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case <-s.ctx.Done():
			timer.Stop()
			return s.ctx.Err()
		case <-timer.C:
		}
	}
	return s.ctx.Err()
}

// Echo returns bytes only after the corresponding A has echoed them through
// its authenticated reverse carrier. It requires no raw sockets on A.
func (s *Server) Echo(ctx context.Context, ip netip.Addr, payload []byte) ([]byte, error) {
	if s.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if len(payload) > control.MaxEcho {
		return nil, errors.New("echo too large")
	}
	ip = ip.Unmap()
	if ip == s.direct.Virtual {
		return append([]byte(nil), payload...), nil
	}
	s.peerMu.RLock()
	p := s.byIP[ip]
	s.peerMu.RUnlock()
	if p == nil {
		return nil, errors.New("virtual address has not been allocated")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	stopServer := context.AfterFunc(s.ctx, cancel)
	defer stopServer()
	conn, err := (muxDialer{p.mux}).DialContext(ctx, "tcp", M.Socksaddr{Fqdn: control.EchoHost, Port: control.EchoPort})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := control.WriteEcho(conn, payload); err != nil {
		return nil, err
	}
	echoed, err := control.ReadEcho(conn)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(echoed, payload) {
		return nil, errors.New("echo payload mismatch")
	}
	return echoed, nil
}
