package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"sync"
	"time"

	"crow/internal/config"
	"crow/internal/netx"
	"crow/internal/sshserver"
	"crow/internal/state"
	"crow/internal/upgrade"
	"crow/internal/wire"

	mux "github.com/sagernet/sing-mux"
	M "github.com/sagernet/sing/common/metadata"
)

type Client struct {
	cfg       config.Config
	log       *slog.Logger
	carrier   *carrierDialer
	forward   *mux.Client
	stats     counters
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	ssh       *sshserver.Server
	controlMu sync.Mutex
	upgrade   *upgrade.Agent
}

func NewClient(cfg config.Config, log *slog.Logger) (*Client, error) {
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Mode != "client" {
		return nil, errors.New("client mode required")
	}
	if log == nil {
		log = slog.Default()
	}
	tlsConfig, err := cfg.TLSConfig()
	if err != nil {
		return nil, err
	}
	var id wire.UUID
	if cfg.UUID == "" {
		id, err = state.LoadOrCreateIdentity(cfg.StateFile)
		if err != nil {
			return nil, fmt.Errorf("load client identity: %w", err)
		}
		log.Info("client identity loaded", "state_file", cfg.StateFile)
	} else {
		id, _ = wire.ParseUUID(cfg.UUID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{cfg: cfg, log: log, ctx: ctx, cancel: cancel}
	hostKeyPath := cfg.StateFile + ".ssh_host_key"
	if cfg.StateFile == "" {
		hostKeyPath = "crow-client.state.json.ssh_host_key"
	}
	c.ssh, err = sshserver.New(hostKeyPath, log)
	if err != nil {
		cancel()
		return nil, err
	}
	if cfg.UpgradeEnabled {
		c.upgrade, err = upgrade.NewAgent(cfg.StateFile+".updates", cfg.BaseExecutable, cfg.BuildVersion, cfg.ConfigPath)
		if err != nil {
			cancel()
			c.ssh.Close()
			return nil, err
		}
	}
	c.carrier = &carrierDialer{server: cfg.Server, uuid: id, tls: tlsConfig, stats: &c.stats, joinKey: cfg.JoinKey}
	c.forward, err = mux.NewClient(mux.Options{
		Dialer: c.carrier, Logger: netx.Logger(log), Protocol: "h2mux",
		MaxConnections: cfg.Mux.MaxConnections, MinStreams: cfg.Mux.MinStreams,
	})
	if err != nil {
		cancel()
		c.ssh.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) Stats() Stats { return c.stats.snapshot() }
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		c.ssh.Close()
		c.forward.Close()
	})
	return nil
}
func (c *Client) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	ctx, release := c.operationContext(ctx)
	defer release()
	return (muxDialer{c.forward}).DialContext(ctx, network, dest)
}
func (c *Client) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	ctx, release := c.operationContext(ctx)
	defer release()
	return (muxDialer{c.forward}).ListenPacket(ctx, dest)
}

// Establishment must stop when either the caller or the client shuts down.
// In particular, mux.Close waits for its dial lock, so a stalled enrollment
// must be cancelled before Close attempts to acquire that lock.
func (c *Client) operationContext(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(c.ctx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// Run maintains the reverse carriers. The independent forward pool is lazy.
func (c *Client) Run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	ctx = c.ctx
	defer c.Close()
	var wg sync.WaitGroup
	for i := 0; i < c.cfg.Mux.MaxConnections; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			delay := c.cfg.MinReconnectDelay()
			for ctx.Err() == nil {
				start := time.Now()
				err := c.reverse(ctx)
				if ctx.Err() != nil {
					return
				}
				c.log.Warn("reverse carrier disconnected; reconnecting", "error", err, "delay", delay)
				if time.Since(start) > 30*time.Second {
					delay = c.cfg.MinReconnectDelay()
				}
				jitter := time.Duration(rand.Int63n(int64(delay/4) + 1))
				timer := time.NewTimer(delay + jitter)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				delay *= 2
				if delay > c.cfg.MaxReconnectDelay() {
					delay = c.cfg.MaxReconnectDelay()
				}
			}
		}()
	}
	<-ctx.Done()
	c.Close()
	wg.Wait()
	if c.upgrade != nil {
		c.upgrade.Wait()
		if c.upgrade.RestartRequested() {
			return upgrade.ErrRestart
		}
	}
	return nil
}

func (c *Client) reverse(ctx context.Context) error {
	conn, err := c.carrier.dial(ctx, M.Socksaddr{Fqdn: wire.ReverseHost, Port: wire.ReversePort})
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	ip, err := wire.ReadRegistration(conn)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	c.stats.reverse.Add(1)
	c.log.Info("reverse carrier connected", "virtual_ip", ip, "target", c.cfg.TargetHost)
	dialer := &netx.Direct{Mapping: netx.Mapping{
		Virtual: ip, Target: netip.MustParseAddr(c.cfg.TargetHost), Only: true,
	}}
	service, err := newService(&clientReverseDialer{client: c, direct: dialer, ip: ip}, c.log)
	if err != nil {
		return err
	}
	service.NewConnectionEx(ctx, conn, M.SocksaddrFromNet(conn.RemoteAddr()), M.Socksaddr{}, nil)
	return nil
}
