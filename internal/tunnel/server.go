package tunnel

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"crow/internal/config"
	"crow/internal/dashboard"
	"crow/internal/netx"
	"crow/internal/releases"
	"crow/internal/state"
	"crow/internal/wire"

	mux "github.com/sagernet/sing-mux"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/crypto/ssh"
)

type peer struct {
	name        string
	id          wire.UUID
	ip          netip.Addr
	mux         *mux.Client
	dialer      *reverseDialer
	controlOnce sync.Once
}

type Server struct {
	cfg             config.Config
	log             *slog.Logger
	tls             *tls.Config
	listener        net.Listener
	ctx             context.Context
	cancel          context.CancelFunc
	peers           []*peer
	byIP            map[netip.Addr]*peer
	peerMu          sync.RWMutex
	leases          *state.Store
	network         netip.Prefix
	direct          *netx.Direct
	stats           counters
	mu              sync.Mutex
	active          map[*trackedConn]struct{}
	wg              sync.WaitGroup
	closeOnce       sync.Once
	releaseResolver releaseResolver
	upgradeSlots    chan struct{}
	dashboard       *dashboard.Monitor
	dashboardHTTP   *http.Server
	shellSigner     ssh.Signer
}

func NewServer(cfg config.Config, log *slog.Logger) (*Server, error) {
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Mode != "server" {
		return nil, errors.New("server mode required")
	}
	if log == nil {
		log = slog.Default()
	}
	tlsConfig, err := cfg.TLSConfig()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, log: log, tls: tlsConfig, ctx: ctx, cancel: cancel,
		byIP: make(map[netip.Addr]*peer), active: make(map[*trackedConn]struct{}),
		network: netip.MustParsePrefix(cfg.Network),
		direct:  &netx.Direct{Mapping: netx.Mapping{Virtual: netip.MustParseAddr(cfg.VirtualIP), Target: netip.MustParseAddr(cfg.TargetHost)}}}
	pinned := make(map[wire.UUID]netip.Addr)
	names := make(map[wire.UUID]string)
	for _, entry := range cfg.Peers {
		id, _ := wire.ParseUUID(entry.UUID)
		pinned[id] = netip.MustParseAddr(entry.VirtualIP)
		names[id] = entry.Name
	}
	if cfg.StateFile != "" {
		reserved := []netip.Addr{netip.MustParseAddr(cfg.VirtualIP)}
		if address, parseErr := netip.ParsePrefix(cfg.TUN.Address); parseErr == nil {
			reserved = append(reserved, address.Addr())
		}
		s.leases, err = state.Open(cfg.StateFile, s.network, reserved, pinned)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("open address leases: %w", err)
		}
		pinned = s.leases.Leases()
		log.Info("address leases loaded", "state_file", cfg.StateFile, "network", cfg.Network, "peers", len(pinned))
	}
	for id, ip := range pinned {
		if _, err := s.addPeer(id, ip, names[id]); err != nil {
			s.Close()
			return nil, err
		}
	}
	s.listener, err = net.Listen("tcp", cfg.Listen)
	if err != nil {
		s.Close()
		return nil, err
	}
	if err := s.startDashboard(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Server) startDashboard() error {
	s.releaseResolver = releases.New()
	s.upgradeSlots = make(chan struct{}, 4)
	if s.cfg.Dashboard.Listen == "" {
		return nil
	}
	credential, err := s.cfg.DashboardPassword()
	if err != nil {
		return err
	}
	if err := s.initWebShellKey(); err != nil {
		return err
	}
	s.dashboard, err = dashboard.New(dashboard.Options{
		StateFile: s.cfg.Dashboard.StateFile, Password: credential, RequestUpgrade: s.requestUpgrade,
		Version: s.cfg.BuildVersion, Network: s.cfg.Network, VirtualIP: s.cfg.VirtualIP, Logger: s.log, OpenShell: s.openWebShell,
	})
	if err != nil {
		return fmt.Errorf("open dashboard state: %w", err)
	}
	for _, p := range s.peers {
		s.dashboard.Seed(p.id.String(), p.name, p.ip.String())
	}
	listener, err := net.Listen("tcp", s.cfg.Dashboard.Listen)
	if err != nil {
		return fmt.Errorf("listen for dashboard: %w", err)
	}
	s.dashboardHTTP = &http.Server{Handler: s.dashboard.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	go func() {
		if err := s.dashboardHTTP.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("dashboard listener stopped", "error", err)
		}
	}()
	s.log.Info("dashboard listening", "address", listener.Addr())
	return nil
}

func (s *Server) rejectJoin(id wire.UUID, remote, reason string) {
	if s.dashboard != nil {
		s.dashboard.Reject(id.String(), remote, reason)
	}
}

func (s *Server) Addr() net.Addr { return s.listener.Addr() }
func (s *Server) Stats() Stats   { return s.stats.snapshot() }

func (s *Server) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	defer s.Close()
	semaphore := make(chan struct{}, 256)
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || s.ctx.Err() != nil {
				s.wg.Wait()
				return nil
			}
			return err
		}
		select {
		case semaphore <- struct{}{}:
		default:
			conn.Close()
			s.stats.reject.Add(1)
			continue
		}
		carrier := track(conn)
		s.mu.Lock()
		if s.ctx.Err() != nil {
			s.mu.Unlock()
			carrier.Close()
			<-semaphore
			continue
		}
		s.active[carrier] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() {
				<-semaphore
				carrier.Close()
				s.mu.Lock()
				delete(s.active, carrier)
				s.mu.Unlock()
			}()
			if err := s.handle(carrier); err != nil && s.ctx.Err() == nil {
				s.log.Debug("carrier closed", "error", err)
			}
		}()
	}
}

func (s *Server) handle(raw *trackedConn) error {
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	var conn net.Conn = raw
	if s.tls != nil {
		secured := tls.Server(raw, s.tls)
		if err := secured.HandshakeContext(s.ctx); err != nil {
			return err
		}
		conn = secured
	}
	request, err := wire.ReadRequest(conn)
	if err != nil {
		s.stats.reject.Add(1)
		return err
	}
	dest := request.Destination
	if dest.Fqdn == wire.JoinHost && dest.Port == wire.JoinPort {
		key, err := wire.ReadJoin(conn)
		if err != nil {
			s.stats.reject.Add(1)
			s.rejectJoin(request.UUID, conn.RemoteAddr().String(), "加入请求格式错误")
			return err
		}
		expected, supplied := sha256.Sum256([]byte(s.cfg.JoinKey)), sha256.Sum256([]byte(key))
		if s.cfg.JoinKey == "" || s.leases == nil || subtle.ConstantTimeCompare(expected[:], supplied[:]) != 1 {
			s.stats.reject.Add(1)
			s.rejectJoin(request.UUID, conn.RemoteAddr().String(), "加入认证失败")
			return errors.New("enrollment authentication failed")
		}
		ip, err := s.leases.Allocate(request.UUID)
		if err != nil {
			s.rejectJoin(request.UUID, conn.RemoteAddr().String(), "虚拟地址分配失败")
			return fmt.Errorf("allocate virtual address: %w", err)
		}
		p, err := s.addPeer(request.UUID, ip, "")
		if err != nil {
			return err
		}
		if err := wire.WriteResponse(conn); err != nil {
			return err
		}
		if err := wire.WriteRegistration(conn, ip); err != nil {
			return err
		}
		if s.dashboard != nil {
			s.dashboard.Enroll(p.id.String(), p.name, p.ip.String(), conn.RemoteAddr().String())
		}
		return nil
	}
	var p *peer
	s.peerMu.RLock()
	for _, candidate := range s.peers {
		if subtle.ConstantTimeCompare(candidate.id[:], request.UUID[:]) == 1 {
			p = candidate
		}
	}
	s.peerMu.RUnlock()
	if p == nil {
		s.stats.reject.Add(1)
		s.rejectJoin(request.UUID, conn.RemoteAddr().String(), "节点身份未注册")
		return errors.New("authentication failed")
	}
	reverse := dest.Fqdn == wire.ReverseHost && dest.Port == wire.ReversePort
	if !reverse && dest != mux.Destination {
		s.stats.reject.Add(1)
		return errors.New("unsupported carrier destination; enable h2mux")
	}
	if err := wire.WriteResponse(conn); err != nil {
		return err
	}
	if reverse {
		if err := wire.WriteRegistration(conn, p.ip); err != nil {
			return err
		}
		_ = conn.SetDeadline(time.Time{})
		// Tracking the TLS wrapper ensures every returned pool connection can be
		// retired independently while the underlying socket remains accounted.
		reversed := track(prefetch(conn))
		if err := p.dialer.enqueue(reversed); err != nil {
			reversed.Close()
			return err
		}
		s.stats.reverse.Add(1)
		if s.dashboard != nil {
			p.controlOnce.Do(func() {
				s.wg.Add(1)
				go func() { defer s.wg.Done(); s.managePeer(p) }()
			})
			defer s.dashboard.Connect(p.id.String(), p.name, p.ip.String(), conn.RemoteAddr().String(), "reverse")()
		}
		s.log.Info("reverse carrier registered", "peer", p.name, "virtual_ip", p.ip)
		select {
		case <-reversed.done:
		case <-raw.done:
		case <-s.ctx.Done():
		}
		reversed.Close()
		return nil
	}
	_ = conn.SetDeadline(time.Time{})
	s.stats.forward.Add(1)
	service, err := newService(s, s.log)
	if err != nil {
		return err
	}
	if s.dashboard != nil {
		defer s.dashboard.Connect(p.id.String(), p.name, p.ip.String(), conn.RemoteAddr().String(), "forward")()
	}
	service.NewConnectionEx(s.ctx, conn, M.SocksaddrFromNet(conn.RemoteAddr()), dest, nil)
	return nil
}

func newService(dialer N.Dialer, log *slog.Logger) (*mux.Service, error) {
	return mux.NewService(mux.ServiceOptions{
		Logger: netx.Logger(log), HandlerEx: netx.NewHandler(dialer, log),
		NewStreamContext: func(ctx context.Context, _ net.Conn) context.Context { return ctx },
	})
}

// addPeer publishes a peer only after its persistent lease has been saved.
func (s *Server) addPeer(id wire.UUID, ip netip.Addr, name string) (*peer, error) {
	s.peerMu.Lock()
	defer s.peerMu.Unlock()
	if s.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	for _, existing := range s.peers {
		if existing.id == id {
			if existing.ip != ip {
				return nil, errors.New("live peer address changed unexpectedly")
			}
			return existing, nil
		}
	}
	if s.byIP[ip] != nil {
		return nil, errors.New("virtual address is already assigned")
	}
	if name == "" {
		name = "peer-" + ip.String()
	}
	p := &peer{name: name, id: id, ip: ip,
		dialer: &reverseDialer{ctx: s.ctx, queue: make(chan *trackedConn, 8)}}
	var err error
	p.mux, err = mux.NewClient(mux.Options{
		Dialer: p.dialer, Logger: netx.Logger(s.log), Protocol: "h2mux",
		MaxConnections: s.cfg.Mux.MaxConnections, MinStreams: s.cfg.Mux.MinStreams,
	})
	if err != nil {
		return nil, err
	}
	s.peers = append(s.peers, p)
	s.byIP[ip] = p
	return p, nil
}

func (s *Server) route(dest M.Socksaddr) (N.Dialer, string, error) {
	if dest.Addr.IsValid() {
		ip := dest.Addr.Unmap()
		s.peerMu.RLock()
		p := s.byIP[ip]
		s.peerMu.RUnlock()
		if p != nil {
			return muxDialer{p.mux}, p.ip.String(), nil
		}
		if s.network.Contains(ip) && ip != s.direct.Virtual {
			return nil, "", errors.New("virtual address has not been allocated")
		}
	}
	return s.direct, "direct", nil
}

func (s *Server) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if s.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	dialer, _, err := s.route(dest)
	if err != nil {
		return nil, err
	}
	return dialer.DialContext(ctx, network, dest)
}
func (s *Server) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	if s.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	return netx.NewPacketRouter(ctx, s.route), nil
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		if s.listener != nil {
			s.listener.Close()
		}
		if s.dashboardHTTP != nil {
			s.dashboardHTTP.Close()
		}
		s.mu.Lock()
		for conn := range s.active {
			conn.Close()
		}
		s.mu.Unlock()
		s.peerMu.RLock()
		peers := append([]*peer(nil), s.peers...)
		s.peerMu.RUnlock()
		for _, p := range peers {
			_ = p.mux.Close()
		}
		if s.dashboard != nil {
			s.wg.Wait()
			if err := s.dashboard.Close(); err != nil {
				s.log.Error("persist dashboard history", "error", err)
			}
		}
		if s.leases != nil {
			s.leases.Close()
		}
	})
	return nil
}

func (s *Server) String() string { return fmt.Sprintf("crow server %s", s.Addr()) }
