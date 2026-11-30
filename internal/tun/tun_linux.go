//go:build linux && with_gvisor

package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"crow/internal/netx"

	"github.com/sagernet/netlink"
	"github.com/sagernet/netlink/nl"
	ST "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

type device struct {
	cancel context.CancelFunc
	tun    ST.Tun
	stack  ST.Stack
	routes []netlink.Route
	once   sync.Once
	err    error
}

func start(parent context.Context, options Options) (io.Closer, error) {
	if _, err := net.InterfaceByName(options.Name); err == nil {
		return nil, fmt.Errorf("TUN interface %q already exists; choose an unused name", options.Name)
	}
	// Check before creating any resources. More-specific VIP routes must not
	// silently override a broad LAN/VPN route, including policy-routing tables.
	if err := checkSystemConflicts(options); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	d := &device{cancel: cancel}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = d.Close()
		}
	}()

	// ExternalConfiguration is deliberate: sing-tun's generic auto-routing can
	// manipulate policy rules. Crow only needs its dedicated network (or legacy
	// exact VIP routes) in the main table and never changes policy routing.
	nativeOptions := ST.Options{
		Name:                      options.Name,
		MTU:                       uint32(options.MTU),
		DNSMode:                   ST.DNSModeDisabled,
		EXP_ExternalConfiguration: true,
		Logger:                    netx.Logger(options.Logger),
	}
	if options.Address.Addr().Is4() {
		nativeOptions.Inet4Address = []netip.Prefix{options.Address}
	} else {
		nativeOptions.Inet6Address = []netip.Prefix{options.Address}
	}
	tunFD, err := openExclusive(options.Name)
	if err != nil {
		return nil, fmt.Errorf("create TUN (requires /dev/net/tun and CAP_NET_ADMIN): %w", err)
	}
	nativeOptions.FileDescriptor = tunFD
	tunDevice, err := ST.New(nativeOptions)
	if err != nil {
		_ = unix.Close(tunFD)
		return nil, fmt.Errorf("wrap TUN descriptor: %w", err)
	}
	tunDevice = withEcho(ctx, tunDevice, options)
	d.tun = tunDevice
	link, err := netlink.LinkByName(options.Name)
	if err != nil {
		return nil, fmt.Errorf("find created TUN: %w", err)
	}
	if err := netlink.LinkSetMTU(link, options.MTU); err != nil {
		return nil, fmt.Errorf("set TUN MTU: %w", err)
	}
	// A TUN does not need IPv6 neighbour discovery. Suppress the kernel's
	// automatic fe80::/64 address/route before bringing it up, without changing
	// any setting on other interfaces.
	if err := disableAutoAddress(link.Attrs().Index); err != nil {
		return nil, fmt.Errorf("disable TUN automatic link-local route: %w", err)
	}
	address := &netlink.Addr{
		IPNet: prefixNet(options.Address),
		Flags: unix.IFA_F_NOPREFIXROUTE | unix.IFA_F_NODAD,
	}
	if err := netlink.AddrAdd(link, address); err != nil {
		return nil, fmt.Errorf("assign TUN address: %w", err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return nil, fmt.Errorf("bring TUN interface up: %w", err)
	}
	if err := tunDevice.Start(); err != nil {
		return nil, fmt.Errorf("start TUN: %w", err)
	}
	handler := &flowHandler{
		Handler: netx.NewHandler(options.Dialer, options.Logger),
		network: options.Network,
		routes:  make(map[netip.Addr]struct{}, len(options.Routes)),
	}
	for _, route := range options.Routes {
		handler.routes[route.Addr()] = struct{}{}
	}
	stack, err := ST.NewStack("gvisor", ST.StackOptions{
		Context:     ctx,
		Tun:         tunDevice,
		TunOptions:  nativeOptions,
		Handler:     handler,
		Logger:      netx.Logger(options.Logger),
		UDPTimeout:  2 * time.Minute,
		ICMPTimeout: 10 * time.Second,
		UDPNATMax:   4096,
		// A single B source socket can send to multiple peers. Give each
		// destination its own reverse session so routing remains unambiguous.
		UDPMapping:   ST.NATMappingAddressAndPortDependent,
		UDPFiltering: ST.NATFilteringAddressAndPortDependent,
	})
	if err != nil {
		return nil, fmt.Errorf("create TUN userspace stack: %w", err)
	}
	if err := stack.Start(); err != nil {
		// sing-tun's Close handles a partially started gVisor stack.
		_ = stack.Close()
		return nil, fmt.Errorf("start TUN userspace stack: %w", err)
	}
	d.stack = stack
	installed := options.Routes
	if options.Network.IsValid() {
		installed = []netip.Prefix{options.Network}
	}
	for _, prefix := range installed {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		route := netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       prefixNet(prefix),
			Scope:     netlink.SCOPE_LINK,
			Table:     unix.RT_TABLE_MAIN,
			Protocol:  unix.RTPROT_STATIC,
		}
		if err := netlink.RouteAdd(&route); err != nil {
			return nil, fmt.Errorf("add virtual route %s (existing routes are not replaced): %w", prefix, err)
		}
		d.routes = append(d.routes, route)
	}
	succeeded = true
	go func() {
		<-ctx.Done()
		_ = d.Close()
	}()
	options.Logger.Info("TUN started", "name", options.Name, "address", options.Address.String(), "virtual_routes", installed)
	return d, nil
}

func checkSystemConflicts(options Options) error {
	addresses, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("inspect interface addresses for TUN conflicts: %w", err)
	}
	for _, address := range addresses {
		if prefix, ok := ipNetPrefix(address.IPNet); ok {
			if err := checkConflict(options, prefix, fmt.Sprintf("interface index %d address", address.LinkIndex)); err != nil {
				return err
			}
		}
		// A point-to-point interface can have a separately configured peer
		// prefix which is not represented by its local IPNet.
		if prefix, ok := ipNetPrefix(address.Peer); ok {
			if err := checkConflict(options, prefix, fmt.Sprintf("interface index %d peer", address.LinkIndex)); err != nil {
				return err
			}
		}
	}
	// RT_FILTER_TABLE + RT_TABLE_UNSPEC requests all tables in this netlink
	// implementation; RouteList alone would silently omit non-main tables.
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL,
		&netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("inspect routes for TUN conflicts: %w", err)
	}
	for _, route := range routes {
		prefix, ok := nonDefaultRoutePrefix(route.Dst)
		if !ok {
			continue
		}
		if err := checkConflict(options, prefix, fmt.Sprintf("route table %d interface index %d", route.Table, route.LinkIndex)); err != nil {
			return err
		}
	}
	return nil
}

func ipNetPrefix(network *net.IPNet) (netip.Prefix, bool) {
	if network == nil {
		return netip.Prefix{}, false
	}
	ip, ok := netip.AddrFromSlice(network.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, bits := network.Mask.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	ip = ip.Unmap()
	if bits != ip.BitLen() {
		return netip.Prefix{}, false
	}
	prefix := netip.PrefixFrom(ip, ones)
	return prefix.Masked(), prefix.IsValid()
}

func nonDefaultRoutePrefix(network *net.IPNet) (netip.Prefix, bool) {
	prefix, ok := ipNetPrefix(network)
	// The kernel may encode a default route either as nil or an explicit /0.
	// Such routes are expected and do not reserve a VPN's address pool.
	if !ok || prefix.Bits() == 0 {
		return netip.Prefix{}, false
	}
	return prefix, true
}

func disableAutoAddress(index int) error {
	request := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK)
	message := nl.NewIfInfomsg(unix.AF_UNSPEC)
	message.Index = int32(index)
	request.AddData(message)
	spec := nl.NewRtAttr(unix.IFLA_AF_SPEC, nil)
	inet6 := spec.AddRtAttr(unix.AF_INET6, nil)
	// IN6_ADDR_GEN_MODE_NONE = 1, from linux/if_link.h.
	inet6.AddRtAttr(unix.IFLA_INET6_ADDR_GEN_MODE, []byte{1})
	request.AddData(spec)
	_, err := request.Execute(unix.NETLINK_ROUTE, 0)
	// IPv6 may be disabled entirely in an otherwise functional IPv4 host.
	if errors.Is(err, unix.EAFNOSUPPORT) {
		return nil
	}
	return err
}

func openExclusive(name string) (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	if fd == 0 {
		// sing-tun uses zero to mean "open a new descriptor". A daemon may
		// have closed stdin, so ensure our supplied descriptor is nonzero.
		duplicated, duplicateErr := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
		_ = unix.Close(fd)
		if duplicateErr != nil {
			return -1, duplicateErr
		}
		fd = duplicated
	}
	request, err := unix.NewIfreq(name)
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	// The exclusive flag prevents a check/use race from attaching to a TUN
	// created by another process between InterfaceByName and TUNSETIFF.
	request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, request); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (d *device) Close() error {
	d.once.Do(func() {
		d.cancel()
		var errs []error
		for index := len(d.routes) - 1; index >= 0; index-- {
			if err := netlink.RouteDel(&d.routes[index]); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENODEV) {
				errs = append(errs, fmt.Errorf("remove peer route: %w", err))
			}
		}
		if d.stack != nil {
			errs = append(errs, d.stack.Close())
		}
		if d.tun != nil {
			// The nonpersistent TUN interface and its local address disappear
			// when its final descriptor closes.
			errs = append(errs, d.tun.Close())
		}
		d.err = errors.Join(errs...)
	})
	return d.err
}

func prefixNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{
		IP:   net.IP(prefix.Addr().AsSlice()),
		Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
	}
}

type flowHandler struct {
	*netx.Handler
	network netip.Prefix
	routes  map[netip.Addr]struct{}
}

// JudgeFlow also prevents an unexpected route added by another program from
// turning this interface into a general packet forwarding service. Echo is
// intercepted before this point only when an Echo callback is configured;
// other ICMP is rejected rather than answered locally for an offline peer.
func (h *flowHandler) JudgeFlow(protocol uint8, _ netip.AddrPort, destination netip.AddrPort, _ []byte) ST.FlowVerdict {
	_, exists := h.routes[destination.Addr()]
	if h.network.IsValid() {
		// The central server owns live leases and rejects unallocated virtual
		// destinations; TUN admits the pool so enrollment needs no route edits.
		exists = h.network.Contains(destination.Addr())
	}
	if exists && (protocol == unix.IPPROTO_TCP || protocol == unix.IPPROTO_UDP) {
		return ST.FlowVerdict{Action: ST.ActionAccept}
	}
	return ST.FlowVerdict{Action: ST.ActionReject}
}

// DNS is ordinary UDP traffic in Crow; it is never intercepted separately.
func (h *flowHandler) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}
