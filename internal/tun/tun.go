// Package tun connects B's host routes to Crow's virtual peer dialer.
package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"regexp"

	N "github.com/sagernet/sing/common/network"
)

// Options describes an isolated TUN interface. Network captures one dedicated
// virtual subnet for dynamic enrollment. Without Network, Routes supplies a
// legacy set of individual peer addresses. Neither mode accepts a default route.
type Options struct {
	Name string
	// Network is the B-managed pool. When present, only this subnet route is
	// installed and Routes may be empty. The dialer rejects unallocated peers.
	Network netip.Prefix
	Address netip.Prefix
	Routes  []netip.Prefix
	MTU     int
	Logger  *slog.Logger
	Dialer  N.Dialer
	// Echo round-trips an ICMP Echo body (identifier, sequence, and data) to
	// the destination peer. Return the unchanged body only after the peer has
	// answered; errors and timeouts produce no local Echo Reply. The callback
	// must honor ctx cancellation. A nil callback disables peer ping support.
	Echo func(ctx context.Context, destination netip.Addr, body []byte) ([]byte, error)
}

var (
	// ErrUnsupported means the current platform/build has no TUN implementation.
	ErrUnsupported = errors.New("Crow TUN requires Linux and a build with -tags with_gvisor")
	interfaceName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
)

// Start creates the interface and the dedicated Network route, or legacy host
// Routes when no Network is supplied. Closing the returned value, or cancelling
// ctx, removes resources created by Start. Existing routes are never replaced.
func Start(ctx context.Context, options Options) (io.Closer, error) {
	if err := validate(options); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	// The caller may reuse its config after Start, so keep our own route slice.
	options.Routes = append([]netip.Prefix(nil), options.Routes...)
	return start(ctx, options)
}

func validate(options Options) error {
	if !interfaceName.MatchString(options.Name) {
		return errors.New("TUN name must be 1–15 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit")
	}
	if !validAddress(options.Address.Addr()) || !options.Address.IsValid() {
		return errors.New("TUN address must be a unicast IP prefix without a zone")
	}
	if options.Network.IsValid() {
		if !validAddress(options.Network.Addr()) || options.Network.Bits() == 0 ||
			options.Network != options.Network.Masked() {
			return errors.New("TUN network must be a canonical unicast network prefix")
		}
		if options.Network.Addr().Is4() != options.Address.Addr().Is4() {
			return errors.New("TUN network and interface address must use the same IP family")
		}
	}
	if options.MTU < 1280 || options.MTU > 65535 {
		return errors.New("TUN MTU must be between 1280 and 65535")
	}
	if options.Dialer == nil {
		return errors.New("TUN dialer is required")
	}
	if !options.Network.IsValid() && len(options.Routes) == 0 {
		return errors.New("TUN requires a dedicated network or at least one peer host route")
	}
	seen := make(map[netip.Prefix]struct{}, len(options.Routes))
	for _, route := range options.Routes {
		if !route.IsValid() || !validAddress(route.Addr()) || route.Bits() != route.Addr().BitLen() {
			return fmt.Errorf("TUN route %q must be a unicast /32 or /128 host route", route)
		}
		if route.Addr().Is4() != options.Address.Addr().Is4() {
			return fmt.Errorf("TUN route %s and interface address must use the same IP family", route)
		}
		if options.Network.IsValid() && !options.Network.Contains(route.Addr()) {
			return fmt.Errorf("TUN peer %s is outside network %s", route.Addr(), options.Network)
		}
		if route.Addr() == options.Address.Addr() {
			return fmt.Errorf("TUN peer %s cannot equal the interface address", route.Addr())
		}
		if _, exists := seen[route]; exists {
			return fmt.Errorf("duplicate TUN route %s", route)
		}
		seen[route] = struct{}{}
	}
	return nil
}

func validAddress(address netip.Addr) bool {
	return address.IsValid() && address.IsGlobalUnicast() && !address.Is4In6() && address.Zone() == ""
}

// checkConflict also reserves unused addresses when Network is specified, so
// adding a peer later cannot unexpectedly overlap an existing host network.
// Interface addresses are host reservations: their configured subnet is not
// installed by Crow (IFA_F_NOPREFIXROUTE).
func checkConflict(options Options, existing netip.Prefix, description string) error {
	if !existing.IsValid() {
		return nil
	}
	requested := options.Routes
	if options.Network.IsValid() {
		requested = []netip.Prefix{options.Network}
	}
	for _, desired := range requested {
		if desired.Overlaps(existing) {
			return fmt.Errorf("TUN network conflict: requested %s overlaps %s (%s); existing routes are not replaced; choose another B network", desired, existing, description)
		}
	}
	host := netip.PrefixFrom(options.Address.Addr(), options.Address.Addr().BitLen())
	if host.Overlaps(existing) {
		return fmt.Errorf("TUN address conflict: interface %s overlaps %s (%s); existing routes are not replaced; choose another B network or TUN address", host, existing, description)
	}
	return nil
}
