package tun

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"strings"
	"testing"

	N "github.com/sagernet/sing/common/network"
)

func testOptions() Options {
	return Options{
		Name:    "crow-test",
		Address: netip.MustParsePrefix("10.203.255.1/30"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("10.203.0.2/32")},
		MTU:     1400,
		Dialer:  N.SystemDialer,
	}
}

func TestValidateRejectsUnsafeRoutes(t *testing.T) {
	tests := []struct {
		name  string
		route string
	}{
		{"default", "0.0.0.0/0"},
		{"subnet", "10.203.0.0/24"},
		{"loopback", "127.0.0.1/32"},
		{"multicast", "224.0.0.1/32"},
		{"interface itself", "10.203.255.1/32"},
		{"wrong family", "fd00::2/128"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := testOptions()
			options.Routes = []netip.Prefix{netip.MustParsePrefix(tt.route)}
			if err := validate(options); err == nil {
				t.Fatal("unsafe route was accepted")
			}
		})
	}
}

func TestValidateConfiguration(t *testing.T) {
	for _, mutate := range []func(*Options){
		func(o *Options) { o.Name = "../crow" },
		func(o *Options) { o.Name = strings.Repeat("x", 16) },
		func(o *Options) { o.MTU = 1279 },
		func(o *Options) { o.MTU = 65536 },
		func(o *Options) { o.Address = netip.Prefix{} },
		func(o *Options) { o.Dialer = nil },
		func(o *Options) { o.Routes = nil },
		func(o *Options) { o.Routes = append(o.Routes, o.Routes[0]) },
		func(o *Options) { o.Network = netip.MustParsePrefix("10.203.0.1/24") },
		func(o *Options) { o.Network = netip.MustParsePrefix("10.204.0.0/24") },
		func(o *Options) { o.Network = netip.MustParsePrefix("fd42:203::/64") },
	} {
		options := testOptions()
		mutate(&options)
		if err := validate(options); err == nil {
			t.Errorf("invalid configuration accepted: %#v", options)
		}
	}
}

func TestNetworkConflictDetection(t *testing.T) {
	for _, tc := range []struct {
		name, existing string
		network        bool
		wantConflict   bool
	}{
		{"broader route", "10.0.0.0/8", false, true},
		{"same host", "10.203.0.2/32", false, true},
		{"interface host", "10.203.255.1/32", false, true},
		{"unused address without network", "10.203.0.200/32", false, false},
		{"unused address with network", "10.203.0.200/32", true, true},
		{"neighboring network", "10.203.1.0/24", true, false},
		{"tailscale range", "100.64.0.0/10", true, false},
		{"easytier default", "10.126.126.0/24", true, false},
		{"other address family", "fd42:203::/64", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := testOptions()
			if tc.network {
				options.Network = netip.MustParsePrefix("10.203.0.0/24")
			}
			err := checkConflict(options, netip.MustParsePrefix(tc.existing), "test")
			if (err != nil) != tc.wantConflict {
				t.Fatalf("conflict = %v, expected %v", err, tc.wantConflict)
			}
		})
	}
}

func TestIPv6NetworkConflict(t *testing.T) {
	options := testOptions()
	options.Network = netip.MustParsePrefix("fd42:203::/64")
	options.Address = netip.MustParsePrefix("fd42:203::ffff/128")
	options.Routes = []netip.Prefix{netip.MustParsePrefix("fd42:203::2/128")}
	if err := validate(options); err != nil {
		t.Fatal(err)
	}
	if err := checkConflict(options, netip.MustParsePrefix("fd42::/16"), "existing route"); err == nil {
		t.Fatal("existing wider IPv6 prefix was accepted")
	}
}

func TestNetworkModeNeedsNoStaticPeers(t *testing.T) {
	for _, family := range []struct {
		network, address string
	}{
		{"10.253.240.0/24", "10.253.240.254/32"},
		{"fd42:253:240::/64", "fd42:253:240::ffff/128"},
	} {
		options := testOptions()
		options.Network = netip.MustParsePrefix(family.network)
		options.Address = netip.MustParsePrefix(family.address)
		options.Routes = nil
		if err := validate(options); err != nil {
			t.Fatalf("network without peers rejected: %v", err)
		}
	}
}

func TestValidateIPv6HostRoutes(t *testing.T) {
	options := testOptions()
	options.Address = netip.MustParsePrefix("fd42:203:ffff::1/126")
	options.Routes = []netip.Prefix{netip.MustParsePrefix("fd42:203::2/128")}
	if err := validate(options); err != nil {
		t.Fatal(err)
	}
}

func TestCancelledStartDoesNotCreateInterface(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Start(ctx, testOptions()); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v; want context.Canceled", err)
	}
}

func TestUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux support depends on build tags")
	}
	if _, err := Start(context.Background(), testOptions()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v; want ErrUnsupported", err)
	}
}
