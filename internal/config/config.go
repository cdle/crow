// Package config loads and validates the shared client/server configuration.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"crow/internal/wire"
)

type TLS struct {
	InsecurePlaintext bool   `json:"insecure_plaintext,omitempty"`
	ServerName        string `json:"server_name,omitempty"`
	CAFile            string `json:"ca_file,omitempty"`
	CertFile          string `json:"cert_file,omitempty"`
	KeyFile           string `json:"key_file,omitempty"`
}

type Peer struct {
	Name      string `json:"name"`
	UUID      string `json:"uuid"`
	VirtualIP string `json:"virtual_ip"`
}

type TUN struct {
	Enabled bool   `json:"enabled"`
	Name    string `json:"name"`
	Address string `json:"address"`
	MTU     int    `json:"mtu"`
}

type Mux struct {
	MaxConnections int `json:"max_connections"`
	MinStreams     int `json:"min_streams"`
}

type Reconnect struct {
	MinDelayMS int `json:"min_delay_ms"`
	MaxDelayMS int `json:"max_delay_ms"`
}

// Dashboard is an authenticated local management endpoint. Put an authenticated TLS
// reverse proxy in front of it when accessing it from another host.
type Dashboard struct {
	Listen       string `json:"listen,omitempty"`
	PasswordFile string `json:"credential_file,omitempty"`
	StateFile    string `json:"state_file,omitempty"`
}

// DefaultNetwork avoids Tailscale's CGNAT range and common EasyTier defaults.
// Administrators can select another network on B; OS route checks still apply.
const DefaultNetwork = "10.253.240.0/24"

type Config struct {
	Mode           string    `json:"mode"`
	Server         string    `json:"server,omitempty"`
	Listen         string    `json:"listen,omitempty"`
	UUID           string    `json:"uuid,omitempty"`
	StateFile      string    `json:"state_file,omitempty"`
	JoinKey        string    `json:"join_key,omitempty"`
	SocksListen    string    `json:"socks_listen,omitempty"`
	Network        string    `json:"network,omitempty"`
	VirtualIP      string    `json:"virtual_ip,omitempty"`
	TargetHost     string    `json:"target_host,omitempty"`
	TLS            TLS       `json:"tls"`
	Peers          []Peer    `json:"peers,omitempty"`
	TUN            TUN       `json:"tun,omitempty"`
	Mux            Mux       `json:"mux,omitempty"`
	Reconnect      Reconnect `json:"reconnect,omitempty"`
	Dashboard      Dashboard `json:"dashboard,omitempty"`
	BuildVersion   string    `json:"-"`
	ConfigPath     string    `json:"-"`
	BaseExecutable string    `json:"-"`
	UpgradeEnabled bool      `json:"-"`
}

func Load(path string) (Config, error) {
	var c Config
	file, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&c); err != nil {
		return c, fmt.Errorf("decode config: %w", err)
	}
	var extra any
	if err = decoder.Decode(&extra); err != io.EOF {
		return c, errors.New("config must contain exactly one JSON object")
	}
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return c, err
	}
	c.ConfigPath = absolutePath
	if c.StateFile == "" {
		c.StateFile = absolutePath + ".state.json"
	} else if !filepath.IsAbs(c.StateFile) {
		c.StateFile = filepath.Join(filepath.Dir(absolutePath), c.StateFile)
	}
	for _, path := range []*string{&c.Dashboard.PasswordFile, &c.Dashboard.StateFile} {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(filepath.Dir(absolutePath), *path)
		}
	}
	c.Defaults()
	return c, c.Validate()
}

func (c *Config) Defaults() {
	if c.StateFile == "" && (c.JoinKey != "" || (c.Mode == "client" && c.UUID == "")) {
		c.StateFile = "crow-" + c.Mode + ".state.json"
	}
	if c.TargetHost == "" {
		c.TargetHost = "127.0.0.1"
	}
	if c.Mode == "client" && c.SocksListen == "" {
		c.SocksListen = "127.0.0.1:1080"
	}
	if c.Mode == "server" {
		if c.Network == "" {
			// Preserve the address plan of configurations written before the
			// network field existed when they explicitly selected B's alias.
			if ip, err := netip.ParseAddr(c.VirtualIP); err == nil {
				bits := 24
				if ip.Is6() {
					bits = 64
				}
				c.Network = netip.PrefixFrom(ip, bits).Masked().String()
			} else {
				c.Network = DefaultNetwork
			}
		}
		if network, err := netip.ParsePrefix(c.Network); err == nil {
			if c.VirtualIP == "" {
				c.VirtualIP = network.Masked().Addr().Next().String()
			}
			if c.TUN.Address == "" {
				// Keep TUN separate from B's alias and peer VIPs. A host
				// prefix does not advertise an on-link subnet on B.
				ip := lastAddress(network).Prev()
				c.TUN.Address = netip.PrefixFrom(ip, ip.BitLen()).String()
			}
		}
	}
	if c.Mux.MaxConnections == 0 {
		c.Mux.MaxConnections = 1
	}
	if c.Mux.MinStreams == 0 {
		c.Mux.MinStreams = 16
	}
	if c.Reconnect.MinDelayMS == 0 {
		c.Reconnect.MinDelayMS = 200
	}
	if c.Reconnect.MaxDelayMS == 0 {
		c.Reconnect.MaxDelayMS = 10000
	}
	if c.TUN.Name == "" {
		c.TUN.Name = "crow0"
	}
	if c.TUN.MTU == 0 {
		c.TUN.MTU = 1400
	}
	if c.Dashboard.Listen != "" && c.Dashboard.StateFile == "" && c.StateFile != "" {
		c.Dashboard.StateFile = c.StateFile + ".dashboard.json"
	}
}

func virtualIP(value string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" {
		return netip.Addr{}, errors.New("virtual_ip must be an IPv4/IPv6 unicast address")
	}
	return ip, nil
}

func (c Config) Validate() error {
	if c.Mode != "client" && c.Mode != "server" {
		return errors.New("mode must be client or server")
	}
	if _, err := netip.ParseAddr(c.TargetHost); err != nil {
		return errors.New("target_host must be a literal IP address")
	}
	if c.SocksListen != "" {
		host, _, err := net.SplitHostPort(c.SocksListen)
		ip, parseErr := netip.ParseAddr(host)
		if err != nil || parseErr != nil || !ip.IsLoopback() {
			return errors.New("noauth socks_listen must use a literal loopback IP and port")
		}
	}
	if c.Mux.MaxConnections < 1 || c.Mux.MaxConnections > 8 || c.Mux.MinStreams < 1 || c.Mux.MinStreams > 1024 {
		return errors.New("mux max_connections must be 1..8 and min_streams 1..1024")
	}
	if c.Reconnect.MinDelayMS < 10 || c.Reconnect.MaxDelayMS < c.Reconnect.MinDelayMS || c.Reconnect.MaxDelayMS > 60000 {
		return errors.New("reconnect delays must satisfy 10 <= min <= max <= 60000 ms")
	}
	if c.TLS.InsecurePlaintext && (c.TLS.ServerName != "" || c.TLS.CAFile != "" || c.TLS.CertFile != "" || c.TLS.KeyFile != "") {
		return errors.New("insecure_plaintext cannot be combined with TLS settings")
	}
	if c.JoinKey != "" && (len(c.JoinKey) < 16 || len(c.JoinKey) > 1024) {
		return errors.New("join_key must contain 16..1024 bytes")
	}
	if c.Dashboard.Listen != "" || c.Dashboard.PasswordFile != "" || c.Dashboard.StateFile != "" {
		if c.Mode != "server" {
			return errors.New("dashboard is only available on B (server)")
		}
		address, err := netip.ParseAddrPort(c.Dashboard.Listen)
		if err != nil || !address.Addr().IsLoopback() {
			return errors.New("dashboard.listen must use a literal loopback IP and port")
		}
		if c.Dashboard.PasswordFile == "" || c.Dashboard.StateFile == "" {
			return errors.New("dashboard requires credential_file and persistent state_file")
		}
		if filepath.Clean(c.Dashboard.StateFile) == filepath.Clean(c.Dashboard.PasswordFile) ||
			(c.StateFile != "" && filepath.Clean(c.Dashboard.StateFile) == filepath.Clean(c.StateFile)) {
			return errors.New("dashboard state must use a separate file from leases and credentials")
		}
	}
	if c.Mode == "client" {
		if c.Network != "" || c.VirtualIP != "" || len(c.Peers) != 0 || c.TUN.Address != "" {
			return errors.New("network, virtual_ip, peers and tun.address are assigned by B; omit them on the client")
		}
		if _, _, err := net.SplitHostPort(c.Server); err != nil {
			return errors.New("server must be host:port")
		}
		if c.UUID != "" {
			if _, err := wire.ParseUUID(c.UUID); err != nil {
				return err
			}
		} else if c.StateFile == "" || c.JoinKey == "" {
			return errors.New("automatic client identity requires state_file and B's join_key")
		}
		if c.TUN.Enabled {
			return errors.New("TUN belongs on B (server), not the unprivileged client")
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return errors.New("listen must be host:port")
	}
	network, err := netip.ParsePrefix(c.Network)
	if err != nil || !network.Addr().IsGlobalUnicast() ||
		network.Addr().Is4In6() || network != network.Masked() ||
		network.Bits() > network.Addr().BitLen()-3 {
		return errors.New("network must be an aligned unicast IPv4/IPv6 prefix with at least 8 addresses")
	}
	usable := func(ip netip.Addr) bool {
		return network.Contains(ip) && ip != network.Addr() && ip != lastAddress(network)
	}
	serverIP, err := virtualIP(c.VirtualIP)
	if err != nil {
		return err
	}
	if !usable(serverIP) {
		return errors.New("server virtual_ip must be a usable host address inside network")
	}
	if len(c.Peers) == 0 && c.JoinKey == "" {
		return errors.New("server requires join_key for automatic enrollment or at least one pinned peer")
	}
	if c.JoinKey != "" && c.StateFile == "" {
		return errors.New("automatic enrollment requires a persistent state_file")
	}
	ids, ips, names := map[wire.UUID]bool{}, map[netip.Addr]bool{serverIP: true}, map[string]bool{}
	for i, peer := range c.Peers {
		id, err := wire.ParseUUID(peer.UUID)
		if err != nil {
			return fmt.Errorf("peer %d: %w", i, err)
		}
		ip, err := virtualIP(peer.VirtualIP)
		if err != nil {
			return fmt.Errorf("peer %d: %w", i, err)
		}
		if !usable(ip) {
			return fmt.Errorf("peer %d: virtual_ip must be a usable host address inside B's network", i)
		}
		if peer.Name == "" || ids[id] || ips[ip] || names[peer.Name] {
			return errors.New("peers require nonempty unique names, UUIDs and virtual IPs")
		}
		ids[id], ips[ip], names[peer.Name] = true, true, true
	}
	if !c.TLS.InsecurePlaintext && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		return errors.New("server TLS requires cert_file and key_file")
	}
	if c.TUN.Enabled {
		prefix, err := netip.ParsePrefix(c.TUN.Address)
		if err != nil || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
			return errors.New("tun.address must be a unicast IP/prefix")
		}
		if prefix.Addr().Is4() != network.Addr().Is4() {
			return errors.New("TUN address and network must use the same address family")
		}
		if ips[prefix.Addr()] {
			return errors.New("TUN interface address must differ from virtual service IPs")
		}
		if c.TUN.MTU < 1280 || c.TUN.MTU > 9000 {
			return errors.New("tun.mtu must be 1280..9000")
		}
	}
	return nil
}

func lastAddress(prefix netip.Prefix) netip.Addr {
	raw := prefix.Masked().Addr().AsSlice()
	for bit := prefix.Bits(); bit < len(raw)*8; bit++ {
		raw[bit/8] |= 1 << (7 - bit%8)
	}
	address, _ := netip.AddrFromSlice(raw)
	return address
}

func (c Config) TLSConfig() (*tls.Config, error) {
	if c.TLS.InsecurePlaintext {
		return nil, nil
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13}
	if c.Mode == "server" {
		cert, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load server TLS identity: %w", err)
		}
		config.Certificates = []tls.Certificate{cert}
		return config, nil
	}
	config.ServerName = c.TLS.ServerName
	if config.ServerName == "" {
		config.ServerName, _, _ = net.SplitHostPort(c.Server)
	}
	if c.TLS.CAFile != "" {
		pem, err := os.ReadFile(c.TLS.CAFile)
		if err != nil {
			return nil, fmt.Errorf("load CA: %w", err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file contains no certificates")
		}
	}
	return config, nil
}

func (c Config) MinReconnectDelay() time.Duration {
	return time.Duration(c.Reconnect.MinDelayMS) * time.Millisecond
}
func (c Config) MaxReconnectDelay() time.Duration {
	return time.Duration(c.Reconnect.MaxDelayMS) * time.Millisecond
}

// DashboardPassword reads an external credential so neither config snapshots nor
// the control panel responses need to expose the credential.
func (c Config) DashboardPassword() (string, error) {
	if c.Dashboard.Listen == "" {
		return "", nil
	}
	file, err := os.Open(c.Dashboard.PasswordFile)
	if err != nil {
		return "", fmt.Errorf("open dashboard credential file: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 1027))
	if err != nil {
		return "", fmt.Errorf("read dashboard credential file: %w", err)
	}
	credential := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if len(data) > 1026 || len(credential) < 16 || len(credential) > 1024 || strings.ContainsAny(credential, "\r\n") {
		return "", errors.New("dashboard credential must contain 16..1024 bytes on one line")
	}
	return credential, nil
}
