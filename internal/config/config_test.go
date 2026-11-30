package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestServerOwnsNetworkDefaults(t *testing.T) {
	cfg := Config{Mode: "server", Listen: ":8443", JoinKey: "public-test-join-key",
		TLS: TLS{InsecurePlaintext: true}}
	cfg.Defaults()
	if cfg.Network != DefaultNetwork || cfg.VirtualIP != "10.253.240.1" || cfg.TUN.Address != "10.253.240.254/32" {
		t.Fatalf("unexpected default address plan: %+v", cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	network := netip.MustParsePrefix(cfg.Network)
	for _, other := range []string{"100.64.0.0/10", "10.126.126.0/24", "10.144.144.0/24"} {
		if network.Overlaps(netip.MustParsePrefix(other)) {
			t.Fatalf("default overlaps %s", other)
		}
	}
	cfg = Config{Mode: "server", Listen: ":8443", Network: "10.242.81.0/24",
		JoinKey: "public-test-join-key", TLS: TLS{InsecurePlaintext: true}}
	cfg.Defaults()
	if cfg.VirtualIP != "10.242.81.1" || cfg.TUN.Address != "10.242.81.254/32" {
		t.Fatal("custom network not applied")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestClientIdentityConfiguration(t *testing.T) {
	cfg := Config{Mode: "client", Server: "b.example:8443", JoinKey: "public-test-join-key"}
	cfg.Defaults()
	if cfg.UUID != "" || cfg.Network != "" || cfg.VirtualIP != "" {
		t.Fatal("client allocated network locally")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Network = DefaultNetwork
	if err := cfg.Validate(); err == nil {
		t.Fatal("client-selected network accepted")
	}
}

func TestStatePathRelativeToConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	for _, value := range []struct{ extra, want string }{
		{"", path + ".state.json"},
		{`,"state_file":"data/identity.json"`, filepath.Join(dir, "data", "identity.json")},
	} {
		data := `{"mode":"client","server":"b.example:8443","join_key":"public-test-join-key"` + value.extra + `}`
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.StateFile != value.want {
			t.Fatalf("state path %q != %q", cfg.StateFile, value.want)
		}
		if _, err := os.Stat(cfg.StateFile); !os.IsNotExist(err) {
			t.Fatal("Load/check created state")
		}
	}
}

func TestNetworkValidation(t *testing.T) {
	for _, change := range []func(*Config){
		func(c *Config) { c.Network = "10.203.0.1/24" },
		func(c *Config) { c.Network = "0.0.0.0/0" },
		func(c *Config) { c.Network = "10.203.0.0/30" },
		func(c *Config) { c.Peers[0].VirtualIP = "10.204.0.2" },
		func(c *Config) { c.Peers[0].VirtualIP = "10.203.0.0" },
		func(c *Config) { c.Peers[0].VirtualIP = "10.203.0.255" },
	} {
		cfg := baseServer()
		change(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("bad address plan accepted: %+v", cfg)
		}
	}
}

func baseServer() Config {
	c := Config{Mode: "server", Listen: "127.0.0.1:0", VirtualIP: "10.203.0.1", TLS: TLS{InsecurePlaintext: true},
		Peers: []Peer{{Name: "a", UUID: "00112233-4455-4677-8899-aabbccddeeff", VirtualIP: "10.203.0.2"}}}
	c.Defaults()
	return c
}

func TestValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"wildcard noauth", func(c *Config) { c.SocksListen = "0.0.0.0:1080" }},
		{"duplicate peer", func(c *Config) { c.Peers = append(c.Peers, c.Peers[0]) }},
		{"alias collision", func(c *Config) { c.Peers[0].VirtualIP = c.VirtualIP }},
		{"invalid uuid", func(c *Config) { c.Peers[0].UUID = "bad" }},
		{"ambiguous tls", func(c *Config) { c.TLS.CertFile = "cert.pem" }},
		{"missing tls", func(c *Config) { c.TLS.InsecurePlaintext = false }},
		{"oversized pool", func(c *Config) { c.Mux.MaxConnections = 100 }},
		{"invalid mode", func(c *Config) { c.Mode = "gateway" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseServer()
			tc.change(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
	if err := baseServer().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRejectsUnknownAndTrailing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	for _, data := range []string{`{"mode":"server","typo":true}`, `{} {}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatal("bad config accepted")
		}
	}
}
