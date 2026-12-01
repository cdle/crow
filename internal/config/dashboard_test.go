package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDashboardConfiguration(t *testing.T) {
	base := baseServer()
	base.Dashboard = Dashboard{Listen: "127.0.0.1:18090", PasswordFile: "credential", StateFile: "events.json"}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Dashboard.Listen = "0.0.0.0:18090" },
		func(c *Config) { c.Dashboard.Listen = "localhost:18090" },
		func(c *Config) { c.Dashboard.Listen = "127.0.0.1:invalid" },
		func(c *Config) { c.Dashboard.PasswordFile = "" },
		func(c *Config) { c.Dashboard.StateFile = c.Dashboard.PasswordFile },
		func(c *Config) { c.Dashboard.Listen = "" },
		func(c *Config) { c.Mode = "client" },
	} {
		cfg := base
		change(&cfg)
		if cfg.Validate() == nil {
			t.Fatal("invalid dashboard configuration accepted")
		}
	}
}

func TestDashboardPasswordAndRelativePaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.json")
	data := `{"mode":"server","listen":"127.0.0.1:0","join_key":"public-test-join-key","tls":{"insecure_plaintext":true},"dashboard":{"listen":"127.0.0.1:18090","credential_file":"credential","state_file":"events.json"}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Dashboard.StateFile != filepath.Join(dir, "events.json") || cfg.Dashboard.PasswordFile != filepath.Join(dir, "credential") {
		t.Fatal("relative dashboard paths were not resolved")
	}
	if _, err := cfg.DashboardPassword(); err == nil {
		t.Fatal("missing credential accepted")
	}
	for _, text := range []string{"short", "this-credential-is-valid\n", "this-credential-is-valid\nextra-line"} {
		if err := os.WriteFile(cfg.Dashboard.PasswordFile, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		credential, err := cfg.DashboardPassword()
		if text == "this-credential-is-valid\n" {
			if err != nil || credential != "this-credential-is-valid" {
				t.Fatal("valid credential rejected", err)
			}
		} else if err == nil {
			t.Fatal("invalid credential accepted")
		}
	}
	if _, err := os.Stat(cfg.Dashboard.StateFile); !os.IsNotExist(err) {
		t.Fatal("configuration validation created dashboard state")
	}
}
