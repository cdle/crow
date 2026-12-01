package config

import "testing"

func TestDynamicTUNFamilyMismatch(t *testing.T) {
	c := Config{Mode: "server", Listen: "127.0.0.1:0", JoinKey: "public-review-join-key", TLS: TLS{InsecurePlaintext: true}, TUN: TUN{Enabled: true, Address: "fd00::254/128"}}
	c.Defaults()
	if err := c.Validate(); err == nil {
		t.Fatal("Validate accepts IPv6 TUN for IPv4 dynamic network; run fails later in tun.Start")
	}
}
