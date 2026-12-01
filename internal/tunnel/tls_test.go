package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"crow/internal/config"
	"crow/internal/wire"

	M "github.com/sagernet/sing/common/metadata"
)

func testCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "crow.test"}, DNSNames: []string{"crow.test"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestTLSValidationAndTunnel(t *testing.T) {
	certFile, keyFile := testCertificate(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	server, err := NewServer(config.Config{Mode: "server", Listen: "127.0.0.1:0", VirtualIP: "10.203.0.1",
		TLS:   config.TLS{CertFile: certFile, KeyFile: keyFile},
		Peers: []config.Peer{{Name: "a", UUID: testUUID, VirtualIP: "10.203.0.2"}}}, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	defer func() { cancel(); server.Close(); <-done }()
	for _, tc := range []struct {
		name, serverName, ca string
		valid                bool
	}{
		{"trusted", "crow.test", certFile, true}, {"wrong name", "other.test", certFile, false},
		{"unknown CA", "crow.test", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(config.Config{Mode: "client", Server: server.Addr().String(), UUID: testUUID,
				TLS: config.TLS{ServerName: tc.serverName, CAFile: tc.ca}}, log)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			dest := M.ParseSocksaddr("reverse.crow.arpa:443")
			conn, err := client.carrier.dial(ctx, dest)
			if tc.valid {
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err := wire.ReadRegistration(conn); err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				conn.Close()
				t.Fatal("invalid TLS identity accepted")
			}
		})
	}
}
