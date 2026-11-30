package wire

import (
	"bytes"
	"encoding/hex"
	"io"
	"net/netip"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestVLESSGolden(t *testing.T) {
	id, err := ParseUUID("00112233-4455-4677-8899-aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	want := Request{UUID: id, Destination: M.ParseSocksaddr("192.0.2.1:443")}
	if err := WriteRequest(&b, want); err != nil {
		t.Fatal(err)
	}
	// Golden bytes are independently laid out from the VLESS v0 wire spec.
	expected := "0000112233445546778899aabbccddeeff000101bb01c0000201"
	if got := hex.EncodeToString(b.Bytes()); got != expected {
		t.Fatalf("%s != %s", got, expected)
	}
	got, err := ReadRequest(&b)
	if err != nil || got != want {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRequestAddressesAndTruncation(t *testing.T) {
	for _, dest := range []string{"example.org:53", "[2001:db8::1]:8080", "127.0.0.1:22"} {
		req := Request{Destination: M.ParseSocksaddr(dest)}
		var b bytes.Buffer
		if err := WriteRequest(&b, req); err != nil {
			t.Fatal(err)
		}
		raw := append([]byte(nil), b.Bytes()...)
		decoded, err := ReadRequest(bytes.NewReader(raw))
		if err != nil || decoded != req {
			t.Fatalf("%v: %v", dest, err)
		}
		for i := 0; i < len(raw); i++ {
			if _, err := ReadRequest(bytes.NewReader(raw[:i])); err == nil {
				t.Fatalf("accepted truncation %d", i)
			}
		}
	}
}

func TestRejectUnsupported(t *testing.T) {
	var b bytes.Buffer
	_ = WriteRequest(&b, Request{Destination: M.ParseSocksaddr("example.org:443")})
	for _, index := range []int{0, 17, 18, 21} {
		raw := append([]byte(nil), b.Bytes()...)
		raw[index] = 255
		if _, err := ReadRequest(bytes.NewReader(raw)); err == nil {
			t.Fatalf("accepted index %d", index)
		}
	}
	if _, err := ParseUUID("secret"); err == nil {
		t.Fatal("bad UUID accepted")
	}
}

func TestRegistration(t *testing.T) {
	for _, value := range []string{"10.203.0.2", "fd00::2"} {
		ip := netip.MustParseAddr(value)
		var b bytes.Buffer
		if err := WriteRegistration(&b, ip); err != nil {
			t.Fatal(err)
		}
		got, err := ReadRegistration(&b)
		if err != nil || got != ip {
			t.Fatalf("%v %v", got, err)
		}
	}
	if err := ReadResponse(bytes.NewReader([]byte{0})); err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
}

func TestJoinFrame(t *testing.T) {
	const key = "public-test-join-key"
	var b bytes.Buffer
	if err := WriteJoin(&b, key); err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(nil), b.Bytes()...)
	got, err := ReadJoin(&b)
	if err != nil || got != key {
		t.Fatalf("%q %v", got, err)
	}
	for i := 0; i < len(raw); i++ {
		if _, err := ReadJoin(bytes.NewReader(raw[:i])); err == nil {
			t.Fatalf("accepted truncation %d", i)
		}
	}
	raw[4], raw[5] = 0xff, 0xff
	if _, err := ReadJoin(bytes.NewReader(raw)); err == nil {
		t.Fatal("unbounded join key accepted")
	}
}

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte{0})
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = ReadRequest(bytes.NewReader(raw)) })
}
