// Package wire implements the VLESS v0 TCP carrier and Crow reverse registration.
// The h2mux framing inside the carrier is provided by upstream sing-mux.
package wire

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	M "github.com/sagernet/sing/common/metadata"
)

const ReverseHost = "reverse.crow.arpa"
const ReversePort = 443
const JoinHost = "join.crow.arpa"
const JoinPort = 443

type UUID [16]byte

func ParseUUID(value string) (UUID, error) {
	var id UUID
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return id, errors.New("UUID must use canonical 8-4-4-4-12 format")
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || len(raw) != 16 {
		return id, errors.New("invalid UUID")
	}
	copy(id[:], raw)
	return id, nil
}

func (id UUID) String() string {
	s := hex.EncodeToString(id[:])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

type Request struct {
	UUID        UUID
	Destination M.Socksaddr
}

func WriteRequest(w io.Writer, request Request) error {
	data := make([]byte, 22, 278)
	copy(data[1:17], request.UUID[:])
	data[18] = 1 // TCP carrier; multiplexed substreams carry TCP or UDP.
	binary.BigEndian.PutUint16(data[19:21], request.Destination.Port)
	switch {
	case request.Destination.Addr.Is4():
		data[21] = 1
		data = append(data, request.Destination.Addr.AsSlice()...)
	case request.Destination.Addr.Is6():
		data[21] = 3
		data = append(data, request.Destination.Addr.AsSlice()...)
	case request.Destination.IsFqdn():
		if len(request.Destination.Fqdn) > 255 {
			return errors.New("VLESS domain too long")
		}
		data[21] = 2
		data = append(data, byte(len(request.Destination.Fqdn)))
		data = append(data, request.Destination.Fqdn...)
	default:
		return errors.New("invalid VLESS destination")
	}
	return writeAll(w, data)
}

func ReadRequest(r io.Reader) (Request, error) {
	var request Request
	var header [22]byte
	if _, err := io.ReadFull(r, header[:18]); err != nil {
		return request, err
	}
	if header[0] != 0 || header[17] != 0 {
		return request, errors.New("unsupported VLESS version or flow/addons")
	}
	copy(request.UUID[:], header[1:17])
	if _, err := io.ReadFull(r, header[18:]); err != nil {
		return request, err
	}
	if header[18] != 1 {
		return request, errors.New("only the VLESS TCP carrier is supported")
	}
	request.Destination.Port = binary.BigEndian.Uint16(header[19:21])
	switch header[21] {
	case 1, 3:
		size := 4
		if header[21] == 3 {
			size = 16
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(r, raw); err != nil {
			return request, err
		}
		request.Destination.Addr, _ = netip.AddrFromSlice(raw)
	case 2:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return request, err
		}
		if size[0] == 0 {
			return request, errors.New("empty VLESS domain")
		}
		raw := make([]byte, int(size[0]))
		if _, err := io.ReadFull(r, raw); err != nil {
			return request, err
		}
		request.Destination.Fqdn = string(raw)
	default:
		return request, errors.New("invalid VLESS address type")
	}
	return request, nil
}

func WriteResponse(w io.Writer) error { return writeAll(w, []byte{0, 0}) }

func ReadResponse(r io.Reader) error {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	if header != [2]byte{} {
		return errors.New("unsupported VLESS response")
	}
	return nil
}

func WriteJoin(w io.Writer, key string) error {
	if len(key) < 16 || len(key) > 1024 {
		return errors.New("invalid join-key length")
	}
	data := make([]byte, 6+len(key))
	copy(data, "CJA1")
	binary.BigEndian.PutUint16(data[4:6], uint16(len(key)))
	copy(data[6:], key)
	return writeAll(w, data)
}

func ReadJoin(r io.Reader) (string, error) {
	var header [6]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return "", err
	}
	length := binary.BigEndian.Uint16(header[4:6])
	if string(header[:4]) != "CJA1" || length < 16 || length > 1024 {
		return "", errors.New("invalid Crow enrollment frame")
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return "", err
	}
	return string(data), nil
}

// Registration is sent after the VLESS response. The HTTP/2 roles then reverse.
// Wire layout: "CRW1", address length (4 or 16), assigned virtual IP bytes.
func WriteRegistration(w io.Writer, ip netip.Addr) error {
	if !ip.IsValid() {
		return errors.New("invalid registration IP")
	}
	raw := ip.AsSlice()
	data := append([]byte{'C', 'R', 'W', '1', byte(len(raw))}, raw...)
	return writeAll(w, data)
}

func ReadRegistration(r io.Reader) (netip.Addr, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return netip.Addr{}, err
	}
	if string(header[:4]) != "CRW1" || (header[4] != 4 && header[4] != 16) {
		return netip.Addr{}, errors.New("invalid Crow reverse registration")
	}
	raw := make([]byte, int(header[4]))
	if _, err := io.ReadFull(r, raw); err != nil {
		return netip.Addr{}, err
	}
	ip, ok := netip.AddrFromSlice(raw)
	if !ok || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("invalid assigned virtual IP")
	}
	return ip, nil
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
