package socks

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"

	M "github.com/sagernet/sing/common/metadata"
)

var errAddressType = errors.New("unsupported SOCKS address type")

func readAddress(reader io.Reader, addressType byte) (M.Socksaddr, error) {
	var destination M.Socksaddr
	switch addressType {
	case 1:
		var raw [4]byte
		if _, err := io.ReadFull(reader, raw[:]); err != nil {
			return destination, err
		}
		destination.Addr = netip.AddrFrom4(raw)
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(reader, length[:]); err != nil {
			return destination, err
		}
		if length[0] == 0 {
			return destination, errors.New("empty SOCKS domain")
		}
		raw := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, raw); err != nil {
			return destination, err
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			return destination, errors.New("SOCKS domain contains NUL")
		}
		destination.Fqdn = string(raw)
	case 4:
		var raw [16]byte
		if _, err := io.ReadFull(reader, raw[:]); err != nil {
			return destination, err
		}
		destination.Addr = netip.AddrFrom16(raw).Unmap()
	default:
		return destination, errAddressType
	}
	var port [2]byte
	if _, err := io.ReadFull(reader, port[:]); err != nil {
		return destination, err
	}
	destination.Port = binary.BigEndian.Uint16(port[:])
	return destination, nil
}

func decodeDatagram(packet []byte) (M.Socksaddr, []byte, error) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return M.Socksaddr{}, nil, errors.New("invalid or fragmented SOCKS UDP datagram")
	}
	reader := bytes.NewReader(packet[4:])
	destination, err := readAddress(reader, packet[3])
	if err != nil {
		return M.Socksaddr{}, nil, err
	}
	if destination.Port == 0 {
		return M.Socksaddr{}, nil, errors.New("SOCKS UDP destination port is zero")
	}
	return destination, packet[len(packet)-reader.Len():], nil
}

func encodeDatagram(source M.Socksaddr, payload []byte) ([]byte, error) {
	if !source.IsValid() || source.Port == 0 || len(source.Fqdn) > 255 {
		return nil, errors.New("invalid SOCKS UDP source address")
	}
	packet := bytes.NewBuffer(make([]byte, 0, 22+len(payload)))
	_, _ = packet.Write([]byte{0, 0, 0})
	if err := M.SocksaddrSerializer.WriteAddrPort(packet, source); err != nil {
		return nil, err
	}
	_, _ = packet.Write(payload)
	if packet.Len() > maxDatagram {
		return nil, errors.New("SOCKS UDP datagram is too large")
	}
	return packet.Bytes(), nil
}
