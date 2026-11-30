package tun

import (
	"encoding/binary"
	"net/netip"
)

// echoRequest contains only validated, unfragmented ICMP Echo packets. Body is
// copied because the native endpoint reuses its receive buffer after dispatch.
type echoRequest struct {
	source, destination netip.Addr
	body                []byte
}

func echoDestination(options Options, address netip.Addr) bool {
	if options.Network.IsValid() {
		return options.Network.Contains(address)
	}
	for _, route := range options.Routes {
		if route.Addr() == address {
			return true
		}
	}
	return false
}

// parseEcho consumes ICMP for Crow's virtual addresses before gVisor can answer
// locally. Other protocols continue through the existing TCP/UDP stack. ICMP
// fragments and IPv6 extension-bearing Echo requests are deliberately dropped.
func parseEcho(packet []byte, options Options) (request *echoRequest, consumed bool) {
	if len(packet) == 0 {
		return nil, false
	}
	var source, destination netip.Addr
	var message []byte
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 || packet[9] != 1 {
			return nil, false
		}
		source = netip.AddrFrom4([4]byte(packet[12:16]))
		destination = netip.AddrFrom4([4]byte(packet[16:20]))
		if !echoDestination(options, destination) {
			return nil, false
		}
		headerLength := int(packet[0]&15) * 4
		length := int(binary.BigEndian.Uint16(packet[2:4]))
		if headerLength < 20 || headerLength > len(packet) || length < headerLength+8 || length > len(packet) ||
			binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 || packet[8] == 0 ||
			internetChecksum(packet[:headerLength]) != 0 {
			return nil, true
		}
		message = packet[headerLength:length]
		if message[0] != 8 || message[1] != 0 || internetChecksum(message) != 0 {
			return nil, true
		}
	case 6:
		if len(packet) < 40 {
			return nil, false
		}
		source = netip.AddrFrom16([16]byte(packet[8:24]))
		destination = netip.AddrFrom16([16]byte(packet[24:40]))
		if !echoDestination(options, destination) {
			return nil, false
		}
		next := packet[6]
		if next != 58 {
			// Identify extension-bearing ICMP so it cannot fall through to an
			// automatic stack Echo Reply, while preserving other transports.
			return nil, hasExtendedICMP(packet)
		}
		length := int(binary.BigEndian.Uint16(packet[4:6]))
		if length < 8 || length > len(packet)-40 || packet[7] == 0 {
			return nil, true
		}
		message = packet[40 : 40+length]
		if message[0] != 128 || message[1] != 0 || icmp6Checksum(source, destination, message) != 0 {
			return nil, true
		}
	default:
		return nil, false
	}
	if !validAddress(source) || !validAddress(destination) {
		return nil, true
	}
	return &echoRequest{source, destination, append([]byte(nil), message[4:]...)}, true
}

func hasExtendedICMP(packet []byte) bool {
	next, offset := packet[6], 40
	length := int(binary.BigEndian.Uint16(packet[4:6])) + 40
	if length > len(packet) {
		return true // Malformed extension packet must not reach auto-reply logic.
	}
	for range 8 {
		if next == 58 {
			return true
		}
		var size int
		switch next {
		case 0, 43, 60: // Hop-by-hop, routing, destination options.
			if offset+2 > length {
				return true
			}
			size = (int(packet[offset+1]) + 1) * 8
		case 44: // Fragment header always identifies its original next header.
			size = 8
		case 51: // Authentication Header.
			if offset+2 > length {
				return true
			}
			size = (int(packet[offset+1]) + 2) * 4
		default:
			return false
		}
		if offset+size > length {
			return true
		}
		next, offset = packet[offset], offset+size
	}
	return true // Bound extension parsing even for adversarial chains.
}

func (request *echoRequest) reply() []byte {
	headerLength := 20
	if request.source.Is6() {
		headerLength = 40
	}
	packet := make([]byte, headerLength+4+len(request.body))
	message := packet[headerLength:]
	copy(message[4:], request.body)
	if request.source.Is4() {
		packet[0], packet[8], packet[9] = 0x45, 64, 1
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		copy(packet[12:16], request.destination.AsSlice())
		copy(packet[16:20], request.source.AsSlice())
		binary.BigEndian.PutUint16(packet[10:12], internetChecksum(packet[:20]))
		binary.BigEndian.PutUint16(message[2:4], internetChecksum(message))
	} else {
		packet[0], packet[6], packet[7] = 0x60, 58, 64
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(message)))
		copy(packet[8:24], request.destination.AsSlice())
		copy(packet[24:40], request.source.AsSlice())
		message[0] = 129
		binary.BigEndian.PutUint16(message[2:4], icmp6Checksum(request.destination, request.source, message))
	}
	return packet
}

func icmp6Checksum(source, destination netip.Addr, message []byte) uint16 {
	pseudo := make([]byte, 40+len(message))
	copy(pseudo, source.AsSlice())
	copy(pseudo[16:], destination.AsSlice())
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(message)))
	pseudo[39] = 58
	copy(pseudo[40:], message)
	return internetChecksum(pseudo)
}

func internetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) > 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
