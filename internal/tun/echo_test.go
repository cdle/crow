package tun

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func makeEchoPacket(source, destination netip.Addr, body []byte) []byte {
	if source.Is4() {
		packet := make([]byte, 20+4+len(body))
		packet[0], packet[8], packet[9] = 0x45, 64, 1
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		copy(packet[12:16], source.AsSlice())
		copy(packet[16:20], destination.AsSlice())
		message := packet[20:]
		message[0] = 8
		copy(message[4:], body)
		binary.BigEndian.PutUint16(message[2:4], internetChecksum(message))
		binary.BigEndian.PutUint16(packet[10:12], internetChecksum(packet[:20]))
		return packet
	}
	packet := make([]byte, 40+4+len(body))
	packet[0], packet[6], packet[7] = 0x60, 58, 64
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
	copy(packet[8:24], source.AsSlice())
	copy(packet[24:40], destination.AsSlice())
	message := packet[40:]
	message[0] = 128
	copy(message[4:], body)
	binary.BigEndian.PutUint16(message[2:4], icmp6Checksum(source, destination, message))
	return packet
}

func TestParseEchoAndBuildReply(t *testing.T) {
	for _, test := range []struct {
		source, destination, network string
	}{
		{"10.253.240.50", "10.253.240.2", "10.253.240.0/24"},
		{"fd42:253:240::50", "fd42:253:240::2", "fd42:253:240::/64"},
	} {
		t.Run(test.network, func(t *testing.T) {
			source := netip.MustParseAddr(test.source)
			destination := netip.MustParseAddr(test.destination)
			options := Options{Network: netip.MustParsePrefix(test.network)}
			body := []byte{0x12, 0x34, 0, 9, 'p', 'i', 'n', 'g'}
			request, consumed := parseEcho(makeEchoPacket(source, destination, body), options)
			if !consumed || request == nil || string(request.body) != string(body) {
				t.Fatalf("parse: request=%#v consumed=%t", request, consumed)
			}
			reply := request.reply()
			parsed, consumed := parseEcho(reply, Options{Routes: []netip.Prefix{netip.PrefixFrom(source, source.BitLen())}})
			if !consumed || parsed != nil {
				t.Fatal("reply was recognized as an echo request")
			}
			if test.network[:2] == "10" {
				if reply[9] != 1 || reply[20] != 0 || internetChecksum(reply[:20]) != 0 || internetChecksum(reply[20:]) != 0 {
					t.Fatal("invalid IPv4 Echo Reply")
				}
				if netip.AddrFrom4([4]byte(reply[12:16])) != destination || netip.AddrFrom4([4]byte(reply[16:20])) != source {
					t.Fatal("IPv4 reply addresses were not reversed")
				}
			} else {
				if reply[6] != 58 || reply[40] != 129 || icmp6Checksum(destination, source, reply[40:]) != 0 {
					t.Fatal("invalid IPv6 Echo Reply")
				}
				if netip.AddrFrom16([16]byte(reply[8:24])) != destination || netip.AddrFrom16([16]byte(reply[24:40])) != source {
					t.Fatal("IPv6 reply addresses were not reversed")
				}
			}
			if string(reply[len(reply)-len(body):]) != string(body) {
				t.Fatal("reply body changed")
			}
		})
	}
}

func TestParseEchoDropsInvalidAndUnallocated(t *testing.T) {
	source := netip.MustParseAddr("10.253.240.50")
	destination := netip.MustParseAddr("10.253.240.2")
	packet := makeEchoPacket(source, destination, []byte{1, 2, 3, 4, 'x'})
	for _, mutate := range []func([]byte){
		func(p []byte) { p[20] = 0 },    // Not an Echo Request.
		func(p []byte) { p[20+8] ^= 1 }, // Bad ICMP checksum.
		func(p []byte) { p[8] = 0 },     // Expired TTL.
		func(p []byte) { p[6] = 0x20 },  // Fragmented.
	} {
		invalid := append([]byte(nil), packet...)
		mutate(invalid)
		// Recompute IPv4 checksum except when the ICMP checksum is under test.
		if invalid[20] != 8 || invalid[28] == packet[28] {
			invalid[10], invalid[11] = 0, 0
			binary.BigEndian.PutUint16(invalid[10:12], internetChecksum(invalid[:20]))
		}
		request, consumed := parseEcho(invalid, Options{Network: netip.MustParsePrefix("10.253.240.0/24")})
		if !consumed || request != nil {
			t.Fatalf("invalid packet accepted: consumed=%t request=%#v", consumed, request)
		}
	}
	request, consumed := parseEcho(packet, Options{Network: netip.MustParsePrefix("10.253.240.0/24")})
	if !consumed || request == nil {
		t.Fatal("valid packet did not parse")
	}
	request, consumed = parseEcho(packet, Options{Routes: []netip.Prefix{netip.MustParsePrefix("10.253.240.3/32")}})
	if consumed || request != nil {
		t.Fatal("packet for an unallocated VIP was consumed")
	}
}
