package tun

import (
	"bytes"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type systemUDPRecordingTun struct {
	Tun
	packet []byte
}

func (t *systemUDPRecordingTun) Write(packet []byte) (int, error) {
	t.packet = append(t.packet[:0], packet...)
	return len(packet), nil
}

func TestSystemUDPPacketWithoutHeadroom(t *testing.T) {
	for _, test := range []struct {
		name         string
		version      uint8
		ipHeaderSize int
		source       string
		destination  string
	}{
		{"ipv4", 4, header.IPv4MinimumSize, "192.0.2.1:53", "192.0.2.2:1234"},
		{"ipv6", 6, header.IPv6MinimumSize, "[2001:db8::1]:53", "[2001:db8::2]:1234"},
	} {
		t.Run(test.name, func(t *testing.T) {
			device := new(systemUDPRecordingTun)
			destination := netip.MustParseAddrPort(test.destination)
			headerSize := test.ipHeaderSize + header.UDPMinimumSize
			packetHeader := make([]byte, headerSize)
			goEncodeUDPPacket(packetHeader, test.version, netip.MustParseAddrPort(test.source), destination, nil, 1)
			payload := []byte("udp reply")
			buffer := buf.As(payload)
			var err error
			if test.version == 4 {
				writer := &systemUDPPacketWriter4{identification: new(atomic.Uint32), tun: device, header: packetHeader, frontHeadroom: PacketOffset}
				err = writer.WritePacket(buffer, M.SocksaddrFromNetIP(destination))
			} else {
				writer := &systemUDPPacketWriter6{tun: device, header: packetHeader, frontHeadroom: PacketOffset}
				err = writer.WritePacket(buffer, M.SocksaddrFromNetIP(destination))
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(device.packet) != PacketOffset+headerSize+len(payload) ||
				!bytes.Equal(device.packet[PacketOffset+headerSize:], payload) {
				t.Fatalf("unexpected UDP reply bytes: %x", device.packet)
			}
		})
	}
}
