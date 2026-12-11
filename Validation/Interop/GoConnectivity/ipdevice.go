// Test-only packet adapter around the unchanged gVisor version selected by
// the exact Tailscale graph in go.mod. Protocol parsing, UDP sockets and checksums
// belong to gVisor.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type referenceIPDevice struct {
	network *stack.Stack
	link    *channel.Endpoint
	events  chan tun.Event
	ctx     context.Context
	cancel  context.CancelFunc
	once    sync.Once
}

func newReferenceIPDevice(addresses []netip.Addr) (*referenceIPDevice, error) {
	ctx, cancel := context.WithCancel(context.Background())
	d := &referenceIPDevice{network: stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, tcp.NewProtocol},
		HandleLocal:        true,
	}), link: channel.New(1024, 1280, ""), events: make(chan tun.Event, 1), ctx: ctx, cancel: cancel}
	if err := d.network.CreateNIC(1, d.link); err != nil {
		d.Close()
		return nil, fmt.Errorf("NIC: %v", err)
	}
	for _, address := range addresses {
		protocol := ipv6.ProtocolNumber
		if address.Is4() {
			protocol = ipv4.ProtocolNumber
		}
		if err := d.network.AddProtocolAddress(1, tcpip.ProtocolAddress{
			Protocol: protocol, AddressWithPrefix: tcpip.AddrFromSlice(address.AsSlice()).WithPrefix(),
		}, stack.AddressProperties{}); err != nil {
			d.Close()
			return nil, fmt.Errorf("address: %v", err)
		}
	}
	d.network.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	d.events <- tun.EventUp
	return d, nil
}

func (d *referenceIPDevice) ListenUDPAddrPort(local netip.AddrPort) (*gonet.UDPConn, error) {
	protocol := ipv6.ProtocolNumber
	if local.Addr().Is4() {
		protocol = ipv4.ProtocolNumber
	}
	return gonet.DialUDP(d.network, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(local.Addr().AsSlice()), Port: local.Port()}, nil, protocol)
}
func (d *referenceIPDevice) ListenTCPAddrPort(local netip.AddrPort) (*gonet.TCPListener, error) {
	protocol := ipv6.ProtocolNumber
	if local.Addr().Is4() {
		protocol = ipv4.ProtocolNumber
	}
	return gonet.ListenTCP(d.network, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(local.Addr().AsSlice()), Port: local.Port()}, protocol)
}
func (*referenceIPDevice) File() *os.File             { return nil }
func (*referenceIPDevice) MTU() (int, error)          { return 1280, nil }
func (*referenceIPDevice) Name() (string, error)      { return "connectivity-gvisor-udp", nil }
func (*referenceIPDevice) BatchSize() int             { return 1 }
func (d *referenceIPDevice) Events() <-chan tun.Event { return d.events }
func (d *referenceIPDevice) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	packet := d.link.ReadContext(d.ctx)
	if packet == nil {
		return 0, os.ErrClosed
	}
	defer packet.DecRef()
	view := packet.ToView()
	defer view.Release()
	data := view.AsSlice()
	if len(data)+2*tun.ReadPacketSpacing > len(slab) {
		return 0, fmt.Errorf("packet capacity")
	}
	copy(slab[tun.ReadPacketSpacing:], data)
	packets[0] = tun.ReadPacket{Offset: tun.ReadPacketSpacing, Size: len(data)}
	return 1, nil
}
func (d *referenceIPDevice) Write(buffers [][]byte, offset int) (int, error) {
	for _, bytes := range buffers {
		if offset < 0 || offset >= len(bytes) {
			return 0, fmt.Errorf("invalid packet length")
		}
		data := append([]byte(nil), bytes[offset:]...)
		protocol := header.IPv4ProtocolNumber
		if data[0]>>4 == 6 {
			protocol = header.IPv6ProtocolNumber
		} else if data[0]>>4 != 4 {
			return 0, fmt.Errorf("IP version")
		}
		packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
		d.link.InjectInbound(protocol, packet)
		packet.DecRef()
	}
	return len(buffers), nil
}
func (d *referenceIPDevice) Close() error {
	d.once.Do(func() {
		d.cancel()
		d.link.Close()
		d.network.Close()
		d.network.Wait()
		close(d.events)
	})
	return nil
}
