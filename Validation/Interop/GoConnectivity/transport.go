package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun"
)

type endpoint struct {
	address netip.AddrPort
	relay   bool
	owner   *binding
}

// Tailscale's WireGuard fork delegates endpoint selection to its Bind. Update
// this fixture's return route only after WireGuard authenticates the peer.
func (e endpoint) FromPeer(peer [32]byte) {
	if e.owner == nil || peer != e.owner.remote {
		return
	}
	e.owner.mu.Lock()
	e.owner.selected = e
	e.owner.mu.Unlock()
}

func (endpoint) ClearSrc()           {}
func (endpoint) SrcToString() string { return "" }
func (endpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e endpoint) DstIP() netip.Addr { return e.address.Addr() }
func (e endpoint) DstToString() string {
	if e.relay {
		return "relay"
	}
	return e.address.String()
}
func (e endpoint) DstToBytes() []byte { return []byte(e.DstToString()) }

type binding struct {
	mu       sync.Mutex
	done     chan struct{}
	inbound  chan incoming
	send     func([]byte, endpoint) error
	counts   map[string]int
	remote   [32]byte
	selected endpoint
}

func newBinding(remote [32]byte, send func([]byte, endpoint) error) *binding {
	return &binding{inbound: make(chan incoming, 32), send: send, counts: make(map[string]int), remote: remote, selected: endpoint{relay: true}}
}
func (b *binding) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.done = make(chan struct{})
	done := b.done
	receive := func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case event := <-b.inbound:
			if len(event.data) > len(slab) {
				return 0, fmt.Errorf("receive capacity")
			}
			copy(slab, event.data)
			packets[0] = conn.ReceivedPacket{Size: len(event.data), Endpoint: event.ep}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{receive}, 51820, nil
}
func (b *binding) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	return nil
}
func (*binding) SetMark(uint32) error { return nil }
func (*binding) BatchSize() int       { return 1 }
func (*binding) ParseEndpoint(value string) (conn.Endpoint, error) {
	if value != "relay" {
		return nil, fmt.Errorf("unexpected configured endpoint %q", value)
	}
	return endpoint{relay: true}, nil
}
func (b *binding) deliver(event incoming) {
	event.ep.owner = b
	b.mu.Lock()
	b.counts["receive-"+event.ep.DstToString()]++
	done := b.done
	b.mu.Unlock()
	select {
	case b.inbound <- event:
	case <-done:
	}
}
func (b *binding) Send(buffers [][]byte, _ conn.Endpoint, offset int) error {
	b.mu.Lock()
	endpoint := b.selected
	b.mu.Unlock()
	for _, buffer := range buffers {
		if err := b.send(buffer[offset:], endpoint); err != nil {
			return err
		}
		b.mu.Lock()
		b.counts["send-"+endpoint.DstToString()]++
		b.mu.Unlock()
	}
	return nil
}
func (b *binding) report() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return fmt.Sprintf("wireguardPackets=%v", b.counts)
}

// A raw-IP echo device supplies no application stack. It validates the exact
// test packet, swaps IP addresses and feeds the reply into stock WireGuard.
type echoDevice struct {
	mu      sync.Mutex
	seen    map[string]bool
	packets chan []byte
	events  chan tun.Event
	errors  chan error
	done    chan struct{}
	close   sync.Once
}

func newEchoDevice() *echoDevice {
	return &echoDevice{seen: make(map[string]bool), packets: make(chan []byte, 16),
		events: make(chan tun.Event), errors: make(chan error, 1), done: make(chan struct{})}
}
func (*echoDevice) File() *os.File             { return nil }
func (*echoDevice) MTU() (int, error)          { return 1280, nil }
func (*echoDevice) Name() (string, error)      { return "connectivity-raw-ip", nil }
func (*echoDevice) BatchSize() int             { return 1 }
func (d *echoDevice) Events() <-chan tun.Event { return d.events }
func (d *echoDevice) Close() error {
	d.close.Do(func() { close(d.done); close(d.events) })
	return nil
}
func (d *echoDevice) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	select {
	case <-d.done:
		return 0, os.ErrClosed
	case b := <-d.packets:
		if len(slab) < len(b)+2*tun.ReadPacketSpacing {
			return 0, fmt.Errorf("TUN capacity")
		}
		copy(slab[tun.ReadPacketSpacing:], b)
		packets[0] = tun.ReadPacket{Offset: tun.ReadPacketSpacing, Size: len(b)}
		return 1, nil
	}
}
func (d *echoDevice) Write(buffers [][]byte, offset int) (int, error) {
	for _, buffer := range buffers {
		b := append([]byte(nil), buffer[offset:]...)
		if len(b) < 20 {
			return 0, d.fail(fmt.Errorf("short decrypted packet"))
		}
		version, header := b[0]>>4, 20
		if version == 6 {
			header = 40
		}
		if (version != 4 && version != 6) || len(b) != header+9 || b[header+8] < 1 || b[header+8] > 5 ||
			binary.BigEndian.Uint16(b[header:]) != 80 || binary.BigEndian.Uint16(b[header+2:]) != 80 ||
			binary.BigEndian.Uint16(b[header+4:]) != 9 {
			return 0, d.fail(fmt.Errorf("unexpected decrypted IP packet %x", b))
		}
		source, target, size := 12, 16, 4
		if version == 6 {
			source, target, size = 8, 24, 16
		}
		if b[source+size-1] != 1 || b[target+size-1] != 2 {
			return 0, d.fail(fmt.Errorf("overlay addresses"))
		}
		wantSource, wantTarget := "100.0.0.1", "100.0.0.2"
		if version == 6 {
			wantSource, wantTarget = "fd00::1", "fd00::2"
		}
		src, _ := netip.AddrFromSlice(b[source : source+size])
		dst, _ := netip.AddrFromSlice(b[target : target+size])
		if src.String() != wantSource || dst.String() != wantTarget {
			return 0, d.fail(fmt.Errorf("full overlay addresses"))
		}
		pseudo := append([]byte(nil), b[source:target+size]...)
		if version == 4 {
			if b[0] != 0x45 || b[8] != 64 || b[9] != 17 || binary.BigEndian.Uint16(b[2:]) != uint16(len(b)) || checksum(b[:20]) != 0 {
				return 0, d.fail(fmt.Errorf("IPv4 header/checksum"))
			}
			pseudo = append(pseudo, 0, 17, 0, 9)
		} else {
			if b[6] != 17 || b[7] != 64 || binary.BigEndian.Uint16(b[4:]) != 9 {
				return 0, d.fail(fmt.Errorf("IPv6 header"))
			}
			pseudo = append(pseudo, 0, 0, 0, 9, 0, 0, 0, 17)
		}
		pseudo = append(pseudo, b[header:]...)
		if checksum(pseudo) != 0 {
			return 0, d.fail(fmt.Errorf("UDP checksum"))
		}
		id := fmt.Sprintf("IPv%d-%d", version, b[header+8])
		d.mu.Lock()
		duplicate := d.seen[id]
		d.seen[id] = true
		d.mu.Unlock()
		if duplicate {
			return 0, d.fail(fmt.Errorf("duplicate overlay payload %s", id))
		}
		for i := 0; i < size; i++ {
			b[source+i], b[target+i] = b[target+i], b[source+i]
		}
		select {
		case d.packets <- b:
		case <-d.done:
			return 0, os.ErrClosed
		}
		fmt.Printf("DECRYPTED %s\n", id)
	}
	return len(buffers), nil
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(b[i]) << 8
		if i+1 < len(b) {
			sum += uint32(b[i+1])
		}
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
func (d *echoDevice) fail(err error) error {
	select {
	case d.errors <- err:
	default:
	}
	return err
}
func (d *echoDevice) verify(expected int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.seen) != expected {
		return fmt.Errorf("decrypted %d packets, expected %d", len(d.seen), expected)
	}
	for sequence := 1; sequence <= expected/2; sequence++ {
		for _, version := range []int{4, 6} {
			if !d.seen[fmt.Sprintf("IPv%d-%d", version, sequence)] {
				return fmt.Errorf("missing exact packet %d/%d", version, sequence)
			}
		}
	}
	return nil
}
