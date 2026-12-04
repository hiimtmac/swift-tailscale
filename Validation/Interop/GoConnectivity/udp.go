// Real UDP sockets in the already pinned WireGuard/gVisor reference stack.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

// Exact zero-checksum differential input, followed by a valid-checksum control.
// Uses the ordinary reference stack receive path (no checksum-offload claim).
func udpChecksumProbe() error {
	device, err := newReferenceIPDevice([]netip.Addr{netip.MustParseAddr("fe80::1")})
	if err != nil {
		return err
	}
	defer device.Close()
	socket, err := device.ListenUDPAddrPort(netip.MustParseAddrPort("[fe80::1]:53"))
	if err != nil {
		return err
	}
	defer socket.Close()
	packet, err := hex.DecodeString("60000000000e1140fe800000000000000000000000000002fe800000000000000000000000000001c15c0035000e0000616263646566")
	if err != nil {
		return err
	}
	for _, valid := range []bool{false, true} {
		if valid {
			pseudo := append([]byte(nil), packet[8:40]...)
			pseudo = append(pseudo, 0, 0, 0, 14, 0, 0, 0, 17)
			pseudo = append(pseudo, packet[40:]...)
			sum := checksum(pseudo)
			packet[46], packet[47] = byte(sum>>8), byte(sum)
		}
		if _, err := device.Write([][]byte{packet}, 0); err != nil {
			return err
		}
		socket.SetReadDeadline(time.Now().Add(time.Second))
		buffer := make([]byte, 32)
		n, remote, err := socket.ReadFrom(buffer)
		if valid {
			if err != nil || !bytes.Equal(buffer[:n], []byte("abcdef")) || remote.String() != "[fe80::2]:49500" {
				return fmt.Errorf("valid checksum control: %v %v %x", err, remote, buffer[:n])
			}
			fmt.Printf("PASS IPv6 valid checksum accepted packet=%x\n", packet)
		} else {
			if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
				return fmt.Errorf("zero checksum unexpectedly received: %v %x", err, buffer[:n])
			}
			fmt.Printf("PASS IPv6 zero checksum rejected packet=%x\n", packet)
		}
	}
	// A checksum field of zero can itself satisfy the checksum arithmetic.
	// gVisor validates the sum rather than rejecting the field categorically.
	packet[46], packet[47], packet[52], packet[53] = 0, 0, 0x7c, 0x75
	if _, err := device.Write([][]byte{packet}, 0); err != nil {
		return err
	}
	socket.SetReadDeadline(time.Now().Add(time.Second))
	buffer := make([]byte, 32)
	n, remote, err := socket.ReadFrom(buffer)
	if err != nil || !bytes.Equal(buffer[:n], []byte("abcd|u")) || remote.String() != "[fe80::2]:49500" {
		return fmt.Errorf("zero field with valid sum: %v %v %x", err, remote, buffer[:n])
	}
	fmt.Printf("PASS IPv6 zero checksum field with valid arithmetic accepted packet=%x\n", packet)
	return nil
}

type testedDevice interface {
	tun.Device
	verify(int) error
	failures() <-chan error
}

func (d *echoDevice) failures() <-chan error { return d.errors }

type udpDevice struct {
	tun.Device
	sockets []net.PacketConn
	mu      sync.Mutex
	seen    map[string]bool
	errors  chan error
	done    chan struct{}
	once    sync.Once
	workers sync.WaitGroup
}

func newUDPDevice() (*udpDevice, error) {
	addresses := []netip.Addr{netip.MustParseAddr("100.0.0.2"), netip.MustParseAddr("fd00::2")}
	device, err := newReferenceIPDevice(addresses)
	if err != nil {
		return nil, err
	}
	d := &udpDevice{Device: device, seen: make(map[string]bool), errors: make(chan error, 2), done: make(chan struct{})}
	for _, address := range addresses {
		socket, err := device.ListenUDPAddrPort(netip.AddrPortFrom(address, 80))
		if err != nil {
			d.Close()
			return nil, err
		}
		d.sockets = append(d.sockets, socket)
		d.workers.Add(1)
		go func() {
			defer d.workers.Done()
			for {
				buffer := make([]byte, 4096)
				n, source, err := socket.ReadFrom(buffer)
				if err != nil {
					d.fail(err)
					return
				}
				remote := source.(*net.UDPAddr).AddrPort()
				family, expected := 4, "100.0.0.1:80"
				if address.Is6() {
					family, expected = 6, "[fd00::1]:80"
				}
				if remote.String() != expected || n != 1 || buffer[0] < 1 || buffer[0] > 5 {
					d.fail(fmt.Errorf("UDP application payload/source: %v %x", remote, buffer[:n]))
					return
				}
				id := fmt.Sprintf("IPv%d-%d", family, buffer[0])
				d.mu.Lock()
				duplicate := d.seen[id]
				d.seen[id] = true
				d.mu.Unlock()
				if duplicate {
					d.fail(fmt.Errorf("duplicate UDP application message %s", id))
					return
				}
				if written, err := socket.WriteTo(buffer[:n], source); err != nil || written != n {
					d.fail(fmt.Errorf("UDP application echo: %d %v", written, err))
					return
				}
				fmt.Printf("UDP ECHO %s remote=%v\n", id, remote)
			}
		}()
	}
	return d, nil
}

func (d *udpDevice) failures() <-chan error { return d.errors }
func (d *udpDevice) fail(err error) {
	select {
	case <-d.done:
		return
	default:
	}
	select {
	case d.errors <- err:
	default:
	}
}
func (d *udpDevice) verify(expected int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.seen) != expected {
		return fmt.Errorf("UDP received %d, want %d", len(d.seen), expected)
	}
	for sequence := 1; sequence <= expected/2; sequence++ {
		for _, family := range []int{4, 6} {
			if !d.seen[fmt.Sprintf("IPv%d-%d", family, sequence)] {
				return fmt.Errorf("missing UDP %d/%d", family, sequence)
			}
		}
	}
	return nil
}
func (d *udpDevice) Close() error {
	d.once.Do(func() {
		close(d.done)
		for _, socket := range d.sockets {
			socket.Close()
		}
		d.workers.Wait()
		d.Device.Close()
	})
	return nil
}
