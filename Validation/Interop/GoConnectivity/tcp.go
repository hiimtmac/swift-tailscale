// Persistent real TCP streams in the pinned gVisor stack, across path changes.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

type tcpDevice struct {
	*udpDevice
	listeners    []net.Listener
	connections  []net.Conn
	connectionMu sync.Mutex
}

func newTCPDevice() (*tcpDevice, error) {
	addresses := []netip.Addr{netip.MustParseAddr("100.0.0.2"), netip.MustParseAddr("fd00::2")}
	device, err := newReferenceIPDevice(addresses)
	if err != nil {
		return nil, err
	}
	d := &tcpDevice{udpDevice: &udpDevice{Device: device, seen: make(map[string]bool), errors: make(chan error, 2), done: make(chan struct{})}}
	for _, address := range addresses {
		listener, err := device.ListenTCPAddrPort(netip.AddrPortFrom(address, 80))
		if err != nil {
			d.Close()
			return nil, err
		}
		d.listeners = append(d.listeners, listener)
		d.workers.Add(1)
		go func() {
			defer d.workers.Done()
			connection, err := listener.Accept()
			if err != nil {
				d.fail(err)
				return
			}
			defer connection.Close()
			d.connectionMu.Lock()
			select {
			case <-d.done:
				d.connectionMu.Unlock()
				return
			default:
			}
			d.connections = append(d.connections, connection)
			d.connectionMu.Unlock()
			connection.SetDeadline(time.Now().Add(100 * time.Second))
			family, expectedRemote := 4, "100.0.0.1:80"
			if address.Is6() {
				family, expectedRemote = 6, "[fd00::1]:80"
			}
			if connection.RemoteAddr().String() != expectedRemote {
				d.fail(fmt.Errorf("TCP remote: %v", connection.RemoteAddr()))
				return
			}
			for sequence := 1; ; sequence++ {
				payload := make([]byte, 32768)
				n, err := io.ReadFull(connection, payload)
				if err == io.EOF && n == 0 {
					if _, err := io.WriteString(connection, "done\n"); err != nil {
						d.fail(err)
					}
					return
				}
				if err != nil {
					d.fail(err)
					return
				}
				expected := make([]byte, len(payload))
				for i := range expected {
					expected[i] = byte(i*17 + sequence)
				}
				if !bytes.Equal(payload, expected) || sequence > 5 {
					d.fail(fmt.Errorf("TCP frame IPv%d sequence %d", family, sequence))
					return
				}
				d.mu.Lock()
				d.seen[fmt.Sprintf("IPv%d-%d", family, sequence)] = true
				d.mu.Unlock()
				if n, err := connection.Write(payload); err != nil || n != len(payload) {
					d.fail(fmt.Errorf("TCP echo: %d %v", n, err))
					return
				}
				fmt.Printf("TCP ECHO IPv%d-%d bytes=%d remote=%v\n", family, sequence, len(payload), connection.RemoteAddr())
			}
		}()
	}
	return d, nil
}

func (d *tcpDevice) Close() error {
	d.once.Do(func() {
		close(d.done)
		for _, listener := range d.listeners {
			listener.Close()
		}
		d.connectionMu.Lock()
		for _, connection := range d.connections {
			connection.Close()
		}
		d.connectionMu.Unlock()
		d.workers.Wait()
		d.Device.Close()
	})
	return nil
}
