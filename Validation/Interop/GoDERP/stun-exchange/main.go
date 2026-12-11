// Local UDP address/port translator and stock pinned Go STUN codec.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"tailscale.com/net/stun"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func bind(ip string) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	must(err)
	must(c.SetDeadline(time.Now().Add(35 * time.Second)))
	return c
}
func main() {
	inside, outside, server := bind("127.0.0.1"), bind("127.0.0.2"), bind("127.0.0.1")
	// Reserve the mapped port on the client's loopback address too, ensuring
	// the client's ephemeral bind cannot coincidentally use the mapped port.
	var reservation *net.UDPConn
	for {
		var err error
		reservation, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: outside.LocalAddr().(*net.UDPAddr).Port})
		if err == nil {
			break
		}
		outside.Close()
		outside = bind("127.0.0.2")
	}
	defer reservation.Close()
	defer inside.Close()
	defer outside.Close()
	defer server.Close()
	mapped := outside.LocalAddr().(*net.UDPAddr).AddrPort()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 65535)
		for i := 0; i < 2; i++ {
			n, src, err := server.ReadFromUDPAddrPort(buf)
			if err != nil {
				done <- err
				return
			}
			if src != mapped {
				done <- fmt.Errorf("wrong mapped source: %v", src)
				return
			}
			var response []byte
			if i == 0 {
				tx, err := stun.ParseBindingRequest(buf[:n])
				if err != nil {
					done <- err
					return
				}
				response = stun.Response(tx, src)
			} else {
				if !bytes.HasPrefix(buf[:n], []byte{'T', 'S', 0xf0, 0x9f, 0x92, 0xac}) {
					done <- fmt.Errorf("ordinary traffic did not use the shared socket")
					return
				}
				response = bytes.Clone(buf[:n])
			}
			if _, err := server.WriteToUDPAddrPort(response, src); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	ready, err := json.Marshal(map[string]any{
		"port":   inside.LocalAddr().(*net.UDPAddr).Port,
		"mapped": mapped.String(),
	})
	must(err)
	must(os.WriteFile(os.Args[1], ready, 0600))
	var client netip.AddrPort
	for i := 0; i < 2; i++ {
		buf := make([]byte, 65535)
		n, src, err := inside.ReadFromUDPAddrPort(buf)
		must(err)
		if i == 0 {
			client = src
		} else if src != client {
			panic("STUN and ordinary traffic used different sockets")
		}
		_, err = outside.WriteToUDPAddrPort(buf[:n], server.LocalAddr().(*net.UDPAddr).AddrPort())
		must(err)
		n, _, err = outside.ReadFromUDPAddrPort(buf)
		must(err)
		_, err = inside.WriteToUDPAddrPort(buf[:n], client)
		must(err)
	}
	must(<-done)
	fmt.Printf("PASS: STUN and ordinary traffic shared %v, translated to %v\n", client, mapped)
}
