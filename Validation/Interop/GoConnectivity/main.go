// Development-only peer: unchanged pinned Go WireGuard, Disco, STUN and DERP.
// No Go code is linked into Swift. Public fixed keys are test fixtures only.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/disco"
	"tailscale.com/net/netmon"
	"tailscale.com/net/stun"
	"tailscale.com/types/key"
)

func node(value string) key.NodePrivate {
	var result key.NodePrivate
	if err := result.UnmarshalText([]byte("privkey:" + strings.Repeat(value, 32))); err != nil {
		panic(err)
	}
	return result
}

type incoming struct {
	data []byte
	ep   endpoint
	err  error
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "--udp-checksum-probe" {
		return udpChecksumProbe()
	}
	if len(os.Args) != 3 {
		return fmt.Errorf("usage: peer ARTIFACT_DIRECTORY SCENARIO")
	}
	directory, scenario := os.Args[1], os.Args[2]
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	monitor := netmon.NewStatic()
	defer monitor.Close()
	own, remoteNode := node("03"), node("04").Public()
	client, err := derphttp.NewClient(own, "https://localhost:8443/derp", log.Printf, monitor)
	if err != nil {
		return err
	}
	defer client.Close()
	client.TLSConfig = &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12}
	if err := client.Connect(ctx); err != nil {
		return err
	}
	if err := client.Send(own.Public(), []byte("ready")); err != nil {
		return err
	}
	for {
		m, err := client.Recv()
		if err != nil {
			return err
		}
		if packet, ok := m.(derp.ReceivedPacket); ok {
			if packet.Source != own.Public() || !bytes.Equal(packet.Data, []byte("ready")) {
				return fmt.Errorf("DERP registration")
			}
			break
		}
	}
	network, listen := "udp4", "10.78.0.2:51820"
	if scenario == "ipv6" {
		network, listen = "udp6", "[fd78::2]:51820"
	}
	addr, err := net.ResolveUDPAddr(network, listen)
	if err != nil {
		return err
	}
	socket, err := net.ListenUDP(network, addr)
	if err != nil {
		return err
	}
	defer socket.Close()
	stunSocket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.78.0.2"), Port: 3478})
	if err != nil {
		return err
	}
	defer stunSocket.Close()
	events := make(chan incoming, 32)
	publish := func(event incoming) {
		select {
		case events <- event:
		case <-ctx.Done():
		}
	}
	go func() {
		for {
			b := make([]byte, 65535)
			n, src, err := socket.ReadFromUDPAddrPort(b)
			publish(incoming{b[:n], endpoint{address: src}, err})
			if err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			m, err := client.Recv()
			if err != nil {
				publish(incoming{err: err})
				return
			}
			switch m := m.(type) {
			case derp.ReceivedPacket:
				if m.Source != remoteNode {
					publish(incoming{err: fmt.Errorf("unexpected DERP source")})
					return
				}
				publish(incoming{data: bytes.Clone(m.Data), ep: endpoint{relay: true}})
			case derp.PingMessage:
				if err := client.SendPong([8]byte(m)); err != nil {
					publish(incoming{err: err})
					return
				}
			}
		}
	}()
	go func() {
		for {
			b := make([]byte, 65535)
			n, src, err := stunSocket.ReadFromUDPAddrPort(b)
			if err != nil {
				publish(incoming{err: err})
				return
			}
			tx, err := stun.ParseBindingRequest(b[:n])
			if err != nil {
				publish(incoming{err: err})
				return
			}
			if _, err := stunSocket.WriteToUDPAddrPort(stun.Response(tx, src), src); err != nil {
				publish(incoming{err: err})
				return
			}
			log.Printf("STUN observed %v", src)
		}
	}()
	bind := newBinding([32]byte(remoteNode.AppendTo(nil)), func(b []byte, ep endpoint) error {
		if ep.relay {
			return client.Send(remoteNode, b)
		}
		_, err := socket.WriteToUDPAddrPort(b, ep.address)
		return err
	})
	var tun testedDevice = newEchoDevice()
	if os.Getenv("SWIFT_TAILSCALE_CONNECTIVITY_APPLICATION") == "udp" {
		tun, err = newUDPDevice()
		if err != nil {
			return err
		}
	}
	if os.Getenv("SWIFT_TAILSCALE_CONNECTIVITY_APPLICATION") == "tcp" {
		tun, err = newTCPDevice()
		if err != nil {
			return err
		}
	}
	wg := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelError, "connectivity: "))
	defer wg.Close()
	configuration := "private_key=" + strings.Repeat("03", 32) + "\npublic_key=" + hex.EncodeToString(remoteNode.AppendTo(nil)) +
		"\nallowed_ip=100.0.0.1/32\nallowed_ip=fd00::1/128\nendpoint=relay\n"
	if err := wg.IpcSet(configuration); err != nil {
		return err
	}
	if err := wg.Up(); err != nil {
		return err
	}
	local := key.NewDisco()
	if err := os.WriteFile(directory+"/ready", []byte(hex.EncodeToString(local.Public().AppendTo(nil))), 0600); err != nil {
		return err
	}
	var remoteDisco key.DiscoPublic
	var cmmCount, pingCount int
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-tun.failures():
			return err
		case event := <-events:
			if event.err != nil {
				return event.err
			}
			b := event.data
			if event.ep.relay && bytes.Equal(b, []byte("done")) {
				expected := map[string]int{"ipv4": 10, "ipv6": 4, "nat": 8, "relay": 4}[scenario]
				if err := tun.verify(expected); err != nil {
					return err
				}
				if cmmCount == 0 || (scenario != "relay" && pingCount == 0) {
					return fmt.Errorf("missing Disco evidence: CMM=%d Ping=%d", cmmCount, pingCount)
				}
				report := fmt.Sprintf("PASS scenario=%s application=%s decrypted=%d CMM=%d Ping=%d %s\n", scenario, os.Getenv("SWIFT_TAILSCALE_CONNECTIVITY_APPLICATION"), expected, cmmCount, pingCount, bind.report())
				fmt.Print(report)
				return os.WriteFile(directory+"/go-result.txt", []byte(report), 0600)
			}
			if len(b) < 6 || string(b[:6]) != disco.Magic {
				if len(b) < 4 || b[0] < 1 || b[0] > 4 {
					return fmt.Errorf("unexpected non-WireGuard packet")
				}
				bind.deliver(event)
				continue
			}
			if len(b) < 78 {
				return fmt.Errorf("short Disco packet")
			}
			keyInPacket := key.DiscoPublicFromRaw32(mem.B(b[6:38]))
			if remoteDisco.IsZero() {
				remoteDisco = keyInPacket
			}
			if remoteDisco != keyInPacket {
				return fmt.Errorf("Disco key changed unexpectedly")
			}
			shared := local.Shared(remoteDisco)
			plain, ok := shared.Open(b[38:])
			if !ok {
				return fmt.Errorf("Disco authentication")
			}
			message, err := disco.Parse(plain)
			if err != nil {
				return err
			}
			seal := func(message disco.Message) []byte {
				packet := append([]byte(disco.Magic), local.Public().AppendTo(nil)...)
				return append(packet, shared.Seal(message.AppendMarshal(nil))...)
			}
			switch message := message.(type) {
			case *disco.Ping:
				if event.ep.relay || message.NodeKey != remoteNode {
					return fmt.Errorf("Ping path/node key")
				}
				pingCount++
				log.Printf("PING observed %v", event.ep.address)
				if _, err := socket.WriteToUDPAddrPort(seal(&disco.Pong{TxID: message.TxID, Src: event.ep.address}), event.ep.address); err != nil {
					return err
				}
			case *disco.CallMeMaybe:
				if !event.ep.relay || len(message.MyNumber) == 0 {
					return fmt.Errorf("CMM path/endpoints")
				}
				cmmCount++
				log.Printf("CMM endpoints %v", message.MyNumber)
				for _, ep := range message.MyNumber {
					if ep.Addr().Is6() != (scenario == "ipv6") {
						continue
					}
					// As with the selected Rust responder, CMM assistance is an
					// untracked Ping; actual discovery probes establish Swift's route.
					_, err := socket.WriteToUDPAddrPort(seal(&disco.Ping{TxID: [12]byte{42}, NodeKey: own.Public()}), ep)
					if err != nil {
						return err
					}
				}
			case *disco.Pong:
				if event.ep.relay || message.TxID != [12]byte{42} {
					return fmt.Errorf("assistance Pong")
				}
			default:
				return fmt.Errorf("unexpected Disco message %T", message)
			}
		}
	}
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
