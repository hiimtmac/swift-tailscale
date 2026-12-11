// Local disco-exchange peer using pinned Go disco, DiscoShared, and derphttp APIs.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/disco"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func node(value string) key.NodePrivate {
	var result key.NodePrivate
	if err := result.UnmarshalText([]byte("privkey:" + strings.Repeat(value, 32))); err != nil {
		panic(err)
	}
	return result
}
func receive(c *derphttp.Client) derp.ReceivedPacket {
	for {
		msg, err := c.Recv()
		if err != nil {
			panic(err)
		}
		switch m := msg.(type) {
		case derp.ReceivedPacket:
			return m
		case derp.PingMessage:
			if err := c.SendPong([8]byte(m)); err != nil {
				panic(err)
			}
		}
	}
}
func run() error {
	if len(os.Args) != 3 && (len(os.Args) != 4 || os.Args[3] != "discovery") {
		return fmt.Errorf("usage: disco-exchange DERP_PORT READY_FILE [discovery]")
	}
	local := key.NewDisco()
	own := node("03")
	peer := node("04").Public()
	monitor := netmon.NewStatic()
	defer monitor.Close()
	c, err := derphttp.NewClient(own, "https://localhost:"+os.Args[1]+"/derp", log.Printf, monitor)
	if err != nil {
		return err
	}
	defer c.Close()
	c.TLSConfig = &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		return err
	}
	// Prove server registration before the Swift process starts.
	if err := c.Send(own.Public(), []byte("ready")); err != nil {
		return err
	}
	if p := receive(c); p.Source != own.Public() || !bytes.Equal(p.Data, []byte("ready")) {
		return fmt.Errorf("registration")
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(45 * time.Second))
	endpoint := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := os.WriteFile(os.Args[2]+".endpoint", []byte(endpoint.String()), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(os.Args[2], []byte(hex.EncodeToString(local.Public().AppendTo(nil))), 0600); err != nil {
		return err
	}
	first := receive(c)
	if first.Source != peer || len(first.Data) < 78 || string(first.Data[:6]) != disco.Magic {
		return fmt.Errorf("Swift CMM wrapper/source")
	}
	remote := key.DiscoPublicFromRaw32(mem.B(first.Data[6:38]))
	shared := local.Shared(remote)
	open := func(packet []byte) (disco.Message, error) {
		if len(packet) < 78 || string(packet[:6]) != disco.Magic || !bytes.Equal(packet[6:38], remote.AppendTo(nil)) {
			return nil, fmt.Errorf("wrapper/peer")
		}
		body, ok := shared.Open(packet[38:])
		if !ok {
			return nil, fmt.Errorf("authentication")
		}
		return disco.Parse(body)
	}
	seal := func(m disco.Message) []byte {
		packet := append([]byte(disco.Magic), local.Public().AppendTo(nil)...)
		return append(packet, shared.Seal(m.AppendMarshal(nil))...)
	}
	msg, err := open(first.Data)
	if err != nil {
		return err
	}
	cmm, ok := msg.(*disco.CallMeMaybe)
	if !ok || len(cmm.MyNumber) != 1 {
		return fmt.Errorf("Swift CMM endpoints")
	}
	swiftEndpoint := cmm.MyNumber[0]
	if len(os.Args) == 4 {
		return discovery(c, peer, socket, swiftEndpoint, open, seal)
	}
	tx := [12]byte{9, 8, 7, 6, 5, 4, 3, 2, 1}
	ping := seal(&disco.Ping{TxID: tx, NodeKey: own.Public()})
	// D10 correction: authenticate and verify the relay Pong.
	if err := c.Send(peer, ping); err != nil {
		return err
	}
	relayReply := receive(c)
	if relayReply.Source != peer {
		return fmt.Errorf("relay Pong source node")
	}
	relayMessage, err := open(relayReply.Data)
	if err != nil {
		return err
	}
	relayPong, ok := relayMessage.(*disco.Pong)
	if !ok || relayPong.TxID != tx || relayPong.Src != netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1) {
		return fmt.Errorf("relay Pong transaction/receiving region")
	}
	if err := c.Send(peer, seal(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{endpoint}})); err != nil {
		return err
	}
	pings, pongs := 0, 0
	for pings < 2 || pongs < 1 {
		buffer := make([]byte, 65535)
		n, src, err := socket.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return err
		}
		if src != swiftEndpoint {
			return fmt.Errorf("unexpected UDP endpoint %v", src)
		}
		msg, err := open(buffer[:n])
		if err != nil {
			return err
		}
		switch m := msg.(type) {
		case *disco.Ping:
			if m.NodeKey != peer {
				return fmt.Errorf("Ping node key")
			}
			pings++
			reply := seal(&disco.Pong{TxID: m.TxID, Src: src})
			if _, err := socket.WriteToUDPAddrPort(reply, src); err != nil {
				return err
			}
			if pings == 1 {
				bad := append([]byte(nil), ping...)
				bad[len(bad)-1] ^= 1
				if _, err := socket.WriteToUDPAddrPort(bad, src); err != nil {
					return err
				}
				if _, err := socket.WriteToUDPAddrPort(ping, src); err != nil {
					return err
				}
			}
		case *disco.Pong:
			if m.TxID != tx || m.Src != endpoint {
				return fmt.Errorf("Pong transaction/source")
			}
			pongs++
		default:
			return fmt.Errorf("unexpected UDP message %T", msg)
		}
	}
	ack := receive(c)
	if ack.Source != peer || !bytes.Equal(ack.Data, []byte("done")) {
		return fmt.Errorf("completion acknowledgement")
	}
	fmt.Println("PASS: Go verified relay CMM and Pong/region, two UDP Pings, and UDP Pong/source; Swift acknowledged tamper rejection")
	return nil
}

// The second complete probe generation deliberately receives no Pong. This
// fixture controls loss without changing the production discovery schedule.
// A generation is a five-second discovery period, not a Ping count: besides
// each boundary probe, Swift's D13 heartbeat pings the selected endpoint three
// seconds after adoption or a boundary, so counting Pings would drop the
// round-one heartbeat and answer the round-two probe.
func discovery(c *derphttp.Client, peer key.NodePublic, socket *net.UDPConn, swiftEndpoint netip.AddrPort,
	open func([]byte) (disco.Message, error), seal func(disco.Message) []byte) error {
	type outcome struct {
		pings [4]int // Pings observed in generations 1, 2, 3 and later.
		err   error
	}
	finished := make(chan outcome, 1)
	go func() {
		var result outcome
		var first time.Time
		for {
			buffer := make([]byte, 65535)
			n, src, err := socket.ReadFromUDPAddrPort(buffer)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					result.err = err
				}
				finished <- result
				return
			}
			msg, err := open(buffer[:n])
			if err != nil {
				result.err = err
				finished <- result
				return
			}
			ping, ok := msg.(*disco.Ping)
			if !ok || ping.NodeKey != peer || src != swiftEndpoint {
				result.err = fmt.Errorf("discovery Ping: unexpected peer/source/message")
				finished <- result
				return
			}
			now := time.Now()
			if first.IsZero() {
				first = now
			}
			generation := discoveryGeneration(now.Sub(first))
			result.pings[min(generation, 4)-1]++
			if generation != 2 {
				if _, err := socket.WriteToUDPAddrPort(seal(&disco.Pong{TxID: ping.TxID, Src: src}), src); err != nil {
					result.err = err
					finished <- result
					return
				}
			}
		}
	}()
	waited := waitForDiscovery(peer, swiftEndpoint, func() (derp.ReceivedPacket, error) {
		return receive(c), nil
	}, open)
	socket.Close()
	result := <-finished
	if waited != nil {
		return waited
	}
	if result.err != nil {
		return result.err
	}
	if result.pings[0] == 0 || result.pings[1] == 0 || result.pings[2] == 0 {
		return fmt.Errorf("discovery Pings per generation %v: each of the first three needs one", result.pings)
	}
	fmt.Printf("PASS: Go verified periodic CMM and authenticated probes; generation 2 lost, generation 3 recovered (Pings per generation %v); Swift acknowledged DERP/direct/DERP/direct selection\n", result.pings)
	return nil
}

// discoveryGeneration maps time since Swift's first Ping to its one-based
// discovery generation. Boundary probes arrive near multiples of five seconds
// and heartbeats three seconds after a boundary or first adoption, so windows
// that start one second before each boundary keep every Ping at least one second
// from an edge.
func discoveryGeneration(elapsed time.Duration) int {
	return int((elapsed+time.Second)/(5*time.Second)) + 1
}

func waitForDiscovery(peer key.NodePublic, swiftEndpoint netip.AddrPort,
	next func() (derp.ReceivedPacket, error), open func([]byte) (disco.Message, error)) error {
	callMeMaybes := 1 // The initial authenticated CMM was consumed by run().
	done := false
	// DERP schedules Disco and ordinary packets from separate queues. The
	// completion marker may arrive before the final CMM. Require both, under
	// the runner's existing timeout, without assuming cross-queue FIFO order.
	for !done || callMeMaybes < 4 {
		packet, err := next()
		if err != nil {
			return err
		}
		if packet.Source != peer {
			return fmt.Errorf("discovery relay peer")
		}
		if bytes.Equal(packet.Data, []byte("done")) {
			done = true
			continue
		}
		msg, err := open(packet.Data)
		if err != nil {
			return err
		}
		cmm, ok := msg.(*disco.CallMeMaybe)
		if !ok || len(cmm.MyNumber) != 1 || cmm.MyNumber[0] != swiftEndpoint {
			return fmt.Errorf("discovery CMM endpoints")
		}
		callMeMaybes++
	}
	if callMeMaybes < 4 {
		return fmt.Errorf("only %d discovery generations observed", callMeMaybes)
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
