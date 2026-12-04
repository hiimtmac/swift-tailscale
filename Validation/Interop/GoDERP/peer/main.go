// Uses the unmodified pinned Go DERP client. Keys are public test material only.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/net/netmon"
	"tailscale.com/types/key"
)

func testKey(value string) key.NodePrivate {
	var k key.NodePrivate
	if err := k.UnmarshalText([]byte("privkey:" + strings.Repeat(value, 32))); err != nil {
		panic(err)
	}
	return k
}
func payload(length, index, salt int) []byte {
	b := make([]byte, length)
	for i := range b {
		b[i] = byte(i*31 + salt + index)
	}
	return b
}
func receive(c *derphttp.Client) (derp.ReceivedPacket, error) {
	for {
		msg, err := c.Recv()
		if err != nil {
			return derp.ReceivedPacket{}, err
		}
		switch m := msg.(type) {
		case derp.ReceivedPacket:
			return m, nil
		case derp.PingMessage:
			if err := c.SendPong([8]byte(m)); err != nil {
				return derp.ReceivedPacket{}, err
			}
		}
	}
}
func run() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("usage: peer PORT READY_FILE (SSL_CERT_FILE supplies the local CA)")
	}
	monitor := netmon.NewStatic()
	defer monitor.Close()
	c, err := derphttp.NewClient(testKey("03"), "https://localhost:"+os.Args[1]+"/derp", log.Printf, monitor)
	if err != nil {
		return err
	}
	defer c.Close()
	// Stock tlsdial uses system roots; the harness supplies SSL_CERT_FILE.
	c.TLSConfig = &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		return err
	}
	// The shell applies a process deadline to reads as well as connection setup.
	msg, err := c.Recv()
	if err != nil {
		return err
	}
	if _, ok := msg.(derp.ServerInfoMessage); !ok {
		return fmt.Errorf("expected authenticated server info, got %T", msg)
	}
	if err := os.WriteFile(os.Args[2], []byte("ready\n"), 0600); err != nil {
		return err
	}
	lengths := []int{0, 1, 64, 1420, 65536}
	for range 16 {
		lengths = append(lengths, 257)
	}
	peer := testKey("04").Public()
	for index, length := range lengths {
		packet, err := receive(c)
		if err != nil {
			return err
		}
		if packet.Source != peer || !bytes.Equal(packet.Data, payload(length, index, 11)) {
			return fmt.Errorf("source or payload mismatch at packet %d", index)
		}
		if err := c.Send(peer, payload(length, index, 29)); err != nil {
			return err
		}
	}
	ack, err := receive(c)
	if err != nil {
		return err
	}
	if ack.Source != peer || !bytes.Equal(ack.Data, []byte("ack")) {
		return fmt.Errorf("missing completion acknowledgement")
	}
	fmt.Printf("PASS: stock Go client verified %d Swift packets and sent %d replies\n", len(lengths), len(lengths))
	return nil
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
