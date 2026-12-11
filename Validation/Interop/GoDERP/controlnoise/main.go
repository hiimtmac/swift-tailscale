// The peer is stock tailscale.com controlbase selected by ../go.mod, without protocol patches.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"tailscale.com/control/controlbase"
	"tailscale.com/types/key"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	machine := key.NewMachine()
	info := listener.Addr().String() + "\n" + machine.Public().String() + "\n"
	if err := os.WriteFile(os.Args[1], []byte(info), 0600); err != nil {
		return err
	}
	raw, err := listener.Accept()
	if err != nil {
		return err
	}
	defer raw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := controlbase.Server(ctx, raw, machine, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	if conn.ProtocolVersion() != 130 {
		return fmt.Errorf("wrong version")
	}
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	total := 0
	for sequence := 0; sequence < 260; sequence++ {
		size := []int{1, 5, 4077, 4078, 16384}[sequence%5]
		wanted := make([]byte, size)
		for i := range wanted {
			wanted[i] = byte(i*17 + sequence)
		}
		received := make([]byte, size)
		if _, err := io.ReadFull(conn, received); err != nil {
			return err
		}
		for i := range wanted {
			if received[i] != wanted[i] {
				return fmt.Errorf("mismatch %d/%d", sequence, i)
			}
		}
		// Short application writes verify that the Swift byte-stream reader can join records.
		for offset := 0; offset < size; {
			end := min(offset+997, size)
			n, err := conn.Write(wanted[offset:end])
			if err != nil {
				return err
			}
			offset += n
		}
		total += size
	}
	fmt.Println("Go controlbase: 260 verified exchanges, " + strconv.Itoa(total) + " bytes each direction")
	return nil
}
