// One-way grant acceptance peer using the pinned tailscale.com/tsnet reference.
//
// The fixture policy grants only destination ports 4000 and 8000. Swift dials this
// peer's echo services, so the replies reach Swift without any grant toward it, and
// this peer's dial to Swift's port 8001 must not connect.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/tsnet"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: peer DIRECTORY CONTROL_URL AUTH_FILE one-way")
	}
	dir, control, keyFile := os.Args[1], os.Args[2], os.Args[3]
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s := &tsnet.Server{Dir: filepath.Join(dir, "go-state"), Hostname: "go-one-way", ControlURL: control,
		AuthKey: string(key), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	defer s.Close()
	status, err := s.Up(ctx)
	if err != nil {
		return err
	}
	failures := make(chan error, 8)
	var ips []string
	for _, ip := range status.TailscaleIPs {
		ips = append(ips, ip.String())
		udp, err := s.ListenPacket("udp", net.JoinHostPort(ip.String(), "4000"))
		if err != nil {
			return err
		}
		defer udp.Close()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, remote, err := udp.ReadFrom(buf)
				if err != nil {
					failures <- err
					return
				}
				if _, err := udp.WriteTo(buf[:n], remote); err != nil {
					failures <- err
					return
				}
			}
		}()
	}
	tcp, err := s.Listen("tcp", ":8000")
	if err != nil {
		return err
	}
	defer tcp.Close()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				failures <- err
				return
			}
			go func() {
				defer conn.Close()
				if _, err := io.Copy(conn, conn); err != nil {
					failures <- err
				}
			}()
		}
	}()
	if err := writeJSON(filepath.Join(dir, "go-ready.json"), ips); err != nil {
		return err
	}
	var swift []string
	for {
		data, err := os.ReadFile(filepath.Join(dir, "swift-ready.json"))
		if err == nil {
			if err := json.Unmarshal(data, &swift); err != nil {
				return err
			}
			break
		}
		select {
		case err := <-failures:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	// Swift has finished its echoes and still listens on 8001. No grant admits this
	// SYN, so the dial must time out rather than connect or be reset.
	for _, ip := range swift {
		dial, stop := context.WithTimeout(ctx, 3*time.Second)
		conn, err := s.Dial(dial, "tcp", net.JoinHostPort(ip, "8001"))
		stop()
		if err == nil {
			conn.Close()
			return fmt.Errorf("ungranted dial to %s connected", ip)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("ungranted dial to %s: want a timeout, got %w", ip, err)
		}
	}
	if err := writeJSON(filepath.Join(dir, "go-result.json"), map[string]any{
		"families": len(swift), "inbound": "dropped",
	}); err != nil {
		return err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "swift-done")); err == nil {
			return nil
		}
		select {
		case err := <-failures:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func writeJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
