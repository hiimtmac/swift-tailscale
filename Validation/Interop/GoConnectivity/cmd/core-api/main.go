// Public Swift API acceptance peer using the pinned tailscale.com/tsnet reference.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/ipn"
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
		return fmt.Errorf("usage: peer DIRECTORY CONTROL_URL AUTH_FILE direct|relay")
	}
	dir, control, keyFile, scenario := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s := &tsnet.Server{Dir: filepath.Join(dir, "go-state"), Hostname: "go-core-api", ControlURL: control,
		AuthKey: string(key), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	defer s.Close()
	status, err := s.Up(ctx)
	if err != nil {
		return err
	}
	var ips []string
	errors := make(chan error, 8)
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
					errors <- err
					return
				}
				if _, err := udp.WriteTo(buf[:n], remote); err != nil {
					errors <- err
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
				errors <- err
				return
			}
			go func() {
				defer conn.Close()
				if _, err := io.Copy(conn, conn); err != nil {
					errors <- err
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
		case err := <-errors:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	for _, ip := range swift {
		for _, entry := range []struct{ network, port string }{{"udp", "4001"}, {"tcp", "8001"}} {
			conn, err := s.Dial(ctx, entry.network, net.JoinHostPort(ip, entry.port))
			if err != nil {
				return err
			}
			if err := exchange(conn, entry.network); err != nil {
				conn.Close()
				return err
			}
			if err := conn.Close(); err != nil {
				return err
			}
		}
	}
	lc, err := s.LocalClient()
	if err != nil {
		return err
	}
	var path string
	for {
		status, err := lc.Status(ctx)
		if err != nil {
			return err
		}
		for _, peer := range status.Peer {
			if peer.HostName == "swift-core-api" && peer.RxBytes > 0 && peer.TxBytes > 0 {
				if peer.CurAddr != "" {
					path = "direct"
				} else if peer.Relay != "" {
					path = "relay"
				}
			}
		}
		if path == scenario {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("expected %s, observed %s: %w", scenario, path, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	// Verify application traffic again after discovery selects the expected
	// transport, then verify the transport still matches after those exchanges.
	for _, ip := range swift {
		for _, entry := range []struct{ network, port string }{{"udp", "4001"}, {"tcp", "8001"}} {
			conn, err := s.Dial(ctx, entry.network, net.JoinHostPort(ip, entry.port))
			if err != nil {
				return err
			}
			if err := exchange(conn, entry.network); err != nil {
				conn.Close()
				return err
			}
			if err := conn.Close(); err != nil {
				return err
			}
		}
	}
	status, err = lc.Status(ctx)
	if err != nil {
		return err
	}
	for _, peer := range status.Peer {
		if peer.HostName == "swift-core-api" {
			if (peer.CurAddr != "") != (scenario == "direct") {
				return fmt.Errorf("path changed during application exchanges")
			}
		}
	}
	if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{Hostname: "go-core-api-updated"}, HostnameSet: true}); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(dir, "go-result.json"), map[string]any{"path": path, "families": len(swift), "udp": true, "tcp": true}); err != nil {
		return err
	}
	// Keep the peer alive until the Swift test has joined all application work.
	for {
		if _, err := os.Stat(filepath.Join(dir, "swift-done")); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func exchange(conn net.Conn, network string) error {
	if network == "udp" {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if err := conn.SetDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
				return err
			}
			if _, err := conn.Write([]byte("hello from Go")); err != nil {
				return err
			}
			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue // UDP application retry while discovery establishes a route.
			}
			if err != nil {
				return err
			}
			if string(buf[:n]) != "hello from Go" {
				return fmt.Errorf("UDP echo mismatch")
			}
			return nil
		}
		return fmt.Errorf("UDP echo timed out: %v", conn.RemoteAddr())
	}
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("hello from Go")); err != nil {
		return err
	}
	buf := make([]byte, len("hello from Go"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != "hello from Go" {
		return fmt.Errorf("echo mismatch")
	}
	return nil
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
