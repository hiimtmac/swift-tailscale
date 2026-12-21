// Node key expiry acceptance peer using the pinned tailscale.com/tsnet reference.
//
// The peer echoes UDP on port 4000 and keeps go-status.json current with its own
// backend state and how it sees the Swift node, so the Swift test can observe
// Go's expiry decisions while the fixture expires and extends either key.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"tailscale.com/tsnet"
)

const swiftHostname = "swift-key-expiry"

type status struct {
	Backend string      `json:"backend"`
	Swift   *peerStatus `json:"swift"`
}

type peerStatus struct {
	Expired bool   `json:"expired"`
	Key     string `json:"key"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: peer DIRECTORY CONTROL_URL AUTH_FILE key-expiry")
	}
	dir, control, keyFile := os.Args[1], os.Args[2], os.Args[3]
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 170*time.Second)
	defer cancel()
	s := &tsnet.Server{Dir: filepath.Join(dir, "go-state"), Hostname: "go-key-expiry", ControlURL: control,
		AuthKey: string(key), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	defer s.Close()
	up, err := s.Up(ctx)
	if err != nil {
		return err
	}
	failures := make(chan error, 4)
	var ips []string
	for _, ip := range up.TailscaleIPs {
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
	if err := writeJSON(filepath.Join(dir, "go-ready.json"), ips); err != nil {
		return err
	}
	lc, err := s.LocalClient()
	if err != nil {
		return err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "swift-done")); err == nil {
			return nil
		}
		current, err := lc.Status(ctx)
		if err != nil {
			return err
		}
		report := status{Backend: current.BackendState}
		for _, peer := range current.Peer {
			if peer.HostName == swiftHostname {
				report.Swift = &peerStatus{Expired: peer.Expired, Key: peer.PublicKey.String()}
			}
		}
		if err := writeJSON(filepath.Join(dir, "go-status.json"), report); err != nil {
			return err
		}
		select {
		case err := <-failures:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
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
