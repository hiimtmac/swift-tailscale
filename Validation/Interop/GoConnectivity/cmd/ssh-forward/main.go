// Project-authored OpenSSH transport fixture using pinned tsnet in a separate process.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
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
		return fmt.Errorf("usage: ssh-forward DIRECTORY CONTROL AUTH_FILE direct|relay")
	}
	dir, control, authFile, scenario := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	auth, err := os.ReadFile(authFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	node := &tsnet.Server{Dir: filepath.Join(dir, "go-state"), Hostname: "go-ssh", ControlURL: control,
		AuthKey: string(auth), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	defer node.Close()
	if _, err = node.Up(ctx); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "go-ready"), []byte("ready"), 0600); err != nil {
		return err
	}
	var target struct {
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}
	for {
		data, readErr := os.ReadFile(filepath.Join(dir, "swift-ready.json"))
		if readErr == nil {
			if err = json.Unmarshal(data, &target); err != nil {
				return err
			}
			break
		}
		if !os.IsNotExist(readErr) {
			return readErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	var workers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				remote, err := node.Dial(ctx, "tcp", net.JoinHostPort(target.IP, fmt.Sprint(target.Port)))
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					return
				}
				defer remote.Close()
				copied := make(chan struct{})
				go func() {
					defer close(copied)
					io.Copy(remote, conn)
					if half, ok := remote.(interface{ CloseWrite() error }); ok {
						half.CloseWrite()
					}
				}()
				io.Copy(conn, remote)
				if half, ok := conn.(interface{ CloseWrite() error }); ok {
					half.CloseWrite()
				}
				conn.Close()
				<-copied
			}()
		}
	}()
	defer func() {
		cancel()
		listener.Close()
		node.Close()
		// Stop accepting before waiting: no worker may be added during Wait.
		<-done
		workers.Wait()
	}()
	if err = os.WriteFile(filepath.Join(dir, "forward-ready"), []byte(listener.Addr().String()), 0600); err != nil {
		return err
	}
	lc, err := node.LocalClient()
	if err != nil {
		return err
	}
	lastObserved := ""
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			state, err := lc.Status(ctx)
			if err != nil {
				return err
			}
			observed := "pending"
			for _, peer := range state.Peer {
				if peer.HostName == "swift-ssh" && peer.RxBytes > 0 && peer.TxBytes > 0 {
					if peer.CurAddr != "" {
						observed = "direct"
					} else if peer.Relay != "" {
						observed = "relay"
					}
				}
			}
			if observed != lastObserved {
				fmt.Fprintf(os.Stderr, "SSH path observed: %s (requested %s)\n", observed, scenario)
				lastObserved = observed
			}
			if err = os.WriteFile(filepath.Join(dir, "path-observation"), []byte(observed), 0600); err != nil {
				return err
			}
			if observed == scenario {
				if err = os.WriteFile(filepath.Join(dir, "path-ready"), []byte(observed), 0600); err != nil {
					return err
				}
			}
			if _, err = os.Stat(filepath.Join(dir, "swift-done")); err == nil {
				if observed != scenario {
					return fmt.Errorf("expected %s, observed %s", scenario, observed)
				}
				listener.Close()
				<-done
				workers.Wait()
				return os.WriteFile(filepath.Join(dir, "go-result.json"), []byte(fmt.Sprintf("{\"path\":%q,\"joined\":true}\n", observed)), 0600)
			}
		}
	}
}
