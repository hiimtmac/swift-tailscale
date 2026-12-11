// Project-authored managed-proxy acceptance using pinned tsnet in a separate process.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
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
		return fmt.Errorf("usage: proxy-http DIRECTORY CONTROL AUTH_FILE direct|relay")
	}
	dir, control, authFile, scenario := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	auth, err := os.ReadFile(authFile)
	if err != nil {
		return err
	}
	// Hosted app harnesses can suspend the client; they may extend the lifetime.
	lifetime := 150 * time.Second
	if value := os.Getenv("SWIFT_TAILSCALE_PROXY_LIFETIME_SECONDS"); value != "" {
		seconds, err := strconv.Atoi(value)
		if err != nil || seconds <= 0 {
			return fmt.Errorf("invalid SWIFT_TAILSCALE_PROXY_LIFETIME_SECONDS %q", value)
		}
		lifetime = time.Duration(seconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), lifetime)
	defer cancel()
	node := &tsnet.Server{Dir: filepath.Join(dir, "go-state"), Hostname: "go-proxy", ControlURL: control, AuthKey: string(auth), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	defer node.Close()
	status, err := node.Up(ctx)
	if err != nil {
		return err
	}
	lc, err := node.LocalClient()
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Original-Host", r.Host)
		io.WriteString(w, "stage17-fixture")
	})
	// Reports the caller's node hostname, so independent clients can be distinguished.
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		who, err := lc.WhoIs(r.Context(), r.RemoteAddr)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		io.WriteString(w, who.Node.Hostinfo.Hostname())
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) { io.Copy(w, io.LimitReader(r.Body, 1_048_577)) })
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		block := make([]byte, 16_384)
		for i := 0; i < 64; i++ {
			for j := range block {
				block[j] = byte(i)
			}
			if _, err := w.Write(block); err != nil {
				return
			}
		}
	})
	path := func() (string, error) {
		state, err := lc.Status(ctx)
		if err != nil {
			return "", err
		}
		for _, peer := range state.Peer {
			if peer.HostName == "swift-proxy" && peer.RxBytes > 0 && peer.TxBytes > 0 {
				if peer.CurAddr != "" {
					return "direct", nil
				}
				if peer.Relay != "" {
					return "relay", nil
				}
			}
		}
		return "pending", nil
	}
	mux.HandleFunc("/path", func(w http.ResponseWriter, r *http.Request) {
		value, err := path()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		io.WriteString(w, value)
	})
	failures := make(chan error, 2)
	for _, port := range []string{":9080", ":9443"} {
		listener, err := node.Listen("tcp", port)
		if err != nil {
			return err
		}
		server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		defer server.Close()
		go func() {
			var err error
			if port == ":9443" {
				err = server.ServeTLS(listener, filepath.Join(dir, "proxy.pem"), filepath.Join(dir, "proxy.key"))
			} else {
				err = server.Serve(listener)
			}
			failures <- err
		}()
	}
	ips := make([]string, 0, len(status.TailscaleIPs))
	for _, ip := range status.TailscaleIPs {
		ips = append(ips, ip.String())
	}
	ready, err := json.Marshal(ips)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "go-ready.json"), ready, 0600); err != nil {
		return err
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-failures:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if _, err := os.Stat(filepath.Join(dir, "swift-done")); err == nil {
				observed, err := path()
				if err != nil {
					return err
				}
				if observed != scenario {
					return fmt.Errorf("expected %s, observed %s", scenario, observed)
				}
				result, _ := json.Marshal(map[string]any{"path": observed, "families": len(ips), "http": true, "https": true})
				return os.WriteFile(filepath.Join(dir, "go-result.json"), result, 0600)
			}
		}
	}
}
