// Standalone public tsnet application and independent four-way peer.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

type Config struct {
	Control, Auth, Directory, Role, Peer, Path     string
	Bytes, Chunk, Connections, Warmup, FilterRules int
	// Application-path workloads (applications.go); empty for bulk/churn.
	Workload, PeerName, Hostname, Family                               string
	Certificate, PrivateKey, UntrustedCertificate, UntrustedPrivateKey string
	Requests, ReaderDelayMicroseconds                                  int
	Fresh, TLS                                                         bool
	// Churn: once discovery succeeds, complete the WireGuard handshake with a
	// TSMP ping, so batches measure connections on an established session.
	WarmSession bool
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--allocation-control" {
		if err := allocationControl(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func write(dir, name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	p := filepath.Join(dir, name+".json")
	if err := os.WriteFile(p+".tmp", b, 0600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

func wait(ctx context.Context, dir, name string) error {
	// 100 ms: barriers are published 200 ms ahead, and idle samples count this poll.
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			if name == "start" || name == "payload" {
				b, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					return err
				}
				var timestamp int64
				if _, err = fmt.Sscan(string(b), &timestamp); err != nil {
					return err
				}
				delay := time.Until(time.Unix(0, timestamp))
				if delay > 0 {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(delay):
					}
				}
			}
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func run() (result error) {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: four-way-go CONFIG.json")
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	var c Config
	if err = json.Unmarshal(b, &c); err != nil {
		return err
	}
	if c.Bytes < 1 || c.Chunk < 1 || c.Connections < 1 {
		return fmt.Errorf("empty workload")
	}
	auth, err := os.ReadFile(c.Auth)
	if err != nil {
		return err
	}
	timeout := 120 * time.Second
	if isApplication(c) {
		// Settling, idle controls and the longer application payloads.
		timeout = 300 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	hostname := "four-way-" + c.Role
	if c.Hostname != "" {
		hostname = c.Hostname
	}
	s := &tsnet.Server{Dir: filepath.Join(c.Directory, "state"), Hostname: hostname, ControlURL: c.Control, AuthKey: string(auth), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	defer func() {
		if err := s.Close(); err != nil {
			if result == nil {
				result = err
			} else {
				fmt.Fprintln(os.Stderr, "cleanup:", err)
			}
		}
	}()
	status, err := s.Up(ctx)
	if err != nil {
		return err
	}
	if c.FilterRules > 0 {
		lc, err := s.LocalClient()
		if err != nil {
			return err
		}
		rules, err := lc.DebugPacketFilterRules(ctx)
		if err != nil {
			return err
		}
		if err := write(c.Directory, "filter-rules", rules); err != nil {
			return err
		}
		if len(rules) != c.FilterRules {
			return fmt.Errorf("expected %d filter rules, received %d", c.FilterRules, len(rules))
		}
	}
	if isApplication(c) {
		return runApplication(ctx, s, c, status.TailscaleIPs, start)
	}
	ip := status.TailscaleIPs[0].String()
	isPeer := c.Role == "peer-send" || c.Role == "peer-receive"
	sending := c.Role == "send" || c.Role == "peer-send"
	var listener net.Listener
	if !sending {
		listener, err = s.Listen("tcp", ":8000")
		if err != nil {
			return err
		}
		defer listener.Close()
	}
	var idleBefore runtime.MemStats
	runtime.ReadMemStats(&idleBefore)
	if err = write(c.Directory, "ready", map[string]any{"ip": ip, "pid": os.Getpid(), "startup_ns": time.Since(start).Nanoseconds()}); err != nil {
		return err
	}
	var wg sync.WaitGroup
	monitorCtx, stopMonitor := context.WithCancel(ctx)
	defer func() { stopMonitor(); wg.Wait() }()
	if isPeer {
		if err = observePeer(ctx, monitorCtx, s, &c, &wg); err != nil {
			return err
		}
	}
	if err = wait(ctx, c.Directory, "start"); err != nil {
		return err
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if err = write(c.Directory, "idle-allocations", map[string]any{"mallocs": before.Mallocs - idleBefore.Mallocs, "allocated_bytes": before.TotalAlloc - idleBefore.TotalAlloc}); err != nil {
		return err
	}
	start = time.Now()
	measurement := &Measurement{}
	errs := make(chan error, c.Connections)
	for i := 0; i < c.Connections; i++ {
		opening := time.Now()
		var conn net.Conn
		if sending {
			conn, err = s.Dial(ctx, "tcp", net.JoinHostPort(c.Peer, "8000"))
		} else {
			conn, err = listener.Accept()
		}
		if err != nil {
			return err
		}
		if err := write(c.Directory, fmt.Sprintf("connection-%d", i), map[string]int64{"elapsed_ns": time.Since(opening).Nanoseconds()}); err != nil {
			return err
		}
		wg.Add(1)
		go func(conn net.Conn) {
			defer wg.Done()
			err := transfer(ctx, conn, c, sending, measurement)
			if closeErr := conn.Close(); err == nil {
				err = closeErr
			}
			errs <- err
		}(conn)
	}
	for i := 0; i < c.Connections; i++ {
		if err := <-errs; err != nil {
			return err
		}
	}
	elapsed := time.Since(start).Nanoseconds()
	runtime.ReadMemStats(&after)
	if err = write(c.Directory, "result", map[string]any{"bytes": c.Bytes * c.Connections, "elapsed_ns": elapsed, "payload_elapsed_ns": measurement.last.Sub(measurement.first).Nanoseconds(), "mallocs": after.Mallocs - before.Mallocs, "allocated_bytes": after.TotalAlloc - before.TotalAlloc, "gc_cycles": after.NumGC - before.NumGC}); err != nil {
		return err
	}
	return wait(ctx, c.Directory, "stop")
}

func transfer(ctx context.Context, conn net.Conn, c Config, sending bool, measurement *Measurement) error {
	if err := conn.SetDeadline(time.Now().Add(90 * time.Second)); err != nil {
		return err
	}
	buf := make([]byte, c.Chunk)
	for i := range buf {
		buf[i] = 90
	}
	expected := bytes.Repeat([]byte{90}, c.Chunk)
	for phase, count := range []int{c.Warmup, c.Bytes} {
		if phase == 1 {
			if err := measurement.begin(ctx, c); err != nil {
				return err
			}
		}
		remaining := count
		for remaining > 0 {
			n := min(remaining, len(buf))
			if sending {
				for sent := 0; sent < n; {
					k, err := conn.Write(buf[sent:n])
					if err != nil {
						return err
					}
					if k == 0 {
						return io.ErrNoProgress
					}
					sent += k
				}
			} else {
				if _, err := io.ReadFull(conn, buf[:n]); err != nil {
					return err
				}
				// bytes.Equal uses Go's vectorized comparison, matching the
				// vectorized checks in the Swift, Kit and Rust drivers.
				if !bytes.Equal(buf[:n], expected[:n]) {
					return fmt.Errorf("payload mismatch")
				}
			}
			remaining -= n
		}
	}
	if !sending {
		var b [1]byte
		n, err := conn.Read(b[:])
		if n != 0 || err != io.EOF {
			return fmt.Errorf("expected EOF: %d %v", n, err)
		}
	}
	measurement.finish()
	return nil
}

func observe(ctx context.Context, s *tsnet.Server, c Config) {
	lc, err := s.LocalClient()
	if err != nil {
		return
	}
	f, err := os.Create(filepath.Join(c.Directory, "paths.jsonl"))
	if err != nil {
		return
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := lc.Status(ctx)
		if err == nil {
			for _, p := range status.Peer {
				for _, ip := range p.TailscaleIPs {
					if ip.String() == c.Peer {
						path := "unknown"
						if p.CurAddr != "" {
							path = "direct"
						} else if p.Relay != "" {
							path = "relay"
						}
						// Home DERP regions: a relay path's two directions use different regions.
						selfRelay := ""
						if status.Self != nil {
							selfRelay = status.Self.Relay
						}
						_ = enc.Encode(map[string]any{"time_ns": time.Now().UnixNano(), "path": path, "endpoint": p.CurAddr, "rx": p.RxBytes, "tx": p.TxBytes, "candidate_derp": p.Relay, "peer_derp": selfRelay})
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func allocationControl() error {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	blocks := make([][]byte, 1024)
	for i := range blocks {
		blocks[i] = make([]byte, 4096)
		blocks[i][0] = byte(i)
	}
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(blocks)
	events, bytes := after.Mallocs-before.Mallocs, after.TotalAlloc-before.TotalAlloc
	if events < 1024 || bytes < 4194304 {
		return fmt.Errorf("Go allocation counter missed positive control: %d %d", events, bytes)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"events": events, "bytes": bytes, "minimum_events": 1024, "minimum_bytes": 4194304, "scope": "Go heap; excludes native malloc/cgo"})
}

type Measurement struct {
	mu          sync.Mutex
	first, last time.Time
	warmed      int
}

func (m *Measurement) begin(ctx context.Context, c Config) error {
	m.mu.Lock()
	m.warmed++
	warmed := m.warmed
	m.mu.Unlock()
	if warmed == c.Connections {
		if err := write(c.Directory, "warm", map[string]int{"connections": warmed}); err != nil {
			return err
		}
	}
	if err := wait(ctx, c.Directory, "payload"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.first.IsZero() {
		m.first = time.Now()
	}
	return nil
}
func (m *Measurement) finish() { m.mu.Lock(); defer m.mu.Unlock(); m.last = time.Now() }

// observePeer learns the candidate's address, then records independent path
// observations and assists discovery with disco pings.
func observePeer(ctx, monitorCtx context.Context, s *tsnet.Server, c *Config, wg *sync.WaitGroup) error {
	if err := wait(ctx, c.Directory, "target.json"); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(c.Directory, "target.json"))
	if err != nil {
		return err
	}
	var target struct{ IP string }
	if err := json.Unmarshal(b, &target); err != nil {
		return err
	}
	c.Peer = target.IP
	lc, err := s.LocalClient()
	if err != nil {
		return err
	}
	wg.Add(1)
	go func() { defer wg.Done(); observe(monitorCtx, s, *c) }()
	// A probe assists discovery; the independent path observer owns readiness.
	// Preserve a failed probe (including Rust's known DERP Disco limitation).
	wg.Add(1)
	go func() {
		defer wg.Done()
		probeDeadline := time.Now().Add(20 * time.Second)
		for {
			probeCtx, probeCancel := context.WithTimeout(monitorCtx, 2*time.Second)
			p, probeErr := lc.Ping(probeCtx, netip.MustParseAddr(c.Peer), tailcfg.PingDisco)
			probeCancel()
			var probe any = p
			if probeErr != nil {
				probe = map[string]string{"error": probeErr.Error()}
			}
			if err := write(c.Directory, "probe", probe); err != nil {
				fmt.Fprintln(os.Stderr, "probe recording:", err)
				return
			}
			if p != nil && p.Err == "" && ((c.Path == "relay" && p.DERPRegionID != 0) || (c.Path != "relay" && p.Endpoint != "")) {
				break
			}
			if time.Now().After(probeDeadline) {
				break
			}
			select {
			case <-monitorCtx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
		// Also after a failed probe (tailscale-rs over DERP), so every
		// candidate's churn starts on an established session.
		if c.WarmSession {
			warmSession(monitorCtx, lc, *c)
		}
	}()
	return nil
}

// warmSession sends one TSMP ping, which travels inside WireGuard and so
// completes the session handshake without either application's involvement.
// A candidate that does not answer TSMP still completes the handshake; the
// record keeps the reply or error either way.
func warmSession(ctx context.Context, lc *local.Client, c Config) {
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	p, err := lc.Ping(pingCtx, netip.MustParseAddr(c.Peer), tailcfg.PingTSMP)
	record := map[string]any{"elapsed_ns": time.Since(start).Nanoseconds(), "reply": p}
	if err != nil {
		record["error"] = err.Error()
	}
	if err := write(c.Directory, "session-warmup", record); err != nil {
		fmt.Fprintln(os.Stderr, "session warmup recording:", err)
	}
}
