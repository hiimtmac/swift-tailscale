// Command peer is the pinned Go Tailcat endpoint for interop with the Swift
// implementation. scripts/interop/live.py run tailcat owns the invocations.
//
//	peer serve -region region.json -address-file F   # echo "go got: " + request on TCP 80
//	peer dial -address A -payload P [-want-direct]   # print the reply and the path
//	peer session -address A -ready-file R -resume-file F  # exchange, wait for F, Ping, exchange again
//	peer stream -address A -seconds S                # paced counter stream through the port 81 echo
//	peer bulk -address A -bytes N -role send|receive # timed bulk transfer to port 82 or from port 83
//
// serve also echoes every byte on TCP port 81, verifies and counts a counter
// stream on port 82, and sends the requested number of counter bytes on 83. -key-file keeps a node identity
// (Go's PrivateKey JSON) across restarts: the server's address, or a client's
// key, stays the same.
//
// TS_DEBUG_ALWAYS_USE_DERP=1 keeps magicsock on DERP for forced-relay runs.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"encoding/binary"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/util/clientmetric"
	"tailscale.com/types/key"
)

func main() {
	log.SetFlags(log.Lmicroseconds)
	if len(os.Args) < 2 {
		log.Fatal("usage: peer serve|dial ...")
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "dial":
		dial(os.Args[2:])
	case "session":
		session(os.Args[2:])
	case "stream":
		stream(os.Args[2:])
	case "bulk":
		bulk(os.Args[2:])
	default:
		log.Fatalf("unknown mode %q", os.Args[1])
	}
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	regionFile := fs.String("region", "", "DERP region JSON")
	addressFile := fs.String("address-file", "", "where to write the tailcat address")
	keyFile := fs.String("key-file", "", "identity to load, or create, so restarts keep the address")
	fs.StringVar(&reportFile, "report-file", "", "where bulk transfers write the server's usage")
	hybrid := fs.Bool("hybrid", false, "use the experimental hybrid post-quantum WireGuard handshake")
	fs.Parse(args)
	j, err := os.ReadFile(*regionFile)
	if err != nil {
		log.Fatal(err)
	}
	var region tailcfg.DERPRegion
	if err := json.Unmarshal(j, &region); err != nil {
		log.Fatal(err)
	}
	s := &tailcat.Server{Region: &region, Logf: log.Printf, Hybrid: *hybrid}
	if *keyFile != "" {
		identity := loadIdentity(*keyFile)
		s.Key = identity.Private
		s.PresharedKey = identity.Public.PresharedKey
	}
	s.OnTCP = func(port uint16) func(net.Conn) {
		switch port {
		case 81:
			return echo
		case 82:
			return sink
		case 83:
			return source
		}
		if port != 80 {
			return nil
		}
		return func(c net.Conn) {
			defer c.Close()
			request, err := io.ReadAll(c)
			if err != nil {
				log.Printf("read: %v", err)
				return
			}
			key, _ := s.PeerKey(c.RemoteAddr())
			log.Printf("request %q from %v", request, key)
			log.Printf("hybrid handshakes %d", hybridHandshakes())
			c.Write(append([]byte("go got: "), request...))
			if cw, ok := c.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
			}
			io.Copy(io.Discard, c)
		}
	}
	if err := s.Start(); err != nil {
		log.Fatal(err)
	}
	defer s.Close()
	// The CLI's default short form names only the region ID, so clients
	// resolve it through the DERP map; write it beside the full address.
	ci, err := tailcat.ParseAddr(s.TailcatAddr())
	if err != nil {
		log.Fatal(err)
	}
	ci.RegionID = region.RegionID
	ci.Region = nil
	short := filepath.Join(filepath.Dir(*addressFile), "go-short-address")
	if err := os.WriteFile(short, []byte(ci.Addr()), 0600); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*addressFile+".tmp", []byte(s.TailcatAddr()), 0600); err != nil {
		log.Fatal(err)
	}
	if err := os.Rename(*addressFile+".tmp", *addressFile); err != nil {
		log.Fatal(err)
	}
	select {}
}

// loadIdentity reads a saved identity, or creates and saves one.
func loadIdentity(path string) *tailcat.PrivateKey {
	if j, err := os.ReadFile(path); err == nil {
		var identity tailcat.PrivateKey
		if err := json.Unmarshal(j, &identity); err != nil {
			log.Fatal(err)
		}
		return &identity
	} else if !os.IsNotExist(err) {
		log.Fatal(err)
	}
	identity := tailcat.NewPrivateKey()
	j, err := json.Marshal(identity)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, j, 0600); err != nil {
		log.Fatal(err)
	}
	return identity
}

// clientKey is the saved client identity's node key, or a fresh one.
func clientKey(path string) key.NodePrivate {
	if path == "" {
		return key.NodePrivate{}
	}
	return loadIdentity(path).Private
}

// echo copies every byte back, then half-closes.
func echo(c net.Conn) {
	defer c.Close()
	n, err := io.Copy(c, c)
	log.Printf("echo: %d bytes, %v", n, err)
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// exchange sends payload to port 80 and returns the reply.
func exchange(ctx context.Context, c *tailcat.Client, payload string) (string, error) {
	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		return "", fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(payload)); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	conn.(interface{ CloseWrite() error }).CloseWrite()
	reply, err := io.ReadAll(conn)
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	return string(reply), nil
}

func dial(args []string) {
	fs := flag.NewFlagSet("dial", flag.ExitOnError)
	address := fs.String("address", "", "tailcat address")
	payload := fs.String("payload", "go", "request bytes")
	wantDirect := fs.Bool("want-direct", false, "wait for a direct path before reporting")
	keyFile := fs.String("key-file", "", "client identity to load or create")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := &tailcat.Client{Server: tailcat.Addr(*address), Key: clientKey(*keyFile), Logf: log.Printf}
	defer c.Close()
	ping, err := c.Ping(ctx)
	if err != nil {
		log.Fatalf("ping: %v", err)
	}
	log.Printf("meow round trip %v", ping.Latency)
	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	if _, err := conn.Write([]byte(*payload)); err != nil {
		log.Fatalf("write: %v", err)
	}
	conn.(interface{ CloseWrite() error }).CloseWrite()
	reply, err := io.ReadAll(conn)
	if err != nil {
		log.Fatalf("read: %v", err)
	}
	conn.Close()
	path := "relay"
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		res, err := c.DiscoPing(ctx)
		if err == nil && res.Endpoint != "" {
			path = "direct " + res.Endpoint
			break
		}
		if !*wantDirect {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	c.DrainTCP(ctx)
	fmt.Printf("reply=%s\npath=%s\nhybrid=%d\n", reply, path, hybridHandshakes())
}

// hybridHandshakes is wireguard-go's process-wide count of completed hybrid
// handshakes, as either initiator or responder (Go Tailcat TestHybridTunnel).
func hybridHandshakes() int64 {
	var n int64
	for _, m := range clientmetric.Metrics() {
		switch m.Name() {
		case "wireguard_handshake_hybrid_initiator_completed", "wireguard_handshake_hybrid_responder_completed":
			n += m.Value()
		}
	}
	return n
}

// session is the Go-to-Go baseline for a server restart under a running
// client: one exchange, then, once the script has restarted the server with
// the same identity, an explicit Ping (Go clients meow only on first use) and
// a second exchange, reporting how long recovery took.
func session(args []string) {
	fs := flag.NewFlagSet("session", flag.ExitOnError)
	address := fs.String("address", "", "tailcat address")
	ready := fs.String("ready-file", "", "created after the first exchange")
	resume := fs.String("resume-file", "", "waited for before the second exchange")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	c := &tailcat.Client{Server: tailcat.Addr(*address), Logf: log.Printf}
	defer c.Close()
	first, err := exchange(ctx, c, "before")
	if err != nil {
		log.Fatalf("first exchange: %v", err)
	}
	if err := os.WriteFile(*ready, nil, 0600); err != nil {
		log.Fatal(err)
	}
	for {
		if _, err := os.Stat(*resume); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	start := time.Now()
	if _, err := c.Ping(ctx); err != nil {
		log.Fatalf("ping after restart: %v", err)
	}
	second, err := exchange(ctx, c, "after")
	if err != nil {
		log.Fatalf("second exchange: %v", err)
	}
	fmt.Printf("first=%s\nsecond=%s\nrecovery=%.1f\n", first, second, time.Since(start).Seconds())
}

// counter is byte i of the stream: big-endian uint32(i/4), so any loss,
// duplication or reordering changes the bytes that follow.
func counter(i int64) byte {
	return byte(uint32(i/4) >> (8 * (3 - uint(i%4))))
}

// stream writes a paced counter stream to the port 81 echo while checking the
// echoed bytes, so the transfer spans path changes the script or the Swift
// peer makes. It reports the bytes verified and the path samples it saw.
func stream(args []string) {
	fs := flag.NewFlagSet("stream", flag.ExitOnError)
	address := fs.String("address", "", "tailcat address")
	seconds := fs.Float64("seconds", 30, "how long to send")
	chunk := fs.Int("chunk", 16<<10, "bytes per write")
	interval := fs.Duration("interval", 20*time.Millisecond, "time between writes")
	keyFile := fs.String("key-file", "", "client identity to load or create")
	progress := fs.String("progress-file", "", "created once echoed bytes arrive")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*seconds+120)*time.Second)
	defer cancel()
	c := &tailcat.Client{Server: tailcat.Addr(*address), Key: clientKey(*keyFile), Logf: log.Printf}
	defer c.Close()
	conn, err := c.DialTCPPort(ctx, 81)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	start := time.Now()
	var sent atomic.Int64
	writeDone := make(chan error, 1)
	go func() {
		buf := make([]byte, *chunk)
		next := time.Now()
		for time.Since(start) < time.Duration(*seconds*float64(time.Second)) {
			base := sent.Load()
			for i := range buf {
				buf[i] = counter(base + int64(i))
			}
			if _, err := conn.Write(buf); err != nil {
				writeDone <- err
				return
			}
			sent.Add(int64(len(buf)))
			next = next.Add(*interval)
			time.Sleep(time.Until(next))
		}
		writeDone <- conn.(interface{ CloseWrite() error }).CloseWrite()
	}()
	var received int64
	var stalls []string
	buf := make([]byte, 64<<10)
	last := time.Now()
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if gap := time.Since(last); gap > time.Second {
				stalls = append(stalls, fmt.Sprintf("%.1fs@%.1f", gap.Seconds(), time.Since(start).Seconds()))
			}
			last = time.Now()
			for i := 0; i < n; i++ {
				if buf[i] != counter(received+int64(i)) {
					log.Fatalf("byte %d: got %#x, want %#x", received+int64(i), buf[i], counter(received+int64(i)))
				}
			}
			if received == 0 && *progress != "" {
				os.WriteFile(*progress, nil, 0600)
			}
			received += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Fatalf("read after %d bytes: %v", received, err)
		}
	}
	if err := <-writeDone; err != nil {
		log.Fatalf("write: %v", err)
	}
	if received != sent.Load() {
		log.Fatalf("echoed %d of %d bytes", received, sent.Load())
	}
	fmt.Printf("bytes=%d\nverified=%d\nelapsed=%.1f\nstalls=%v\n", sent.Load(), received,
		time.Since(start).Seconds(), stalls)
}

// usage is this process's CPU time and Go heap counters, for deltas
// around one transfer; background work in the same interval is included.
type usage struct {
	user, system   time.Duration
	mallocs, bytes uint64
}

// currentUsage reads CPU ticks from /proc/self/stat, as the Swift driver does,
// so both report with the same 10 ms resolution.
func currentUsage() usage {
	var u usage
	if stat, err := os.ReadFile("/proc/self/stat"); err == nil {
		fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		if len(fields) > 12 {
			user, _ := strconv.ParseInt(fields[11], 10, 64)
			system, _ := strconv.ParseInt(fields[12], 10, 64)
			u.user, u.system = time.Duration(user)*10*time.Millisecond, time.Duration(system)*10*time.Millisecond
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	u.mallocs, u.bytes = ms.Mallocs, ms.TotalAlloc
	return u
}

func (u usage) since(start usage, elapsed time.Duration) string {
	return fmt.Sprintf("seconds=%.6f\nuser=%.6f\nsystem=%.6f\nmallocs=%d\nallocated=%d\n",
		elapsed.Seconds(), (u.user - start.user).Seconds(), (u.system - start.system).Seconds(),
		u.mallocs-start.mallocs, u.bytes-start.bytes)
}

// sink reads a counter stream to EOF, verifying it, and replies with the
// count and this side's usage over the transfer.
func sink(c net.Conn) {
	defer c.Close()
	start, began := currentUsage(), time.Now()
	buf := make([]byte, 256<<10)
	var received int64
	for {
		n, err := c.Read(buf)
		for i := 0; i < n; i++ {
			if buf[i] != counter(received+int64(i)) {
				log.Printf("sink: byte %d differs", received+int64(i))
				return
			}
		}
		received += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Printf("sink: %v", err)
			return
		}
	}
	report := fmt.Sprintf("received=%d\n", received) + currentUsage().since(start, time.Since(began))
	c.Write([]byte(report))
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	writeReport(report)
}

// source reads an 8-byte big-endian length and sends that many counter bytes.
func source(c net.Conn) {
	defer c.Close()
	var header [8]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		log.Printf("source: %v", err)
		return
	}
	total := int64(binary.BigEndian.Uint64(header[:]))
	start, began := currentUsage(), time.Now()
	if err := writeCounter(c, total); err != nil {
		log.Printf("source: %v", err)
		return
	}
	c.(interface{ CloseWrite() error }).CloseWrite()
	io.Copy(io.Discard, c)
	writeReport(fmt.Sprintf("sent=%d\n", total) + currentUsage().since(start, time.Since(began)))
}

// reportFile receives the server's usage for its latest bulk transfer.
var reportFile string

func writeReport(report string) {
	if reportFile == "" {
		return
	}
	if err := os.WriteFile(reportFile+".tmp", []byte(report), 0600); err == nil {
		os.Rename(reportFile+".tmp", reportFile)
	}
}

func writeCounter(w io.Writer, total int64) error {
	buf := make([]byte, 256<<10)
	for sent := int64(0); sent < total; {
		n := min(int64(len(buf)), total-sent)
		for i := int64(0); i < n; i++ {
			buf[i] = counter(sent + i)
		}
		if _, err := w.Write(buf[:n]); err != nil {
			return err
		}
		sent += n
	}
	return nil
}

// bulk times one transfer after the path settles: send writes -bytes counter
// bytes to port 82 and prints the server's report; receive asks port 83 for
// them and verifies them. Output is the client's usage over the transfer,
// then the server's lines prefixed with "server_".
func bulk(args []string) {
	fs := flag.NewFlagSet("bulk", flag.ExitOnError)
	address := fs.String("address", "", "tailcat address")
	total := fs.Int64("bytes", 64<<20, "bytes to transfer")
	role := fs.String("role", "send", "send or receive, from this client")
	wantDirect := fs.Bool("want-direct", false, "wait for a direct path first")
	hold := fs.String("hold-file", "", "created when ready; the transfer waits for this path plus .go")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	c := &tailcat.Client{Server: tailcat.Addr(*address), Logf: func(string, ...any) {}}
	defer c.Close()
	if _, err := exchange(ctx, c, "warmup"); err != nil {
		log.Fatal(err)
	}
	path := "relay"
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		res, err := c.DiscoPing(ctx)
		if err == nil && res.Endpoint != "" {
			path = "direct"
			break
		}
		if !*wantDirect {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if *wantDirect && path != "direct" {
		log.Fatal("no direct path")
	}
	if *hold != "" {
		if err := os.WriteFile(*hold, nil, 0600); err != nil {
			log.Fatal(err)
		}
		for {
			if _, err := os.Stat(*hold + ".go"); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	port := uint16(82)
	if *role == "receive" {
		port = 83
	}
	start, began := currentUsage(), time.Now()
	conn, err := c.DialTCPPort(ctx, port)
	if err != nil {
		log.Fatal(err)
	}
	var server []byte
	if *role == "send" {
		if err := writeCounter(conn, *total); err != nil {
			log.Fatal(err)
		}
		conn.(interface{ CloseWrite() error }).CloseWrite()
		if server, err = io.ReadAll(conn); err != nil {
			log.Fatal(err)
		}
	} else {
		var header [8]byte
		binary.BigEndian.PutUint64(header[:], uint64(*total))
		conn.Write(header[:])
		conn.(interface{ CloseWrite() error }).CloseWrite()
		buf := make([]byte, 256<<10)
		var received int64
		for {
			n, err := conn.Read(buf)
			for i := 0; i < n; i++ {
				if buf[i] != counter(received+int64(i)) {
					log.Fatalf("byte %d differs", received+int64(i))
				}
			}
			received += int64(n)
			if err == io.EOF {
				break
			}
			if err != nil {
				log.Fatal(err)
			}
		}
		if received != *total {
			log.Fatalf("received %d of %d", received, *total)
		}
	}
	elapsed := time.Since(began)
	conn.Close()
	fmt.Printf("path=%s\nbytes=%d\n%s", path, *total, currentUsage().since(start, elapsed))
	for _, line := range bytes.Split(bytes.TrimSpace(server), []byte("\n")) {
		if len(line) > 0 {
			fmt.Printf("server_%s\n", line)
		}
	}
}

