// Application-path workloads: net/http over the same public tsnet node.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/tsnet"
)

const (
	httpPort          = "8080"
	tlsPort           = "8443"
	untrustedTLSPort  = "8444"
	applicationByte   = 90
	applicationClient = 120 * time.Second
)

func isApplication(c Config) bool { return c.Workload == "http" || c.Workload == "http-requests" }

// applicationProgress mirrors the Swift driver's phase boundaries.
type applicationProgress struct {
	mu              sync.Mutex
	c               Config
	started         time.Time
	opened, warmed  int
	first, last     time.Time
	bytes, requests int
	latencies       []int64
}

func (c Config) payloadBytes() int {
	if c.Workload == "http-requests" {
		return c.Bytes * c.Connections * c.Requests
	}
	return c.Bytes * c.Connections
}

func (p *applicationProgress) open(since time.Time) error {
	p.mu.Lock()
	index := p.opened
	p.opened++
	p.mu.Unlock()
	if index >= p.c.Connections {
		return nil
	}
	return write(p.c.Directory, fmt.Sprintf("connection-%d", index), map[string]int64{"elapsed_ns": time.Since(since).Nanoseconds()})
}

func (p *applicationProgress) warm() error {
	p.mu.Lock()
	p.warmed++
	warmed := p.warmed
	p.mu.Unlock()
	if warmed == p.c.Connections {
		return write(p.c.Directory, "warm", map[string]int{"connections": warmed})
	}
	return nil
}

// claimWarmup counts the first request on each connection as its warmup.
func (p *applicationProgress) claimWarmup() (bool, error) {
	p.mu.Lock()
	if p.warmed >= p.c.Connections {
		p.mu.Unlock()
		return false, nil
	}
	p.mu.Unlock()
	if err := p.open(p.started); err != nil {
		return true, err
	}
	return true, p.warm()
}

func (p *applicationProgress) arrived() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.first.IsZero() {
		p.first = time.Now()
	}
}

func (p *applicationProgress) finished(n int, latency time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bytes += n
	p.requests++
	p.last = time.Now()
	if latency > 0 {
		p.latencies = append(p.latencies, latency.Nanoseconds())
	}
	return p.bytes >= p.c.payloadBytes()
}

func (p *applicationProgress) complete() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bytes >= p.c.payloadBytes()
}

func (p *applicationProgress) publish() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.bytes != p.c.payloadBytes() || p.first.IsZero() || p.last.IsZero() {
		return fmt.Errorf("completed %d of %d bytes", p.bytes, p.c.payloadBytes())
	}
	result := map[string]any{"bytes": p.bytes, "requests": p.requests, "elapsed_ns": time.Since(p.started).Nanoseconds(),
		"payload_elapsed_ns": p.last.Sub(p.first).Nanoseconds()}
	if len(p.latencies) > 0 {
		ordered := append([]int64(nil), p.latencies...)
		sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
		percentile := func(q int) int64 { return ordered[min(len(ordered)-1, len(ordered)*q/100)] }
		result["latency_ns"] = map[string]int64{"n": int64(len(ordered)), "p50": percentile(50), "p90": percentile(90),
			"p99": percentile(99), "max": ordered[len(ordered)-1]}
	}
	return write(p.c.Directory, "result", result)
}

func requestCount(r *http.Request) (int, error) {
	n, err := strconv.Atoi(r.PathValue("count"))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid count")
	}
	return n, nil
}

func streamBody(w http.ResponseWriter, n int, chunk []byte) error {
	w.Header().Set("Content-Length", strconv.Itoa(n))
	for remaining := n; remaining > 0; {
		k := min(remaining, len(chunk))
		if _, err := w.Write(chunk[:k]); err != nil {
			return err
		}
		remaining -= k
	}
	return nil
}

// serveApplication listens before publishing readiness. TLS adds a trusted and
// an untrusted listener. HTTP/1.1 is forced to match the Swift adapter.
func serveApplication(ctx context.Context, s *tsnet.Server, c Config, p *applicationProgress, ready func() error) error {
	chunk := make([]byte, c.Chunk)
	for i := range chunk {
		chunk[i] = applicationByte
	}
	fail := make(chan error, 8)
	report := func(err error) {
		select {
		case fail <- err:
		default:
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /probe/{count}", func(w http.ResponseWriter, r *http.Request) {
		n, err := requestCount(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = streamBody(w, n, chunk)
	})
	mux.HandleFunc("GET /warmup/{count}", func(w http.ResponseWriter, r *http.Request) {
		n, err := requestCount(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := p.open(p.started); err != nil {
			report(err)
		}
		if err := streamBody(w, n, chunk); err != nil {
			report(err)
			return
		}
		if err := p.warm(); err != nil {
			report(err)
		}
	})
	mux.HandleFunc("GET /payload/{count}", func(w http.ResponseWriter, r *http.Request) {
		n, err := requestCount(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.arrived()
		if err := streamBody(w, n, chunk); err != nil {
			report(err)
			return
		}
		if p.finished(n, 0) {
			if err := p.publish(); err != nil {
				report(err)
			}
		}
	})
	mux.HandleFunc("GET /small/{count}", func(w http.ResponseWriter, r *http.Request) {
		n, err := requestCount(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if c.Workload == "http-requests" {
			warmup, err := p.claimWarmup()
			if err != nil {
				report(err)
			}
			if warmup {
				_ = streamBody(w, n, chunk)
				return
			}
		}
		p.arrived()
		if err := streamBody(w, n, chunk); err != nil {
			report(err)
			return
		}
		if p.finished(n, 0) {
			if err := p.publish(); err != nil {
				report(err)
			}
		}
	})
	server := &http.Server{Handler: mux, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	listeners := []net.Listener{}
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	plain, err := s.Listen("tcp", ":"+httpPort)
	if err != nil {
		return err
	}
	listeners = append(listeners, plain)
	if c.TLS {
		for _, item := range []struct{ port, cert, key string }{{tlsPort, c.Certificate, c.PrivateKey}, {untrustedTLSPort, c.UntrustedCertificate, c.UntrustedPrivateKey}} {
			certificate, err := tls.LoadX509KeyPair(item.cert, item.key)
			if err != nil {
				return err
			}
			l, err := s.Listen("tcp", ":"+item.port)
			if err != nil {
				return err
			}
			listeners = append(listeners, tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"}}))
		}
	}
	for _, l := range listeners {
		go func(l net.Listener) {
			if err := server.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				report(err)
			}
		}(l)
	}
	defer server.Close()
	if err := ready(); err != nil {
		return err
	}
	if err := wait(ctx, c.Directory, "start"); err != nil {
		return err
	}
	p.mu.Lock()
	p.started = time.Now()
	p.mu.Unlock()
	stopped := make(chan error, 1)
	go func() { stopped <- wait(ctx, c.Directory, "stop") }()
	select {
	case err := <-fail:
		return err
	case err := <-stopped:
		if err != nil {
			return err
		}
	}
	if !p.complete() {
		return fmt.Errorf("stop before payload completion")
	}
	return nil
}

func applicationGet(ctx context.Context, client *http.Client, url string, expected int, buf []byte, delay time.Duration) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d for %s", response.StatusCode, url)
	}
	received := 0
	for {
		n, err := response.Body.Read(buf)
		for _, b := range buf[:n] {
			if b != applicationByte {
				return fmt.Errorf("payload mismatch")
			}
		}
		received += n
		if delay > 0 && n > 0 {
			time.Sleep(delay)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if received != expected {
		return fmt.Errorf("received %d of %d bytes", received, expected)
	}
	return nil
}

// runApplicationClient dials the numeric server address for every request,
// keeping the original host name for URLs, Host and TLS verification.
func runApplicationClient(ctx context.Context, s *tsnet.Server, c Config, p *applicationProgress) error {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return s.Dial(ctx, "tcp", net.JoinHostPort(c.Peer, port))
		},
		MaxIdleConnsPerHost: max(2, c.Connections),
		DisableKeepAlives:   c.Fresh,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig:     &tls.Config{NextProtos: []string{"http/1.1"}},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: applicationClient}
	numeric := c.Peer
	if strings.Contains(numeric, ":") {
		numeric = "[" + numeric + "]"
	}
	base := "http://" + c.PeerName + ":" + httpPort
	if c.TLS {
		base = "https://" + c.PeerName + ":" + tlsPort
	} else if c.Family == "ipv6" {
		base = "http://" + numeric + ":" + httpPort
	}
	buf := make([]byte, c.Chunk)
	delay := time.Duration(c.ReaderDelayMicroseconds) * time.Microsecond
	checks := map[string]string{}
	if err := applicationGet(ctx, client, "http://"+c.PeerName+":"+httpPort+"/probe/16", 16, buf, 0); err != nil {
		return err
	}
	checks["magicdns_http"] = "passed (name preserved; numeric dial)"
	if err := applicationGet(ctx, client, "http://"+numeric+":"+httpPort+"/probe/16", 16, buf, 0); err != nil {
		return err
	}
	checks["numeric_"+c.Family+"_http"] = "passed"
	if c.TLS {
		if err := applicationGet(ctx, client, "https://"+c.PeerName+":"+tlsPort+"/probe/16", 16, buf, 0); err != nil {
			return err
		}
		checks["trusted_tls"] = "passed"
		for name, url := range map[string]string{"wrong_host_tls": "https://" + numeric + ":" + tlsPort + "/probe/16",
			"untrusted_tls": "https://" + c.PeerName + ":" + untrustedTLSPort + "/probe/16"} {
			if err := applicationGet(ctx, client, url, 16, buf, 0); err == nil {
				return fmt.Errorf("%s was accepted", name)
			} else {
				checks[name] = "rejected: " + err.Error()
			}
		}
	}
	if err := write(c.Directory, "functional", checks); err != nil {
		return err
	}
	if err := wait(ctx, c.Directory, "start"); err != nil {
		return err
	}
	p.mu.Lock()
	p.started = time.Now()
	p.mu.Unlock()
	requests := 1
	warmupPath, payloadPath, warmup := "/warmup/", "/payload/", max(1, c.Warmup)
	if c.Workload == "http-requests" {
		requests, warmupPath, payloadPath, warmup = c.Requests, "/small/", "/small/", c.Bytes
	}
	errs := make(chan error, c.Connections)
	for i := 0; i < c.Connections; i++ {
		go func() {
			errs <- func() error {
				buf := make([]byte, c.Chunk)
				opening := time.Now()
				if err := applicationGet(ctx, client, base+warmupPath+strconv.Itoa(warmup), warmup, buf, delay); err != nil {
					return err
				}
				if err := p.open(opening); err != nil {
					return err
				}
				if err := p.warm(); err != nil {
					return err
				}
				if err := wait(ctx, c.Directory, "payload"); err != nil {
					return err
				}
				p.arrived()
				for r := 0; r < requests; r++ {
					requested := time.Now()
					if err := applicationGet(ctx, client, base+payloadPath+strconv.Itoa(c.Bytes), c.Bytes, buf, delay); err != nil {
						return err
					}
					p.finished(c.Bytes, time.Since(requested))
				}
				return nil
			}()
		}()
	}
	for i := 0; i < c.Connections; i++ {
		if err := <-errs; err != nil {
			return err
		}
	}
	if err := p.publish(); err != nil {
		return err
	}
	return wait(ctx, c.Directory, "stop")
}

// runApplication publishes readiness after any listener exists. A peer then
// learns the candidate's address and records independent path observations.
func runApplication(ctx context.Context, s *tsnet.Server, c Config, addresses []netip.Addr, start time.Time) error {
	var ipv4, ipv6 string
	for _, address := range addresses {
		if address.Is4() {
			ipv4 = address.String()
		} else {
			ipv6 = address.String()
		}
	}
	var wg sync.WaitGroup
	monitorCtx, stopMonitor := context.WithCancel(ctx)
	defer func() { stopMonitor(); wg.Wait() }()
	isPeer := c.Role == "peer-send" || c.Role == "peer-receive"
	ready := func() error {
		if err := write(c.Directory, "ready", map[string]any{"ip": ipv4, "ipv6": ipv6, "pid": os.Getpid(), "startup_ns": time.Since(start).Nanoseconds()}); err != nil {
			return err
		}
		if isPeer {
			return observePeer(ctx, monitorCtx, s, &c, &wg)
		}
		return nil
	}
	if c.Role == "send" || c.Role == "peer-send" {
		return serveApplication(ctx, s, c, &applicationProgress{c: c, started: time.Now()}, ready)
	}
	if err := ready(); err != nil {
		return err
	}
	return runApplicationClient(ctx, s, c, &applicationProgress{c: c, started: time.Now()})
}
