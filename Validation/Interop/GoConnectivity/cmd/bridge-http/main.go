// Project-authored application acceptance over the pinned tsnet reference.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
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

func run() (runErr error) {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: bridge-http DIRECTORY CONTROL AUTH_FILE direct|relay")
	}
	dir, control, keyFile, scenario := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	s := &tsnet.Server{Dir: filepath.Join(dir, "go-state"), Hostname: "go-bridge", ControlURL: control,
		AuthKey: string(key), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	defer s.Close()
	if _, err := s.Up(ctx); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "go-ready"), []byte("ready"), 0600); err != nil {
		return err
	}
	var ips []string
	for {
		data, err := os.ReadFile(filepath.Join(dir, "swift-ready.json"))
		if err == nil {
			if err := json.Unmarshal(data, &ips); err != nil {
				return err
			}
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	trace := os.Getenv("SWIFT_TAILSCALE_BRIDGE_TRACE") == "1"
	if trace {
		stopCapture, err := startCapture(ctx, s, dir)
		if err != nil {
			return err
		}
		defer func() { runErr = errors.Join(runErr, stopCapture()) }()
	}
	transport := &http.Transport{DialContext: s.Dial, MaxConnsPerHost: 2}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	request := func(ip string, path string, body []byte) error {
		method := "GET"
		if body != nil {
			method = "POST"
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://"+net.JoinHostPort(ip, "8091")+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		// A claimed address must not override the transport's peer context.
		req.Header.Set("X-Forwarded-For", "203.0.113.99")
		response, err := client.Do(req)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 1_048_577))
		if err != nil {
			return err
		}
		expected := []byte("Hello world!")
		if body != nil {
			expected = body
		}
		if response.StatusCode != 200 || !bytes.Equal(data, expected) {
			return fmt.Errorf("bad %s response: status=%d bytes=%d", path, response.StatusCode, len(data))
		}
		return nil
	}
	path := func() (string, error) {
		lc, err := s.LocalClient()
		if err != nil {
			return "", err
		}
		status, err := lc.Status(ctx)
		if err != nil {
			return "", err
		}
		for _, peer := range status.Peer {
			if peer.HostName == "swift-bridge" && peer.RxBytes > 0 && peer.TxBytes > 0 {
				if peer.CurAddr != "" {
					return "direct", nil
				}
				if peer.Relay != "" {
					return "relay", nil
				}
			}
		}
		return "", nil
	}
	for {
		if err := request(ips[0], "/", nil); err != nil {
			return err
		}
		observed, err := path()
		if err != nil {
			return err
		}
		if observed == scenario {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("path %s: %w", observed, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	for index, ip := range ips {
		if os.Getenv("SWIFT_TAILSCALE_BRIDGE_APPLICATION") == "1" {
			if err := example(ctx, client, ip, index*2); err != nil {
				return err
			}
		}
		if err := configuredTLS(ctx, s, ip); err != nil {
			return err
		}
		if err := request(ip, "/", nil); err != nil {
			return err
		}
		if err := request(ip, "/echo", bytes.Repeat([]byte{41}, 131072)); err != nil {
			return err
		}
		// Half-close after the complete request, then read the entire streamed reply slowly.
		conn, err := s.Dial(ctx, "tcp", net.JoinHostPort(ip, "8091"))
		if err != nil {
			return err
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		_, err = io.WriteString(conn, "GET /bytes HTTP/1.1\r\nHost: proof.ts.net\r\n\r\n")
		if err != nil {
			conn.Close()
			return err
		}
		if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			conn.Close()
			return err
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			conn.Close()
			return err
		}
		buf := make([]byte, 997)
		count := 0
		for {
			n, readErr := response.Body.Read(buf)
			for _, b := range buf[:n] {
				if b != byte(count/16384) {
					conn.Close()
					return fmt.Errorf("stream mismatch at %d", count)
				}
				count++
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				conn.Close()
				return readErr
			}
			if count%32_768 < 997 {
				time.Sleep(time.Millisecond)
			}
		}
		response.Body.Close()
		if count != 1_048_576 || response.StatusCode != 200 {
			conn.Close()
			return fmt.Errorf("stream response: %d %d", response.StatusCode, count)
		}
		if n, err := conn.Read(buf); n != 0 || err != io.EOF {
			conn.Close()
			return fmt.Errorf("missing EOF: %d %v", n, err)
		}
		conn.Close()
		// Malformed and incomplete bodies are per-connection failures; a later
		// ordinary request must succeed through the same bounded worker pool.
		for _, malformed := range []string{"BAD\x00\r\n\r\n", "POST /echo HTTP/1.1\r\nHost: proof\r\nContent-Length: 262144\r\n\r\npartial"} {
			conn, err := s.Dial(ctx, "tcp", net.JoinHostPort(ip, "8091"))
			if err != nil {
				return err
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(conn, malformed)
			conn.Close()
			if err := request(ip, "/", nil); err != nil {
				return err
			}
		}
	}
	// Fixed alternating order; timings compare the same Swift stack and Go
	// client with/without the NIO bridge, not Rust/Go headline throughput.
	windows := []echoWindow{}
	measurements := map[string][]float64{"raw": {}, "nio": {}}
	for sample := 0; sample < 6; sample++ {
		ports := []string{"8092", "8093"}
		if sample%2 == 1 {
			ports = []string{"8093", "8092"}
		}
		for _, port := range ports {
			elapsed, window, err := echo(ctx, s, net.JoinHostPort(ips[0], port), trace)
			if err != nil {
				return err
			}
			name := "raw"
			if port == "8093" {
				name = "nio"
			}
			measurements[name] = append(measurements[name], elapsed.Seconds())
			if trace {
				window.Mode = name
				window.Sample = sample
				windows = append(windows, window)
			}
		}
	}
	httpWindows := []httpWindow{}
	if os.Getenv("SWIFT_TAILSCALE_BRIDGE_HTTP_PERFORMANCE") == "1" {
		samples := 6
		if value := os.Getenv("SWIFT_TAILSCALE_BRIDGE_HTTP_SAMPLES"); value != "" {
			var err error
			samples, err = strconv.Atoi(value)
			if err != nil || samples < 1 || samples > 256 {
				return fmt.Errorf("HTTP samples must be in 1...256")
			}
		}
		for sample := 0; sample < samples; sample++ {
			order := []bool{false, true}
			if sample%2 == 1 {
				order = []bool{true, false}
			}
			if os.Getenv("SWIFT_TAILSCALE_BRIDGE_HTTP_FAST_ONLY") == "1" {
				order = []bool{false}
			}
			for _, slow := range order {
				window, err := measureHTTP(ctx, s, net.JoinHostPort(ips[0], "8091"), slow, sample)
				if err != nil {
					return err
				}
				httpWindows = append(httpWindows, window)
			}
		}
	}
	observed, err := path()
	if err != nil {
		return err
	}
	if observed != scenario {
		return fmt.Errorf("path changed to %s", observed)
	}
	result := map[string]any{"path": observed, "families": len(ips), "route": true, "half_close": true, "slow_reader": true, "abort_recovery": true, "configured_tls": true, "echo_seconds": measurements, "echo_iterations": 64, "echo_bytes": 65536}
	if os.Getenv("SWIFT_TAILSCALE_BRIDGE_APPLICATION") == "1" {
		result["example_parity"] = true
	}
	if trace {
		result["echo_windows"] = windows
	}
	if len(httpWindows) > 0 {
		result["http_windows"] = httpWindows
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "go-result.json"), data, 0600)
}

func echo(ctx context.Context, s *tsnet.Server, address string, trace bool) (time.Duration, echoWindow, error) {
	window := echoWindow{}
	conn, err := s.Dial(ctx, "tcp", address)
	if err != nil {
		return 0, window, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	payload := make([]byte, 65536)
	for i := range payload {
		payload[i] = byte(i*31 ^ (i >> 8))
	}
	buffer := make([]byte, len(payload))
	if trace {
		window.LocalAddress = conn.LocalAddr().String()
		window.IterationNS = make([]int64, 0, 64)
	}
	start := time.Now()
	window.StartNS = start.UnixNano()
	for i := 0; i < 64; i++ {
		if _, err := conn.Write(payload); err != nil {
			return 0, window, err
		}
		if _, err := io.ReadFull(conn, buffer); err != nil {
			return 0, window, err
		}
		if trace {
			window.IterationNS = append(window.IterationNS, time.Since(start).Nanoseconds())
		}
		if !bytes.Equal(payload, buffer) {
			return 0, window, fmt.Errorf("echo mismatch")
		}
	}
	elapsed := time.Since(start)
	window.EndNS = start.Add(elapsed).UnixNano()
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		return 0, window, err
	}
	if n, err := conn.Read(buffer); n != 0 || err != io.EOF {
		return 0, window, fmt.Errorf("echo EOF: %d %v", n, err)
	}
	return elapsed, window, nil
}

// The disposable fixture's certificate is trusted only through its supplied CA.
// Hostname and unknown-authority controls must fail specifically verification.
func configuredTLS(ctx context.Context, s *tsnet.Server, ip string) error {
	pem, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("missing fixture TLS CA")
	}
	for _, mode := range []string{"trusted", "wrong-host", "untrusted"} {
		config := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
		if mode == "wrong-host" {
			config.ServerName = "wrong.invalid"
		}
		if mode == "untrusted" {
			config.RootCAs = x509.NewCertPool()
		}
		transport := &http.Transport{DialContext: s.Dial, TLSClientConfig: config}
		client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
		request, err := http.NewRequestWithContext(ctx, "GET", "https://"+net.JoinHostPort(ip, "8094")+"/", nil)
		if err != nil {
			transport.CloseIdleConnections()
			return err
		}
		response, err := client.Do(request)
		if err != nil {
			transport.CloseIdleConnections()
			var hostname x509.HostnameError
			var authority x509.UnknownAuthorityError
			if (mode == "wrong-host" && errors.As(err, &hostname)) || (mode == "untrusted" && errors.As(err, &authority)) {
				continue
			}
			return fmt.Errorf("TLS %s: %w", mode, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 1024))
		response.Body.Close()
		transport.CloseIdleConnections()
		if mode != "trusted" {
			return fmt.Errorf("TLS %s unexpectedly accepted", mode)
		}
		if readErr != nil {
			return readErr
		}
		if response.StatusCode != 200 || string(data) != "Hello world!" {
			return fmt.Errorf("TLS response: %d %q", response.StatusCode, data)
		}
	}
	return nil
}
