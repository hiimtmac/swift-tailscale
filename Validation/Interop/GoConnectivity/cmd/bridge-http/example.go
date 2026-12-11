package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
)

// The same application assets and Rust response expectations used by Swift's
// local fixture, through the existing independently verified direct/DERP peer.
func example(ctx context.Context, client *http.Client, ip string, firstCount int) error {
	type response struct {
		method, path, contentType string
		status                    int
		body                      []byte
	}
	cases := []response{}
	for _, asset := range []struct{ path, mime string }{
		{"index.html", "text/html"}, {"assets/index.css", "text/css"},
		{"assets/Tailscale_icon_reversed.png", "image/png"},
	} {
		body, err := os.ReadFile(filepath.Join(os.Getenv("SWIFT_TAILSCALE_HTTP_ASSETS"), asset.path))
		if err != nil {
			return err
		}
		cases = append(cases, response{"GET", "/" + asset.path, asset.mime, 200, body})
	}
	cases = append(cases,
		response{"GET", "/missing", "text/plain; charset=utf-8", 404, []byte("not found")},
		response{"POST", "/count", "text/plain; charset=utf-8", 200, []byte(fmt.Sprintf(`{"count": %d}`, firstCount))},
		response{"POST", "/count", "text/plain; charset=utf-8", 200, []byte(fmt.Sprintf(`{"count": %d}`, firstCount+1))})
	for _, expected := range cases {
		req, err := http.NewRequestWithContext(ctx, expected.method, "http://"+net.JoinHostPort(ip, "8095")+expected.path, nil)
		if err != nil {
			return err
		}
		reply, err := client.Do(req)
		if err != nil {
			return err
		}
		body, readErr := io.ReadAll(io.LimitReader(reply.Body, 1<<20))
		closeErr := reply.Body.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		if reply.StatusCode != expected.status || reply.Header.Get("Content-Type") != expected.contentType || !bytes.Equal(body, expected.body) {
			return fmt.Errorf("example %s %s: status=%d type=%s bytes=%d", expected.method, expected.path, reply.StatusCode, reply.Header.Get("Content-Type"), len(body))
		}
	}
	return nil
}
