// Project-owned diagnostics over the pinned reference's public capture API.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	_ "tailscale.com/feature/capture"
	"tailscale.com/tsnet"
)

func startCapture(ctx context.Context, s *tsnet.Server, dir string) (func() error, error) {
	lc, err := s.LocalClient()
	if err != nil {
		return nil, err
	}
	captureContext, cancel := context.WithCancel(ctx)
	stream, err := lc.StreamDebugCapture(captureContext)
	if err != nil {
		cancel()
		return nil, err
	}
	file, err := os.Create(filepath.Join(dir, "packets.pcap"))
	if err != nil {
		cancel()
		return nil, errors.Join(err, stream.Close())
	}
	type captureResult struct {
		records, tail int
		err           error
	}
	done := make(chan captureResult, 1)
	go func() {
		records, tail, err := copyCapture(file, stream)
		done <- captureResult{records, tail, err}
	}()
	return func() error {
		// Cancel the request before closing its body. Closing a chunked response
		// during Read can otherwise produce an ambiguous unexpected EOF.
		cancel()
		result := <-done
		copyErr := result.err
		closeErr := stream.Close()
		if errors.Is(copyErr, context.Canceled) {
			copyErr = nil
		}
		metadata, err := json.Marshal(map[string]any{
			"complete_records": result.records, "discarded_tail_bytes": result.tail,
			"stop_requested": true,
		})
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, "capture-stop.json"), metadata, 0600)
		}
		return errors.Join(closeErr, copyErr, file.Close(), err)
	}, nil
}

// Publish complete pcap records only. Cancelling the diagnostic HTTP request
// may interrupt its final record; report that tail instead of emitting a
// malformed capture or silently accepting an unrelated read failure.
func copyCapture(destination io.Writer, source io.Reader) (records, tail int, err error) {
	header := make([]byte, 24)
	if _, err = io.ReadFull(source, header); err != nil {
		return
	}
	if binary.LittleEndian.Uint32(header) != 0xa1b2c3d4 {
		return 0, 0, fmt.Errorf("unexpected capture format")
	}
	if _, err = destination.Write(header); err != nil {
		return
	}
	record := make([]byte, 16)
	payload := make([]byte, 65_536)
	for {
		if tail, err = io.ReadFull(source, record); err != nil {
			return
		}
		length := binary.LittleEndian.Uint32(record[8:])
		if length > 1_048_576 {
			return records, 16, fmt.Errorf("capture record exceeds diagnostic bound")
		}
		if int(length) > cap(payload) {
			payload = make([]byte, length)
		} else {
			payload = payload[:length]
		}
		var n int
		if n, err = io.ReadFull(source, payload); err != nil {
			return records, 16 + n, err
		}
		if _, err = destination.Write(record); err != nil {
			return
		}
		if _, err = destination.Write(payload); err != nil {
			return
		}
		records++
	}
}

type echoWindow struct {
	Mode         string  `json:"mode"`
	Sample       int     `json:"sample"`
	StartNS      int64   `json:"start_ns"`
	EndNS        int64   `json:"end_ns"`
	LocalAddress string  `json:"local_address"`
	IterationNS  []int64 `json:"iteration_ns,omitempty"`
}

type httpWindow struct {
	Sample  int   `json:"sample"`
	Slow    bool  `json:"slow"`
	StartNS int64 `json:"start_ns"`
	EndNS   int64 `json:"end_ns"`
	Bytes   int   `json:"bytes"`
}

func measureHTTP(ctx context.Context, s *tsnet.Server, address string, slow bool, sample int) (httpWindow, error) {
	result := httpWindow{Sample: sample, Slow: slow}
	conn, err := s.Dial(ctx, "tcp", address)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	result.StartNS = time.Now().UnixNano()
	if _, err := io.WriteString(conn, "GET /bytes HTTP/1.1\r\nHost: proof.ts.net\r\nConnection: close\r\n\r\n"); err != nil {
		return result, err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return result, err
	}
	defer response.Body.Close()
	buffer := make([]byte, 16_384)
	for {
		n, readErr := response.Body.Read(buffer)
		for _, b := range buffer[:n] {
			if b != byte(result.Bytes/16_384) {
				return result, fmt.Errorf("HTTP mismatch at %d", result.Bytes)
			}
			result.Bytes++
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return result, readErr
		}
		if slow && n > 0 {
			time.Sleep(time.Millisecond)
		}
	}
	result.EndNS = time.Now().UnixNano()
	if result.Bytes != 1_048_576 || response.StatusCode != 200 {
		return result, fmt.Errorf("HTTP stream: %d %d", response.StatusCode, result.Bytes)
	}
	return result, nil
}
