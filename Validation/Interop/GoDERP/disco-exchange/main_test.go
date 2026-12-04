package main

import (
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/derp"
	"tailscale.com/disco"
)

func TestDiscoveryCompletionOrder(t *testing.T) {
	peer := node("04").Public()
	endpoint := netip.MustParseAddrPort("127.0.0.1:1234")
	for _, test := range []struct {
		name      string
		messages  []string
		wrongPeer bool
		wantError bool
	}{
		{"completion last", []string{"cmm", "cmm", "cmm", "done"}, false, false},
		{"completion before final CMM", []string{"cmm", "cmm", "done", "cmm"}, false, false},
		{"completion first", []string{"done", "cmm", "cmm", "cmm"}, false, false},
		{"missing fourth generation", []string{"cmm", "cmm", "done"}, false, true},
		{"missing completion", []string{"cmm", "cmm", "cmm"}, false, true},
		{"bad authentication after completion", []string{"cmm", "cmm", "done", "bad"}, false, true},
		{"wrong endpoint after completion", []string{"cmm", "cmm", "done", "endpoint"}, false, true},
		{"wrong message after completion", []string{"cmm", "cmm", "done", "ping"}, false, true},
		{"wrong peer", []string{"cmm", "cmm", "cmm", "done"}, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			index := 0
			next := func() (derp.ReceivedPacket, error) {
				if index == len(test.messages) {
					return derp.ReceivedPacket{}, io.EOF
				}
				source := peer
				if test.wrongPeer {
					source = node("03").Public()
				}
				packet := derp.ReceivedPacket{Source: source, Data: []byte(test.messages[index])}
				index++
				return packet, nil
			}
			open := func(body []byte) (disco.Message, error) {
				switch string(body) {
				case "cmm":
					return &disco.CallMeMaybe{MyNumber: []netip.AddrPort{endpoint}}, nil
				case "endpoint":
					return &disco.CallMeMaybe{}, nil
				case "ping":
					return &disco.Ping{}, nil
				default:
					return nil, errors.New("authentication")
				}
			}
			if err := waitForDiscovery(peer, endpoint, next, open); (err != nil) != test.wantError {
				t.Fatalf("error = %v, want error %v", err, test.wantError)
			}
		})
	}
}

func TestDiscoveryGeneration(t *testing.T) {
	// Boundary probes at 0, 5, 10 and 15 s; D13 heartbeats at 3, 8 and 13 s.
	for _, test := range []struct {
		elapsed time.Duration
		want    int
	}{
		{0, 1}, {3 * time.Second, 1}, {3999 * time.Millisecond, 1},
		{4 * time.Second, 2}, {5 * time.Second, 2}, {8 * time.Second, 2},
		{9 * time.Second, 3}, {10 * time.Second, 3}, {13 * time.Second, 3},
		{15 * time.Second, 4},
	} {
		if got := discoveryGeneration(test.elapsed); got != test.want {
			t.Errorf("discoveryGeneration(%v) = %d, want %d", test.elapsed, got, test.want)
		}
	}
}
