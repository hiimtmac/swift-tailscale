// Tailnet Lock acceptance fixture using the pinned tailscale.com
// tstest/integration/testcontrol and tsnet references.
//
// One process runs Go's test control server, a DERP server and two tsnet nodes.
// The first, "go-lock-signer", locks the tailnet and is signed; the second,
// "go-unsigned", joins later and is not. Both echo TCP on one port. The Swift
// test then drives the fixture through numbered files: it writes
// request-N.json and waits for reply-N.json.
//
// testcontrol does not store the signature in a RegisterRequest, as production
// control does, so "install" puts one that the Swift node made on its node. The
// Go signer then decides by itself whether to accept that node.
//
// "add-key" and "remove-key" change the trusted keys through the signer, and
// "fork" gives control a different history (sync.go).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"swift-tailscale-connectivity-interop/internal/fixture"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tka"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/tkatype"
)

const (
	echoPort = 7000
	authKey  = "tskey-auth-kSwiftLock-test"
)

type ready struct {
	Control  string `json:"control"`
	CA       string `json:"ca"`
	Port     int    `json:"port"`
	Signer   string `json:"signer"`
	Unsigned string `json:"unsigned"`
	// The lock's head as Go prints it.
	Head string `json:"head"`
	// AuthKey is authKey with signing material, and the only one control accepts.
	AuthKey string `json:"auth_key"`
}

type request struct {
	Action    string `json:"action"`
	NodeKey   string `json:"node_key"`
	Rotation  string `json:"rotation_key"`
	Signature []byte `json:"signature"`
}

type reply struct {
	Error string `json:"error"`
	// Filtered lists the node keys that the Go signer drops.
	Filtered []string `json:"filtered"`
	// Head is the lock's head after an action that changes it.
	Head string `json:"head"`
	// Sent counts the updates that the node sent control since the fork.
	Sent int `json:"sent"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: tailnet-lock DIRECTORY")
	}
	dir := os.Args[1]
	ctx, cancel := context.WithTimeout(context.Background(), 170*time.Second)
	defer cancel()
	relay, err := fixture.StartRelay(dir)
	if err != nil {
		return err
	}
	defer relay.Close()
	control := &testcontrol.Server{
		DERPMap:                 relay.Map,
		DNSConfig:               &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain:          "tail-scale.ts.net",
		AllOnline:               true,
		DefaultNodeCapabilities: &tailcfg.NodeCapMap{nodecap.TailnetLock: nil},
		Logf:                    func(string, ...any) {},
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	defer control.HTTPTestServer.Close()

	signer, err := start(ctx, dir, control, "go-lock-signer")
	if err != nil {
		return err
	}
	defer signer.Close()
	lc, err := signer.LocalClient()
	if err != nil {
		return err
	}
	status, err := lc.TailnetLockStatus(ctx)
	if err != nil {
		return err
	}
	// A second trusted key signs auth keys, because the first stays in the node.
	// It has more votes, so its branch wins a fork.
	delegate := key.NewTLPrivate()
	lock := newLockServer(control)
	if _, err := lc.TailnetLockInit(ctx, []tka.Key{
		{Kind: tka.Key25519, Public: status.PublicKey.Verifier(), Votes: 1},
		{Kind: tka.Key25519, Public: delegate.Public().Verifier(), Votes: 2},
	}, [][]byte{tka.DisablementKDF(bytes.Repeat([]byte{0xa5}, 32))}, nil); err != nil {
		return fmt.Errorf("lock init: %w", err)
	}
	lock.storage = private[tka.CompactableChonk](control, "tkaStorage")
	// testcontrol stores the signatures without waking the map poll.
	control.UpdateNode(control.Node(*status.NodeKey))
	for {
		if status, err = lc.TailnetLockStatus(ctx); err != nil {
			return err
		}
		if status.Enabled && status.NodeKeySigned {
			break
		}
		if err := pause(ctx); err != nil {
			return fmt.Errorf("waiting for the signer's lock: %w", err)
		}
	}
	unsigned, err := start(ctx, dir, control, "go-unsigned")
	if err != nil {
		return err
	}
	defer unsigned.Close()
	wrapped, err := lc.TailnetLockWrapPreauthKey(ctx, authKey, delegate)
	if err != nil {
		return err
	}
	// From here a node registers only if it strips the signing material.
	control.RequireAuthKey = authKey

	ca, err := filepath.Abs(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return err
	}
	signerIP, _ := signer.TailscaleIPs()
	unsignedIP, _ := unsigned.TailscaleIPs()
	if err := fixture.WriteJSON(filepath.Join(dir, "ready.json"), ready{
		Control: control.HTTPTestServer.URL, CA: ca, Port: echoPort, Signer: signerIP.String(),
		Unsigned: unsignedIP.String(), Head: tka.AUMHash(*status.Head).String(), AuthKey: wrapped,
	}); err != nil {
		return err
	}
	added := key.NewTLPrivate()
	addedKey := tka.Key{Kind: tka.Key25519, Public: added.Public().Verifier(), Votes: 1}
	// changed announces control's head and waits until the signer has it.
	changed := func() (reply, error) {
		head, err := lock.head()
		if err != nil {
			return reply{}, err
		}
		for _, node := range control.AllNodes() {
			control.UpdateNode(node)
		}
		for {
			status, err := lc.TailnetLockStatus(ctx)
			if err != nil {
				return reply{}, err
			}
			if status.Head != nil && tka.AUMHash(*status.Head) == head {
				return reply{Head: head.String()}, nil
			}
			if err := pause(ctx); err != nil {
				return reply{}, fmt.Errorf("waiting for the signer to reach %v: %w", head, err)
			}
		}
	}
	install := func(node key.NodePublic, signature tkatype.MarshaledSignature) error {
		n := control.Node(node)
		if n == nil {
			return fmt.Errorf("no node %v", node)
		}
		n.KeySignature = signature
		control.UpdateNode(n)
		return nil
	}
	handle := func(r request) (reply, error) {
		var node key.NodePublic
		if r.NodeKey != "" {
			if err := node.UnmarshalText([]byte(r.NodeKey)); err != nil {
				return reply{}, err
			}
		}
		switch r.Action {
		case "sign":
			var rotation key.TLPublic
			if err := rotation.UnmarshalText([]byte(r.Rotation)); err != nil {
				return reply{}, err
			}
			return reply{}, lc.TailnetLockSign(ctx, node, rotation.Verifier())
		case "install":
			return reply{}, install(node, r.Signature)
		case "sign-with-added":
			public, err := node.MarshalBinary()
			if err != nil {
				return reply{}, err
			}
			signature := tka.NodeKeySignature{SigKind: tka.SigDirect, KeyID: added.KeyID(), Pubkey: public}
			if signature.Signature, err = added.SignNKS(signature.SigHash()); err != nil {
				return reply{}, err
			}
			return reply{}, install(node, signature.Serialize())
		case "add-key", "remove-key":
			add, remove := []tka.Key{addedKey}, []tka.Key(nil)
			if r.Action == "remove-key" {
				add, remove = remove, add
			}
			if err := lc.TailnetLockModify(ctx, add, remove); err != nil {
				return reply{}, err
			}
			return changed()
		case "fork":
			if err := lock.fork(delegate, addedKey); err != nil {
				return reply{}, err
			}
			return changed()
		case "sent":
			return reply{Sent: lock.sentBy(node)}, nil
		case "filtered":
			status, err := lc.TailnetLockStatus(ctx)
			if err != nil {
				return reply{}, err
			}
			var result reply
			for _, peer := range status.FilteredPeers {
				result.Filtered = append(result.Filtered, peer.NodeKey.String())
			}
			return result, nil
		}
		return reply{}, fmt.Errorf("unknown action %q", r.Action)
	}
	for n := 1; ; n++ {
		var r request
		for {
			data, err := os.ReadFile(filepath.Join(dir, "request-"+strconv.Itoa(n)+".json"))
			if err == nil {
				if err := json.Unmarshal(data, &r); err != nil {
					return err
				}
				break
			}
			if err := pause(ctx); err != nil {
				return fmt.Errorf("waiting for request %d: %w", n, err)
			}
		}
		if r.Action == "done" {
			return nil
		}
		answer, err := handle(r)
		if err != nil {
			answer.Error = err.Error()
		}
		if err := fixture.WriteJSON(filepath.Join(dir, "reply-"+strconv.Itoa(n)+".json"), answer); err != nil {
			return err
		}
	}
}

func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(50 * time.Millisecond):
		return nil
	}
}

// start joins a node that echoes TCP on echoPort.
func start(ctx context.Context, dir string, control *testcontrol.Server, hostname string) (*tsnet.Server, error) {
	s := &tsnet.Server{Dir: filepath.Join(dir, hostname), Hostname: hostname, ControlURL: control.HTTPTestServer.URL,
		Store: new(mem.Store), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	if _, err := s.Up(ctx); err != nil {
		return nil, fmt.Errorf("%s: %w", hostname, err)
	}
	listener, err := s.Listen("tcp", ":"+strconv.Itoa(echoPort))
	if err != nil {
		return nil, err
	}
	go fixture.ServeEcho(listener)
	return s, nil
}
