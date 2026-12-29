// Tailscale Services acceptance fixture using the pinned tailscale.com
// tstest/integration/testcontrol and tsnet references.
//
// One process runs Go's test control server, a TLS DERP server signed by a
// fixture CA, a tagged tsnet host serving a TCP echo Service through
// ListenService, and a tsnet client that checks the Service before the Swift
// node is admitted. The control state follows tsnet's own TestListenService
// (setUpServiceState): the host's `service-host` capability maps the Service
// to its addresses, which control also adds to the host's AllowedIPs, and a
// DNS record names them. Unlike that test, the addresses are Tailscale
// addresses, as production control assigns, so clients need no accepted
// subnet routes.
//
// After the Swift node joins, the fixture sends it control-to-node (c2n)
// requests through testcontrol, as Go's TestC2NPingRequest does, and
// records the responses in c2n.json. It then makes the Swift node a Service
// host the same way as the Go host: tagged, with its own `service-host`
// mapping, routes and DNS records. Once the Swift node reports a Services
// hash in its Hostinfo, the fixture fetches c2n GET /vip-services, checks the
// reply's hash against Hostinfo, has the Go client echo through the Swift
// Service's name and addresses, and records the results in swift-host.json.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"swift-tailscale-connectivity-interop/internal/fixture"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
)

const (
	serviceName    = "svc:echo"
	servicePort    = 7000
	magicDNSDomain = "tail-scale.ts.net"
	// Tailscale addresses outside testcontrol's 100.64.0.x node addresses
	// and their Tailscale4To6 forms.
	serviceIPv4 = "100.120.0.7"
	serviceIPv6 = "fd7a:115c:a1e0:5::7"
	// The Swift node's hostname, which receives the c2n requests.
	swiftHostname = "swift-service-client"
	// The Service the Swift node hosts.
	swiftServiceName = "svc:swift"
	swiftServicePort = 7001
	swiftServiceIPv4 = "100.120.0.9"
	swiftServiceIPv6 = "fd7a:115c:a1e0:5::9"
)

type ready struct {
	Control   string   `json:"control"`
	CA        string   `json:"ca"`
	Name      string   `json:"name"`
	Port      int      `json:"port"`
	Addresses []string `json:"addresses"`
	Host      []string `json:"host"`
	GoClient  []string `json:"go_client"`
	// The Service the Swift node hosts once it is tagged.
	SwiftService string `json:"swift_service"`
	SwiftPort    int    `json:"swift_port"`
}

type swiftHost struct {
	HostinfoHash string   `json:"hostinfo_hash"`
	Status       int      `json:"status"`
	ContentType  string   `json:"content_type"`
	Body         string   `json:"body"`
	GoClient     []string `json:"go_client"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: services DIRECTORY")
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
		DERPMap:        relay.Map,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: magicDNSDomain,
		AllOnline:      true,
		Logf:           func(string, ...any) {},
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	defer control.HTTPTestServer.Close()
	controlURL := control.HTTPTestServer.URL

	host := node(dir, controlURL, "go-service-host")
	defer host.Close()
	if _, err := host.Up(ctx); err != nil {
		return fmt.Errorf("host: %w", err)
	}
	hostKey, err := nodeKey(ctx, host)
	if err != nil {
		return err
	}
	addresses := []netip.Addr{netip.MustParseAddr(serviceIPv4), netip.MustParseAddr(serviceIPv6)}
	mappings, err := json.Marshal(tailcfg.ServiceIPMappings{serviceName: addresses})
	if err != nil {
		return err
	}
	control.SetNodeCapMap(hostKey, tailcfg.NodeCapMap{nodecap.ServiceHost: {tailcfg.RawMessage(mappings)}})
	var routes []netip.Prefix
	for _, address := range addresses {
		routes = append(routes, netip.PrefixFrom(address, address.BitLen()))
	}
	control.SetSubnetRoutes(hostKey, routes)
	hostNode := control.Node(hostKey)
	hostNode.Tags = append(hostNode.Tags, "tag:service")
	control.UpdateNode(hostNode)
	name := tailcfg.ServiceName(serviceName).WithoutPrefix() + "." + magicDNSDomain
	for _, address := range addresses {
		control.AddDNSRecords(tailcfg.DNSRecord{Name: name, Value: address.String()})
	}
	if err := waitForTag(ctx, host); err != nil {
		return err
	}

	listener, err := host.ListenService(serviceName, tsnet.ServiceModeTCP{Port: servicePort})
	if err != nil {
		return fmt.Errorf("ListenService: %w", err)
	}
	defer listener.Close()
	go fixture.ServeEcho(listener)

	client := node(dir, controlURL, "go-service-client")
	defer client.Close()
	if _, err := client.Up(ctx); err != nil {
		return fmt.Errorf("client: %w", err)
	}
	targets := []string{name}
	for _, address := range addresses {
		targets = append(targets, address.String())
	}
	var checked []string
	for _, target := range targets {
		if err := fixture.CheckEcho(ctx, client, target, servicePort, "go-service-client"); err != nil {
			return fmt.Errorf("Go client to %s: %w", target, err)
		}
		checked = append(checked, target)
	}

	caPath, err := filepath.Abs(filepath.Join(dir, "ca.pem"))
	if err != nil {
		return err
	}
	ip4, ip6 := host.TailscaleIPs()
	var serviceAddresses []string
	for _, address := range addresses {
		serviceAddresses = append(serviceAddresses, address.String())
	}
	if err := fixture.WriteJSON(filepath.Join(dir, "services-ready.json"), ready{
		Control: controlURL, CA: caPath, Name: name, Port: servicePort,
		Addresses: serviceAddresses, Host: []string{ip4.String(), ip6.String()}, GoClient: checked,
		SwiftService: swiftServiceName, SwiftPort: swiftServicePort,
	}); err != nil {
		return err
	}
	swift, err := findNode(ctx, control, swiftHostname)
	if err != nil {
		return err
	}
	results, err := checkC2N(ctx, control, swift)
	if err != nil {
		return fmt.Errorf("c2n: %w", err)
	}
	if err := fixture.WriteJSON(filepath.Join(dir, "c2n.json"), results); err != nil {
		return err
	}
	hosted, err := checkSwiftHost(ctx, control, client, swift)
	if err != nil {
		return fmt.Errorf("Swift Service host: %w", err)
	}
	if err := fixture.WriteJSON(filepath.Join(dir, "swift-host.json"), hosted); err != nil {
		return err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "swift-done")); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

type c2nResult struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Body   string `json:"body"`
	Tries  int    `json:"tries"`
}

// findNode waits for the node with this Hostinfo hostname to join.
func findNode(ctx context.Context, control *testcontrol.Server, hostname string) (key.NodePublic, error) {
	for {
		for _, n := range control.AllNodes() {
			if n.Hostinfo.Valid() && n.Hostinfo.Hostname() == hostname {
				return n.Key, nil
			}
		}
		select {
		case <-ctx.Done():
			return key.NodePublic{}, fmt.Errorf("waiting for %s: %w", hostname, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// checkSwiftHost makes the Swift node a Service host, waits for the Services
// hash it reports once its listener is open, fetches GET /vip-services and
// has the Go client echo through the Service.
func checkSwiftHost(ctx context.Context, control *testcontrol.Server, client *tsnet.Server, swift key.NodePublic) (swiftHost, error) {
	addresses := []netip.Addr{netip.MustParseAddr(swiftServiceIPv4), netip.MustParseAddr(swiftServiceIPv6)}
	mappings, err := json.Marshal(tailcfg.ServiceIPMappings{swiftServiceName: addresses})
	if err != nil {
		return swiftHost{}, err
	}
	control.SetNodeCapMap(swift, tailcfg.NodeCapMap{nodecap.ServiceHost: {tailcfg.RawMessage(mappings)}})
	var routes []netip.Prefix
	for _, address := range addresses {
		routes = append(routes, netip.PrefixFrom(address, address.BitLen()))
	}
	control.SetSubnetRoutes(swift, routes)
	swiftNode := control.Node(swift)
	swiftNode.Tags = append(swiftNode.Tags, "tag:service")
	control.UpdateNode(swiftNode)
	name := tailcfg.ServiceName(swiftServiceName).WithoutPrefix() + "." + magicDNSDomain
	for _, address := range addresses {
		control.AddDNSRecords(tailcfg.DNSRecord{Name: name, Value: address.String()})
	}

	var result swiftHost
	for result.HostinfoHash == "" {
		if n := control.Node(swift); n != nil && n.Hostinfo.Valid() {
			result.HostinfoHash = n.Hostinfo.ServicesHash()
		}
		select {
		case <-ctx.Done():
			return result, fmt.Errorf("waiting for the Swift node's ServicesHash: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	var last error
	for try := 1; try <= 10; try++ {
		var response c2nResult
		response, result.ContentType, last = roundTripHeader(ctx, control, swift, "GET", "/vip-services", "")
		if last == nil {
			result.Status, result.Body = response.Status, response.Body
			break
		}
	}
	if last != nil {
		return result, fmt.Errorf("GET /vip-services: %w", last)
	}
	var services tailcfg.C2NVIPServicesResponse
	if err := json.Unmarshal([]byte(result.Body), &services); err != nil {
		return result, fmt.Errorf("GET /vip-services body %q: %w", result.Body, err)
	}
	if services.ServicesHash != result.HostinfoHash {
		return result, fmt.Errorf("GET /vip-services hash %q, Hostinfo %q", services.ServicesHash, result.HostinfoHash)
	}
	targets := []string{name}
	for _, address := range addresses {
		targets = append(targets, address.String())
	}
	for _, target := range targets {
		if err := fixture.CheckEcho(ctx, client, target, swiftServicePort, "go-service-client"); err != nil {
			return result, fmt.Errorf("Go client to %s: %w", target, err)
		}
		result.GoClient = append(result.GoClient, target)
	}
	return result, nil
}

// checkC2N sends the Swift node c2n requests as Go's TestC2NPingRequest
// does: up to ten tries, each after the node's next map request, with two
// seconds for the response.
func checkC2N(ctx context.Context, control *testcontrol.Server, swift key.NodePublic) ([]c2nResult, error) {
	var results []c2nResult
	for _, request := range []struct{ method, path, body string }{
		{"POST", "/echo", "abc"},
		{"GET", "/no-such-handler", ""},
	} {
		var last error
		for try := 1; try <= 10; try++ {
			result, err := roundTrip(ctx, control, swift, request.method, request.path, request.body)
			if err == nil {
				result.Tries = try
				results = append(results, result)
				last = nil
				break
			}
			last = err
		}
		if last != nil {
			return nil, fmt.Errorf("%s %s: %w", request.method, request.path, last)
		}
	}
	return results, nil
}

func roundTrip(ctx context.Context, control *testcontrol.Server, node key.NodePublic, method, path, body string) (c2nResult, error) {
	result, _, err := roundTripHeader(ctx, control, node, method, path, body)
	return result, err
}

// roundTripHeader is roundTrip that also returns the response's Content-Type.
func roundTripHeader(ctx context.Context, control *testcontrol.Server, node key.NodePublic, method, path, body string) (c2nResult, string, error) {
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := control.AwaitNodeInMapRequest(wait, node); err != nil {
		return c2nResult{}, "", err
	}
	reply, cancelReply := context.WithTimeout(ctx, 2*time.Second)
	defer cancelReply()
	req, err := http.NewRequestWithContext(reply, method, path, strings.NewReader(body))
	if err != nil {
		return c2nResult{}, "", err
	}
	res, err := control.NodeRoundTripper(node).RoundTrip(req)
	if err != nil {
		return c2nResult{}, "", err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return c2nResult{}, "", err
	}
	return c2nResult{Path: path, Status: res.StatusCode, Body: string(data)}, res.Header.Get("Content-Type"), nil
}

func node(dir, control, hostname string) *tsnet.Server {
	return &tsnet.Server{Dir: filepath.Join(dir, hostname), Hostname: hostname, ControlURL: control,
		Store: new(mem.Store), Ephemeral: true, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
}

func nodeKey(ctx context.Context, s *tsnet.Server) (key.NodePublic, error) {
	lc, err := s.LocalClient()
	if err != nil {
		return key.NodePublic{}, err
	}
	status, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return key.NodePublic{}, err
	}
	return status.Self.PublicKey, nil
}

// waitForTag waits until the host's netmap carries the tag ListenService requires.
func waitForTag(ctx context.Context, s *tsnet.Server) error {
	lc, err := s.LocalClient()
	if err != nil {
		return err
	}
	for {
		status, err := lc.StatusWithoutPeers(ctx)
		if err != nil {
			return err
		}
		if status.Self.Tags != nil && status.Self.Tags.Len() > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for the host's tag: %w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}
