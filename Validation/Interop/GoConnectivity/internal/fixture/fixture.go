// Package fixture holds what the testcontrol-based acceptance fixtures share: a
// TLS DERP server signed by a fixture CA, TCP echo checks and JSON files.
package fixture

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

// Relay is a DERP server on loopback and the map that names it.
type Relay struct {
	Map    *tailcfg.DERPMap
	derp   *derpserver.Server
	server *httptest.Server
}

// StartRelay writes its CA to DIRECTORY/ca.pem.
func StartRelay(dir string) (*Relay, error) {
	certificate, err := issueCertificates(dir)
	if err != nil {
		return nil, err
	}
	derp := derpserver.New(key.NewNode(), func(string, ...any) {})
	server := httptest.NewUnstartedServer(derpserver.Handler(derp))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	server.StartTLS()
	return &Relay{derp: derp, server: server, Map: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
			Name: "t1", RegionID: 1, HostName: "localhost", IPv4: "127.0.0.1", IPv6: "none",
			DERPPort: server.Listener.Addr().(*net.TCPAddr).Port, STUNPort: -1,
			// The Go nodes skip verification; the Swift node trusts the fixture CA.
			InsecureForTests: true,
		}}},
	}}}, nil
}

func (r *Relay) Close() {
	r.server.Close()
	r.derp.Close()
}

// ServeEcho answers each connection by echoing its lines.
func ServeEcho(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			io.Copy(conn, conn)
		}()
	}
}

// CheckEcho retries until a line sent to target's Service port comes back.
func CheckEcho(ctx context.Context, s *tsnet.Server, target string, port int, line string) error {
	address := net.JoinHostPort(target, strconv.Itoa(port))
	var last error
	for attempt := 0; attempt < 40; attempt++ {
		if last = echoOnce(ctx, s, address, line); last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(last, ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
	return last
}

func echoOnce(ctx context.Context, s *tsnet.Server, address, line string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if _, err := io.WriteString(conn, line+"\n"); err != nil {
		return err
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return err
	}
	if reply != line+"\n" {
		return fmt.Errorf("echo %q, want %q", reply, line)
	}
	return nil
}

// issueCertificates writes a fixture CA to DIRECTORY/ca.pem and returns a
// localhost leaf for the DERP server.
func issueCertificates(dir string) (tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "swift-tailscale-test-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	pemCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pemCA, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}, nil
}

// WriteJSON replaces path atomically, so a reader never sees part of it.
func WriteJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
