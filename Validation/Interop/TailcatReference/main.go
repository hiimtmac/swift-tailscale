// Command tailcat-reference records pinned Go Tailcat behavior for Swift
// fixtures. It writes sections of pipe-separated rows to stdout; every
// variable-length text column is hex so separators never collide.
//
//	go run . > cases.txt
//
// scripts/references/fixtures.py (family tailcat) owns the invocation; the
// peer command is the live interop endpoint.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/tailscale/tailcat"
	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

var out = bufio.NewWriter(os.Stdout)

func main() {
	defer out.Flush()
	addrSection()
	keySection()
	meowSection()
	pskSection()
	identitySection()
}

func hx(s string) string { return hex.EncodeToString([]byte(s)) }

func nodeKey(b byte) tailcat.NodePublic {
	var raw [32]byte
	for i := range raw {
		raw[i] = b + byte(i)*7
	}
	return tailcat.NodePublic{NodePublic: key.NodePublicFromRaw32(mem.B(raw[:]))}
}

func discoKey(b byte) tailcat.DiscoPublic {
	var raw [32]byte
	for i := range raw {
		raw[i] = b ^ byte(i)*13
	}
	return tailcat.DiscoPublic{DiscoPublic: key.DiscoPublicFromRaw32(mem.B(raw[:]))}
}

func psk(b byte) (p tailcat.PresharedKey) {
	for i := range p {
		p[i] = b + byte(i)
	}
	return p
}

// describe renders a parsed ConnInfo in the stable form the Swift tests
// reproduce.
func describe(ci tailcat.ConnInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "p=%x,k=%x,q=%x,i=%d", ci.ServerPublic.AppendTo(nil), ci.ServerDiscoPublic.AppendTo(nil), ci.PresharedKey[:], ci.RegionID)
	if ci.Hybrid {
		b.WriteString(",y=1")
	}
	for _, r := range ci.Region {
		fmt.Fprintf(&b, "/R:i=%d,c=%s,m=%s", r.RegionID, hx(r.RegionCode), hx(r.RegionName))
		for _, n := range r.Nodes {
			x := 0
			if n.InsecureForTests {
				x = 1
			}
			fmt.Fprintf(&b, "/N:n=%s,i=%d,h=%s,t=%s,4=%s,6=%s,s=%d,d=%d,x=%d",
				hx(n.Name), n.RegionID, hx(n.HostName), hx(n.CertName), hx(n.IPv4), hx(n.IPv6), n.STUNPort, n.DERPPort, x)
		}
	}
	return b.String()
}

func addrResult(a tailcat.Addr) string {
	ci, err := tailcat.ParseAddr(a)
	if err != nil {
		return "err"
	}
	return "ok;" + describe(ci) + ";" + string(ci.Addr())
}

func fromCBOR(b []byte) tailcat.Addr {
	return tailcat.Addr("tc" + base64.RawURLEncoding.EncodeToString(b))
}

// canonical sorts map keys so the generated fixture is reproducible; Go's
// map iteration order would otherwise vary between runs.
var canonical = func() cbor.EncMode {
	mode, err := cbor.EncOptions{Sort: cbor.SortCanonical}.EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

func mustCBOR(v any) []byte {
	b, err := canonical.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func validConnInfos() []tailcat.ConnInfo {
	full := &tailcfg.DERPRegion{
		RegionID: 900, RegionCode: "custom", RegionName: "Custom Region",
		Nodes: []*tailcfg.DERPNode{
			{Name: "900a", RegionID: 900, HostName: "derp.example.com", CertName: "cert.example.com",
				IPv4: "192.0.2.1", IPv6: "2001:db8::1", STUNPort: 3478, DERPPort: 8443},
			{Name: "900b", RegionID: 900, HostName: "", IPv4: "127.0.0.1", IPv6: "none",
				STUNPort: -1, DERPPort: 1, InsecureForTests: true},
			{Name: "stun", RegionID: 900, HostName: "stun.example.com", STUNOnly: true},
		},
	}
	unicode := &tailcfg.DERPRegion{
		Nodes: []*tailcfg.DERPNode{{HostName: "日本.example", STUNPort: 65535, DERPPort: 65536}},
	}
	return []tailcat.ConnInfo{
		{ServerPublic: nodeKey(0)},
		{ServerPublic: nodeKey(1), RegionID: 10},
		{ServerPublic: nodeKey(2), RegionID: -1},
		{ServerPublic: nodeKey(3), RegionID: 1 << 40},
		{ServerPublic: nodeKey(4), ServerDiscoPublic: discoKey(4), RegionID: 10},
		{ServerPublic: nodeKey(5), ServerDiscoPublic: discoKey(5), PresharedKey: psk(5), RegionID: 902},
		{ServerPublic: nodeKey(6), ServerDiscoPublic: discoKey(6), PresharedKey: psk(6), Region: []*tailcfg.DERPRegion{full}},
		{ServerPublic: nodeKey(7), Region: []*tailcfg.DERPRegion{full, unicode}},
		{ServerPublic: nodeKey(8), Region: []*tailcfg.DERPRegion{{}}},
		{ServerPublic: nodeKey(9), Region: []*tailcfg.DERPRegion{{RegionID: 5, Nodes: []*tailcfg.DERPNode{{}}}}},
		{ServerPublic: nodeKey(10), PresharedKey: psk(10)},
		{ServerPublic: nodeKey(11), RegionID: 3, Region: []*tailcfg.DERPRegion{{Nodes: []*tailcfg.DERPNode{{Name: "only-name"}}}}},
	}
}

// raw CBOR inputs that exercise decoder semantics rather than Tailcat's
// own encoder.
func rawCases() [][]byte {
	k := nodeKey(1).AppendTo(nil)
	d := discoKey(1).AppendTo(nil)
	q := psk(1)
	bs := func(b []byte) []byte { return append(mustHex(fmt.Sprintf("58%02x", len(b))), b...) }
	kp := append(mustHex("6170"), bs(k)...) // "p": key
	cat := func(parts ...[]byte) []byte {
		var o []byte
		for _, p := range parts {
			o = append(o, p...)
		}
		return o
	}
	cases := [][]byte{
		{},
		mustHex("a0"),                         // empty map: zero key
		mustHex("f6"),                         // null
		mustHex("80"),                         // array
		mustHex("00"),                         // integer
		cat(mustHex("a1"), kp),                // minimal
		cat(mustHex("a1"), kp, mustHex("00")), // trailing byte
		cat(mustHex("bf"), kp, mustHex("ff")), // indefinite map
		cat(mustHex("a1 6170 5f 50"), k[:16], mustHex("50"), k[16:], mustHex("ff")), // indefinite byte string
		cat(mustHex("a1 7f 61 70 ff"), bs(k)),                                       // indefinite text key
		cat(mustHex("a2"), kp, mustHex("6170"), bs(nodeKey(2).AppendTo(nil))),       // duplicate key
		cat(mustHex("a1 6150"), bs(k)),                                              // "P": case-insensitive fallback?
		cat(mustHex("a2"), kp, mustHex("6149 0a")),                                  // "I": 10
		cat(mustHex("a2"), kp, mustHex("617a 0a")),                                  // unknown key
		cat(mustHex("a2"), kp, mustHex("01 0a")),                                    // integer map key
		cat(mustHex("a2"), kp, mustHex("41 69 0a")),                                 // byte-string map key "i"
		cat(mustHex("a1 6170 78 20"), k),                                            // text-string key bytes
		cat(mustHex("a1 6170 c2"), bs(k)),                                           // tagged (bignum) key bytes
		cat(mustHex("a1 6170 d9 d9f7"), bs(k)),                                      // self-described tag
		cat(mustHex("d9 d9f7 a1"), kp),                                              // self-described outer
		cat(mustHex("a1 6170 f6")),                                                  // null key
		cat(mustHex("a1 6170 f7")),                                                  // undefined key
		cat(mustHex("a2"), kp, mustHex("616b f6")),                                  // null disco
		cat(mustHex("a2"), kp, mustHex("6171 f6")),                                  // null psk
		cat(mustHex("a2"), kp, mustHex("6172 f6")),                                  // null region array
		cat(mustHex("a2"), kp, mustHex("6169 f6")),                                  // null region id
		cat(mustHex("a2"), kp, mustHex("6169 f7")),                                  // undefined region id
		cat(mustHex("a2"), kp, mustHex("6169 20")),                                  // -1
		cat(mustHex("a2"), kp, mustHex("6169 3b 7fffffffffffffff")),                 // min int64
		cat(mustHex("a2"), kp, mustHex("6169 3b 8000000000000000")),                 // below min int64
		cat(mustHex("a2"), kp, mustHex("6169 1b 7fffffffffffffff")),                 // max int64
		cat(mustHex("a2"), kp, mustHex("6169 1b 8000000000000000")),                 // above max int64
		cat(mustHex("a2"), kp, mustHex("6169 18 0a")),                               // non-minimal int
		cat(mustHex("a2"), kp, mustHex("6169 f9 4900")),                             // float16 10.0
		cat(mustHex("a2"), kp, mustHex("6169 fb 4024000000000000")),                 // float64 10.0
		cat(mustHex("a2"), kp, mustHex("6169 f5")),                                  // bool
		cat(mustHex("a2"), kp, mustHex("6169 61 31")),                               // text "1"
		cat(mustHex("a2"), kp, mustHex("6169 c1 0a")),                               // tagged epoch int
		cat(mustHex("a2"), kp, mustHex("6169 c2 41 0a")),                            // bignum 10
		cat(mustHex("a2"), kp, mustHex("6169 e0")),                                  // simple(0)
		cat(mustHex("a2"), kp, mustHex("616b"), bs(d)),
		cat(mustHex("a2"), kp, mustHex("6171"), bs(q[:])),
		cat(mustHex("a2"), kp, mustHex("6171"), bs(make([]byte, 32))),                   // zero psk
		cat(mustHex("a2"), kp, mustHex("616b"), bs(make([]byte, 32))),                   // zero disco
		cat(mustHex("a2"), kp, mustHex("6172 80")),                                      // empty regions
		cat(mustHex("a2"), kp, mustHex("6172 9f ff")),                                   // indefinite empty regions
		cat(mustHex("a2"), kp, mustHex("6172 a0")),                                      // map instead of array
		cat(mustHex("a2"), kp, mustHex("6172 81 a0")),                                   // one empty region
		cat(mustHex("a2"), kp, mustHex("6172 81 80")),                                   // region as array
		cat(mustHex("a2"), kp, mustHex("6172 81 f7")),                                   // undefined region
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a0")),                        // one empty node
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 616e 81 a0")),                        // "n" in region
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 614e 61 41")),             // "N" in node
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6168 62 c328")),           // invalid UTF-8
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6168 7f 61 61 61 62 ff")), // indefinite text
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6168 41 61")),             // byte string host
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6178 01")),                // int for bool
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6178 f4")),                // false
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6178 f6")),                // null bool
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6173 1a 80000000")),       // port 2^31
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6173 1b 0000000100000000")),
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6173 3903e7")),          // -1000
		cat(mustHex("a2"), kp, mustHex("6172 81 a2 6169 07 6163 61 78")),              // explicit region id/code
		cat(mustHex("a2"), kp, mustHex("6172 82 a0 a1 6169 01")),                      // implicit id collides
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a2 6169 05 6164 19 01bb")), // node region id
		cat(mustHex("a2"), kp, mustHex("6169 e5")),                                    // simple(5)
		cat(mustHex("a2"), kp, mustHex("6169 f8 ff")),                                 // simple(255)
		cat(mustHex("a2"), kp, mustHex("6169 f8 18")),                                 // reserved two-byte simple
		cat(mustHex("a2"), kp, mustHex("6169 c2 42 0100")),                            // bignum 256
		cat(mustHex("a2"), kp, mustHex("6169 c2 40")),                                 // empty bignum
		cat(mustHex("a2"), kp, mustHex("6169 c2 49 010000000000000000")),              // bignum 2^64
		cat(mustHex("a2"), kp, mustHex("6169 c2 48 8000000000000000")),                // bignum 2^63
		cat(mustHex("a2"), kp, mustHex("6169 c3 41 09")),                              // negative bignum -10
		cat(mustHex("a2"), kp, mustHex("6169 c3 48 7fffffffffffffff")),                // -2^63
		cat(mustHex("a2"), kp, mustHex("6169 c3 48 8000000000000000")),                // below int64
		cat(mustHex("a2"), kp, mustHex("6169 c2 5f 41 0a ff")),                        // indefinite bignum
		cat(mustHex("a2"), kp, mustHex("6169 c2 c2 41 0a")),                           // nested bignum tag
		cat(mustHex("a2"), kp, mustHex("6169 d8 64 0a")),                              // tag 100
		cat(mustHex("a2"), kp, mustHex("6169 c6 0a")),                                 // tag 6
		cat(mustHex("a2"), kp, mustHex("6169 c0 0a")),                                 // tag 0
		cat(mustHex("a1 6170 c0"), bs(k)),                                             // tag 0 on key bytes
		cat(mustHex("a1 6170 d8 40"), bs(k)),                                          // tag 64 on key bytes
		cat(mustHex("a1 6170 d8 18"), bs(k)),                                          // tag 24 on key bytes
		cat(mustHex("a1 c0 6170"), bs(k)),                                             // tagged text map key
		cat(mustHex("a2"), kp, mustHex("6178 e0")),                                    // simple into bool context at top
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6178 e0")),              // simple into bool
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6178 c0 f5")),           // tagged bool
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6168 c0 6161")),         // tagged string
		cat(mustHex("a2"), kp, mustHex("6172 81 c0 a1 614e 81 a0")),                   // tagged region
		cat(mustHex("a2"), kp, mustHex("6172 c0 81 a0")),                              // tagged region array
		cat(mustHex("c0 a1"), kp),                                                     // tagged top level
		cat(mustHex("a2"), kp, mustHex("6175 62 c328")),                               // invalid UTF-8 unknown value
		cat(mustHex("a2"), kp, mustHex("62 c328 00")),                                 // invalid UTF-8 map key
		cat(mustHex("a2"), kp, mustHex("20 0a")),                                      // negative int map key
		cat(mustHex("a2"), kp, mustHex("f93c00 0a")),                                  // float map key
		cat(mustHex("a2"), kp, mustHex("80 0a")),                                      // array map key
		cat(mustHex("a2"), kp, mustHex("a0 0a")),                                      // map map key
		cat(mustHex("a2"), kp, mustHex("f5 0a")),                                      // bool map key
		cat(mustHex("a2"), kp, mustHex("f6 0a")),                                      // null map key
		cat(mustHex("a2"), kp, mustHex("c2 41 01 0a")),                                // bignum map key
		cat(mustHex("a2"), kp, mustHex("1b ffffffffffffffff 0a")),                     // max uint map key
		cat(mustHex("a2"), kp, mustHex("6169 61 31")),                                 // text region id
		cat(mustHex("a2"), kp, mustHex("6169 1b ffffffffffffffff")),                   // max uint
		cat(mustHex("a2"), kp, mustHex("6169 3b ffffffffffffffff")),                   // min nint
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 6169 f6")),                         // null region id in region
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 6152 01")),                         // "R" unknown in region
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e f6")),                         // null nodes
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 6163 f6")),                         // null code
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 6163 60")),                         // empty code
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614d 61 41")),                      // "M" region name
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 6143 61 41")),                      // "C" region code
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a2 6148 6161 6154 6162")),  // "H","T"
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a2 6153 01 6144 02")),      // "S","D"
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6158 f5")),              // "X"
		cat(mustHex("a2"), kp, mustHex("614b"), bs(d)),                                // "K"
		cat(mustHex("a2"), kp, mustHex("6151"), bs(q[:])),                             // "Q"
		cat(mustHex("a2"), kp, mustHex("62 7070 00")),                                 // "pp" unknown
		cat(mustHex("a3"), kp, mustHex("6149 01 6169 02")),                            // "I" then "i"
		cat(mustHex("a3"), kp, mustHex("6169 02 6149 01")),                            // "i" then "I"
		cat(mustHex("a2 6150"), bs(nodeKey(2).AppendTo(nil)), kp),                     // "P" then "p"
		cat(mustHex("a2"), kp, mustHex("6169 1a 00010000 ")),                          // 65536
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6164 1b 7fffffffffffffff")),
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6164 1b 8000000000000000")),
		cat(mustHex("a1 6170 5f ff")),                                          // empty indefinite bytes key
		cat(mustHex("a1 6170 5f 40 5820"), k, mustHex("ff")),                   // indefinite with empty chunk
		cat(mustHex("a1 6170 5f 5f ff ff")),                                    // nested indefinite bytes
		cat(mustHex("a1 6170 5f c0 40 ff")),                                    // tagged chunk
		cat(mustHex("a3"), kp, mustHex("6169 f6 6169 05")),                     // null then value
		cat(mustHex("a3"), kp, mustHex("6169 61 78 6169 05")),                  // bad then good value
		cat(mustHex("a2"), kp, mustHex("63 e284aa"), bs(d)),                    // Kelvin sign for "k"
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 62 c5bf 05")),    // long s for "s"
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 62 c4b1 6161")),  // dotless i
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 62 c4b0 6161")),  // dotted I
		cat(mustHex("a2"), kp, mustHex("6169 d8 64 c2 41 0a")),                 // tag 100 then bignum
		cat(mustHex("a2"), kp, mustHex("6169 c1 fb 4024000000000000")),         // epoch float
		cat(mustHex("a2"), kp, mustHex("6169 c1 61 31")),                       // epoch text
		cat(mustHex("a2"), kp, mustHex("6172 81 d8 64 a1 614e 81 a0")),         // tag 100 region
		cat(mustHex("a2"), kp, mustHex("6172 d8 64 81 a0")),                    // tag 100 regions
		cat(mustHex("d8 64 a1"), kp),                                           // tag 100 top
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6178 d8 64 f5")), // tag 100 bool
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6168 c1 6161")),  // epoch tag string
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6168 c2 41 61")), // bignum string
		cat(mustHex("a1 6170 c1"), bs(k)),                                      // epoch key bytes
		cat(mustHex("a2"), kp, mustHex("d8 64 6169 0a")),                       // tag 100 map key
		cat(mustHex("a2"), kp, mustHex("6169 f4")),                             // false region id
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6178 f7")),       // undefined bool
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6168 f7")),       // undefined string
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6168 e0")),       // simple string
		cat(mustHex("a2"), kp, mustHex("6172 81 a1 614e 81 a1 6173 e5")),       // simple port
		cat(mustHex("a1 6170 e0")),                                             // simple key bytes
		cat(mustHex("a2"), kp, mustHex("6172 e0")),                             // simple regions
		cat(mustHex("e0")), // simple top
		cat(mustHex("f7")), // undefined top
		cat(mustHex("a2"), kp, mustHex("6172 81 e0")),               // simple region
		cat(mustHex("a2"), kp, mustHex("6172 9b 0000000000020001")), // huge array header
	}
	// Nesting depth around fxamacker's default limit of 32.
	for _, depth := range []int{30, 31, 32, 33} {
		inner := mustHex("00")
		for range depth {
			inner = append(mustHex("81"), inner...)
		}
		cases = append(cases, cat(mustHex("a2"), kp, mustHex("617a"), inner))
	}
	// Nested tags and maps near the limit.
	for _, depth := range []int{30, 31, 32} {
		inner := mustHex("00")
		for range depth {
			inner = append(mustHex("c0"), inner...)
		}
		cases = append(cases, cat(mustHex("a2"), kp, mustHex("617a"), inner))
		inner = mustHex("00")
		for range depth {
			inner = append(mustHex("a1 00"), inner...)
		}
		cases = append(cases, cat(mustHex("a2"), kp, mustHex("617a"), inner))
	}
	// Unknown keys carrying every major type.
	for _, v := range []string{"40", "60", "80", "a0", "c0 00", "f9 3c00", "fa 3f800000", "f8 20", "5f ff", "9f ff", "bf ff"} {
		cases = append(cases, cat(mustHex("a2"), kp, mustHex("6175"), mustHex(v)))
	}
	// Truncated headers and lengths.
	for _, v := range []string{"18", "19 00", "1a 0000", "1b 00000000", "58", "59 00", "78 05 6161", "9a 00010000", "ba 00010000", "1c", "fc", "ff", "5f 00 ff", "7f 41 61 ff"} {
		cases = append(cases, cat(mustHex("a2"), kp, mustHex("6175"), mustHex(v)))
	}
	return cases
}

func addrSection() {
	fmt.Fprintln(out, "# addr: input-hex|err or ok;description;reencoded")
	seen := map[string]bool{}
	emit := func(a tailcat.Addr) {
		if seen[string(a)] {
			return
		}
		seen[string(a)] = true
		fmt.Fprintf(out, "%s|%s\n", hx(string(a)), addrResult(a))
	}
	var valid []tailcat.Addr
	for _, ci := range validConnInfos() {
		valid = append(valid, ci.Addr())
	}
	// Upstream TestAddr golden encodings.
	valid = append(valid, "tcoWFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHw",
		"tcomFwWCAAAQIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAH2FpCg")
	for _, a := range valid {
		emit(a)
	}
	for _, b := range rawCases() {
		emit(fromCBOR(b))
	}
	// Upstream malformed-key and null tests.
	pub := nodeKey(1).AppendTo(nil)
	for _, n := range []int{31, 33, 0} {
		emit(fromCBOR(mustCBOR(map[string][]byte{"p": make([]byte, n)})))
		emit(fromCBOR(mustCBOR(map[string][]byte{"p": pub, "k": make([]byte, n)})))
		emit(fromCBOR(mustCBOR(map[string][]byte{"p": pub, "q": make([]byte, n)})))
	}
	emit(fromCBOR(mustCBOR(map[string]any{"p": pub, "r": []any{nil}})))
	emit(fromCBOR(mustCBOR(map[string]any{"p": pub, "r": []any{map[string]any{"i": 1, "N": []any{nil}}}})))

	// Text-level forms.
	base := string(valid[5])
	for _, s := range []string{
		"", "t", "tc", "TC" + base[2:], "tC" + base[2:], " " + base, base + " ", base + "=", base + "==",
		base[:len(base)-1], base + "\n", base[:10] + "\n" + base[10:], base[:10] + "\r\n" + base[10:],
		base[:10] + "+" + base[11:], base[:10] + "/" + base[11:], base[:10] + "*" + base[11:],
		"tc" + base64.StdEncoding.EncodeToString(mustHex("a1617058")),
		strings.Replace(base, "tc", "xx", 1),
	} {
		emit(tailcat.Addr(s))
	}
	// Non-canonical trailing base64 bits.
	for _, a := range valid[:4] {
		s := string(a)
		last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", s[len(s)-1])
		alpha := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		emit(tailcat.Addr(s[:len(s)-1] + string(alpha[(last+1)%64])))
	}

	// Deterministic mutations of valid encodings.
	rng := rand.New(rand.NewPCG(19, 2))
	for i := 0; i < 2400; i++ {
		src := valid[rng.IntN(len(valid))]
		b, _ := base64.RawURLEncoding.DecodeString(string(src[2:]))
		b = append([]byte(nil), b...)
		switch rng.IntN(5) {
		case 0:
			b = b[:rng.IntN(len(b)+1)]
		case 1:
			b[rng.IntN(len(b))] ^= byte(1 << rng.IntN(8))
		case 2:
			j := rng.IntN(len(b) + 1)
			b = append(b[:j], append([]byte{byte(rng.IntN(256))}, b[j:]...)...)
		case 3:
			j := rng.IntN(len(b))
			b = append(b[:j], b[j+1:]...)
		case 4:
			b[rng.IntN(len(b))] = byte(rng.IntN(256))
		}
		emit(fromCBOR(b))
	}

	// Hybrid handshake addresses (aaf4a7d TestAddrHybrid and
	// TestParseAddrMalformedHybrid), after the classic rows so those stay put.
	hybrid := []tailcat.Addr{
		(&tailcat.ConnInfo{ServerPublic: nodeKey(12), ServerDiscoPublic: discoKey(12), PresharedKey: psk(12).ForHybrid(), Hybrid: true, RegionID: 10}).Addr(),
		(&tailcat.ConnInfo{ServerPublic: nodeKey(13), ServerDiscoPublic: discoKey(13), Hybrid: true, RegionID: 10}).Addr(),
		// Addr encodes only the first 128 bits of a hybrid key.
		(&tailcat.ConnInfo{ServerPublic: nodeKey(14), PresharedKey: psk(14), Hybrid: true, Region: validConnInfos()[6].Region}).Addr(),
	}
	for _, a := range hybrid {
		emit(a)
	}
	hybridKey := psk(3)
	for _, fields := range []map[string]any{
		{"p": pub, "y": true, "q": make([]byte, 32)},
		{"p": pub, "q": make([]byte, 16)},
		{"p": pub, "y": true, "q": make([]byte, 15)},
		{"p": pub, "y": true, "q": make([]byte, 17)},
		{"p": pub, "y": true, "q": []byte{}},
		{"p": pub, "y": true, "q": nil},
		{"p": pub, "y": false, "q": make([]byte, 16)},
		{"p": pub, "y": false, "q": make([]byte, 32)},
		{"p": pub, "y": nil, "q": make([]byte, 32)},
		{"p": pub, "y": 1, "q": make([]byte, 16)},
		{"p": pub, "y": "true"},
		{"p": pub, "Y": true, "q": make([]byte, 16)},
		{"p": pub, "y": true, "q": hybridKey[:16]},
	} {
		emit(fromCBOR(mustCBOR(fields)))
	}
	rng = rand.New(rand.NewPCG(20, 3))
	for i := 0; i < 300; i++ {
		src := hybrid[rng.IntN(len(hybrid))]
		b, _ := base64.RawURLEncoding.DecodeString(string(src[2:]))
		b = append([]byte(nil), b...)
		switch rng.IntN(3) {
		case 0:
			b[rng.IntN(len(b))] ^= byte(1 << rng.IntN(8))
		case 1:
			b = b[:rng.IntN(len(b)+1)]
		case 2:
			b[rng.IntN(len(b))] = byte(rng.IntN(256))
		}
		emit(fromCBOR(b))
	}
}

func keySection() {
	fmt.Fprintln(out, "# keys: node-private-hex|node-public-hex|disco-public-hex")
	raws := [][32]byte{{0: 1}, {31: 0xff}}
	var all [32]byte
	for i := range all {
		all[i] = 0xff
	}
	raws = append(raws, all)
	rng := rand.New(rand.NewPCG(19, 5))
	for range 16 {
		var r [32]byte
		for i := range r {
			r[i] = byte(rng.IntN(256))
		}
		raws = append(raws, r)
	}
	for _, r := range raws {
		priv := key.NodePrivateFromRaw32(mem.B(r[:]))
		dp := tailcat.DiscoPublicForNode(priv)
		fmt.Fprintf(out, "%x|%x|%x\n", r[:], priv.Public().AppendTo(nil), dp.AppendTo(nil))
	}
}

func meowSection() {
	fmt.Fprintln(out, "# meow: packet-hex|is-meow|is-meowed|parse (err or node-hex;disco-hex)")
	n := nodeKey(3).NodePublic
	d := discoKey(3).DiscoPublic
	ping := tailcat.EncodeMeowPing(n, d)
	cases := [][]byte{nil, []byte("meo"), []byte("meow"), tailcat.EncodeMeowed(), ping,
		append(append([]byte(nil), ping...), 1, 2, 3), ping[:len(ping)-1],
		append(append([]byte(nil), tailcat.EncodeMeowed()...), 9), []byte("meow\x03"), []byte("Meow\x01"),
		append([]byte("meow\x02"), ping[5:]...),
		append(append([]byte("meow\x01"), n.AppendTo(nil)...), make([]byte, 32)...),
		append(append([]byte("meow\x01"), make([]byte, 32)...), d.AppendTo(nil)...),
		{0x01, 0, 0, 0}, []byte("TS\xf0\x9f\x92\xac")}
	for _, c := range cases {
		parsed := "err"
		if tailcat.IsMeowPacket(c) {
			if nk, dk, ok := tailcat.ParseMeowPing(c); ok {
				parsed = fmt.Sprintf("%x;%x", nk.AppendTo(nil), dk.AppendTo(nil))
			}
		}
		fmt.Fprintf(out, "%x|%t|%t|%s\n", c, tailcat.IsMeowPacket(c), tailcat.IsMeowedPacket(c), parsed)
	}
}

func pskSection() {
	fmt.Fprintln(out, "# psk-text: input-hex|err or key-hex")
	good := "psk:" + hex.EncodeToString(func() []byte { p := psk(9); return p[:] }())
	for _, s := range []string{good, strings.ToUpper(good), "psk:" + strings.ToUpper(good[4:]), good[:len(good)-1], good + "0",
		"PSK:" + good[4:], "psk:" + strings.Repeat("0", 64), "psk:" + strings.Repeat("g", 64), "", "psk:", good[4:]} {
		var p tailcat.PresharedKey
		if err := p.UnmarshalText([]byte(s)); err != nil {
			fmt.Fprintf(out, "%s|err\n", hx(s))
		} else {
			fmt.Fprintf(out, "%s|%x\n", hx(s), p[:])
		}
	}
}

// identitySection records the JSON form of persisted identities
// (tailcat.PrivateKey), which the CLI saves to disk.
func identitySection() {
	fmt.Fprintln(out, "# identity: json-hex|err or description;canonical-json-hex")
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(200 - i)
	}
	priv := key.NodePrivateFromRaw32(mem.B(raw[:]))
	pk := tailcat.PrivateKey{Private: priv}
	pk.Public = tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: priv.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(priv),
		PresharedKey:      psk(7),
		RegionID:          -1,
	}
	j, _ := json.Marshal(pk)
	withRegion := pk
	withRegion.Public.RegionID = 0
	withRegion.Public.Region = validConnInfos()[6].Region
	j2, _ := json.Marshal(withRegion)
	noPSK := pk
	noPSK.Public.PresharedKey = tailcat.PresharedKey{}
	noPSK.Public.ServerDiscoPublic = tailcat.DiscoPublic{}
	j3, _ := json.Marshal(noPSK)
	inputs := []string{string(j), string(j2), string(j3), "{}", "null", "[]", `{"Private":"privkey:00"}`,
		strings.Replace(string(j), `"RegionID":-1`, `"RegionID":-1,"Unknown":true`, 1),
		strings.Replace(string(j), "privkey:", "nodekey:", 1),
		strings.Replace(string(j), `"PresharedKey":"psk:`, `"PresharedKey":"PSK:`, 1),
		strings.Replace(string(j), `"Private"`, `"private"`, 1),
	}
	for _, s := range inputs {
		var back tailcat.PrivateKey
		if err := json.Unmarshal([]byte(s), &back); err != nil {
			fmt.Fprintf(out, "%s|err\n", hx(s))
			continue
		}
		again, _ := json.Marshal(back)
		fmt.Fprintf(out, "%s|ok;%s;%s;%s\n", hx(s), must(back.Private.MarshalText()), describe(back.Public), hx(string(again)))
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
