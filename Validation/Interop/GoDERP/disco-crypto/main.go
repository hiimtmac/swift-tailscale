// Pinned Go Disco crypto oracle; no networking/runtime discovery policy is implemented here.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"go4.org/mem"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"tailscale.com/disco"
	"tailscale.com/types/key"
)

func unhex(s string) []byte {
	if s == "-" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
func hextext(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}
func replyPacket(packet []byte, private key.DiscoPrivate) string {
	if len(packet) < 78 || string(packet[:6]) != disco.Magic {
		return "error:wrapper"
	}
	peer := key.DiscoPublicFromRaw32(mem.B(packet[6:38]))
	if peer.IsZero() {
		return "error:zero-key"
	}
	shared := private.Shared(peer)
	plaintext, ok := shared.Open(packet[38:])
	if !ok {
		return "error:authentication"
	}
	message, err := disco.Parse(plaintext)
	if err != nil {
		return "error:body"
	}
	reply := append([]byte(disco.Magic), private.Public().AppendTo(nil)...)
	reply = append(reply, shared.Seal(message.AppendMarshal(nil))...)
	return hextext(reply)
}
func main() {
	live := key.NewDisco()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 262144)
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if f[0] == "live" {
			fmt.Println(hextext(live.Public().AppendTo(nil)))
			continue
		}
		if f[0] == "reply" {
			fmt.Println(replyPacket(unhex(f[1]), live))
			continue
		}
		sk := (*[32]byte)(unhex(f[1]))
		var pub [32]byte
		curve25519.ScalarBaseMult(&pub, sk)
		switch f[0] {
		case "seal":
			peer := (*[32]byte)(unhex(f[2]))
			nonce := (*[24]byte)(unhex(f[3]))
			packet := append([]byte(disco.Magic), pub[:]...)
			packet = append(packet, nonce[:]...)
			packet = box.Seal(packet, unhex(f[4]), nonce, peer, sk)
			fmt.Println(hextext(packet))
		case "open":
			packet := unhex(f[2])
			if len(packet) < 78 || string(packet[:6]) != disco.Magic {
				fmt.Println("error:wrapper")
				continue
			}
			plaintext, ok := box.Open(nil, packet[62:], (*[24]byte)(packet[38:62]), (*[32]byte)(packet[6:38]), sk)
			if !ok {
				fmt.Println("error:authentication")
				continue
			}
			fmt.Println(hextext(plaintext))
		case "public":
			fmt.Println(hextext(pub[:]))
		default:
			panic("unknown operation")
		}
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
}
