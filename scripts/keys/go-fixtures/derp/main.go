// Independent NaCl box vectors using the existing pinned Go crypto dependency.
package main

import (
	"fmt"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

func main() {
	var alice, bob, alicePublic, bobPublic [32]byte
	for i := range alice {
		alice[i] = 1
		bob[i] = 2
	}
	curve25519.ScalarBaseMult(&alicePublic, &alice)
	curve25519.ScalarBaseMult(&bobPublic, &bob)
	cases := []string{
		"", "hello DERP", `{"CanAckPings":false,"version":2}`,
		`{"version":2,"tokenBucketBytesPerSecond":65536,"tokenBucketBytesBurst":131072}`,
		`{"version":99,"TokenBucketBytesPerSecond":2147483648,"TokenBucketBytesBurst":-4}`,
		`{}`, `null`, `{"version":"bad"}`, `not JSON`, `{}{}`,
	}
	for i, message := range cases {
		var nonce [24]byte
		for j := range nonce {
			nonce[j] = byte(i)
		}
		ciphertext := box.Seal(nil, []byte(message), &nonce, &bobPublic, &alice)
		plain, ok := box.Open(nil, ciphertext, &nonce, &alicePublic, &bob)
		if !ok || string(plain) != message {
			panic("vector did not open")
		}
		encoded := fmt.Sprintf("%x", message)
		if encoded == "" {
			encoded = "-"
		}
		fmt.Printf("%x %x %x %s %x\n", alicePublic, bobPublic, nonce, encoded, ciphertext)
	}
}
