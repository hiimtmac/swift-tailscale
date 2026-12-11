// Development-only oracle. Uses the unchanged pinned Go STUN package.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"tailscale.com/net/stun"
)

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 262144)
	for scanner.Scan() {
		request := strings.HasPrefix(scanner.Text(), "request:")
		b, err := hex.DecodeString(strings.TrimPrefix(scanner.Text(), "request:"))
		if err != nil {
			panic(err)
		}
		if request {
			if len(b) != 12 {
				panic("invalid transaction ID")
			}
			var tx stun.TxID
			copy(tx[:], b)
			fmt.Printf("%x\n", stun.Request(tx))
			continue
		}
		tx, addr, err := stun.ParseResponse(b)
		if err != nil {
			fmt.Println("error")
		} else {
			fmt.Printf("%x,%s\n", tx, addr)
		}
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
}
