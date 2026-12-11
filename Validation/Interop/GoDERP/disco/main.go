// Development-only oracle using the unchanged, pinned tailscale.com/disco package.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"tailscale.com/disco"
)

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 262144)
	for scanner.Scan() {
		b, err := hex.DecodeString(scanner.Text())
		if err != nil {
			panic(err)
		}
		m, err := disco.Parse(b)
		if err != nil {
			fmt.Println("error")
			continue
		}
		switch p := m.(type) {
		case *disco.Ping:
			fmt.Printf("ping,%x,%x,%d\n", p.TxID, p.NodeKey.AppendTo(nil), p.Padding)
		case *disco.Pong:
			fmt.Printf("pong,%x,%x,%d\n", p.TxID, p.Src.Addr().As16(), p.Src.Port())
		case *disco.CallMeMaybe:
			fmt.Printf("cmm,%x\n", p.AppendMarshal(nil)[2:])
		default:
			fmt.Println("unsupported")
		}
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
}
