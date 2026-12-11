// Command blockingderper serves DERP over TLS with derpserver's WebSocket
// support, like cmd/derper, optionally refusing "Upgrade: DERP" as some
// TLS-intercepting proxies do (tailscale.com feature/derpwebsocket's test
// server). It logs every upgrade request for the Tailcat proxy interop.
package main

import (
	"flag"
	"log"
	"net/http"
	"strings"

	"tailscale.com/derp/derpserver"
	"tailscale.com/types/key"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "TLS listen address")
	certFile := flag.String("cert", "", "certificate PEM")
	keyFile := flag.String("key", "", "private key PEM")
	blockDERP := flag.Bool("block-derp", false, `refuse "Upgrade: DERP"`)
	flag.Parse()
	log.SetFlags(log.Lmicroseconds)
	s := derpserver.New(key.NewNode(), log.Printf)
	defer s.Close()
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "derp") {
			log.Printf("upgrade derp blocked=%v", *blockDERP)
			if *blockDERP {
				http.Error(w, "DERP upgrade blocked", http.StatusForbidden)
				return
			}
		}
		derpserver.Handler(s).ServeHTTP(w, r)
	})
	ws := derpserver.AddWebSocketSupport(s, base)
	mux := http.NewServeMux()
	mux.Handle("/derp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			log.Printf("upgrade websocket protocol=%q", r.Header.Get("Sec-Websocket-Protocol"))
		}
		ws.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/derp/latency-check", func(w http.ResponseWriter, r *http.Request) {})
	log.Fatal((&http.Server{Addr: *listen, Handler: mux}).ListenAndServeTLS(*certFile, *keyFile))
}
