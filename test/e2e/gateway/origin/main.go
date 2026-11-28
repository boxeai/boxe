// Command origin is the deterministic upstream of the Egress Gateway
// end-to-end test (test/e2e/gateway_test.go). It answers as -name on three
// listeners:
//
//	:8443  HTTPS (certificate from -cert/-key): JSON echo of the request
//	:8080  cleartext HTTP: the same echo
//	:9443  raw TLS (same certificate): "hello from <name> sni=<sni>" then an
//	       echo of every line, for passthrough
//
// The echo names the origin, the Host it received, the path, whether it came
// over TLS, and the X-Request-Id it saw (the gateway removes the Guest's).
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"
)

func main() {
	name := flag.String("name", "origin", "name to answer as")
	cert := flag.String("cert", "/etc/origin/tls.crt", "certificate")
	key := flag.String("key", "/etc/origin/tls.key", "key")
	flag.Parse()
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatal(err)
	}
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"origin": *name, "host": r.Host, "path": r.URL.Path, "tls": r.TLS != nil,
			"x_request_id": r.Header.Get("X-Request-Id"), "proto": r.Proto,
		})
	})
	go func() {
		s := &http.Server{Addr: ":8080", Handler: echo, ReadHeaderTimeout: 10 * time.Second}
		log.Fatal(s.ListenAndServe())
	}()
	go func() {
		s := &http.Server{Addr: ":8443", Handler: echo, ReadHeaderTimeout: 10 * time.Second,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}}
		log.Fatal(s.ListenAndServeTLS("", ""))
	}()
	ln, err := tls.Listen("tcp", ":9443", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("origin %s serving", *name)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func(c net.Conn) {
			defer c.Close()
			tc := c.(*tls.Conn)
			if err := tc.Handshake(); err != nil {
				return
			}
			fmt.Fprintf(c, "hello from %s sni=%s\n", *name, tc.ConnectionState().ServerName)
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				fmt.Fprintf(c, "echo: %s\n", sc.Text())
			}
		}(c)
	}
}
