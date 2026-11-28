package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/websocket"
)

// The test origins. One HTTP handler serves api.test over TLS (:443) and
// plain.test in the clear (:80); pass.test is a raw TLS echo on :443 too, told
// apart by SNI, so passthrough is visible: the client sees the origin's own
// certificate, not a minted one.
func runUpstream(args []string) {
	fs := flag.NewFlagSet("upstream", flag.ExitOnError)
	dir := fs.String("pki", "run", "PKI directory")
	_ = fs.Parse(args)
	cert := loadPair(*dir, "origin")

	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		fl := w.(http.Flusher)
		for i := 1; i <= 5; i++ {
			fmt.Fprintf(w, "data: event %d at %s\n\n", i, time.Now().Format("15:04:05.000"))
			fl.Flush()
			time.Sleep(700 * time.Millisecond)
		}
	})
	mux.Handle("/ws", websocket.Handler(func(c *websocket.Conn) {
		for {
			var msg string
			if err := websocket.Message.Receive(c, &msg); err != nil {
				return
			}
			_ = websocket.Message.Send(c, "echo: "+msg)
		}
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"origin": "api.test/plain.test handler", "tls": r.TLS != nil, "host": r.Host,
			"method": r.Method, "path": r.URL.Path, "body_bytes": len(body),
			"authorization": r.Header.Get("authorization"), "x-spike-identity": r.Header.Get("x-spike-identity"),
			"x-spike-body-sha256": r.Header.Get("x-spike-body-sha256"),
		})
	})

	srv := &http.Server{Handler: mux}
	go func() { log.Printf("HTTP :80"); must(http.ListenAndServe(":80", mux)) }()

	tcfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}}
	ln, err := net.Listen("tcp", ":443")
	must(err)
	log.Printf("TLS :443 (api.test via HTTP, pass.test via raw echo)")
	httpConns := make(chan net.Conn)
	go func() { must(srv.Serve(&chanListener{ch: httpConns, addr: ln.Addr()})) }()
	for {
		raw, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(raw net.Conn) {
			c := tls.Server(raw, tcfg)
			if err := c.Handshake(); err != nil {
				log.Printf("TLS handshake from %s: %v", raw.RemoteAddr(), err)
				raw.Close()
				return
			}
			sni := c.ConnectionState().ServerName
			log.Printf("TLS from %s sni=%q", raw.RemoteAddr(), sni)
			if sni == "pass.test" {
				defer c.Close()
				fmt.Fprintf(c, "hello from pass.test origin (raw TLS, origin certificate)\n")
				buf := make([]byte, 1024)
				n, _ := c.Read(buf)
				fmt.Fprintf(c, "echo: %s", buf[:n])
				return
			}
			httpConns <- c
		}(raw)
	}
}

type chanListener struct {
	ch   chan net.Conn
	addr net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) { return <-l.ch, nil }
func (l *chanListener) Close() error              { return nil }
func (l *chanListener) Addr() net.Addr            { return l.addr }
