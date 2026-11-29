// Command h2probe sends one HTTP/2 request from inside a Sandbox (P2.2 e2e,
// test/e2e/routes_test.go) with a :path taken byte for byte from its
// argument, and prints one JSON line: the response status and
// boxe-deny-reason, or how the stream ended (RST_STREAM, GOAWAY, close).
//
//	h2probe tls|h2c HOST METHOD PATH
//
// tls dials 203.0.113.10:443 with ALPN h2, trusting /trust/mitm.pem; h2c
// dials 203.0.113.10:80 with prior knowledge. PATH may hold \xNN escapes.
// The Tunnel carries every TCP connection to the gateway, which dials by
// name.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const dial = "203.0.113.10"

type result struct {
	Status   int    `json:"status"`
	Reason   string `json:"reason"`
	Body     string `json:"body"`
	RST      string `json:"rst,omitempty"`
	GoAway   string `json:"goaway,omitempty"`
	Error    string `json:"error,omitempty"`
	Protocol string `json:"protocol"`
}

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: h2probe tls|h2c HOST METHOD PATH")
		os.Exit(2)
	}
	mode, host, method, path := os.Args[1], os.Args[2], os.Args[3], unescape(os.Args[4])
	r := probe(mode, host, method, path)
	b, _ := json.Marshal(r)
	fmt.Println(string(b))
}

func unescape(s string) string {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				out = append(out, byte(n))
				i += 3
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

func probe(mode, host, method, path string) (r result) {
	var conn net.Conn
	var err error
	switch mode {
	case "tls":
		pem, rerr := os.ReadFile("/trust/mitm.pem")
		if rerr != nil {
			return result{Error: rerr.Error()}
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		tc, derr := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", dial+":443",
			&tls.Config{ServerName: host, RootCAs: pool, NextProtos: []string{"h2"}})
		if derr != nil {
			return result{Error: derr.Error()}
		}
		r.Protocol = tc.ConnectionState().NegotiatedProtocol
		if r.Protocol != "h2" {
			tc.Close()
			r.Error = "ALPN did not select h2"
			return r
		}
		conn = tc
	case "h2c":
		conn, err = net.DialTimeout("tcp", dial+":80", 15*time.Second)
		if err != nil {
			return result{Error: err.Error()}
		}
		r.Protocol = "h2c"
	default:
		return result{Error: "unknown mode " + mode}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		r.Error = err.Error()
		return r
	}
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(); err != nil {
		r.Error = err.Error()
		return r
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	scheme := "https"
	if mode == "h2c" {
		scheme = "http"
	}
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: method}, {Name: ":scheme", Value: scheme},
		{Name: ":authority", Value: host}, {Name: ":path", Value: path},
		{Name: "user-agent", Value: "boxe-e2e-h2"},
	} {
		_ = enc.WriteField(f)
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		r.Error = err.Error()
		return r
	}
	var body bytes.Buffer
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			if r.Status == 0 && r.RST == "" && r.GoAway == "" {
				r.Error = err.Error()
			}
			return r
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		case *http2.MetaHeadersFrame:
			if f.StreamID != 1 {
				continue
			}
			for _, h := range f.Fields {
				switch strings.ToLower(h.Name) {
				case ":status":
					r.Status, _ = strconv.Atoi(h.Value)
				case "boxe-deny-reason":
					r.Reason = h.Value
				}
			}
			if f.StreamEnded() {
				return r
			}
		case *http2.DataFrame:
			if f.StreamID == 1 {
				if body.Len() < 200 {
					body.Write(f.Data())
				}
				r.Body = body.String()
				if f.StreamEnded() {
					return r
				}
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == 1 {
				r.RST = f.ErrCode.String()
				return r
			}
		case *http2.GoAwayFrame:
			r.GoAway = f.ErrCode.String()
			if f.LastStreamID < 1 {
				return r
			}
		}
	}
}
