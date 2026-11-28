//go:build linux

// Command spike is the throwaway P0.4 enforcement prototype's userspace half.
//
//	spike listen  -tcp :15001 -dns :15053   print each redirected TCP connection's
//	                                        original destination and each DNS query
//	spike dial    -mark 0xb0e ADDR          connect to ADDR with a socket mark, the
//	                                        way ingress delivery will
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const soOriginalDst = 80 // SO_ORIGINAL_DST, linux/netfilter_ipv4.h

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: spike listen|dial ...")
	}
	switch os.Args[1] {
	case "listen":
		listen(os.Args[2:])
	case "dial":
		dial(os.Args[2:])
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func listen(args []string) {
	fs := flag.NewFlagSet("listen", flag.ExitOnError)
	tcpAddr := fs.String("tcp", ":15001", "redirected TCP listener")
	dnsAddr := fs.String("dns", ":15053", "DNS listener (UDP and TCP)")
	_ = fs.Parse(args)
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	ln, err := net.Listen("tcp4", *tcpAddr)
	if err != nil {
		log.Fatal(err)
	}
	go serveDNSUDP(*dnsAddr)
	go serveDNSTCP(*dnsAddr)
	log.Printf("listening tcp=%s dns=%s", *tcpAddr, *dnsAddr)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Print(err)
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			dst, err := originalDst(c.(*net.TCPConn))
			if err != nil {
				log.Printf("TCP from=%s origdst=ERROR(%v)", c.RemoteAddr(), err)
				return
			}
			log.Printf("TCP from=%s origdst=%s", c.RemoteAddr(), dst)
			fmt.Fprintf(c, "SPIKE origdst=%s\n", dst)
		}(c)
	}
}

func originalDst(c *net.TCPConn) (string, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return "", err
	}
	var addr syscall.RawSockaddrInet4
	var serr error
	err = rc.Control(func(fd uintptr) {
		size := uint32(unsafe.Sizeof(addr))
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_IP, soOriginalDst,
			uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)), 0)
		if e != 0 {
			serr = e
		}
	})
	if err != nil {
		return "", err
	}
	if serr != nil {
		return "", serr
	}
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&addr.Port))[:])
	return fmt.Sprintf("%s:%d", net.IP(addr.Addr[:]), port), nil
}

// qname extracts the first question's name from a DNS message.
func qname(msg []byte) string {
	if len(msg) < 13 {
		return "?"
	}
	var labels []string
	for i := 12; i < len(msg) && msg[i] != 0; {
		n := int(msg[i])
		if i+1+n > len(msg) {
			return "?"
		}
		labels = append(labels, string(msg[i+1:i+1+n]))
		i += 1 + n
	}
	return strings.Join(labels, ".")
}

// refuse answers a DNS query with REFUSED, so clients fail fast.
func refuse(msg []byte) []byte {
	if len(msg) < 12 {
		return nil
	}
	out := append([]byte(nil), msg...)
	out[2] |= 0x80               // QR
	out[3] = (out[3] & 0xf0) | 5 // RCODE=REFUSED
	return out
}

func serveDNSUDP(addr string) {
	pc, err := net.ListenPacket("udp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		log.Printf("DNS/udp from=%s qname=%s", from, qname(buf[:n]))
		if r := refuse(buf[:n]); r != nil {
			_, _ = pc.WriteTo(r, from)
		}
	}
}

func serveDNSTCP(addr string) {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var l [2]byte
			if _, err := c.Read(l[:]); err != nil {
				return
			}
			msg := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := c.Read(msg); err != nil {
				return
			}
			log.Printf("DNS/tcp from=%s qname=%s", c.RemoteAddr(), qname(msg))
			if r := refuse(msg); r != nil {
				binary.BigEndian.PutUint16(l[:], uint16(len(r)))
				_, _ = c.Write(append(l[:], r...))
			}
		}(c)
	}
}

func dial(args []string) {
	fs := flag.NewFlagSet("dial", flag.ExitOnError)
	mark := fs.Uint("mark", 0, "SO_MARK for the socket (0: none)")
	_ = fs.Parse(args)
	d := net.Dialer{Timeout: 3 * time.Second}
	if *mark != 0 {
		d.Control = func(_, _ string, rc syscall.RawConn) error {
			var serr error
			err := rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(*mark))
			})
			if err != nil {
				return err
			}
			return serr
		}
	}
	c, err := d.Dial("tcp4", fs.Arg(0))
	if err != nil {
		fmt.Println("dial failed:", err)
		os.Exit(1)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, _ := c.Read(buf)
	fmt.Printf("dial ok: %q\n", buf[:n])
}
