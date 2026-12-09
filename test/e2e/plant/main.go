//go:build linux

// plant runs on a kind node, for the tests that plant rules around table
// inet boxe from the node (TestNodeTamper, TestIngressDelivery): a receiver
// that shows whether anything from a Sandbox got through, and a connection
// to a Guest that carries the ingress-delivery mark, as boxe-node's
// delivery sockets do.
//
//	plant udprecv ADDR SECONDS          prints each datagram that arrives
//	plant tcpserve ADDR SECONDS TEXT    prints each connection and its first
//	                                    line, answers TEXT
//	plant dialmark ADDR SECONDS         connects with the mark, prints
//	                                    "connected", holds the connection
//	plant inject DEV DSTMAC SRC DST PORT TEXT COUNT
//	                                    sends COUNT Ethernet frames out of
//	                                    DEV to DSTMAC, each a UDP datagram
//	                                    TEXT from SRC to DST:PORT, through
//	                                    a packet socket: no route and no
//	                                    netfilter hook sees them
package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/boxeai/boxe/internal/enforce"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "plant:", err)
		os.Exit(1)
	}
}

// inject sends count frames out of dev (see the package comment).
func inject(dev, dstMAC, src, dst, port, text, count string) error {
	l, err := net.InterfaceByName(dev)
	if err != nil {
		return err
	}
	mac, err := net.ParseMAC(dstMAC)
	if err != nil {
		return err
	}
	from, to := net.ParseIP(src).To4(), net.ParseIP(dst).To4()
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || from == nil || to == nil {
		return fmt.Errorf("inject: bad address or port (%v)", err)
	}
	n, err := strconv.Atoi(count)
	if err != nil {
		return err
	}
	udp := make([]byte, 8, 8+len(text))
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], uint16(p))
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(text)))
	udp = append(udp, text...)
	ip := []byte{0x45, 0, 0, 0, 0, 1, 0, 0, 64, unix.IPPROTO_UDP, 0, 0}
	ip = append(append(ip, from...), to...)
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)+len(udp)))
	var sum uint32
	for i := 0; i < len(ip); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	frame := append(append([]byte{}, mac...), l.HardwareAddr...)
	if len(l.HardwareAddr) != 6 {
		return fmt.Errorf("inject: %s has no Ethernet address", dev)
	}
	frame = append(append(append(frame, 0x08, 0x00), ip...), udp...)
	proto := binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for i := 0; i < n; i++ {
		if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Ifindex: l.Index, Protocol: proto}); err != nil {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Println("sent", n)
	return nil
}

func run(args []string) error {
	if len(args) == 8 && args[0] == "inject" {
		return inject(args[1], args[2], args[3], args[4], args[5], args[6], args[7])
	}
	if len(args) < 3 {
		return fmt.Errorf("usage: plant udprecv|tcpserve|dialmark ADDR SECONDS [TEXT]")
	}
	secs, err := strconv.Atoi(args[2])
	if err != nil {
		return err
	}
	until := time.Now().Add(time.Duration(secs) * time.Second)
	switch args[0] {
	case "udprecv":
		pc, err := net.ListenPacket("udp4", args[1])
		if err != nil {
			return err
		}
		defer pc.Close()
		fmt.Println("listening")
		_ = pc.SetDeadline(until)
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return nil
			}
			fmt.Printf("datagram from %s: %q\n", from, buf[:n])
		}
	case "tcpserve":
		if len(args) < 4 {
			return fmt.Errorf("tcpserve needs TEXT")
		}
		ln, err := net.Listen("tcp4", args[1])
		if err != nil {
			return err
		}
		defer ln.Close()
		fmt.Println("listening")
		_ = ln.(*net.TCPListener).SetDeadline(until)
		for {
			c, err := ln.Accept()
			if err != nil {
				return nil
			}
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			l, _ := bufio.NewReader(c).ReadString('\n')
			fmt.Printf("connection from %s: %q\n", c.RemoteAddr(), l)
			_, _ = c.Write([]byte(args[3]))
			_ = c.Close()
		}
	case "dialmark":
		d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
			var serr error
			if err := rc.Control(func(fd uintptr) {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, enforce.IngressDeliveryMark)
			}); err != nil {
				return err
			}
			return serr
		}}
		c, err := d.Dial("tcp4", args[1])
		if err != nil {
			return err
		}
		defer c.Close()
		fmt.Println("connected")
		time.Sleep(time.Until(until))
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}
