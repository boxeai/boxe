//go:build !linux

package terminator

import (
	"errors"
	"net"
)

func openListeners(netnsPath, tcpAddr, udpAddr string) (net.Listener, net.PacketConn, error) {
	if netnsPath != "" {
		return nil, nil, errors.New("netns binding requires Linux")
	}
	return openListenersLocal(tcpAddr, udpAddr)
}
