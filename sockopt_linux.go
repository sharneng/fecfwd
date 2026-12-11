package main

// Linux socket options for the wire socket (issue #16): synchronous send errors (IP_RECVERR)
// and draining the error queue that comes with them.

import (
	"net"

	"golang.org/x/sys/unix"
)

// setRecvErr turns on IP_RECVERR, so a send the qdisc drops fails with ENOBUFS instead of
// being counted only in the kernel's SndbufErrors.
//
// Side effects, handled by the callers (writer.flush, the read loops): on an unconnected UDP
// socket every ICMP error the socket gets is queued on its error queue, which is charged to
// the receive buffer until read, and is also left as a pending socket error that fails the
// next send or receive call on the socket, whichever comes first, whoever it was for.
func setRecvErr(c *net.UDPConn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVERR, 1)
	}); err != nil || serr != nil {
		return false
	}
	return true
}

// drainErrQueue reads and discards what the socket's error queue holds (it uses receive
// buffer space until read), and returns how many messages that was.
func drainErrQueue(c *net.UDPConn) int {
	if c == nil {
		return 0
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	n := 0
	var buf [64]byte
	var oob [256]byte
	rc.Control(func(fd uintptr) {
		for n < 4096 {
			if _, _, _, _, err := unix.Recvmsg(int(fd), buf[:], oob[:], unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT); err != nil {
				return
			}
			n++
		}
	})
	return n
}
