package main

import (
	"net"

	"golang.org/x/sys/unix"
)

const sockBufLimit = "; the limits are net.core.rmem_max and net.core.wmem_max"

// sockBufs reads c's buffer sizes as they were asked for. Linux reports twice that: it adds as much
// again for its own bookkeeping.
func sockBufs(c *net.UDPConn) (rcv, snd int, ok bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	var e1, e2 error
	err = raw.Control(func(fd uintptr) {
		rcv, e1 = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		snd, e2 = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
	})
	return rcv / 2, snd / 2, err == nil && e1 == nil && e2 == nil
}
