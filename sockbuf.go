package main

import (
	"fmt"
	"log"
	"net"
	"sync/atomic"
)

var sockBufWarned atomic.Bool

// setSockBuf sets both of c's buffers to size bytes. The system may give less: that is logged for
// the first socket only, as all get the same.
func setSockBuf(c *net.UDPConn, size int) {
	rerr, werr := c.SetReadBuffer(size), c.SetWriteBuffer(size)
	rcv, snd, ok := sockBufs(c)
	var problem string
	switch {
	case rerr != nil || werr != nil:
		problem = "the system refused this size"
	case ok && (rcv < size || snd < size):
		problem = fmt.Sprintf("the system gave %d bytes to receive and %d to send%s", rcv, snd, sockBufLimit)
	default:
		return
	}
	if !sockBufWarned.Swap(true) {
		log.Printf("warning: sockbuf %d: %s", size, problem)
	}
}
