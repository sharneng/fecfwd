//go:build !linux

package main

import "net"

const sockBufLimit = ""

// sockBufs: elsewhere, setting a size that is too large is an error.
func sockBufs(*net.UDPConn) (rcv, snd int, ok bool) { return 0, 0, false }
