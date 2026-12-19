package main

import (
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

var segCmsgSpace = unix.CmsgSpace(2)

// putSegCmsg writes a UDP_SEGMENT control message for segments of size bytes into b
// (len segCmsgSpace) and returns it.
func putSegCmsg(b []byte, size int) []byte {
	b = b[:segCmsgSpace]
	clear(b)
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = unix.SOL_UDP, unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(b[unix.CmsgLen(0):], uint16(size))
	return b
}

// gsoProbe checks that the kernel has UDP_SEGMENT (4.18+), on a throwaway socket.
func gsoProbe() error {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer c.Close()
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_SEGMENT, 1200) }); err != nil {
		return err
	}
	if serr != nil {
		return &net.OpError{Op: "probe", Net: "udp", Err: serr} // e.g. ENOPROTOOPT: kernel before 4.18
	}
	return nil
}
