//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func openTun(name string) (*tunDevice, error) {
	req, err := unix.NewIfreq(name)
	if err != nil {
		return nil, err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "/dev/net/tun")
	if err = f.SetReadDeadline(time.Time{}); err != nil {
		f.Close()
		return nil, fmt.Errorf("TUN needs pollable file: %w", err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		f.Close()
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.MTU > maxPayload {
		f.Close()
		return nil, fmt.Errorf("LOCAL: the device %s must be up and have an MTU of at most %d with these settings (it has %d)", name, maxPayload, iface.MTU)
	}
	return &tunDevice{f}, nil
}

// Block for one IP packet, then drain the ready packets without waiting. TUN has no recvmmsg.
func (t *tunDevice) readBatch(ms []ipv4.Message) (int, error) {
	n, err := t.Read(ms[0].Buffers[0])
	if err != nil {
		return 0, err
	}
	ms[0].N, ms[0].Addr = n, nil
	count := 1
	raw, err := t.SyscallConn()
	if err != nil {
		return count, nil
	}
	raw.Control(func(fd uintptr) {
		for count < len(ms) {
			n, err := unix.Read(int(fd), ms[count].Buffers[0])
			if err == unix.EINTR {
				continue
			}
			if err != nil || n == 0 {
				break
			}
			ms[count].N, ms[count].Addr = n, nil
			count++
		}
	})
	return count, nil
}
