package main

// Linux socket options for the wire socket (issue #16): kernel pacing (-pace), synchronous
// send errors (IP_RECVERR) and draining the error queue that comes with them, and a best-effort
// look at the egress qdisc, since pacing needs fq.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const sockOptsSupported = true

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

// setPacing caps the socket's send rate at bytesPerSec (SO_MAX_PACING_RATE). The fq qdisc
// enforces it; other qdiscs ignore it (TCP's internal pacing doesn't apply to UDP).
func setPacing(c *net.UDPConn, bytesPerSec uint64) error {
	if bytesPerSec > 1<<31-1 {
		return fmt.Errorf("rate above %d bytes/s", 1<<31-1)
	}
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE, int(bytesPerSec))
	}); err != nil {
		return err
	}
	return serr
}

// qdiscInfo describes the qdiscs on one network device.
type qdiscInfo struct {
	dev        string
	kinds      []string // every qdisc on the device, root first as the kernel lists them
	flowLimits []uint32 // fq's flow_limit, per fq instance
}

// egressQdisc finds the device of the IPv4 route to dst (unspecified: the default route) in
// /proc/net/route and the qdiscs on it. Best effort: policy routing isn't considered.
func egressQdisc(dst net.IP) (qdiscInfo, error) {
	var q qdiscInfo
	dev, err := routeDev(dst)
	if err != nil {
		return q, err
	}
	q.dev = dev
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return q, err
	}
	q.kinds, q.flowLimits, err = qdiscs(ifi.Index)
	return q, err
}

// routeDev returns the device of the longest-prefix IPv4 route to dst in /proc/net/route.
func routeDev(dst net.IP) (string, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", err
	}
	defer f.Close()
	d4 := dst.To4()
	if d4 == nil {
		d4 = net.IPv4zero.To4()
	}
	want := binary.NativeEndian.Uint32(d4) // the file shows each address's bytes read as a native integer
	best, bestOnes := "", -1
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 8 {
			continue
		}
		dest, err1 := strconv.ParseUint(fl[1], 16, 32)
		mask, err2 := strconv.ParseUint(fl[7], 16, 32)
		flags, err3 := strconv.ParseUint(fl[3], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil || flags&1 == 0 { // RTF_UP
			continue
		}
		if want&uint32(mask) != uint32(dest) {
			continue
		}
		ones := popcount(uint32(mask))
		if ones > bestOnes {
			best, bestOnes = fl[0], ones
		}
	}
	if best == "" {
		return "", fmt.Errorf("no route to %v", dst)
	}
	return best, nil
}

func popcount(x uint32) int {
	n := 0
	for ; x != 0; x &= x - 1 {
		n++
	}
	return n
}

// qdiscs dumps the qdiscs of device ifindex over rtnetlink: their kinds, and fq's flow_limit.
func qdiscs(ifindex int) (kinds []string, flowLimits []uint32, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, nil, err
	}
	const tcmsgLen = 20 // family, pad, pad16, ifindex, handle, parent, info
	req := make([]byte, unix.SizeofNlMsghdr+tcmsgLen)
	ne := binary.NativeEndian
	ne.PutUint32(req[0:4], uint32(len(req)))
	ne.PutUint16(req[4:6], unix.RTM_GETQDISC)
	ne.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	ne.PutUint32(req[8:12], 1)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, nil, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return kinds, flowLimits, nil
			case unix.NLMSG_ERROR:
				return nil, nil, fmt.Errorf("rtnetlink: qdisc dump refused")
			case unix.RTM_NEWQDISC:
			default:
				continue
			}
			if len(m.Data) < tcmsgLen || int(int32(ne.Uint32(m.Data[4:8]))) != ifindex {
				continue
			}
			kind, fl := "", uint32(0)
			for _, a := range rtattrs(m.Data[tcmsgLen:]) {
				switch a.typ {
				case unix.TCA_KIND:
					kind = strings.TrimRight(string(a.val), "\x00")
				case unix.TCA_OPTIONS:
					for _, o := range rtattrs(a.val) {
						if o.typ == 2 && len(o.val) >= 4 { // TCA_FQ_FLOW_PLIMIT
							fl = ne.Uint32(o.val)
						}
					}
				}
			}
			kinds = append(kinds, kind)
			if kind == "fq" {
				flowLimits = append(flowLimits, fl)
			}
		}
	}
}

type rtattr struct {
	typ uint16
	val []byte
}

func rtattrs(b []byte) []rtattr {
	ne := binary.NativeEndian
	var out []rtattr
	for len(b) >= 4 {
		l := int(ne.Uint16(b[0:2]))
		if l < 4 || l > len(b) {
			break
		}
		out = append(out, rtattr{ne.Uint16(b[2:4]) &^ (1 << 15), b[4:l]}) // drop NLA_F_NESTED
		al := (l + 3) &^ 3
		if al > len(b) {
			break
		}
		b = b[al:]
	}
	return out
}
