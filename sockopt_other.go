//go:build !linux

package main

import (
	"errors"
	"net"
)

const sockOptsSupported = false

type qdiscInfo struct {
	dev        string
	kinds      []string
	flowLimits []uint32
}

func setRecvErr(*net.UDPConn) bool          { return false }
func drainErrQueue(*net.UDPConn) int        { return 0 }
func setPacing(*net.UDPConn, uint64) error  { return errors.New("-pace needs Linux") }
func egressQdisc(net.IP) (qdiscInfo, error) { return qdiscInfo{}, errors.New("not Linux") }
