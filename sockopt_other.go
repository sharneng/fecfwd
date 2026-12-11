//go:build !linux

package main

import "net"

func setRecvErr(*net.UDPConn) bool   { return false }
func drainErrQueue(*net.UDPConn) int { return 0 }
