//go:build linux || darwin

package main

import "golang.org/x/sys/unix"

const threadCPUOK = true

// threadCPU is the calling thread's CPU time, ns (-debug pipe-prof).
func threadCPU() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts) != nil {
		return 0
	}
	return ts.Nano()
}
