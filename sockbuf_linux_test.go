package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Linux caps a socket's buffers without an error. The warning has the size it gave, not the
// doubled one that it reports, comes once, and only when the size is less than asked for.
func TestSockBufCapped(t *testing.T) {
	limit := func(name string) int {
		b, err := os.ReadFile("/proc/sys/net/core/" + name)
		if err != nil {
			t.Skip(err) // not in this network namespace
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	rmem, wmem := limit("rmem_max"), limit("wmem_max")
	if rmem > 1<<29 || wmem > 1<<29 {
		t.Skip("no limit to reach")
	}
	defer sockBufWarned.Store(false)
	sockBufWarned.Store(false)
	c := udp(t)
	if out := captureLog(func() { setSockBuf(c, min(rmem, wmem)) }); out != "" {
		t.Errorf("at the limit: %q", out)
	}
	size := max(rmem, wmem) + 4096
	want := fmt.Sprintf("warning: sockbuf %d: the system gave %d bytes to receive and %d to send; the limits are net.core.rmem_max and net.core.wmem_max\n", size, rmem, wmem)
	if out := captureLog(func() { setSockBuf(c, size); setSockBuf(c, size) }); out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}
