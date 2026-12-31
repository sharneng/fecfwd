package main

import (
	"bytes"
	"errors"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// fakeGSOSend records what a send call is given, packet by packet, as the kernel would split
// it, and can stop after a prefix of datagrams or fail.
type fakeGSOSend struct {
	pkts   [][]byte
	groups []int // packets per datagram
	take   []int // per call: datagrams to take (missing: all)
	fail   error // returned by a call that takes nothing
	calls  int
}

func (f *fakeGSOSend) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	k := len(ms)
	if f.calls < len(f.take) {
		k = min(k, f.take[f.calls])
	}
	f.calls++
	if k == 0 {
		return 0, f.fail
	}
	for _, m := range ms[:k] {
		for _, b := range m.Buffers {
			f.pkts = append(f.pkts, append([]byte(nil), b...))
		}
		f.groups = append(f.groups, len(m.Buffers))
	}
	return k, nil
}

func gsoMsgs(sizes []int, to []net.Addr) []ipv4.Message {
	ms := make([]ipv4.Message, len(sizes))
	for i, n := range sizes {
		b := bytes.Repeat([]byte{byte(i)}, n)
		ms[i] = ipv4.Message{Buffers: [][]byte{b}, Addr: to[i%len(to)]}
	}
	return ms
}

// Runs of equal-size packets to one address group, up to gso's limit and 64 KiB; a
// different size, address or an empty packet ends a run.
func TestGSOGroup(t *testing.T) {
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	a2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} // equal, another pointer
	b := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2}
	for _, c := range []struct {
		name  string
		sizes []int
		to    []net.Addr
		limit int
		want  []int
	}{
		{"runs", []int{100, 100, 100, 50, 100, 100}, []net.Addr{a}, 64, []int{3, 1, 2}},
		{"equal addresses", []int{100, 100, 100, 100}, []net.Addr{a, a2}, 64, []int{4}},
		{"address change", []int{100, 100, 100, 100}, []net.Addr{a, b}, 64, []int{1, 1, 1, 1}},
		{"limit", []int{10, 10, 10, 10, 10}, []net.Addr{a}, 2, []int{2, 2, 1}},
		{"64 KiB", slices.Repeat([]int{1400}, 50), []net.Addr{a}, 64, []int{46, 4}},
		{"empty", []int{0, 0, 5}, []net.Addr{a}, 64, []int{1, 1, 1}},
	} {
		f := &fakeGSOSend{}
		g := newGSOWriter(f, c.limit)
		ms := gsoMsgs(c.sizes, c.to)
		if k, err := g.WriteBatch(ms, 0); k != len(ms) || err != nil {
			t.Fatalf("%s: sent %d, %v", c.name, k, err)
		}
		if !slices.Equal(f.groups, c.want) {
			t.Errorf("%s: groups %v, want %v", c.name, f.groups, c.want)
		}
		for i := range ms {
			if !bytes.Equal(f.pkts[i], ms[i].Buffers[0]) {
				t.Fatalf("%s: packet %d differs", c.name, i)
			}
		}
	}
}

// A send call that takes only some datagrams reports the packets they hold, so the writer sends
// the rest again: through a writer, everything arrives once, in order.
func TestGSOPartialThroughWriter(t *testing.T) {
	f := &fakeGSOSend{take: []int{1, 0, 2}, fail: syscall.ENOBUFS}
	w := newWriter(sock{}, nil)
	w.mmsg = true
	w.bw = newGSOWriter(f, 64)
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	sizes := []int{300, 300, 300, 200, 200, 100, 300, 300}
	ms := gsoMsgs(sizes, []net.Addr{to})
	for _, m := range ms {
		w.add(m.Buffers[0], to)
	}
	w.flush()
	// call 1 takes [300x3]; call 2 fails on [200x2] (abandoned: its first packet is given up,
	// as the writer does for any refused message); call 3 takes the rest
	var got [][]byte
	got = append(got, f.pkts...)
	want := [][]byte{ms[0].Buffers[0], ms[1].Buffers[0], ms[2].Buffers[0], ms[4].Buffers[0], ms[5].Buffers[0], ms[6].Buffers[0], ms[7].Buffers[0]}
	if len(got) != len(want) {
		t.Fatalf("%d packets sent, want %d (groups %v)", len(got), len(want), f.groups)
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("packet %d differs (groups %v)", i, f.groups)
		}
	}
}

// A group the kernel refuses (EIO) turns local GSO off and the same batch goes out as plain packets;
// later batches are plain too. Other errors (ENOBUFS) leave local GSO on.
func TestGSOFallback(t *testing.T) {
	defer gctr.off.Store(false)
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	f := &fakeGSOSend{take: []int{0}, fail: syscall.ENOBUFS}
	g := newGSOWriter(f, 64)
	if k, err := g.WriteBatch(gsoMsgs([]int{10, 10}, []net.Addr{to}), 0); k != 0 || err == nil || gctr.off.Load() {
		t.Fatalf("ENOBUFS: sent %d err %v off %v", k, err, gctr.off.Load())
	}
	f = &fakeGSOSend{take: []int{0}, fail: syscall.EIO}
	g = newGSOWriter(f, 64)
	ms := gsoMsgs([]int{10, 10, 10}, []net.Addr{to})
	if k, err := g.WriteBatch(ms, 0); k != 3 || err != nil || !gctr.off.Load() {
		t.Fatalf("EIO: sent %d err %v off %v", k, err, gctr.off.Load())
	}
	if !slices.Equal(f.groups, []int{1, 1, 1}) {
		t.Fatalf("after EIO: datagrams %v, want plain", f.groups)
	}
	g.WriteBatch(gsoMsgs([]int{10, 10}, []net.Addr{to}), 0)
	if !slices.Equal(f.groups, []int{1, 1, 1, 1, 1}) {
		t.Fatalf("later batch: datagrams %v, want plain", f.groups)
	}
}

// A refusal after a sent prefix: the writer resends the rest, the kernel refuses its first group,
// and local GSO turns off and sends that rest plain. Every packet goes out once, in order.
func TestGSOFallbackAfterPrefix(t *testing.T) {
	defer gctr.off.Store(false)
	f := &fakeGSOSend{take: []int{1, 0}, fail: syscall.EINVAL}
	w := newWriter(sock{}, nil)
	w.mmsg = true
	w.bw = newGSOWriter(f, 64)
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	ms := gsoMsgs([]int{100, 50, 50, 50, 30, 30}, []net.Addr{to})
	for _, m := range ms {
		w.add(m.Buffers[0], to)
	}
	w.flush()
	if !gctr.off.Load() {
		t.Fatal("local GSO still on after EINVAL")
	}
	if !slices.Equal(f.groups, []int{1, 1, 1, 1, 1, 1}) {
		t.Fatalf("datagrams %v, want the prefix then the rest plain", f.groups)
	}
	for i := range ms {
		if !bytes.Equal(f.pkts[i], ms[i].Buffers[0]) {
			t.Fatalf("packet %d differs", i)
		}
	}
}

// Without GSO in the kernel, each direction that asks for it still sends its packets, one by one.
func TestGSOProbeFails(t *testing.T) {
	defer func(on bool) { gsoOn = on }(gsoOn)
	for _, c := range []struct{ tx, rx int }{{64, 1}, {1, 64}, {64, 64}} {
		restore := setConf(func(s *settings) { s.gsoTx, s.gsoRx = c.tx, c.rx })
		gsoOn = false
		out := captureLog(func() { startGSO(func() error { return errors.New("no such option") }) })
		if gsoOn || !strings.Contains(out, "gso: not available here (no such option): sending packets one by one") {
			t.Errorf("%+v: on %v, log %q", c, gsoOn, out)
		}
		for _, wire := range []bool{true, false} {
			src, dst := udp(t), udp(t)
			var w *writer
			if wire {
				w = newWriter(newSock(src), nil)
				wireGSO(w)
			} else {
				w = newLocalWriter(newSock(src))
			}
			for i := range 10 {
				w.add(bytes.Repeat([]byte{byte(i)}, 1000), dst.LocalAddr())
			}
			w.flush()
			b := make([]byte, 2000)
			for i := range 10 {
				dst.SetReadDeadline(time.Now().Add(5 * time.Second))
				if n, err := dst.Read(b); err != nil || n != 1000 || b[0] != byte(i) {
					t.Fatalf("%+v, wire %v: packet %d: %d bytes, %v", c, wire, i, n, err)
				}
			}
		}
		restore()
	}
}
