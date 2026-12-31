package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"syscall"
	"testing"
)

// seqDraw makes a padRun draw 1, 2, 3, ... (mod obfsMax), so each new run is visible.
func seqDraw(r *padRun) {
	n := 0
	r.draw = func() int { n++; return n % obfsMax }
}

// A run of equal inner sizes to one address keeps one padding; a size change, an address
// change and the run cap each draw a new one. Equal addresses behind other pointers don't.
func TestPadRunBreaks(t *testing.T) {
	a := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	a2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	b := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2}
	type pk struct {
		n  int
		to net.Addr
	}
	for _, c := range []struct {
		name  string
		limit int
		pkts  []pk
		want  []int
	}{
		{"run", 64, []pk{{100, a}, {100, a}, {100, a2}}, []int{1, 1, 1}},
		{"size change", 64, []pk{{100, a}, {100, a}, {50, a}, {50, a}, {100, a}}, []int{1, 1, 2, 2, 3}},
		{"address change", 64, []pk{{100, a}, {100, b}, {100, b}, {100, a}}, []int{1, 2, 2, 3}},
		{"limit", 2, []pk{{10, a}, {10, a}, {10, a}, {10, a}, {10, a}}, []int{1, 1, 2, 2, 3}},
	} {
		r := newPadRun(c.limit, 0)
		seqDraw(r)
		var got []int
		for _, p := range c.pkts {
			got = append(got, r.pad(p.n, p.to))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: paddings %v, want %v", c.name, got, c.want)
		}
	}
	// A run is no longer than one group: 64 KiB of wire packets, the writer's overhead included.
	for _, ovh := range []int{0, 40} {
		r := newPadRun(64, ovh)
		draws := 0
		r.draw = func() int { draws++; return 15 }
		n := 0 // packets before the second draw
		for ; n < 100 && draws < 2; n++ {
			r.pad(1400, a)
		}
		if want := gsoMaxBytes / (obfsPre + 1400 + 15 + 1 + ovh); n-1 != want {
			t.Errorf("ovh %d: run of %d, want %d", ovh, n-1, want)
		}
	}
}

// Through a writer with obfs and a padRun: each run has one wire size, the salts still differ
// per packet, and every packet unwraps (with the unchanged receiver) to what was sent.
func TestPadRunWriter(t *testing.T) {
	o := newObfs("test key")
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	f := &fakeGSOSend{}
	w := newWriter(sock{}, o)
	w.mmsg = true
	w.bw = f
	w.run = newPadRun(64, 0)
	sizes := append(slices.Repeat([]int{1200}, 40), slices.Repeat([]int{300}, 20)...)
	sizes = append(sizes, 1200, 1200)
	var inner [][]byte
	for i, n := range sizes {
		b := bytes.Repeat([]byte{byte(i)}, n)
		b[0] = tData
		inner = append(inner, b)
		w.add(b, to)
		if w.n == len(w.msgs) || i == len(sizes)-1 {
			w.flush()
		}
	}
	if len(f.pkts) != len(sizes) {
		t.Fatalf("%d packets sent, want %d", len(f.pkts), len(sizes))
	}
	salts := map[uint16]bool{}
	for i, p := range f.pkts {
		salts[binary.BigEndian.Uint16(p)] = true
		if i > 0 && sizes[i] == sizes[i-1] && len(p) != len(f.pkts[i-1]) {
			t.Fatalf("packet %d: wire size %d, previous %d, same inner size", i, len(p), len(f.pkts[i-1]))
		}
		buf := append([]byte(nil), p...)
		if n := o.unwrap(buf, len(buf)); n != len(inner[i]) || !bytes.Equal(buf[:n], inner[i]) {
			t.Fatalf("packet %d: unwrap gave %d", i, n)
		}
	}
	if len(salts) < len(sizes)-5 {
		t.Errorf("%d distinct salts over %d packets", len(salts), len(sizes))
	}
	// without a padRun (no wire GSO) the padding is per packet: 40 equal inner sizes would all
	// share one wire size with probability 16^-39
	w.run = nil
	f.pkts = nil
	for i := range 40 {
		w.add(inner[i], to)
	}
	w.flush()
	same := true
	for _, p := range f.pkts[1:] {
		same = same && len(p) == len(f.pkts[0])
	}
	if same {
		t.Error("per-packet padding gave one wire size")
	}
}

// Old and new senders interoperate: per-packet and per-run packets, mixed in one stream, all
// unwrap; the receiver reads the padding from each packet.
func TestPadRunMixedRoundTrip(t *testing.T) {
	o := newObfs("test key")
	r := newPadRun(64, 0)
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	for i := range 500 {
		n := reportLen + i%3*400
		inner := bytes.Repeat([]byte{byte(i)}, n)
		inner[0] = tParity
		p := -1
		if i%2 == 0 {
			p = r.pad(n, to)
		}
		wire := o.wrapPad(make([]byte, bufSize+obfsOvh+1), inner, p)
		if p >= 0 && len(wire) != obfsPre+n+p+1 {
			t.Fatalf("packet %d: wire %d bytes, want %d", i, len(wire), obfsPre+n+p+1)
		}
		if m := o.unwrap(wire, len(wire)); m != n || !bytes.Equal(wire[:m], inner) {
			t.Fatalf("packet %d: unwrap gave %d", i, m)
		}
	}
}

// With obfs and wire GSO, runs group into datagrams; partial sends resend the rest and a refused
// group falls back to plain packets, every packet once, in order. After the fallback the
// padding is per packet again.
func TestPadRunGSO(t *testing.T) {
	defer gctr.off.Store(false)
	o := newObfs("test key")
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	send := func(f *fakeGSOSend, sizes []int) (*writer, [][]byte) {
		w := newWriter(sock{}, o)
		w.mmsg = true
		w.bw = newGSOWriter(f, 64)
		w.run = newPadRun(64, 0)
		var inner [][]byte
		for i, n := range sizes {
			b := bytes.Repeat([]byte{byte(i)}, n)
			b[0] = tData
			inner = append(inner, b)
			w.add(b, to)
		}
		w.flush()
		return w, inner
	}
	check := func(name string, f *fakeGSOSend, inner [][]byte) {
		t.Helper()
		if len(f.pkts) != len(inner) {
			t.Fatalf("%s: %d packets sent, want %d (groups %v)", name, len(f.pkts), len(inner), f.groups)
		}
		for i, p := range f.pkts {
			buf := append([]byte(nil), p...)
			if n := o.unwrap(buf, len(buf)); n != len(inner[i]) || !bytes.Equal(buf[:n], inner[i]) {
				t.Fatalf("%s: packet %d: unwrap gave %d", name, i, n)
			}
		}
	}
	sizes := append(slices.Repeat([]int{1000}, 30), slices.Repeat([]int{200}, 10)...)

	f := &fakeGSOSend{}
	_, inner := send(f, sizes)
	check("grouped", f, inner)
	if !slices.Equal(f.groups, []int{30, 10}) {
		t.Errorf("groups %v, want [30 10]", f.groups)
	}

	f = &fakeGSOSend{take: []int{1, 0, 1}, fail: syscall.ENOBUFS}
	sizes2 := append(slices.Repeat([]int{1000}, 5), 200, 200, 200, 600, 600)
	_, inner = send(f, sizes2)
	// call 1 takes [1000x5]; call 2 fails on [200x3], whose first packet is given up; call 3
	// takes [200x2] and call 4 [600x2]
	want := append(append([][]byte{}, inner[:5]...), inner[6:]...)
	check("partial", f, want)

	f = &fakeGSOSend{take: []int{0}, fail: syscall.EIO}
	w, inner := send(f, sizes2)
	check("fallback", f, inner)
	if !gctr.off.Load() || slices.Max(f.groups) != 1 {
		t.Fatalf("fallback: off %v groups %v", gctr.off.Load(), f.groups)
	}
	f.pkts = nil
	for range 40 {
		w.add(inner[0], to)
	}
	w.flush()
	same := true
	for _, p := range f.pkts[1:] {
		same = same && len(p) == len(f.pkts[0])
	}
	if same {
		t.Error("after the fallback: one wire size, want per-packet padding")
	}
}

// wireGSO gives an encode loop's wire writer a padRun with obfs, and none without obfs or GSO.
func TestWireGSOSetup(t *testing.T) {
	defer func(on bool) { gsoOn = on }(gsoOn)
	t.Cleanup(setConf(func(*settings) {}))
	o := newObfs("test key")
	for _, c := range []struct {
		name          string
		gsoTx         int
		on            bool
		ob            *obfs
		run, grouping bool
	}{
		{"obfs wire GSO", 64, true, o, true, true},
		{"wire GSO", 64, true, nil, false, true},
		{"obfs, probe failed", 64, false, o, false, false},
		{"obfs", 1, true, o, false, false},
	} {
		setConf(func(s *settings) { s.gsoTx = c.gsoTx })
		gsoOn = c.on
		w := newWriter(sock{}, c.ob)
		w.mmsg = true
		w.bw = &fakeGSOSend{}
		wireGSO(w)
		_, g := w.bw.(*gsoWriter)
		if (w.run != nil) != c.run || g != c.grouping {
			t.Errorf("%s: padRun %v, gsoWriter %v; want %v, %v", c.name, w.run != nil, g, c.run, c.grouping)
		}
	}
}
