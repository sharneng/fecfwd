package main

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestTunPacketAuthentication(t *testing.T) {
	for _, alg := range []string{"gmac", "hmac-sha256"} {
		t.Run(alg, func(t *testing.T) { testTunPacketAuthentication(t, alg) })
	}
}

func testTunPacketAuthentication(t *testing.T, alg string) {
	key := bytes.Repeat([]byte{42}, 32)
	client, server := newTunAuthentication(key, true, alg), newTunAuthentication(key, false, alg)
	send := newPacketMAC(client.sendKey, alg)
	payload := []byte("fec packet")
	packet := func(seq uint64) []byte { return send.seal(make([]byte, len(payload)+macOverhead), payload, seq) }
	check := func(p []byte, ok bool) {
		t.Helper()
		n := server.open(p, len(p))
		if ok && (n != len(payload) || !bytes.Equal(p[:n], payload)) || !ok && n != -1 {
			t.Fatalf("accepted length %d, expected success %v", n, ok)
		}
	}
	p := packet(2)
	check(p, true)
	check(p, false)        // replay
	check(packet(1), true) // reordered
	bad := packet(replayWindow + 10)
	bad[0] ^= 1
	check(bad, false)       // a forged high sequence must not advance the window
	check(packet(2), false) // nor clear a previously set bit
	check(packet(3), true)
	check(packet(replayWindow+10), true)
	check(packet(4), false) // expired
	check(packet(replayWindow+9), true)
	check(packet(0), false)
	check(packet(1<<32), false) // exhausted key's counter range
	p = packet(replayWindow + 11)
	if client.open(p, len(p)) != -1 {
		t.Fatal("direction reflection accepted")
	}
	check(p[:macOverhead-1], false)
}

// Compare the compact circular representation against the original sequence
// array across word boundaries, window wraps, gaps and reordered packets.
func TestTunReplayBitmap(t *testing.T) {
	key := bytes.Repeat([]byte{53}, 32)
	client := newTunAuthentication(key, true, "gmac")
	server := newTunAuthentication(key, false, "gmac")
	mac := newPacketMAC(client.sendKey, client.alg)
	if got := len(server.seen) * 8; got != 4096 {
		t.Fatalf("replay bitmap uses %d bytes, want 4096", got)
	}
	var ref [replayWindow]uint64
	var high uint64
	buf := make([]byte, 1+macOverhead)
	check := func(seq uint64) {
		t.Helper()
		want := seq != 0 && (high < replayWindow || seq > high-replayWindow) && ref[seq%replayWindow] != seq
		p := mac.seal(buf, []byte{1}, seq)
		if got := server.open(p, len(p)) >= 0; got != want {
			t.Fatalf("seq %d, high %d: bitmap accepted %v, want %v", seq, high, got, want)
		}
		if want {
			high = max(high, seq)
			ref[seq%replayWindow] = seq
		}
	}
	for seq := uint64(1); seq <= 2*replayWindow+1; seq++ {
		if seq%7 != 0 {
			check(seq)
			if seq%7 == 1 && seq > 1 {
				check(seq - 1)
				check(seq - 1)
			}
		}
	}
	check(high + replayWindow - 1)
	check(high - replayWindow + 1)
	check(high - replayWindow)
	check(high + replayWindow)
	check(high - replayWindow + 1)
	check(high + 64)
	check(high - 63)
	rng := rand.New(rand.NewSource(19))
	for i := 0; i < 20000; i++ {
		switch rng.Intn(10) {
		case 0:
			check(high + uint64(rng.Intn(2*replayWindow)+1))
		case 1, 2, 3:
			check(high - uint64(rng.Intn(2*replayWindow)))
		default:
			check(high + uint64(rng.Intn(128)+1))
		}
	}
}
