package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

func TestResolveLocalPeer(t *testing.T) {
	for _, tc := range []struct {
		value       string
		client, tun bool
		valid       bool
	}{
		{"", true, false, true},
		{"127.0.0.1:51820", true, false, true},
		{"[::ffff:127.0.0.1]:51820", true, false, true},
		{"127.0.0.1:51820", false, false, false},
		{"127.0.0.1:51820", true, true, false},
		{"127.0.0.1:0", true, false, false},
		{"127.0.0.1", true, false, false},
		{"0.0.0.0:51820", true, false, false},
		{":51820", true, false, false},
		{"224.0.0.1:51820", true, false, false},
		{"255.255.255.255:51820", true, false, false},
		{"[::1]:51820", true, false, false},
	} {
		e, err := parseLocalPeer(tc.value, tc.client, tc.tun)
		var a *net.UDPAddr
		if err == nil {
			a, err = resolveLocalPeer(e)
		}
		if (err == nil) != tc.valid || (tc.value != "" && tc.valid && (a == nil || unmapped(a) != netip.MustParseAddrPort("127.0.0.1:51820"))) {
			t.Errorf("resolveLocalPeer(%q, client=%v, tun=%v) = %v, %v", tc.value, tc.client, tc.tun, a, err)
		}
	}
}

func TestLocalPeerPolicy(t *testing.T) {
	a := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:51820"))
	b := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:51821"))
	c := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.2:51820"))
	fixed := newLocalPeer(a)
	if got := fixed.addr.Load(); got == nil || unmapped(got) != unmapped(a) {
		t.Fatal("configured return endpoint unavailable before receiving local traffic")
	}
	mapped := &net.UDPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: a.Port}
	if !fixed.accept(mapped) || fixed.accept(b) || fixed.accept(c) || fixed.accept(nil) || fixed.accept((*net.UDPAddr)(nil)) {
		t.Fatal("fixed peer policy rejected an authorized source or accepted another source")
	}
	if unmapped(fixed.addr.Load()) != unmapped(a) {
		t.Fatal("fixed return endpoint changed")
	}
	legacy := newLocalPeer(nil)
	if legacy.addr.Load() != nil || !legacy.accept(mapped) || unmapped(legacy.addr.Load()) != unmapped(a) {
		t.Fatal("legacy peer did not learn the first valid source")
	}
	mapped.Port++
	if unmapped(legacy.addr.Load()) != unmapped(a) {
		t.Fatal("peer retained the caller's mutable UDP address")
	}
	if !legacy.accept(b) || unmapped(legacy.addr.Load()) != unmapped(b) {
		t.Fatal("legacy peer did not follow the next valid source")
	}
}

func TestLocalPeerLearningAfterValidation(t *testing.T) {
	p := &pool{}
	w := newWriter(sock{}, nil)
	snd := newSender(w, p)
	peer := newLocalPeer(nil)
	a := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:51820"))
	b := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:51821"))
	remote := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:1234"))
	var encoded int
	x := &encPath{e: newEncoder(2, 0, 0, p, nil), snd: snd, to: func() net.Addr { return remote }, acceptSrc: peer.accept,
		emit: func([]byte) { encoded++ }}
	feed := func(addr net.Addr, n int) {
		buf := p.get()
		kept := false
		x.batch([]ipv4.Message{{N: n, Addr: addr}}, [][]byte{buf}, 1, func(int) { kept = true })
		if !kept {
			p.put(buf)
			p.release()
		}
	}
	feed(b, 0)
	feed(b, maxPayload+1)
	if peer.addr.Load() != nil || encoded != 0 {
		t.Fatal("invalid data established a legacy endpoint")
	}
	feed(a, 1)
	feed(b, 0)
	feed(b, maxPayload+1)
	if unmapped(peer.addr.Load()) != unmapped(a) || encoded != 1 {
		t.Fatal("invalid data changed an established legacy endpoint")
	}
	feed(b, 1)
	if unmapped(peer.addr.Load()) != unmapped(b) || encoded != 2 {
		t.Fatal("valid local sender failed to establish a new legacy destination")
	}
}

func TestLocalPeerTunInputHasNoUDPSender(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) { s.tun = "test-tun" }))
	p := &pool{}
	peer := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1234"))
	var encoded int
	x := &encPath{e: newEncoder(2, 0, 0, p, nil), snd: newSender(newWriter(sock{}, nil), p),
		to: func() net.Addr { return peer }, emit: func([]byte) { encoded++ }}
	buf := p.get()
	ip := buf[hdrLen : hdrLen+20]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	x.batch([]ipv4.Message{{N: len(ip), Addr: nil}}, [][]byte{buf}, 1, func(int) {})
	if encoded != 1 || x.addr != peer {
		t.Fatal("TUN packet without a UDP sender was refused or its fixed peer changed")
	}
}

// Run the real client in a test subprocess so its lifetime-only receive loop
// can be stopped without adding a production cancellation path just for tests.
func TestLocalPeerClientHelper(t *testing.T) {
	if os.Getenv("FECFWD_TEST_LOCAL_PEER_CLIENT") != "1" {
		return
	}
	i := slices.Index(os.Args, "--")
	if i < 0 {
		t.Fatal("missing client arguments")
	}
	os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
	main()
}

func TestLocalPeerClientForwarding(t *testing.T) {
	for _, mode := range []string{"off", "2", "3"} {
		t.Run(mode, func(t *testing.T) {
			wg, unrelated, server, reserved := udp(t), udp(t), udp(t), udp(t)
			listen := reserved.LocalAddr().(*net.UDPAddr)
			reserved.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestLocalPeerClientHelper$", "--",
				"-c", "-l", listen.String(), "-r", server.LocalAddr().String(),
				"-local-peer", wg.LocalAddr().String(), "-f", "2:0", "-pipeline", mode, "-pipeline-tx", mode)
			cmd.Env = append(os.Environ(), "FECFWD_TEST_LOCAL_PEER_CLIENT=1")
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cmd.Process.Kill()
				cmd.Wait()
				if strings.Contains(output.String(), "WARNING: DATA RACE") {
					t.Error(output.String())
				} else if t.Failed() {
					t.Log(output.String())
				}
			})
			buf := make([]byte, bufSize)
			var wireAddr *net.UDPAddr
			for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
				if _, err := wg.WriteToUDP([]byte("initial"), listen); err != nil {
					t.Fatal(err)
				}
				server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				n, addr, err := server.ReadFromUDP(buf)
				if err == nil && validFrame(buf, n) && buf[0] == tData && string(buf[hdrLen:n]) == "initial" {
					wireAddr = addr
					break
				}
			}
			if wireAddr == nil {
				t.Fatal("client failed to forward configured peer's datagram")
			}
			if _, err := unrelated.WriteToUDP([]byte("unrelated"), listen); err != nil {
				t.Fatal(err)
			}
			if _, err := wg.WriteToUDP([]byte("authorized"), listen); err != nil {
				t.Fatal(err)
			}
			server.SetReadDeadline(time.Now().Add(2 * time.Second))
			for {
				n, _, err := server.ReadFromUDP(buf)
				if err != nil {
					t.Fatal("authorized traffic failed after unrelated sender: ", err)
				}
				if n < hdrLen || buf[0] != tData {
					continue
				}
				payload := string(buf[hdrLen:n])
				if payload == "unrelated" {
					t.Fatal("unrelated sender was forwarded")
				}
				if payload == "authorized" {
					break
				}
			}
			// An unrelated local datagram arriving after authorized traffic must
			// not change where decoded traffic is sent.
			if _, err := unrelated.WriteToUDP([]byte("unrelated"), listen); err != nil {
				t.Fatal(err)
			}
			server.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			for {
				n, _, err := server.ReadFromUDP(buf)
				if err != nil {
					if e, ok := err.(net.Error); !ok || !e.Timeout() {
						t.Fatal(err)
					}
					break
				}
				if n >= hdrLen && buf[0] == tData && string(buf[hdrLen:n]) == "unrelated" {
					t.Fatal("unrelated sender was forwarded")
				}
			}
			if _, err := server.WriteToUDP(dataOf(1, 0, []byte("return traffic")), wireAddr); err != nil {
				t.Fatal(err)
			}
			wg.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := wg.ReadFromUDP(buf)
			if err != nil || string(buf[:n]) != "return traffic" {
				t.Fatalf("return delivery to configured peer failed: %q, %v", buf[:n], err)
			}
			unrelated.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if n, _, err := unrelated.ReadFromUDP(buf); err == nil {
				t.Fatalf("unrelated peer received %d return bytes", n)
			} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
				t.Fatal(fmt.Errorf("reading unrelated peer: %w", err))
			}
		})
	}
}
