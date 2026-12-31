package main

import (
	"strings"
	"testing"

	"github.com/sharneng/fecfwd/internal/tracejoin"
)

func TestPeerMaxNotes(t *testing.T) {
	one := func(m int, learned bool) tracejoin.PeerMaxLog {
		return tracejoin.PeerMaxLog{Spans: []tracejoin.PeerMaxSpan{{From: 1, To: 2, Max: m}}, Learned: learned}
	}
	for _, learned := range []bool{false, true} {
		if peerMaxNote(one(0, learned)) != "" || peerMaxOther(one(0, learned), []int{10, 25}) != "" || peerMaxOther(one(25, learned), []int{25}) != "" {
			t.Fatal("a note without a mismatch")
		}
		s := peerMaxNote(one(25, learned))
		if strings.Contains(s, "-peer-max 25") == learned || !strings.Contains(s, "over 50 packets") {
			t.Fatal(s)
		}
		if s := peerMaxOther(one(25, learned), []int{20, 25, 30}); !strings.Contains(s, "for max 20, 30 the") {
			t.Fatal(s)
		}
	}
	l := tracejoin.PeerMaxLog{Learned: true}
	for i := range 3 {
		l.Spans = append(l.Spans, tracejoin.PeerMaxSpan{From: int64(1 + i), To: int64(2 + i), Max: []int{0, 25}[i%2]})
	}
	if s := peerMaxNote(l); !strings.Contains(s, "CHANGED") || strings.Count(s, "none from") != 2 || !strings.Contains(s, "over 50 packets from") {
		t.Fatal(s)
	}
	if s := peerMaxOther(l, []int{25}); !strings.Contains(s, "APPROXIMATE") {
		t.Fatal(s)
	}
	l = one(25, true)
	l.Missed = true
	if s := peerMaxNote(l); !strings.Contains(s, "weren't recorded") {
		t.Fatal(s)
	}
	if peerMaxOther(l, []int{25}) == "" {
		t.Fatal("no note for a change that wasn't recorded")
	}
	for range 20 {
		l.Spans = append(l.Spans, l.Spans[0])
	}
	if s := peerMaxNote(l); !strings.Contains(s, "and 15 more changes") {
		t.Fatal(s)
	}
}
