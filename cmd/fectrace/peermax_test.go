package main

import (
	"strings"
	"testing"
)

func TestPeerMaxNotes(t *testing.T) {
	if peerMaxNote(0) != "" || peerMaxOther(0, []int{10, 25}) != "" || peerMaxOther(25, []int{25}) != "" {
		t.Fatal("a note without a mismatch")
	}
	if s := peerMaxNote(25); !strings.Contains(s, "-peer-max 25") || !strings.Contains(s, "over 50 packets") {
		t.Fatal(s)
	}
	if s := peerMaxOther(25, []int{20, 25, 30}); !strings.Contains(s, "for max 20, 30 the") {
		t.Fatal(s)
	}
}
