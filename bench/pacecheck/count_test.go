//go:build linux

package main

import "testing"

// Every data packet arriving is not enough: missing parity fails too (review of #17).
func TestCountFECMissingParity(t *testing.T) {
	*fN = 20
	var arr []arrival
	for i := 0; i < 20; i++ {
		arr = append(arr, arrival{typ: tData, blk: 5, idx: byte(i), seq: i})
	}
	arr = append(arr, arrival{typ: 0}) // a loss report: not counted
	if want, got, p := countFEC(arr, false, true); got != 20 || len(p) == 0 {
		t.Fatalf("no parity: want %d got %d problems %v", want, got, p)
	}
	for j := 20; j < 29; j++ { // 9 of 10 parity packets
		arr = append(arr, arrival{typ: tParity, blk: 5, idx: byte(j), k: 20, m: 10, seq: -1})
	}
	if want, got, p := countFEC(arr, false, true); want != 30 || got != 29 || len(p) != 1 {
		t.Fatalf("one parity lost: want %d got %d problems %v", want, got, p)
	}
	arr = append(arr, arrival{typ: tParity, blk: 5, idx: 29, k: 20, m: 10, seq: -1})
	arr = append(arr, arrival{typ: tParity, blk: 5, idx: 29, k: 20, m: 10, seq: -1}) // a duplicate
	if want, got, p := countFEC(arr, false, true); want != 30 || got != 30 || len(p) != 0 {
		t.Fatalf("complete: want %d got %d problems %v", want, got, p)
	}
	// A short block: k and m from its parity header.
	arr = append(arr, arrival{typ: tData, blk: 6, idx: 0, seq: 20}, arrival{typ: tParity, blk: 6, idx: 1, k: 1, m: 1, seq: -1})
	if want, got, p := countFEC(arr, false, true); want != 32 || got != 32 || len(p) != 0 {
		t.Fatalf("short block: want %d got %d problems %v", want, got, p)
	}
}
