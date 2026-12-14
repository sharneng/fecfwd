package fecmodel

import "testing"

func BenchmarkShortTable127(b *testing.B) {
	for i := 0; i < b.N; i++ {
		NewShortTable(127, 128, 0.001)
	}
}
