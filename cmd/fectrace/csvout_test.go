package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"testing"

	"github.com/sharneng/fecfwd/internal/tracejoin"
)

func csvResult() *tracejoin.Result {
	return &tracejoin.Result{MinDelay: 1000, Packets: []tracejoin.Packet{
		{TX: 1_700_000_000_000_000, Seq: 7, Idx: 2, Len: 1310, Outcome: tracejoin.Delivered, RX: 1_700_000_000_001_200, Judged: true},
		{TX: 1_700_000_000_000_100, Seq: 7, Idx: 3, Parity: true, Len: 1310, Outcome: tracejoin.Lost},
		{TX: 1_700_000_000_000_200, Seq: 8, Idx: 0, Len: 90, Outcome: tracejoin.Delivered, RX: 1_700_000_000_000_900, Judged: true}, // delay variation -300
	}}
}

// Labels with commas, quotes and line breaks stay one field each; formula-like ones are inert.
func TestPacketCSVStructureAndFormulas(t *testing.T) {
	r := csvResult()
	legs := []string{"a,b", `say "hi"`, "two\nlines", "=HYPERLINK(\"http://x\",\"y\")", "+1", "-2+3", "@SUM(A1)", "\tx", "\rx", "dhsn"}
	var buf bytes.Buffer
	c, err := newPacketCSV(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, leg := range legs {
		if err := c.write(leg, "up", r); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1+len(legs)*len(r.Packets) {
		t.Fatalf("%d rows", len(rows))
	}
	for i, row := range rows[1:] {
		leg := legs[i/len(r.Packets)]
		want := leg
		switch leg[0] {
		case '=', '+', '-', '@', '\t', '\r':
			want = "'" + leg
		}
		if len(row) != len(packetCSVHeader) || row[0] != want || row[1] != "up" {
			t.Fatalf("row %d: %q, want leg %q", i, row, want)
		}
	}
	// Numbers stay numbers: a negative delay variation is not prefixed.
	if dv := rows[3][9]; dv != "-300" {
		t.Errorf("delay variation %q", dv)
	}
}

// An ordinary label gives the same bytes as the former fmt-based export.
func TestPacketCSVCompatible(t *testing.T) {
	r := csvResult()
	var buf bytes.Buffer
	c, _ := newPacketCSV(&buf)
	if err := c.write("dhsn", "down", r); err != nil {
		t.Fatal(err)
	}
	if err := c.flush(); err != nil {
		t.Fatal(err)
	}
	var old bytes.Buffer
	fmt.Fprintln(&old, "leg,direction,tx_us,seq,idx,parity,len,outcome,rx_us,delay_var_us,fec_judged,unrecovered")
	ref := r.Packets[0].TX
	for _, pk := range r.Packets {
		dv, rx := "", ""
		if pk.RX != 0 {
			dv = fmt.Sprint(pk.RX - pk.TX - r.MinDelay - int64(r.DriftPPM*float64(pk.TX-ref)/1e6))
			rx = fmt.Sprint(pk.RX)
		}
		fmt.Fprintf(&old, "%s,%s,%d,%d,%d,%t,%d,%s,%s,%s,%t,%t\n", "dhsn", "down", pk.TX, pk.Seq, pk.Idx, pk.Parity, pk.Len,
			pk.Outcome, rx, dv, pk.Judged, pk.Unrecovered)
	}
	if buf.String() != old.String() {
		t.Fatalf("export changed:\n%s\nwant:\n%s", buf.String(), old.String())
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, fmt.Errorf("disk full") }

func TestPacketCSVWriteError(t *testing.T) {
	c, _ := newPacketCSV(failWriter{})
	_ = c.write("x", "up", csvResult())
	if err := c.flush(); err == nil {
		t.Fatal("write error not reported")
	}
}
