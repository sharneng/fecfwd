package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"sync"
)

// Optional diagnostics for joining the clear wire session/counter with FEC
// records and captures on either side of a qdisc. Never record IP payloads.
// This is deliberately opt-in; measure throughput without this logging.
type tunWireTrace struct {
	mu sync.Mutex
	f  *os.File
	w  *bufio.Writer
}

func openTunWireTrace(path string) (*tunWireTrace, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	w := bufio.NewWriterSize(f, 128*1024)
	fmt.Fprintln(w, "event,start_ns,end_ns,session,counter,kind,block,shard,result")
	return &tunWireTrace{f: f, w: w}, nil
}

func (t *tunWireTrace) record(event string, start, end int64, id, seq uint64, inner []byte, result string) {
	if t == nil {
		return
	}
	kind := "control"
	var block uint32
	var shard byte
	switch {
	case len(inner) == 0:
	case isReport(inner, len(inner)):
		kind = "report"
	case len(inner) >= hdrLen && (inner[0] == tData || inner[0] == tParity):
		kind = "data"
		if inner[0] == tParity {
			kind = "parity"
		}
		block, shard = binary.BigEndian.Uint32(inner[1:5]), inner[5]
	default:
		kind = "other"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.w != nil {
		if _, err := fmt.Fprintf(t.w, "%s,%d,%d,%d,%d,%s,%d,%d,%s\n", event, start, end, id, seq, kind, block, shard, result); err != nil {
			t.fail(err)
		}
	}
}

func (t *tunWireTrace) fail(err error) {
	log.Printf("TUN wire trace: %v", err)
	_ = t.f.Close()
	t.f, t.w = nil, nil
}

func (t *tunWireTrace) flush() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.w != nil {
		if err := t.w.Flush(); err != nil {
			t.fail(err)
		}
	}
}

func (t *tunWireTrace) close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.w != nil {
		if err := t.w.Flush(); err != nil {
			t.fail(err)
			return
		}
		_ = t.f.Close()
		t.f, t.w = nil, nil
	}
}
