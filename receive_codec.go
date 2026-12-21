package main

import (
	"time"

	"github.com/klauspost/reedsolomon"
)

const (
	receiveCodecEntries   = 64
	receiveCodecMaxWeight = 2 << 20
	serverCodecMaxWeight  = 32 << 20
	receiveCodecWorkRate  = 8 << 20
	receiveCodecWorkBurst = 64 << 20
	serverCodecWorkRate   = 32 << 20
	serverCodecWorkBurst  = 256 << 20
)

// codecWeight estimates retained matrix, row/codec overhead and the SIMD
// scratch matrix (reedsolomon v1.14.2 pads inputs to ten on ARM64). It is a
// cache weight, so heavily dimensioned codecs consume more capacity.
func codecWeight(k, m int) int {
	return 4096 + (k+m)*(k+64) + ((k+9)/10*10)*m*64
}

// codecWork weights cache misses by the cost of building the Vandermonde
// matrix, inverting its top square and multiplying the two matrices. A floor
// also accounts for allocation and setup for small matrices.
func codecWork(k, m int) int {
	return max(1<<16, k*k*(3*k+m))
}

// serverCodecBudget bounds total cache weight and miss work across all UDP
// server decoders. The server's decoder mutex guards it.
type serverCodecBudget struct {
	weight, limit int
	build         workBudget
}

func newServerCodecBudget() *serverCodecBudget {
	return &serverCodecBudget{limit: serverCodecMaxWeight, build: newWorkBudget(serverCodecWorkRate, serverCodecWorkBurst)}
}

type receiveCodecEntry struct {
	codec  reedsolomon.Encoder
	weight int
	used   uint64
}

// receiveCodecs is a per-decoder LRU cache. A peer can evict its own entries
// but cannot evict another session's codecs. Only construction spends work
// credit; existing profiles continue to reconstruct during budget pressure.
type receiveCodecs struct {
	entries                   map[int]receiveCodecEntry
	weight, limit, maxEntries int
	access                    uint64
	build                     workBudget
	shared                    *serverCodecBudget
}

func newReceiveCodecs(shared *serverCodecBudget) receiveCodecs {
	return receiveCodecs{entries: make(map[int]receiveCodecEntry), limit: receiveCodecMaxWeight,
		maxEntries: receiveCodecEntries, build: newWorkBudget(receiveCodecWorkRate, receiveCodecWorkBurst), shared: shared}
}

// get returns nil, nil when a valid requested codec cannot be constructed
// within the receive budgets. No work is charged for a cache hit.
func (c *receiveCodecs) get(k, m int, now time.Time) (reedsolomon.Encoder, error) {
	key := k<<8 | m
	if entry, ok := c.entries[key]; ok {
		c.access++
		entry.used = c.access
		c.entries[key] = entry
		return entry.codec, nil
	}
	weight := codecWeight(k, m)
	if weight > c.limit || c.maxEntries == 0 {
		return nil, nil
	}
	// Make sure the codec can fit even if we have to evict this decoder's
	// entire cache; entries belonging to other decoders remain untouched.
	shared := c.shared
	if shared != nil && weight > shared.limit-shared.weight+c.weight {
		return nil, nil
	}
	work := codecWork(k, m)
	if !c.build.take(now, work) {
		return nil, nil
	}
	if shared != nil && !shared.build.take(now, work) {
		c.build.credit += time.Duration(work) * c.build.interval // no construction attempted
		return nil, nil
	}
	for len(c.entries) >= c.maxEntries || c.weight+weight > c.limit || (shared != nil && shared.weight+weight > shared.limit) {
		c.evict()
	}
	codec, err := newCodec(k, m)
	if err != nil {
		return nil, err
	}
	c.access++
	c.entries[key] = receiveCodecEntry{codec: codec, weight: weight, used: c.access}
	c.weight += weight
	if shared != nil {
		shared.weight += weight
	}
	return codec, nil
}

// evict removes the least recently used codec from this decoder's cache.
func (c *receiveCodecs) evict() {
	var oldestKey int
	oldest := ^uint64(0)
	for key, entry := range c.entries {
		if oldestKey == 0 || entry.used < oldest {
			oldestKey, oldest = key, entry.used
		}
	}
	weight := c.entries[oldestKey].weight
	delete(c.entries, oldestKey)
	c.weight -= weight
	if c.shared != nil {
		c.shared.weight -= weight
	}
}

func (c *receiveCodecs) clear() {
	if c.shared != nil {
		c.shared.weight -= c.weight
	}
	clear(c.entries)
	c.weight = 0
}
