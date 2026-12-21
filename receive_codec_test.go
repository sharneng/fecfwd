package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/klauspost/reedsolomon"
)

func getReceiveCodec(t *testing.T, c *receiveCodecs, k, m int, now time.Time) reedsolomon.Encoder {
	t.Helper()
	e, err := c.get(k, m, now)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestReceiveCodecCacheBounds(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newReceiveCodecs(nil)
	c.maxEntries = 2
	a := getReceiveCodec(t, &c, 2, 1, now)
	b := getReceiveCodec(t, &c, 3, 1, now)
	if a == nil || b == nil || getReceiveCodec(t, &c, 2, 1, now) != a {
		t.Fatal("cache did not reuse an admitted profile")
	}
	if getReceiveCodec(t, &c, 4, 1, now) == nil || len(c.entries) != 2 {
		t.Fatal("cache entry limit exceeded or codec construction declined")
	}
	if c.entries[3<<8|1].codec != nil || c.entries[2<<8|1].codec != a || c.weight != codecWeight(2, 1)+codecWeight(4, 1) {
		t.Fatal("cache evicted a recently used profile or lost weight accounting")
	}

	c = newReceiveCodecs(nil)
	c.limit = codecWeight(4, 1)
	if getReceiveCodec(t, &c, 3, 1, now) == nil || getReceiveCodec(t, &c, 4, 1, now) == nil {
		t.Fatal("codec within the weight limit declined")
	}
	if len(c.entries) != 1 || c.weight != codecWeight(4, 1) {
		t.Fatal("weighted cache did not evict to make room")
	}
	if getReceiveCodec(t, &c, 5, 1, now) != nil || len(c.entries) != 1 {
		t.Fatal("oversized profile exceeded capacity or displaced the cached profile")
	}
}

func TestReceiveCodecConstructionBudget(t *testing.T) {
	now := time.Unix(1000, 0)
	d := newDecoder(&pool{})
	c := &d.cs
	work := codecWork(2, 1)
	c.build = newWorkBudget(work, 2*work)
	a := getReceiveCodec(t, c, 2, 1, now)
	if a == nil || getReceiveCodec(t, c, 3, 1, now) == nil || getReceiveCodec(t, c, 4, 1, now) != nil {
		t.Fatal("construction burst was not bounded")
	}
	if getReceiveCodec(t, c, 2, 1, now) != a || c.build.credit != 0 || len(c.entries) != 2 {
		t.Fatal("cache hit spent work or a declined miss displaced a codec")
	}
	d.restart()
	if getReceiveCodec(t, c, 4, 1, now) != nil || getReceiveCodec(t, c, 2, 1, now) != a {
		t.Fatal("restart replenished construction credit or discarded cache entries")
	}
	refilled := now.Add(time.Duration(work) * c.build.interval)
	if getReceiveCodec(t, c, 4, 1, refilled) == nil ||
		getReceiveCodec(t, c, 5, 1, refilled) != nil {
		t.Fatal("construction credit did not replenish at the configured rate")
	}
}

func TestServerCodecBudgetsIsolateSessions(t *testing.T) {
	now := time.Unix(1000, 0)
	work := codecWork(2, 1)
	shared := &serverCodecBudget{
		limit: codecWeight(4, 1) + codecWeight(2, 1),
		build: newWorkBudget(work, 2*work),
	}
	p := &pool{codecBudget: shared}
	a, b := newDecoder(p), newDecoder(p)
	if getReceiveCodec(t, &a.cs, 4, 1, now) == nil {
		t.Fatal("first session could not construct")
	}
	be := getReceiveCodec(t, &b.cs, 2, 1, now)
	if be == nil || shared.weight != a.cs.weight+b.cs.weight {
		t.Fatal("server cache weight not accounted across decoders")
	}
	credit := a.cs.build.credit
	if getReceiveCodec(t, &a.cs, 3, 1, now) != nil || a.cs.build.credit != credit || shared.build.credit != 0 {
		t.Fatal("server construction budget exceeded or a declined build spent local credit")
	}
	later := now.Add(time.Duration(work) * shared.build.interval)
	if getReceiveCodec(t, &a.cs, 3, 1, later) == nil || a.cs.entries[4<<8|1].codec != nil {
		t.Fatal("session failed to evict its own codec within the shared weight budget")
	}
	if getReceiveCodec(t, &b.cs, 2, 1, later) != be || shared.weight != a.cs.weight+b.cs.weight || shared.weight > shared.limit {
		t.Fatal("one session churned another session's codec or exceeded shared weight")
	}
	a.discard()
	if shared.weight != b.cs.weight || shared.weight == 0 {
		t.Fatal("session teardown did not release shared codec weight")
	}
	b.discard()
	if shared.weight != 0 || shared.build.credit != 0 {
		t.Fatal("session teardown leaked cache weight or replenished server construction credit")
	}
}

func TestReceiveCodecSessionWorkLimitPreservesOtherSessions(t *testing.T) {
	now := time.Unix(1000, 0)
	shared := newServerCodecBudget()
	p := &pool{codecBudget: shared}
	a, b := newDecoder(p), newDecoder(p)
	work := codecWork(2, 1)
	a.cs.build = newWorkBudget(work, work)
	if getReceiveCodec(t, &a.cs, 2, 1, now) == nil {
		t.Fatal("session could not spend its build credit")
	}
	credit := shared.build.credit
	if getReceiveCodec(t, &a.cs, 3, 1, now) != nil || shared.build.credit != credit {
		t.Fatal("one session's rejected miss consumed shared work")
	}
	if getReceiveCodec(t, &b.cs, 3, 1, now) == nil {
		t.Fatal("a different session could not use the remaining shared budget")
	}
}

func TestReceiveCodecLimitedRepairStillDeliversData(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	d.cs.build = newWorkBudget(1, 1) // insufficient to construct a new codec
	pays := [][]byte{[]byte("first"), []byte("second")}
	sh := shardsFor(2, 1, 8, pays, 0)
	send(d, s, dataOf(1, 0, pays[0]))
	send(d, s, parityOf(1, 2, 2, 1, sh[2]))
	if d.codecLimited != 1 || d.bad != 0 || d.held() != 0 || d.rebuilt != 0 || !d.ring[1].evicted {
		t.Fatal("over-budget repair was attempted, miscounted or retained")
	}
	send(d, s, dataOf(1, 1, pays[1]))
	if s.got["first"] != 1 || s.got["second"] != 1 {
		t.Fatal("received data was lost under codec budget pressure")
	}
}

func TestReceiveCodecSupportedDimensions(t *testing.T) {
	for k := 1; k < maxShards; k++ {
		for m := 1; k+m <= maxShards; m++ {
			if codecWeight(k, m) > receiveCodecMaxWeight || codecWork(k, m) > receiveCodecWorkBurst {
				t.Fatalf("cold profile %d:%d cannot fit receive budgets", k, m)
			}
		}
	}
	for _, km := range [][2]int{{1, 254}, {127, 128}, {254, 1}} {
		k, m := km[0], km[1]
		t.Run(fmt.Sprintf("%d:%d", k, m), func(t *testing.T) {
			d, s := newDecoder(&pool{}), newSink()
			pays := make([][]byte, k)
			for i := range pays {
				pays[i] = []byte(fmt.Sprintf("%03d", i))
			}
			sh := shardsFor(k, m, 8, pays, 0)
			for i := 1; i < k; i++ {
				send(d, s, dataOf(1, i, pays[i]))
			}
			send(d, s, parityOf(1, k, k, m, sh[k]))
			if d.rebuilt != 1 || d.bad != 0 || d.codecLimited != 0 || d.bufferCount != 0 {
				t.Fatalf("supported profile failed to reconstruct: rebuilt=%d bad=%d limited=%d held=%d", d.rebuilt, d.bad, d.codecLimited, d.bufferCount)
			}
			for _, payload := range pays {
				if s.got[string(payload)] != 1 {
					t.Fatalf("payload %q delivered %d times", payload, s.got[string(payload)])
				}
			}
		})
	}
}
