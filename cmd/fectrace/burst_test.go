package main

import "testing"

func TestGateVerdict(t *testing.T) {
	ok := gateInput{ctl: 1000, cand: 500, ctlOpt: 1000, candOpt: 500, data: 1e6, wire: 5, legWire: 100, p999: 400e6, all300: 10, recAll300: 10}
	if v, _, _, _, _, _ := ok.verdict(); v != "PASS" {
		t.Errorf("passing candidate: %s", v)
	}
	// Every block excluded: nothing compared, so no decision, not a zero-gain PASS.
	for _, g := range []gateInput{
		{data: 0, legWire: 0, p999: 1e6},
		{data: 0, legWire: 100},
		{data: 1e6, legWire: 0},
	} {
		if v, gain, _, _, _, _ := g.verdict(); v != "INSUFFICIENT COVERAGE" || gain {
			t.Errorf("%+v: %s, gain %v", g, v, gain)
		}
	}
	c := ok
	c.new500 = 1
	if v, _, _, _, legOK, _ := c.verdict(); v != "FAIL" || legOK {
		t.Errorf("new window: %s", v)
	}
	c = ok
	c.cand, c.candOpt = 1000, 500
	if v, _, _, _, _, _ := c.verdict(); v != "INCONCLUSIVE" {
		t.Errorf("gain only under chain-episode: %s", v)
	}
	c = ok
	c.wire = 11
	if v, _, bytesOK, _, _, _ := c.verdict(); v != "FAIL" || bytesOK {
		t.Errorf("bytes: %s", v)
	}
}
