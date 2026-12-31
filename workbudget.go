package main

import "time"

// workInterval rounds up to a nanosecond, keeping the requested work rate as a
// ceiling even when the rate does not divide a second.
func workInterval(rate int) time.Duration {
	return (time.Second-1)/time.Duration(rate) + 1
}

// workBudget is a token bucket in units of time: one unit of work spends
// interval of credit. A monotonic clock replenishes credit up to capacity.
// Callers validate positive rate and burst and ensure interval*burst fits.
type workBudget struct {
	interval, capacity, credit time.Duration
	updated                    time.Time
}

func newWorkBudget(rate, burst int) workBudget {
	interval := workInterval(rate)
	capacity := interval * time.Duration(burst)
	return workBudget{interval: interval, capacity: capacity, credit: capacity}
}

// resize changes the burst, and cuts the credit to it.
func (b *workBudget) resize(burst int) {
	b.capacity = b.interval * time.Duration(burst)
	b.credit = min(b.credit, b.capacity)
}

func (b *workBudget) take(now time.Time, units int) bool {
	if b.updated.IsZero() {
		b.updated = now
	} else if elapsed := now.Sub(b.updated); elapsed > 0 {
		b.credit += min(elapsed, b.capacity-b.credit)
		b.updated = now
	}
	if time.Duration(units) > b.credit/b.interval {
		return false
	}
	b.credit -= time.Duration(units) * b.interval
	return true
}
