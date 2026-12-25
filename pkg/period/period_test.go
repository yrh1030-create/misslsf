package period

import (
	"testing"
	"time"
)

func TestWindowAtNaturalMonthAndDST(t *testing.T) {
	spec := Spec{ResetDay: 1, Timezone: "America/Los_Angeles"}

	// 2026-12-01 07:59:59Z is 2026-11-30 23:59:59 PST -> belongs to November period!
	novRef := time.Date(2026, 12, 1, 7, 59, 59, 0, time.UTC)
	w1, err := WindowAt(spec, novRef)
	if err != nil {
		t.Fatalf("WindowAt error: %v", err)
	}
	if w1.PeriodKey != "2026-11-01" {
		t.Fatalf("expected 2026-11-01, got %s", w1.PeriodKey)
	}

	// 2026-12-01 08:00:00Z is 2026-12-01 00:00:00 PST -> belongs to December period!
	decRef := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	w2, err := WindowAt(spec, decRef)
	if err != nil {
		t.Fatalf("WindowAt error: %v", err)
	}
	if w2.PeriodKey != "2026-12-01" {
		t.Fatalf("expected 2026-12-01, got %s", w2.PeriodKey)
	}
	if !w1.EndUtc.Equal(w2.StartUtc) {
		t.Fatalf("period boundary gap/overlap: %v != %v", w1.EndUtc, w2.StartUtc)
	}

	// March DST spring-forward month: 2026-03-01 00:00 PST (UTC-8) -> 2026-04-01 00:00 PDT (UTC-7)
	marRef := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	wMar, err := WindowAt(spec, marRef)
	if err != nil {
		t.Fatalf("DST month failed: %v", err)
	}
	expectedHours := float64(31*24 - 1) // Spring forward loses 1 hour
	if got := wMar.EndUtc.Sub(wMar.StartUtc).Hours(); got != expectedHours {
		t.Fatalf("expected %.0f hours in DST spring-forward month, got %.0f", expectedHours, got)
	}
}

func TestSplitIntervalByteConservation(t *testing.T) {
	spec := Spec{ResetDay: 1, Timezone: "UTC"}
	// Interval crosses 2026-12-01 00:00:00Z: 20s in Nov, 40s in Dec, value = 100 bytes
	// 100 * 20 / 60 = 33 (floor), remainder stays in Dec = 67 -> 33 + 67 == 100
	start := time.Date(2026, 11, 30, 23, 59, 40, 0, time.UTC)
	end := time.Date(2026, 12, 1, 0, 0, 40, 0, time.UTC)

	allocs, err := SplitInterval(spec, start, end, 100)
	if err != nil {
		t.Fatalf("SplitInterval error: %v", err)
	}
	if len(allocs) != 2 {
		t.Fatalf("expected 2 allocations, got %d", len(allocs))
	}
	if allocs[0].Window.PeriodKey != "2026-11-01" || allocs[0].Bytes != 33 {
		t.Fatalf("unexpected first allocation: %+v", allocs[0])
	}
	if allocs[1].Window.PeriodKey != "2026-12-01" || allocs[1].Bytes != 67 {
		t.Fatalf("unexpected second allocation (remainder should stay here): %+v", allocs[1])
	}
	if allocs[0].Bytes+allocs[1].Bytes != 100 {
		t.Fatalf("byte conservation violated")
	}
}

func TestReconcileManualOverlap(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	// Manual backfill covers [00:00, 04:00) = 4 hours, 4000 bytes
	manuals := []ManualAdjustment{
		{
			ID:              "m1",
			CoveredStartUtc: base,
			CoveredEndUtc:   base.Add(4 * time.Hour),
			Bytes:           4000,
			Source:          "user_estimate",
			Actor:           "owner",
		},
	}
	// Real monitoring later fills [02:00, 03:00) = 1 hour (25% of manual span)
	real := []IntervalSpan{
		{StartUtc: base.Add(2 * time.Hour), EndUtc: base.Add(3 * time.Hour), Bytes: 1200},
	}
	res := ReconcileManualOverlap(real, manuals)
	if !res.NeedsHumanReview {
		t.Fatalf("expected NeedsHumanReview=true on overlap")
	}
	if res.ExcludedManualBytes != 1000 || res.EffectiveManualBytes != 3000 {
		t.Fatalf("expected excluded=1000, effective=3000, got %+v", res)
	}
}
