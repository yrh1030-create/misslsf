package engine_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/provider"
	"github.com/misslsf/misslsf/control-plane/internal/provider/mock"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
	"github.com/misslsf/misslsf/pkg/period"
)

type meteredMetricRepo struct {
	store.Repository
	listCalls      int
	scannedBuckets int
}

func (m *meteredMetricRepo) ListMetricSamples(ctx context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]store.MetricSample, error) {
	m.listCalls++
	// Count simulated Firestore hourly bucket documents scanned by this range query.
	if !startUtc.IsZero() && !endUtc.IsZero() {
		from := startUtc.UTC().Add(-time.Hour).Truncate(time.Hour)
		to := endUtc.UTC().Truncate(time.Hour)
		if !to.Before(from) {
			// Cap upper end to actual stored hours via underlying list
			all, err := m.Repository.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
			if err != nil {
				return nil, err
			}
			hours := make(map[int64]struct{})
			for _, sm := range all {
				hours[sm.IntervalStart.UTC().Truncate(time.Hour).Unix()] = struct{}{}
			}
			if len(hours) == 0 {
				m.scannedBuckets++
			} else {
				m.scannedBuckets += len(hours)
			}
			return all, nil
		}
	}
	return m.Repository.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
}

func TestClosedHourCachePreventsMonthEndReadAmplification(t *testing.T) {
	ctx := context.Background()
	baseRepo := memstore.New()
	meter := &meteredMetricRepo{Repository: baseRepo}
	prov := mock.New()
	notif := notify.NewDispatcher(baseRepo, nil)
	samp := engine.NewSamplingEngine(meter, prov, notif)

	ownerID := "owner_cache"
	nodeKey := "proj-c/asia-northeast1-b/tokyo"
	now := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)
	samp.WithClock(func() time.Time { return now })

	if err := baseRepo.SaveNode(ctx, store.BoundNode{
		OwnerID:    ownerID,
		NodeKey:    nodeKey,
		ProjectID:  "proj-c",
		Zone:       "asia-northeast1-b",
		InstanceID: "1001",
		Name:       "tokyo",
		State:      "RUNNING",
	}); err != nil {
		t.Fatal(err)
	}

	// Seed 29 full days + 12 hours (= 708 hourly buckets) plus a boundary-crossing sample across Dec 1 00:00 UTC!
	dec1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var seed []store.MetricSample
	// Boundary-crossing sample: Nov 30 23:50 -> Dec 1 00:10 (20 min total, 10 min in Dec = 500 bytes)
	seed = append(seed, store.MetricSample{
		DedupKey:      "boundary-cross",
		OwnerID:       ownerID,
		NodeKey:       nodeKey,
		MetricType:    "egress",
		IntervalStart: dec1.Add(-10 * time.Minute),
		IntervalEnd:   dec1.Add(10 * time.Minute),
		Bytes:         1000,
	})
	const hoursSeeded = 29*24 + 12 // 708 hours inside December
	for i := 0; i < hoursSeeded; i++ {
		st := dec1.Add(time.Duration(i)*time.Hour + 5*time.Minute)
		seed = append(seed, store.MetricSample{
			DedupKey:      fmt.Sprintf("h-%d", i),
			OwnerID:       ownerID,
			NodeKey:       nodeKey,
			MetricType:    "egress",
			IntervalStart: st,
			IntervalEnd:   st.Add(time.Minute),
			Bytes:         100,
		})
	}
	if _, err := baseRepo.PutMetricSamples(ctx, seed); err != nil {
		t.Fatal(err)
	}

	spec := period.Spec{ResetDay: 1, Timezone: "UTC"}
	wantBytes := int64(500 + hoursSeeded*100)

	// Warmup call (1st minute): scans all ~709 buckets once and populates closed-hour cache.
	eg, _, _, err := samp.ComputeNodeUsageInWindow(ctx, ownerID, nodeKey, spec, "2026-12-01")
	if err != nil {
		t.Fatal(err)
	}
	if eg != wantBytes {
		t.Fatalf("warmup bytes mismatch: want %d got %d", wantBytes, eg)
	}

	// Reset meter and run 60 consecutive 1-minute evaluations (simulating 1 hour on Day 30!).
	meter.listCalls = 0
	meter.scannedBuckets = 0
	for m := 0; m < 60; m++ {
		eg, _, _, err := samp.ComputeNodeUsageInWindow(ctx, ownerID, nodeKey, spec, "2026-12-01")
		if err != nil {
			t.Fatal(err)
		}
		if eg != wantBytes {
			t.Fatalf("minute %d bytes mismatch: want %d got %d", m, wantBytes, eg)
		}
	}
	// Without closed-hour caching: 60 * 709 = 42,540 bucket reads!
	// With closed-hour caching: only ~3 open hours/min => <= 240 bucket reads (>99% reduction!).
	if meter.scannedBuckets > 240 {
		t.Fatalf("closed-hour cache failed to bound reads: scanned %d buckets across 60 evals (want <= 240)", meter.scannedBuckets)
	}
	t.Logf("Day-30 60-min eval: scannedBuckets=%d (vs 42540 uncached)", meter.scannedBuckets)

	// Late backfill into an already-cached closed hour (Dec 5 06:00) MUST invalidate cache and reflect new bytes!
	backfillTime := time.Date(2026, 12, 5, 6, 15, 0, 0, time.UTC)
	prov.AddSamples(provider.NetworkDeltaSample{
		ProjectID:     "proj-c",
		Zone:          "asia-northeast1-b",
		InstanceID:    "1001",
		MetricType:    "egress",
		LabelsHash:    "late",
		IntervalStart: backfillTime,
		IntervalEnd:   backfillTime.Add(time.Minute),
		Bytes:         7777,
	})
	nd, _ := baseRepo.GetNode(ctx, ownerID, nodeKey)
	if err := samp.BackfillCurrentMonth(ctx, ownerID, []store.BoundNode{nd}, "UTC", 1); err != nil {
		t.Fatal(err)
	}
	egAfter, _, _, err := samp.ComputeNodeUsageInWindow(ctx, ownerID, nodeKey, spec, "2026-12-01")
	if err != nil {
		t.Fatal(err)
	}
	if egAfter != wantBytes+7777 {
		t.Fatalf("backfill cache invalidation failed: want %d got %d", wantBytes+7777, egAfter)
	}
}
