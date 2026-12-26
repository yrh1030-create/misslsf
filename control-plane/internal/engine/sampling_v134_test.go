package engine_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"sync"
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

// docMeterRepo simulates Firestore's exact document-read billing model for usage_buckets,
// usage_meta/metric_late, and nodes, with optional shards-per-hour simulation and fault/hook injection.
type docMeterRepo struct {
	store.Repository
	mu                sync.Mutex
	shardsPerHour     int
	listMetricCalls   int
	scannedHourlyDocs int
	tokenReads        int
	listNodesCalls    int
	listNodesDocs     int

	failTokenErr  error
	failMetricErr error
	onListMetric  func(ownerID, nodeKey string, startUtc, endUtc time.Time)
	onGetToken    func(ownerID string)
}

func newDocMeterRepo(base store.Repository, shardsPerHour int) *docMeterRepo {
	if shardsPerHour < 1 {
		shardsPerHour = 1
	}
	return &docMeterRepo{Repository: base, shardsPerHour: shardsPerHour}
}

func (m *docMeterRepo) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listMetricCalls = 0
	m.scannedHourlyDocs = 0
	m.tokenReads = 0
	m.listNodesCalls = 0
	m.listNodesDocs = 0
}

func (m *docMeterRepo) Snapshot() (listCalls, hourlyDocs, tokenReads, nodeCalls, nodeDocs int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listMetricCalls, m.scannedHourlyDocs, m.tokenReads, m.listNodesCalls, m.listNodesDocs
}

func (m *docMeterRepo) TotalDocReads() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.scannedHourlyDocs + m.tokenReads + m.listNodesDocs
}

func (m *docMeterRepo) GetMetricLateToken(ctx context.Context, ownerID string) (string, error) {
	m.mu.Lock()
	m.tokenReads++
	failErr := m.failTokenErr
	hook := m.onGetToken
	m.mu.Unlock()
	if hook != nil {
		hook(ownerID)
	}
	if failErr != nil {
		return "", failErr
	}
	return m.Repository.GetMetricLateToken(ctx, ownerID)
}

func (m *docMeterRepo) ListNodes(ctx context.Context, ownerID string) ([]store.BoundNode, error) {
	nodes, err := m.Repository.ListNodes(ctx, ownerID)
	m.mu.Lock()
	m.listNodesCalls++
	if len(nodes) == 0 {
		m.listNodesDocs++
	} else {
		m.listNodesDocs += len(nodes)
	}
	m.mu.Unlock()
	return nodes, err
}

// ListMetricSamples counts the exact Firestore hourly bucket documents matching the query range
// [startUtc-1h, (endUtc-1ns)] * shardsPerHour (minimum 1 read for empty query, matching Firestore billing).
func (m *docMeterRepo) ListMetricSamples(ctx context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]store.MetricSample, error) {
	m.mu.Lock()
	m.listMetricCalls++
	failErr := m.failMetricErr
	hook := m.onListMetric
	shards := m.shardsPerHour
	m.mu.Unlock()

	if hook != nil {
		hook(ownerID, nodeKey, startUtc, endUtc)
	}
	if failErr != nil {
		return nil, failErr
	}

	// Determine which actual stored (nodeKey, bucketHour) documents fall inside Firestore's range filter.
	allOwner, err := m.Repository.ListMetricSamples(ctx, ownerID, nodeKey, time.Time{}, time.Time{})
	if err != nil {
		return nil, err
	}
	var lo, hi time.Time
	if !startUtc.IsZero() {
		lo = startUtc.UTC().Add(-time.Hour).Truncate(time.Hour)
	}
	if !endUtc.IsZero() {
		hi = endUtc.UTC().Add(-time.Nanosecond).Truncate(time.Hour)
	}
	type bucketID struct {
		node string
		hr   int64
	}
	matched := make(map[bucketID]struct{})
	for _, sm := range allOwner {
		hr := sm.IntervalStart.UTC().Truncate(time.Hour)
		if !lo.IsZero() && hr.Before(lo) {
			continue
		}
		if !hi.IsZero() && hr.After(hi) {
			continue
		}
		matched[bucketID{node: sm.NodeKey, hr: hr.Unix()}] = struct{}{}
	}
	docsRead := len(matched) * shards
	if docsRead == 0 {
		docsRead = 1 // Firestore charges minimum 1 read for an empty query
	}
	m.mu.Lock()
	m.scannedHourlyDocs += docsRead
	m.mu.Unlock()

	return m.Repository.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
}

func seedTwoNodesMonthData(t *testing.T, repo *memstore.Store, ownerID string, dayOfMonth int, seedUntil time.Time) ([]store.BoundNode, int64) {
	t.Helper()
	ctx := context.Background()
	nodes := []store.BoundNode{
		{OwnerID: ownerID, NodeKey: "proj-a/asia-northeast1-b/tokyo", ProjectID: "proj-a", Zone: "asia-northeast1-b", InstanceID: "1001", Name: "tokyo", State: "RUNNING", NetworkTier: "STANDARD"},
		{OwnerID: ownerID, NodeKey: "proj-a/us-west1-b/oregon", ProjectID: "proj-a", Zone: "us-west1-b", InstanceID: "1002", Name: "oregon", State: "RUNNING", NetworkTier: "STANDARD"},
	}
	for _, nd := range nodes {
		if err := repo.SaveNode(ctx, nd); err != nil {
			t.Fatal(err)
		}
	}

	dec1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var samples []store.MetricSample
	var expectedDecEgress int64

	// Include a boundary-crossing sample spanning Nov 30 23:50 -> Dec 1 00:10 on each node (500 bytes in Dec per node).
	for _, nd := range nodes {
		samples = append(samples, store.MetricSample{
			DedupKey:      fmt.Sprintf("boundary-%s", nd.Name),
			OwnerID:       ownerID,
			NodeKey:       nd.NodeKey,
			MetricType:    "egress",
			IntervalStart: dec1.Add(-10 * time.Minute),
			IntervalEnd:   dec1.Add(10 * time.Minute),
			Bytes:         1000,
		})
		expectedDecEgress += 500
	}

	// Seed 1 sample per hour from Dec 1 00:00 up to seedUntil for both nodes.
	for h := dec1; h.Before(seedUntil); h = h.Add(time.Hour) {
		for idx, nd := range nodes {
			b := int64(100 + idx*50)
			st := h.Add(5 * time.Minute)
			if !st.Before(seedUntil) {
				continue
			}
			samples = append(samples, store.MetricSample{
				DedupKey:      fmt.Sprintf("d%d-%s-%d", dayOfMonth, nd.Name, h.Unix()),
				OwnerID:       ownerID,
				NodeKey:       nd.NodeKey,
				MetricType:    "egress",
				IntervalStart: st,
				IntervalEnd:   st.Add(time.Minute),
				Bytes:         b,
			})
			expectedDecEgress += b
		}
	}

	// Seed using write clock = seedUntil so initial historical seeding does not skew test assertions.
	if _, err := repo.PutMetricSamples(store.WithMetricWriteNow(ctx, seedUntil), samples); err != nil {
		t.Fatal(err)
	}
	return nodes, expectedDecEgress
}

// TestV134_Day3AndDay30_60MinuteClockAdvanceAcrossHour verifies GPT & §8 acceptance:
// Day 3 and Day 30, 2 nodes, advancing clock 12:30 -> 13:29 (60 minutes, crossing 13:00).
// Explicitly reports 13:00 cross-hour reads, total reads, rebuild counts, and memory peak under 256 MiB.
func TestV134_Day3AndDay30_60MinuteClockAdvanceAcrossHour(t *testing.T) {
	type daySummary struct {
		coldDocs        int
		cross1300Docs   int
		cross1300Calls  int
		warmedMaxPerMin int
		total60MinDocs  int
		rebuilds        int64
		peakHeapMiB     float64
	}
	results := make(map[int]daySummary)

	for _, day := range []int{3, 30} {
		day := day
		t.Run(fmt.Sprintf("Day%d", day), func(t *testing.T) {
			ctx := context.Background()
			baseRepo := memstore.New()
			meter := newDocMeterRepo(baseRepo, 1)
			prov := mock.New()
			notif := notify.NewDispatcher(baseRepo, nil)
			samp := engine.NewSamplingEngine(meter, prov, notif)

			ownerID := fmt.Sprintf("owner_day_%d", day)
			startClock := time.Date(2026, 12, day, 12, 30, 0, 0, time.UTC)
			curClock := startClock
			samp.WithClock(func() time.Time { return curClock })
			baseRepo.WithClock(func() time.Time { return curClock })

			nodes, wantBytes := seedTwoNodesMonthData(t, baseRepo, ownerID, day, startClock)
			spec := period.Spec{ResetDay: 1, Timezone: "UTC"}

			evalBothNodes := func() int64 {
				reqCtx := samp.WithRequestCache(ctx)
				var total int64
				for _, nd := range nodes {
					eg, _, _, err := samp.ComputeNodeUsageInWindow(reqCtx, ownerID, nd.NodeKey, spec, "2026-12-01")
					if err != nil {
						t.Fatalf("ComputeNodeUsageInWindow(%s) failed: %v", nd.NodeKey, err)
					}
					total += eg
				}
				return total
			}

			// 1. Cold start warmup at 12:30.
			meter.Reset()
			gotWarm := evalBothNodes()
			if gotWarm != wantBytes {
				t.Fatalf("Day %d cold warmup bytes mismatch: want %d got %d", day, wantBytes, gotWarm)
			}
			_, coldDocs, _, _, _ := meter.Snapshot()

			// 2. Advance clock 1 minute at a time for 60 iterations: 12:30 .. 13:29 (crossing 13:00!).
			var total60Docs int
			var cross1300Docs, cross1300Calls int
			var warmedMax int
			var peakAlloc uint64

			for step := 0; step < 60; step++ {
				curClock = startClock.Add(time.Duration(step) * time.Minute)
				// Insert a fresh 1-minute sample on both nodes at each minute (simulating live minute polls!).
				if step > 0 {
					var live []store.MetricSample
					for _, nd := range nodes {
						live = append(live, store.MetricSample{
							DedupKey:      fmt.Sprintf("live-d%d-%s-%d", day, nd.Name, curClock.Unix()),
							OwnerID:       ownerID,
							NodeKey:       nd.NodeKey,
							MetricType:    "egress",
							IntervalStart: curClock.Add(-time.Minute),
							IntervalEnd:   curClock,
							Bytes:         17,
						})
						wantBytes += 17
					}
					if _, err := baseRepo.PutMetricSamples(store.WithMetricWriteNow(ctx, curClock), live); err != nil {
						t.Fatal(err)
					}
				}

				meter.Reset()
				got := evalBothNodes()
				if got != wantBytes {
					t.Fatalf("Day %d step %d (%s) bytes mismatch: want %d got %d", day, step, curClock.Format("15:04"), wantBytes, got)
				}
				// Verify exact parity against uncached repository scan on 13:00 and final step.
				if curClock.Hour() == 13 && (curClock.Minute() == 0 || curClock.Minute() == 29) {
					var uncached int64
					win, _ := period.WindowAt(spec, curClock)
					for _, nd := range nodes {
						raw, err := baseRepo.ListMetricSamples(ctx, ownerID, nd.NodeKey, win.StartUtc, win.EndUtc)
						if err != nil {
							t.Fatal(err)
						}
						for _, sm := range raw {
							allocs, _ := period.SplitInterval(spec, sm.IntervalStart, sm.IntervalEnd, sm.Bytes)
							for _, al := range allocs {
								if al.Window.PeriodKey == "2026-12-01" && sm.MetricType == "egress" {
									uncached += al.Bytes
								}
							}
						}
					}
					if got != uncached {
						t.Fatalf("Day %d %s parity mismatch vs uncached: cached=%d uncached=%d", day, curClock.Format("15:04"), got, uncached)
					}
				}

				calls, docs, _, _, _ := meter.Snapshot()
				total60Docs += docs
				if curClock.Hour() == 13 && curClock.Minute() == 0 {
					cross1300Docs = docs
					cross1300Calls = calls
				} else if docs > warmedMax {
					warmedMax = docs
				}

				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				if ms.HeapAlloc > peakAlloc {
					peakAlloc = ms.HeapAlloc
				}
			}

			stats := samp.CacheStats()
			peakMiB := float64(peakAlloc) / (1024 * 1024)
			results[day] = daySummary{
				coldDocs:        coldDocs,
				cross1300Docs:   cross1300Docs,
				cross1300Calls:  cross1300Calls,
				warmedMaxPerMin: warmedMax,
				total60MinDocs:  total60Docs,
				rebuilds:        stats.GapRebuilds,
				peakHeapMiB:     peakMiB,
			}

			t.Logf("Day %d (2 nodes, 1 shard/hr): coldStartDocs=%d | 13:00 crossHourDocs=%d (calls=%d) | warmedMaxPerMin=%d | 60minTotalDocs=%d | gapRebuilds=%d | cachedHours=%d | peakHeap=%.2f MiB",
				day, coldDocs, cross1300Docs, cross1300Calls, warmedMax, total60Docs, stats.GapRebuilds, stats.CachedClosedHours, peakMiB)

			// §8: Cross-hour first monthly eval <= 20 hourly docs (must NOT rescan whole month!)
			if cross1300Docs > 20 {
				t.Fatalf("Day %d 13:00 cross-hour scanned %d hourly docs (want <= 20, must NOT rescan month)", day, cross1300Docs)
			}
			// Normal warmed minute eval across 2 nodes: 2 * 4 = 8 docs (<= 10)
			if warmedMax > 10 {
				t.Fatalf("Day %d warmed minute eval scanned %d hourly docs (want <= 10)", day, warmedMax)
			}
			// Memory budget sanity check (Cloud Run 256 MiB)
			if peakMiB > 200 {
				t.Fatalf("Day %d peak heap %.2f MiB exceeded safety budget under 256 MiB", day, peakMiB)
			}
		})
	}

	// §8: Warmed reads & 13:00 cross-hour reads must NOT grow from Day 3 to Day 30!
	if results[30].cross1300Docs > results[3].cross1300Docs {
		t.Fatalf("13:00 cross-hour reads grew with day of month: Day3=%d Day30=%d", results[3].cross1300Docs, results[30].cross1300Docs)
	}
	if results[30].total60MinDocs > results[3].total60MinDocs {
		t.Fatalf("60-min warmed reads grew with day of month: Day3=%d Day30=%d", results[3].total60MinDocs, results[30].total60MinDocs)
	}
}

// TestV134_MultiShard_HonestReporting tests GPT's multi-shard requirement:
// 2 nodes x 3 open hours x 2 shards/hr = 12+ open docs; reports true scanned docs, total reads, and request counts with zero truncation.
func TestV134_MultiShard_HonestReporting(t *testing.T) {
	ctx := context.Background()
	baseRepo := memstore.New()
	meter := newDocMeterRepo(baseRepo, 2) // 2 shards per hour!
	prov := mock.New()
	notif := notify.NewDispatcher(baseRepo, nil)
	samp := engine.NewSamplingEngine(meter, prov, notif)

	ownerID := "owner_multishard"
	now := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)
	samp.WithClock(func() time.Time { return now })
	baseRepo.WithClock(func() time.Time { return now })

	nodes, wantBytes := seedTwoNodesMonthData(t, baseRepo, ownerID, 30, now)
	spec := period.Spec{ResetDay: 1, Timezone: "UTC"}

	// Warmup
	reqCtx := samp.WithRequestCache(ctx)
	for _, nd := range nodes {
		if _, _, _, err := samp.ComputeNodeUsageInWindow(reqCtx, ownerID, nd.NodeKey, spec, "2026-12-01"); err != nil {
			t.Fatal(err)
		}
	}

	// Warmed evaluation with 2 shards/hour:
	meter.Reset()
	reqCtx = samp.WithRequestCache(ctx)
	var gotBytes int64
	for _, nd := range nodes {
		eg, _, _, err := samp.ComputeNodeUsageInWindow(reqCtx, ownerID, nd.NodeKey, spec, "2026-12-01")
		if err != nil {
			t.Fatal(err)
		}
		gotBytes += eg
	}
	calls, hourlyDocs, tokenReads, _, _ := meter.Snapshot()
	t.Logf("Multi-shard (2 nodes x 2 shards/hr, Day 30 warmed): scannedHourlyDocs=%d | tokenReads=%d | totalDocReads=%d | listMetricCalls=%d | exactBytes=%d",
		hourlyDocs, tokenReads, meter.TotalDocReads(), calls, gotBytes)

	if gotBytes != wantBytes {
		t.Fatalf("multi-shard byte mismatch (must never truncate): want %d got %d", wantBytes, gotBytes)
	}
	// With 2 nodes x 2 shards/hr x (3 open hours + 1 lookback boundary hour = 4 hours) = 16 docs (never artificially truncated to <=10!)
	if hourlyDocs < 12 || hourlyDocs > 20 {
		t.Fatalf("unexpected multi-shard hourlyDocs=%d (expected 12..20 reflecting actual 2 shards/hr)", hourlyDocs)
	}
	if tokenReads != 1 {
		t.Fatalf("expected 1 metric_late token read per request with WithRequestCache, got %d", tokenReads)
	}
}

// TestV134_ColdStartAndTwoInstancesLateBackfill verifies §2.4, §3.2, and §8:
// Two independent SamplingEngine instances sharing one Repository.
// Instance A warms up; Instance B writes a late sample into a closed hour -> Instance A immediately returns exact updated bytes.
func TestV134_ColdStartAndTwoInstancesLateBackfill(t *testing.T) {
	ctx := context.Background()
	sharedRepo := memstore.New()
	meterA := newDocMeterRepo(sharedRepo, 1)
	provA := mock.New()
	provB := mock.New()
	notif := notify.NewDispatcher(sharedRepo, nil)

	instA := engine.NewSamplingEngine(meterA, provA, notif)
	instB := engine.NewSamplingEngine(sharedRepo, provB, notif)

	now := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)
	instA.WithClock(func() time.Time { return now })
	instB.WithClock(func() time.Time { return now })
	sharedRepo.WithClock(func() time.Time { return now })

	ownerID := "owner_two_inst"
	nodes, wantBytes := seedTwoNodesMonthData(t, sharedRepo, ownerID, 30, now)
	spec := period.Spec{ResetDay: 1, Timezone: "UTC"}

	// Instance A cold start & warmup
	var gotA int64
	for _, nd := range nodes {
		eg, _, _, err := instA.ComputeNodeUsageInWindow(ctx, ownerID, nd.NodeKey, spec, "2026-12-01")
		if err != nil {
			t.Fatal(err)
		}
		gotA += eg
	}
	if gotA != wantBytes {
		t.Fatalf("Instance A warmup mismatch: want %d got %d", wantBytes, gotA)
	}

	// Instance B writes a late backfill into closed hour Dec 5 06:00 (25 days old!)
	lateTime := time.Date(2026, 12, 5, 6, 20, 0, 0, time.UTC)
	provB.AddSamples(provider.NetworkDeltaSample{
		ProjectID:     "proj-a",
		Zone:          "asia-northeast1-b",
		InstanceID:    "1001",
		MetricType:    "egress",
		LabelsHash:    "late-b",
		IntervalStart: lateTime,
		IntervalEnd:   lateTime.Add(time.Minute),
		Bytes:         98765,
	})
	if err := instB.BackfillCurrentMonth(ctx, ownerID, []store.BoundNode{nodes[0]}, "UTC", 1); err != nil {
		t.Fatalf("Instance B BackfillCurrentMonth: %v", err)
	}

	// Instance A NEVER received an in-process notification, yet MUST detect metric_late rotation and return exact updated bytes!
	gotAfterB := int64(0)
	for _, nd := range nodes {
		eg, _, _, err := instA.ComputeNodeUsageInWindow(ctx, ownerID, nd.NodeKey, spec, "2026-12-01")
		if err != nil {
			t.Fatal(err)
		}
		gotAfterB += eg
	}
	if gotAfterB != wantBytes+98765 {
		t.Fatalf("Instance A failed to invalidate on Instance B late write: want %d got %d", wantBytes+98765, gotAfterB)
	}
	if instA.CacheStats().TokenInvalidations < 1 {
		t.Fatalf("expected >=1 token invalidation on Instance A, got %+v", instA.CacheStats())
	}

	// Second late write directly via repository (simulating another instance / batch 2 days old)
	lateDirect := store.MetricSample{
		DedupKey:      "direct-late-dec28",
		OwnerID:       ownerID,
		NodeKey:       nodes[1].NodeKey,
		MetricType:    "egress",
		IntervalStart: time.Date(2026, 12, 28, 8, 15, 0, 0, time.UTC),
		IntervalEnd:   time.Date(2026, 12, 28, 8, 16, 0, 0, time.UTC),
		Bytes:         54321,
	}
	if _, err := sharedRepo.PutMetricSamples(store.WithMetricWriteNow(ctx, now), []store.MetricSample{lateDirect}); err != nil {
		t.Fatal(err)
	}
	gotAfterDirect := int64(0)
	for _, nd := range nodes {
		eg, _, _, err := instA.ComputeNodeUsageInWindow(ctx, ownerID, nd.NodeKey, spec, "2026-12-01")
		if err != nil {
			t.Fatal(err)
		}
		gotAfterDirect += eg
	}
	if gotAfterDirect != wantBytes+98765+54321 {
		t.Fatalf("Instance A missed 2nd late write: want %d got %d", wantBytes+98765+54321, gotAfterDirect)
	}
}

// TestV134_ConcurrentQueryAndLateWriteNoStaleToken deterministically reproduces the §8 race:
// Q1 reads T1 and fetches OLD data -> W commits late sample + T2 -> Q2 caches NEW data under T2 -> Q1 finishes.
// Verifies old data is NEVER stamped under T2 and every subsequent query returns exact NEW bytes.
func TestV134_ConcurrentQueryAndLateWriteNoStaleToken(t *testing.T) {
	ctx := context.Background()
	baseRepo := memstore.New()
	meter := newDocMeterRepo(baseRepo, 1)
	prov := mock.New()
	notif := notify.NewDispatcher(baseRepo, nil)
	samp := engine.NewSamplingEngine(meter, prov, notif)

	ownerID := "owner_race"
	nodeKey := "proj-r/asia-northeast1-b/tokyo"
	now := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)
	samp.WithClock(func() time.Time { return now })
	baseRepo.WithClock(func() time.Time { return now })

	if err := baseRepo.SaveNode(ctx, store.BoundNode{
		OwnerID: ownerID, NodeKey: nodeKey, ProjectID: "proj-r", Zone: "asia-northeast1-b", InstanceID: "2001", Name: "tokyo", State: "RUNNING",
	}); err != nil {
		t.Fatal(err)
	}

	// Seed closed hour Dec 10 05:00 with 100 bytes (initial token T0="").
	closedHr := time.Date(2026, 12, 10, 5, 10, 0, 0, time.UTC)
	if _, err := baseRepo.PutMetricSamples(store.WithMetricWriteNow(ctx, now), []store.MetricSample{{
		DedupKey: "seed-100", OwnerID: ownerID, NodeKey: nodeKey, MetricType: "egress",
		IntervalStart: closedHr, IntervalEnd: closedHr.Add(time.Minute), Bytes: 100,
	}}); err != nil {
		t.Fatal(err)
	}

	q1EnteredList := make(chan struct{})
	releaseQ1 := make(chan struct{})
	var hookOnce sync.Once

	// Intercept Q1 right inside ListMetricSamples (after Q1 already read T1 and is about to read OLD data).
	// Actually capture old data BEFORE pausing, then pause until W + Q2 finish, then return OLD data!
	// We simulate this via a small wrapper repo that freezes Q1's stale response until releaseQ1 closes.
	raceRepo := &staleRaceRepo{
		Repository:    meter,
		q1EnteredList: q1EnteredList,
		releaseQ1:     releaseQ1,
		hookOnce:      &hookOnce,
	}
	sampRace := engine.NewSamplingEngine(raceRepo, prov, notif)
	sampRace.WithClock(func() time.Time { return now })

	winStart := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	winEnd := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

	q1Done := make(chan error, 1)
	go func() {
		_, err := sampRace.ListMetricSamplesCached(ctx, ownerID, nodeKey, winStart, winEnd)
		q1Done <- err
	}()

	// Wait until Q1 has read T1 and captured the OLD pre-write snapshot (100 bytes).
	<-q1EnteredList

	// W commits late sample (+500 bytes) into Dec 10 05:00 AND rotates usage_meta/metric_late -> T2!
	if _, err := baseRepo.PutMetricSamples(store.WithMetricWriteNow(ctx, now), []store.MetricSample{{
		DedupKey: "late-500", OwnerID: ownerID, NodeKey: nodeKey, MetricType: "egress",
		IntervalStart: closedHr.Add(5 * time.Minute), IntervalEnd: closedHr.Add(6 * time.Minute), Bytes: 500,
	}}); err != nil {
		t.Fatal(err)
	}

	// Q2 runs AFTER W, observes T2, caches NEW 600 bytes under T2.
	q2Samples, err := sampRace.ListMetricSamplesCached(ctx, ownerID, nodeKey, winStart, winEnd)
	if err != nil {
		t.Fatalf("Q2 failed: %v", err)
	}
	if sumEgress(q2Samples) != 600 {
		t.Fatalf("Q2 expected 600 bytes, got %d", sumEgress(q2Samples))
	}

	// Now let slow Q1 finish returning its stale 100-byte snapshot!
	close(releaseQ1)
	if err := <-q1Done; err != nil {
		t.Fatalf("Q1 failed: %v", err)
	}

	// Q3 MUST still return 600 bytes (Q1 MUST NOT have overwritten T2's cache with stale 100 bytes!).
	q3Samples, err := sampRace.ListMetricSamplesCached(ctx, ownerID, nodeKey, winStart, winEnd)
	if err != nil {
		t.Fatalf("Q3 failed: %v", err)
	}
	if sumEgress(q3Samples) != 600 {
		t.Fatalf("stale data poisoned T2 cache! Q3 expected 600 bytes, got %d", sumEgress(q3Samples))
	}
}

type staleRaceRepo struct {
	store.Repository
	q1EnteredList chan struct{}
	releaseQ1     chan struct{}
	hookOnce      *sync.Once
}

func (r *staleRaceRepo) ListMetricSamples(ctx context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]store.MetricSample, error) {
	// Capture current snapshot immediately.
	snap, err := r.Repository.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
	if err != nil {
		return nil, err
	}
	isFirst := false
	r.hookOnce.Do(func() { isFirst = true })
	if isFirst {
		close(r.q1EnteredList)
		<-r.releaseQ1
	}
	return snap, nil
}

func sumEgress(samples []store.MetricSample) int64 {
	var s int64
	for _, sm := range samples {
		if sm.MetricType == "egress" {
			s += sm.Bytes
		}
	}
	return s
}

// TestV134_ConcurrentGapRebuildCoalescing verifies GPT's singleflight requirement:
// 12 concurrent goroutines requesting the same missing closed-hour gap coalesce into 1 repo query.
func TestV134_ConcurrentGapRebuildCoalescing(t *testing.T) {
	ctx := context.Background()
	baseRepo := memstore.New()
	meter := newDocMeterRepo(baseRepo, 1)
	prov := mock.New()
	notif := notify.NewDispatcher(baseRepo, nil)

	ownerID := "owner_sf"
	nodeKey := "proj-sf/asia-northeast1-b/tokyo"
	now := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)
	baseRepo.WithClock(func() time.Time { return now })

	if _, err := baseRepo.PutMetricSamples(store.WithMetricWriteNow(ctx, now), []store.MetricSample{{
		DedupKey: "sf-1", OwnerID: ownerID, NodeKey: nodeKey, MetricType: "egress",
		IntervalStart: time.Date(2026, 12, 20, 4, 10, 0, 0, time.UTC),
		IntervalEnd:   time.Date(2026, 12, 20, 4, 11, 0, 0, time.UTC),
		Bytes:         4242,
	}}); err != nil {
		t.Fatal(err)
	}

	// Slow down the first gap fetch briefly so all 12 goroutines pile onto the same in-flight gap.
	var delayOnce sync.Once
	meter.onListMetric = func(ownerID, nodeKey string, startUtc, endUtc time.Time) {
		delayOnce.Do(func() {
			time.Sleep(80 * time.Millisecond)
		})
	}

	samp := engine.NewSamplingEngine(meter, prov, notif)
	samp.WithClock(func() time.Time { return now })

	winStart := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	winEnd := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC) // purely closed window

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := samp.ListMetricSamplesCached(ctx, ownerID, nodeKey, winStart, winEnd)
			if err != nil {
				errs <- err
				return
			}
			if sumEgress(got) != 4242 {
				errs <- fmt.Errorf("want 4242 got %d", sumEgress(got))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	calls, _, _, _, _ := meter.Snapshot()
	stats := samp.CacheStats()
	t.Logf("Singleflight coalescing (%d workers): listMetricCalls=%d | gapRebuilds=%d | gapCoalesced=%d",
		workers, calls, stats.GapRebuilds, stats.GapCoalesced)
	if calls != 1 {
		t.Fatalf("expected 1 coalesced ListMetricSamples call for %d concurrent workers, got %d", workers, calls)
	}
	if stats.GapRebuilds != 1 || stats.GapCoalesced != workers-1 {
		t.Fatalf("expected GapRebuilds=1 GapCoalesced=%d, got %+v", workers-1, stats)
	}
}

// TestV134_ByteParityAcrossTimezonesDSTAndErrors verifies byte-for-byte parity vs uncached reads
// across cross-hour, cross-day, cross-month, DST transitions (America/Los_Angeles), UTC+5:30 (Asia/Kolkata),
// plus strict error propagation without partial caching.
func TestV134_ByteParityAcrossTimezonesDSTAndErrors(t *testing.T) {
	ctx := context.Background()
	baseRepo := memstore.New()
	meter := newDocMeterRepo(baseRepo, 1)
	prov := mock.New()
	notif := notify.NewDispatcher(baseRepo, nil)
	samp := engine.NewSamplingEngine(meter, prov, notif)

	ownerID := "owner_parity"
	nodeKey := "proj-p/us-west1-b/oregon"

	// Test around Nov 2026 DST fall-back (Nov 1, 2026 in America/Los_Angeles) AND month transition Oct->Nov!
	now := time.Date(2026, 11, 15, 14, 35, 0, 0, time.UTC)
	samp.WithClock(func() time.Time { return now })
	baseRepo.WithClock(func() time.Time { return now })

	rng := rand.New(rand.NewSource(20261226))
	var samples []store.MetricSample
	startSeed := time.Date(2026, 10, 29, 22, 0, 0, 0, time.UTC)
	for i := 0; i < 600; i++ {
		offsetMin := rng.Intn(int(now.Sub(startSeed).Minutes()) - 15)
		st := startSeed.Add(time.Duration(offsetMin) * time.Minute)
		dur := time.Duration(1+rng.Intn(12)) * time.Minute // includes cross-hour & cross-day & cross-month intervals!
		mt := "egress"
		if i%3 == 0 {
			mt = "ingress"
		}
		samples = append(samples, store.MetricSample{
			DedupKey:      fmt.Sprintf("rnd-%d", i),
			OwnerID:       ownerID,
			NodeKey:       nodeKey,
			MetricType:    mt,
			IntervalStart: st,
			IntervalEnd:   st.Add(dur),
			Bytes:         int64(100 + rng.Intn(500000)),
		})
	}
	if _, err := baseRepo.PutMetricSamples(store.WithMetricWriteNow(ctx, now), samples); err != nil {
		t.Fatal(err)
	}

	// Verify byte-for-byte parity across multiple timezones & period specs (including DST & UTC+5:30).
	specs := []struct {
		name string
		spec period.Spec
		key  string
	}{
		{"UTC_Nov", period.Spec{ResetDay: 1, Timezone: "UTC"}, "2026-11-01"},
		{"LA_DST_FallBack_Nov", period.Spec{ResetDay: 1, Timezone: "America/Los_Angeles"}, "2026-11-01"},
		{"Kolkata_UTC530_Nov", period.Spec{ResetDay: 1, Timezone: "Asia/Kolkata"}, "2026-11-01"},
		{"Kolkata_ResetDay10", period.Spec{ResetDay: 10, Timezone: "Asia/Kolkata"}, "2026-11-10"},
	}

	for _, tc := range specs {
		// Compute uncached baseline directly from baseRepo.
		loc, err := tc.spec.Validate()
		if err != nil {
			t.Fatal(err)
		}
		anchor, err := time.ParseInLocation("2006-01-02", tc.key, loc)
		if err != nil {
			t.Fatal(err)
		}
		win, err := period.WindowAt(tc.spec, anchor)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := baseRepo.ListMetricSamples(ctx, ownerID, nodeKey, win.StartUtc, win.EndUtc)
		if err != nil {
			t.Fatal(err)
		}
		var wantEg, wantIg int64
		for _, sm := range raw {
			allocs, err := period.SplitInterval(tc.spec, sm.IntervalStart, sm.IntervalEnd, sm.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			for _, al := range allocs {
				if al.Window.PeriodKey != tc.key {
					continue
				}
				if sm.MetricType == "egress" {
					wantEg += al.Bytes
				} else {
					wantIg += al.Bytes
				}
			}
		}

		// Run twice (cold + cached) and assert exact byte-for-byte equality!
		for pass := 1; pass <= 2; pass++ {
			gotEg, gotIg, _, err := samp.ComputeNodeUsageInWindow(ctx, ownerID, nodeKey, tc.spec, tc.key)
			if err != nil {
				t.Fatalf("%s pass %d failed: %v", tc.name, pass, err)
			}
			if gotEg != wantEg || gotIg != wantIg {
				t.Fatalf("%s pass %d byte mismatch! want eg=%d ig=%d, got eg=%d ig=%d",
					tc.name, pass, wantEg, wantIg, gotEg, gotIg)
			}
		}
	}

	// Error handling checks (§0 rule 3 & §8): DB errors MUST fail upward and NEVER cache partial/zero data.
	freshSamp := engine.NewSamplingEngine(meter, prov, notif)
	freshSamp.WithClock(func() time.Time { return now })

	meter.failTokenErr = errors.New("firestore unavailable: token")
	if _, _, _, err := freshSamp.ComputeNodeUsageInWindow(ctx, ownerID, nodeKey, period.Spec{ResetDay: 1, Timezone: "UTC"}, "2026-11-01"); err == nil {
		t.Fatalf("expected error when GetMetricLateToken fails")
	}
	meter.failTokenErr = nil
	if freshSamp.CacheStats().CachedClosedHours != 0 {
		t.Fatalf("must not cache anything when token read fails; got %+v", freshSamp.CacheStats())
	}

	meter.failMetricErr = errors.New("firestore unavailable: metrics")
	if _, _, _, err := freshSamp.ComputeNodeUsageInWindow(ctx, ownerID, nodeKey, period.Spec{ResetDay: 1, Timezone: "UTC"}, "2026-11-01"); err == nil {
		t.Fatalf("expected error when ListMetricSamples fails")
	}
	meter.failMetricErr = nil
	if freshSamp.CacheStats().CachedClosedHours != 0 {
		t.Fatalf("must not cache partial results when metric read fails; got %+v", freshSamp.CacheStats())
	}
}
