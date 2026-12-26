package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/httpapi"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/provider/mock"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

type dashboardMeterRepo struct {
	store.Repository
	mu                sync.Mutex
	shardsPerHour     int
	listNodesCalls    int
	listMetricCalls   int
	scannedHourlyDocs int
	tokenReads        int
	failMetrics       error
}

func (r *dashboardMeterRepo) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listNodesCalls = 0
	r.listMetricCalls = 0
	r.scannedHourlyDocs = 0
	r.tokenReads = 0
}

func (r *dashboardMeterRepo) Snapshot() (listNodes, listMetrics, hourlyDocs, tokenReads int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listNodesCalls, r.listMetricCalls, r.scannedHourlyDocs, r.tokenReads
}

func (r *dashboardMeterRepo) ListNodes(ctx context.Context, ownerID string) ([]store.BoundNode, error) {
	r.mu.Lock()
	r.listNodesCalls++
	r.mu.Unlock()
	return r.Repository.ListNodes(ctx, ownerID)
}

func (r *dashboardMeterRepo) GetMetricLateToken(ctx context.Context, ownerID string) (string, error) {
	r.mu.Lock()
	r.tokenReads++
	r.mu.Unlock()
	return r.Repository.GetMetricLateToken(ctx, ownerID)
}

func (r *dashboardMeterRepo) ListMetricSamples(ctx context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]store.MetricSample, error) {
	r.mu.Lock()
	r.listMetricCalls++
	failErr := r.failMetrics
	shards := r.shardsPerHour
	if shards < 1 {
		shards = 1
	}
	r.mu.Unlock()
	if failErr != nil {
		return nil, failErr
	}

	allOwner, err := r.Repository.ListMetricSamples(ctx, ownerID, nodeKey, time.Time{}, time.Time{})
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
	type bk struct {
		node string
		hr   int64
	}
	matched := make(map[bk]struct{})
	for _, sm := range allOwner {
		hr := sm.IntervalStart.UTC().Truncate(time.Hour)
		if !lo.IsZero() && hr.Before(lo) {
			continue
		}
		if !hi.IsZero() && hr.After(hi) {
			continue
		}
		matched[bk{node: sm.NodeKey, hr: hr.Unix()}] = struct{}{}
	}
	docs := len(matched) * shards
	if docs == 0 {
		docs = 1
	}
	r.mu.Lock()
	r.scannedHourlyDocs += docs
	r.mu.Unlock()

	return r.Repository.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
}

func TestV134_DashboardReusesNodesAndBoundsHourlyDocReads(t *testing.T) {
	for _, tc := range []struct {
		name          string
		day           int
		shardsPerHour int
		maxHourlyDocs int
	}{
		{"Day3_1Shard", 3, 1, 20},
		{"Day30_1Shard", 30, 1, 20},
		{"Day30_2Shards", 30, 2, 24},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			now := time.Date(2026, 12, tc.day, 12, 30, 0, 0, time.UTC)

			baseRepo := memstore.New()
			baseRepo.WithClock(func() time.Time { return now })
			meter := &dashboardMeterRepo{Repository: baseRepo, shardsPerHour: tc.shardsPerHour}

			authSvc := auth.NewService(meter, []byte("test-signing-key-32-bytes-minimum!!"), "https://control.example.test", "sched@example.iam.gserviceaccount.com")
			authSvc.WithClock(func() time.Time { return now })
			authSvc.WithOIDCVerifier(fakeOIDC{})

			prov := mock.New()
			notif := notify.NewDispatcher(meter, nil)
			samp := engine.NewSamplingEngine(meter, prov, notif)
			samp.WithClock(func() time.Time { return now })
			pol := engine.NewPolicyEngine(meter, prov, samp, notif)
			pol.WithClock(func() time.Time { return now })
			mem := engine.NewMemberEngine(meter, notif)
			mem.WithClock(func() time.Time { return now })

			ownerID := "owner_dash_" + tc.name
			srv := httpapi.NewServer(meter, prov, authSvc, samp, pol, mem, notif, ownerID, "proj-dash", "https://control.example.test")
			srv.WithClock(func() time.Time { return now })
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			if err := baseRepo.UpsertAccount(ctx, store.Account{
				OwnerID:         ownerID,
				ConnectionID:    "conn_" + ownerID,
				Provider:        "gcp",
				ProjectID:       "proj-dash",
				ControlEndpoint: ts.URL,
				LastCloudTickAt: now.Add(-30 * time.Second),
				CreatedAt:       now.AddDate(0, -1, 0),
				UpdatedAt:       now,
			}); err != nil {
				t.Fatal(err)
			}

			h := &testHarness{t: t, repo: baseRepo, prov: prov, authSvc: authSvc, sampling: samp, policies: pol, members: mem, notifier: notif, srv: srv, ts: ts, now: now}
			_, accessTok, _ := h.pairDevice(ownerID, "proj-dash", "Pixel")

			// Bind 2 nodes & seed full month up to now
			nodes := []store.BoundNode{
				{OwnerID: ownerID, NodeKey: "proj-dash/asia-northeast1-b/tokyo", ProjectID: "proj-dash", Zone: "asia-northeast1-b", InstanceID: "3001", Name: "tokyo", State: "RUNNING", NetworkTier: "STANDARD"},
				{OwnerID: ownerID, NodeKey: "proj-dash/us-west1-b/oregon", ProjectID: "proj-dash", Zone: "us-west1-b", InstanceID: "3002", Name: "oregon", State: "RUNNING", NetworkTier: "STANDARD"},
			}
			for _, nd := range nodes {
				if err := baseRepo.SaveNode(ctx, nd); err != nil {
					t.Fatal(err)
				}
			}
			dec1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			var seed []store.MetricSample
			var wantDecEgress int64
			for h := dec1; h.Before(now); h = h.Add(time.Hour) {
				st := h.Add(5 * time.Minute)
				if !st.Before(now) {
					continue
				}
				for _, nd := range nodes {
					seed = append(seed, store.MetricSample{
						DedupKey:      fmt.Sprintf("dash-%s-%d", nd.Name, h.Unix()),
						OwnerID:       ownerID,
						NodeKey:       nd.NodeKey,
						MetricType:    "egress",
						IntervalStart: st,
						IntervalEnd:   st.Add(time.Minute),
						Bytes:         1000,
					})
					wantDecEgress += 1000
				}
			}
			if _, err := baseRepo.PutMetricSamples(store.WithMetricWriteNow(ctx, now), seed); err != nil {
				t.Fatal(err)
			}

			doDashboard := func() (*http.Response, apiv1.DashboardResponse) {
				req, _ := http.NewRequest("GET", ts.URL+"/api/v1/dashboard?timezone=UTC", nil)
				req.Header.Set("Authorization", "Bearer "+accessTok)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				var out apiv1.DashboardResponse
				_ = json.NewDecoder(resp.Body).Decode(&out)
				resp.Body.Close()
				return resp, out
			}

			// 1. Cold dashboard request warms closed-hour cache (including Nov lookback for 30d trends).
			r1, d1 := doDashboard()
			if r1.StatusCode != 200 {
				t.Fatalf("cold dashboard status %d", r1.StatusCode)
			}
			if d1.UniqueEgressBytes != fmt.Sprintf("%d", wantDecEgress) {
				t.Fatalf("cold dashboard UniqueEgressBytes: want %d got %s", wantDecEgress, d1.UniqueEgressBytes)
			}
			if len(d1.DailySeries) != tc.day {
				t.Fatalf("expected %d daily trend points, got %d", tc.day, len(d1.DailySeries))
			}

			// 2. Warmed dashboard request: verify R1 (single ListNodes, bounded hourly docs, 1 metric_late token read).
			meter.Reset()
			r2, d2 := doDashboard()
			if r2.StatusCode != 200 {
				t.Fatalf("warmed dashboard status %d", r2.StatusCode)
			}
			listNodes, listMetrics, hourlyDocs, tokenReads := meter.Snapshot()
			t.Logf("%s warmed dashboard: listNodesCalls=%d | listMetricCalls=%d | scannedHourlyDocs=%d | metricLateTokenReads=%d | dailyPoints=%d",
				tc.name, listNodes, listMetrics, hourlyDocs, tokenReads, len(d2.DailySeries))

			if listNodes != 1 {
				t.Fatalf("expected handleDashboard to call ListNodes exactly ONCE (reusing nodes in BuildTrendsForNodes), got %d", listNodes)
			}
			if tokenReads != 1 {
				t.Fatalf("expected 1 metric_late token read per dashboard request, got %d", tokenReads)
			}
			if hourlyDocs > tc.maxHourlyDocs {
				t.Fatalf("warmed dashboard scanned %d hourly docs (want <= %d)", hourlyDocs, tc.maxHourlyDocs)
			}
			if d2.UniqueEgressBytes != d1.UniqueEgressBytes || len(d2.DailySeries) != len(d1.DailySeries) {
				t.Fatalf("warmed dashboard output differed from cold dashboard")
			}

			// 3. DB error during metrics query MUST return HTTP 503 (never silent empty trends / 0 bytes).
			if tc.name == "Day30_1Shard" {
				meter.failMetrics = errors.New("simulated metrics backend error")
				rErr, _ := doDashboard()
				meter.failMetrics = nil
				if rErr.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("expected HTTP 503 when metrics fail, got %d", rErr.StatusCode)
				}
			}
		})
	}
}
