package httpapi_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/httpapi"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	mockprov "github.com/misslsf/misslsf/control-plane/internal/provider/mock"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

type countingAlertsRepo struct {
	store.Repository
	listEventsCalls   int
	countUnreadCalls  int
	latestUnreadCalls int
	listMetricsCalls  int
	failCountErr      error
	failLatestErr     error
}

func (r *countingAlertsRepo) ListAuditEvents(ctx context.Context, ownerID string, limit int) ([]store.AuditEvent, error) {
	r.listEventsCalls++
	return r.Repository.ListAuditEvents(ctx, ownerID, limit)
}

func (r *countingAlertsRepo) CountUnreadAuditEvents(ctx context.Context, ownerID string) (int, error) {
	r.countUnreadCalls++
	if r.failCountErr != nil {
		return 0, r.failCountErr
	}
	return r.Repository.CountUnreadAuditEvents(ctx, ownerID)
}

func (r *countingAlertsRepo) GetLatestUnreadAuditEvent(ctx context.Context, ownerID string) (*store.AuditEvent, error) {
	r.latestUnreadCalls++
	if r.failLatestErr != nil {
		return nil, r.failLatestErr
	}
	return r.Repository.GetLatestUnreadAuditEvent(ctx, ownerID)
}

func (r *countingAlertsRepo) ListMetricSamples(ctx context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]store.MetricSample, error) {
	r.listMetricsCalls++
	return r.Repository.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
}

func TestV134_AlertsSummaryAndDashboardUnreadCount(t *testing.T) {
	baseRepo := memstore.New()
	wrapped := &countingAlertsRepo{Repository: baseRepo}
	prov := mockprov.New()
	notif := notify.NewDispatcher(wrapped, func() string { return "ev_" + auth.RandomHex(8) })
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	authSvc := auth.NewService(wrapped, []byte("test-signing-key-32-bytes-minimum!!"), "https://control.example.test", "sched@example.iam.gserviceaccount.com")
	authSvc.WithClock(clock)
	authSvc.WithOIDCVerifier(fakeOIDC{})

	samp := engine.NewSamplingEngine(wrapped, prov, notif)
	samp.WithClock(clock)
	pol := engine.NewPolicyEngine(wrapped, prov, samp, notif)
	pol.WithClock(clock)
	mem := engine.NewMemberEngine(wrapped, notif)
	mem.WithClock(clock)

	srv := httpapi.NewServer(wrapped, prov, authSvc, samp, pol, mem, notif, "owner_r23", "proj-r23", "https://control.example.test")
	srv.WithClock(clock)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	_ = baseRepo.UpsertAccount(context.Background(), store.Account{
		OwnerID:         "owner_r23",
		ConnectionID:    "conn_owner_r23",
		Provider:        "gcp",
		ProjectID:       "proj-r23",
		ControlEndpoint: ts.URL,
		LastCloudTickAt: now,
		CreatedAt:       now,
		UpdatedAt:       now,
	})

	h := &testHarness{t: t, repo: baseRepo, prov: prov, authSvc: authSvc, sampling: samp, policies: pol, members: mem, notifier: notif, srv: srv, ts: ts, now: now}
	_, tok, _ := h.pairDevice("owner_r23", "proj-r23", "Phone-R23")
	// Clear the pairing audit event so idle state starts at 0 unread.
	if err := baseRepo.MarkAuditEventsRead(context.Background(), "owner_r23"); err != nil {
		t.Fatal(err)
	}

	// Unauthenticated request rejected
	if code := h.doJSON(http.MethodGet, "/api/v1/alerts/summary", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", code)
	}

	// Idle: 0 unread -> only 1 count query, 0 latest queries, 0 listEvents, 0 metric queries
	wrapped.countUnreadCalls, wrapped.latestUnreadCalls, wrapped.listEventsCalls, wrapped.listMetricsCalls = 0, 0, 0, 0
	var sum apiv1.AlertsSummaryResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/alerts/summary", tok, nil, &sum); code != http.StatusOK {
		t.Fatalf("alerts summary idle HTTP %d", code)
	}
	if sum.UnreadCount != 0 || sum.LatestUnread != nil || sum.ServerTimeUtc == "" {
		t.Fatalf("unexpected idle summary: %+v", sum)
	}
	if wrapped.countUnreadCalls != 1 || wrapped.latestUnreadCalls != 0 || wrapped.listEventsCalls != 0 || wrapped.listMetricsCalls != 0 {
		t.Fatalf("unexpected repo calls on idle summary: count=%d latest=%d listEv=%d metrics=%d",
			wrapped.countUnreadCalls, wrapped.latestUnreadCalls, wrapped.listEventsCalls, wrapped.listMetricsCalls)
	}

	// Append 250 unread audit events (> old 200 cap)
	for i := 0; i < 250; i++ {
		if err := baseRepo.AppendAuditEvent(context.Background(), store.AuditEvent{
			EventID:      fmt.Sprintf("ev_r23_%03d", i),
			OwnerID:      "owner_r23",
			TimestampUtc: now.Add(time.Duration(i) * time.Second),
			Category:     "alert",
			Severity:     "warning",
			Action:       "quota_alert",
			Result:       "notified",
			Message:      fmt.Sprintf("告警 #%d", i),
			Read:         false,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Summary returns true unread count (250) + single latest unread event, still 0 listEvents & 0 metrics
	wrapped.countUnreadCalls, wrapped.latestUnreadCalls, wrapped.listEventsCalls, wrapped.listMetricsCalls = 0, 0, 0, 0
	sum = apiv1.AlertsSummaryResponse{}
	if code := h.doJSON(http.MethodGet, "/api/v1/alerts/summary", tok, nil, &sum); code != http.StatusOK {
		t.Fatalf("alerts summary unread HTTP %d", code)
	}
	if sum.UnreadCount != 250 || sum.LatestUnread == nil || sum.LatestUnread.EventID != "ev_r23_249" {
		t.Fatalf("unexpected unread summary: %+v", sum)
	}
	if wrapped.countUnreadCalls != 1 || wrapped.latestUnreadCalls != 1 || wrapped.listEventsCalls != 0 || wrapped.listMetricsCalls != 0 {
		t.Fatalf("unexpected repo calls on unread summary: count=%d latest=%d listEv=%d metrics=%d",
			wrapped.countUnreadCalls, wrapped.latestUnreadCalls, wrapped.listEventsCalls, wrapped.listMetricsCalls)
	}

	// Dashboard uses CountUnreadAuditEvents (true count 250) and NEVER calls ListAuditEvents(200)
	wrapped.countUnreadCalls, wrapped.listEventsCalls = 0, 0
	var dash apiv1.DashboardResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/dashboard?timezone=UTC", tok, nil, &dash); code != http.StatusOK {
		t.Fatalf("dashboard HTTP %d", code)
	}
	if dash.UnreadAlertCount != 250 {
		t.Fatalf("dashboard unreadAlertCount: want 250 got %d", dash.UnreadAlertCount)
	}
	if wrapped.countUnreadCalls != 1 || wrapped.listEventsCalls != 0 {
		t.Fatalf("dashboard must use CountUnreadAuditEvents instead of ListAuditEvents: count=%d listEv=%d",
			wrapped.countUnreadCalls, wrapped.listEventsCalls)
	}

	// Read error MUST propagate as HTTP 503 (never return 0 unread!)
	wrapped.failCountErr = errors.New("firestore unavailable")
	if code := h.doJSON(http.MethodGet, "/api/v1/alerts/summary", tok, nil, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("alerts summary error must return 503, got %d", code)
	}
	if code := h.doJSON(http.MethodGet, "/api/v1/dashboard?timezone=UTC", tok, nil, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("dashboard unread error must return 503, got %d", code)
	}
}
