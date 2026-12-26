package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/httpapi"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/provider"
	"github.com/misslsf/misslsf/control-plane/internal/provider/mock"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

type faultTickRepo struct {
	store.Repository
	mu               sync.Mutex
	failListPolicies error
}

func (r *faultTickRepo) ListPolicies(ctx context.Context, ownerID string) ([]store.Policy, error) {
	r.mu.Lock()
	err := r.failListPolicies
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return r.Repository.ListPolicies(ctx, ownerID)
}

type faultTickProvider struct {
	*mock.Provider
	mu                  sync.Mutex
	queryCalls          int
	stopCalls           int
	failQueryErr        error
	lostResponseOnStop  bool
	lostStopTargetState string // "STOPPING" or "TERMINATED"
}

func (p *faultTickProvider) QueryNetworkBytes(ctx context.Context, projectID string, instanceIDs []string, startUtc, endUtc time.Time) ([]provider.NetworkDeltaSample, bool, error) {
	p.mu.Lock()
	p.queryCalls++
	err := p.failQueryErr
	p.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	return p.Provider.QueryNetworkBytes(ctx, projectID, instanceIDs, startUtc, endUtc)
}

func (p *faultTickProvider) StopInstance(ctx context.Context, projectID, zone, name string) (string, error) {
	p.mu.Lock()
	p.stopCalls++
	lost := p.lostResponseOnStop
	targetState := p.lostStopTargetState
	p.mu.Unlock()
	if lost {
		// Simulate GCP accepting the stop and transitioning VM state, while the HTTP response is lost!
		if targetState == "" {
			targetState = "STOPPING"
		}
		p.Provider.SetInstanceState(projectID, zone, name, targetState)
		return "", provider.ErrTimeout
	}
	return p.Provider.StopInstance(ctx, projectID, zone, name)
}

func newTickFaultHarness(t *testing.T, ownerID, projectID string) (*testHarness, *faultTickRepo, *faultTickProvider, string) {
	t.Helper()
	baseRepo := memstore.New()
	fRepo := &faultTickRepo{Repository: baseRepo}
	baseProv := mock.New()
	fProv := &faultTickProvider{Provider: baseProv}
	notif := notify.NewDispatcher(fRepo, func() string { return "ev_" + auth.RandomHex(8) })
	notif.WithEmailSender(&spyEmailSender{})

	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	h := &testHarness{
		t:        t,
		repo:     baseRepo,
		prov:     baseProv,
		notifier: notif,
		now:      now,
	}
	clock := func() time.Time { return h.now }
	baseRepo.WithClock(clock)

	authSvc := auth.NewService(fRepo, []byte("test-signing-key-32-bytes-minimum!!"), "https://control.example.test", "sched@example.iam.gserviceaccount.com")
	authSvc.WithClock(clock)
	authSvc.WithOIDCVerifier(fakeOIDC{})

	samp := engine.NewSamplingEngine(fRepo, fProv, notif)
	samp.WithClock(clock)
	pol := engine.NewPolicyEngine(fRepo, fProv, samp, notif)
	pol.WithClock(clock)
	mem := engine.NewMemberEngine(fRepo, notif)
	mem.WithClock(clock)

	srv := httpapi.NewServer(fRepo, fProv, authSvc, samp, pol, mem, notif, ownerID, projectID, "https://control.example.test")
	srv.WithClock(clock)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	h.authSvc = authSvc
	h.sampling = samp
	h.policies = pol
	h.members = mem
	h.srv = srv
	h.ts = ts

	if err := baseRepo.UpsertAccount(context.Background(), store.Account{
		OwnerID:           ownerID,
		ConnectionID:      "conn_" + ownerID,
		Provider:          "gcp",
		ProjectID:         projectID,
		ControlEndpoint:   ts.URL,
		LastCloudTickAt:   now.Add(-time.Minute),
		LastTickSuccessAt: now.Add(-time.Minute),
		CreatedAt:         now.Add(-24 * time.Hour),
		UpdatedAt:         now,
	}); err != nil {
		t.Fatal(err)
	}

	_, tok, _ := h.pairDevice(ownerID, projectID, "Phone-Tick")
	return h, fRepo, fProv, tok
}

func assertProtectionNotHealthy(t *testing.T, h *testHarness, tok string) {
	t.Helper()
	var hz apiv1.HealthResponse
	if code := h.doJSON(http.MethodGet, "/healthz", "", nil, &hz); code != http.StatusOK {
		t.Fatalf("/healthz HTTP %d", code)
	}
	if hz.ProtectionStatus == "healthy" {
		t.Fatalf("/healthz must NOT report healthy after failed tick: %+v", hz)
	}
	var uh apiv1.UnifiedHealthResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/health/unified", tok, nil, &uh); code != http.StatusOK {
		t.Fatalf("/api/v1/health/unified HTTP %d", code)
	}
	if uh.ProtectionStatus == "healthy" || uh.CloudScheduler.Status == "healthy" {
		t.Fatalf("/api/v1/health/unified must NOT report healthy after failed tick: prot=%s sched=%+v", uh.ProtectionStatus, uh.CloudScheduler)
	}
	var dash apiv1.DashboardResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/dashboard", tok, nil, &dash); code != http.StatusOK {
		t.Fatalf("/api/v1/dashboard HTTP %d", code)
	}
	if dash.ProtectionStatus == "healthy" {
		t.Fatalf("/api/v1/dashboard must NOT report healthy after failed tick: %+v", dash.ProtectionStatus)
	}
}

func assertProtectionHealthy(t *testing.T, h *testHarness, tok string) {
	t.Helper()
	var hz apiv1.HealthResponse
	if code := h.doJSON(http.MethodGet, "/healthz", "", nil, &hz); code != http.StatusOK {
		t.Fatalf("/healthz HTTP %d", code)
	}
	if hz.ProtectionStatus != "healthy" {
		t.Fatalf("expected /healthz healthy after recovery, got %+v", hz)
	}
	var uh apiv1.UnifiedHealthResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/health/unified", tok, nil, &uh); code != http.StatusOK {
		t.Fatalf("/api/v1/health/unified HTTP %d", code)
	}
	if uh.CloudScheduler.Status != "healthy" {
		t.Fatalf("expected scheduler healthy after recovery, got %+v", uh.CloudScheduler)
	}
	var dash apiv1.DashboardResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/dashboard", tok, nil, &dash); code != http.StatusOK {
		t.Fatalf("/api/v1/dashboard HTTP %d", code)
	}
	if dash.ProtectionStatus != "healthy" {
		t.Fatalf("expected dashboard healthy after recovery, got %s", dash.ProtectionStatus)
	}
}

// TestV134_TickFault1_SamplingFailureSameMinuteRetryAndManualSync verifies:
// 1. Sampling failure -> HTTP 500, LastTickSuccessAt does NOT advance, health reports failed.
// 2. Manual sync does NOT skip failed tick using LastTickAttemptAt (or recent LastTickSuccessAt).
// 3. Same-minute retry recovers failed sampling + re-evaluates policies + restores healthy.
// 4. Subsequent same-minute call after full completion is idempotently skipped.
func TestV134_TickFault1_SamplingFailureSameMinuteRetryAndManualSync(t *testing.T) {
	h, _, fProv, tok := newTickFaultHarness(t, "owner_fault_samp", "proj-fs")
	nk := h.addNodeAndBind(tok, "proj-fs", "asia-northeast1-b", "701", "tokyo", "东京", "STANDARD", "203.0.113.71", true)

	// Configure a 10GB auto-stop policy.
	if code := h.doJSON(http.MethodPost, "/api/v1/policies", tok, apiv1.PolicyUpsertRequest{
		Name: "10GB 池", Members: []string{nk}, Targets: []string{nk}, Direction: "egress",
		LimitBytes: "10000000000", DisplayUnit: "GB", Mode: "auto_stop", Timezone: "UTC", ResetDay: 1,
		Enabled: true, AcceptHistoryGap: true, ConfirmedRiskAction: true,
	}, nil); code != http.StatusCreated {
		t.Fatalf("create policy HTTP %d", code)
	}

	prevSuccess := h.now.Add(-time.Minute)

	// Inject sampling failure at 10:00:00!
	fProv.failQueryErr = errors.New("cloud monitoring 503")
	h.tickExpectDegraded()

	acc, _ := h.repo.GetAccount(context.Background(), "owner_fault_samp")
	if !acc.LastTickSuccessAt.Equal(prevSuccess) || !acc.LastCloudTickAt.Equal(prevSuccess) {
		t.Fatalf("LastTickSuccessAt/LastCloudTickAt must NOT advance on sampling failure: success=%v cloud=%v prev=%v",
			acc.LastTickSuccessAt, acc.LastCloudTickAt, prevSuccess)
	}
	if !acc.LastTickAttemptAt.Equal(h.now) || acc.LastTickError == "" {
		t.Fatalf("expected LastTickAttemptAt=%v and non-empty LastTickError, got attempt=%v err=%q",
			h.now, acc.LastTickAttemptAt, acc.LastTickError)
	}
	assertProtectionNotHealthy(t, h, tok)

	// Manual sync 5 seconds later MUST NOT skip even though LastTickAttemptAt is 5s ago!
	h.now = h.now.Add(5 * time.Second)
	beforeManualCalls := fProv.queryCalls
	var dashFail apiv1.DashboardResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/sync", tok, nil, &dashFail); code != http.StatusOK {
		t.Fatalf("manual sync HTTP %d", code)
	}
	if fProv.queryCalls <= beforeManualCalls {
		t.Fatalf("manual sync MUST NOT skip a failed tick using LastTickAttemptAt!")
	}
	if dashFail.ProtectionStatus == "healthy" {
		t.Fatalf("manual sync while sampling still failing must NOT report healthy")
	}

	// Clear sampling failure and add 12GB over-quota traffic -> same-minute retry at 10:00:10!
	fProv.failQueryErr = nil
	h.addTraffic("proj-fs", "asia-northeast1-b", "701", "egress", "l1", h.now.Add(-3*time.Minute), h.now.Add(-2*time.Minute), 12_000_000_000)
	h.now = h.now.Add(5 * time.Second) // 10:00:10 (SAME minute 10:00!)
	h.tick()

	// Verify sampling retried AND policies re-evaluated fresh samples and stopped the VM!
	live, _ := h.prov.GetInstance(context.Background(), "proj-fs", "asia-northeast1-b", "tokyo")
	if live.State != "TERMINATED" {
		t.Fatalf("expected same-minute retry to re-evaluate policies after sampling recovery and stop VM, got state=%s", live.State)
	}
	assertProtectionHealthy(t, h, tok)

	// A 3rd cron tick in the SAME minute (10:00:20) after full completion must be idempotently skipped!
	h.now = h.now.Add(10 * time.Second)
	callsBeforeDup := fProv.queryCalls
	var dupBody map[string]any
	if code := h.doJSON(http.MethodPost, "/internal/v1/cron/tick", "valid-scheduler-oidc", nil, &dupBody); code != http.StatusOK {
		t.Fatalf("duplicate completed minute tick HTTP %d", code)
	}
	if fProv.queryCalls != callsBeforeDup || dupBody["processed"].(float64) != 0 {
		t.Fatalf("completed minute tick should be skipped idempotently: calls %d->%d body=%v", callsBeforeDup, fProv.queryCalls, dupBody)
	}

	// Manual sync within 30s AFTER full success DOES short-circuit (0 extra polls).
	h.now = h.now.Add(5 * time.Second) // 10:00:25 (<30s since 10:00:10 success)
	var dashCached apiv1.DashboardResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/sync", tok, nil, &dashCached); code != http.StatusOK {
		t.Fatalf("manual sync after healthy tick HTTP %d", code)
	}
	if fProv.queryCalls != callsBeforeDup {
		t.Fatalf("manual sync within 30s of healthy tick should short-circuit: calls %d->%d", callsBeforeDup, fProv.queryCalls)
	}
}

// TestV134_TickFault2_PolicyFailureSkipsCompletedSamplingOnRetry verifies:
// Sampling succeeds, policy evaluation fails -> HTTP 500, health NOT healthy.
// Same-minute retry skips already-completed sampling and runs ONLY failed policy step -> recovers healthy.
func TestV134_TickFault2_PolicyFailureSkipsCompletedSamplingOnRetry(t *testing.T) {
	h, fRepo, fProv, tok := newTickFaultHarness(t, "owner_fault_pol", "proj-fp")
	_ = h.addNodeAndBind(tok, "proj-fp", "us-west1-b", "702", "oregon", "俄勒冈", "STANDARD", "203.0.113.72", true)

	// Inject policy list failure at 10:00:00.
	fRepo.failListPolicies = errors.New("firestore policies read timeout")
	callsBefore := fProv.queryCalls
	h.tickExpectDegraded()

	if fProv.queryCalls != callsBefore+1 {
		t.Fatalf("expected sampling to run once during initial tick, calls %d->%d", callsBefore, fProv.queryCalls)
	}
	// Clear transient DB fault before querying /api/v1/dashboard (which itself reads ListPolicies),
	// verifying the account's persisted failed tick state STILL reports NOT healthy until a retry succeeds!
	fRepo.failListPolicies = nil
	assertProtectionNotHealthy(t, h, tok)

	// Retry in the SAME minute (10:00:15)!
	h.now = h.now.Add(15 * time.Second)
	callsBeforeRetry := fProv.queryCalls
	h.tick()

	// Sampling already completed for 10:00, so same-minute retry MUST NOT re-poll Cloud Monitoring!
	if fProv.queryCalls != callsBeforeRetry {
		t.Fatalf("same-minute retry should skip already-completed sampling step: calls %d->%d", callsBeforeRetry, fProv.queryCalls)
	}
	assertProtectionHealthy(t, h, tok)
}

// TestV134_TickFault3_StopSubmittedResponseLostNoDuplicateStop verifies:
// StopInstance reaches GCP (VM becomes STOPPING or TERMINATED), but HTTP response is lost (timeout).
// 1. Initial tick returns HTTP 500 and health is NOT healthy.
// 2. Same-minute retry checks live VM state FIRST, confirms/advances action, and NEVER calls StopInstance a 2nd time (stopCalls == 1).
func TestV134_TickFault3_StopSubmittedResponseLostNoDuplicateStop(t *testing.T) {
	for _, targetState := range []string{"STOPPING", "TERMINATED"} {
		targetState := targetState
		t.Run("ProviderState_"+targetState, func(t *testing.T) {
			h, _, fProv, tok := newTickFaultHarness(t, "owner_lost_"+targetState, "proj-ls")
			nk := h.addNodeAndBind(tok, "proj-ls", "asia-northeast1-b", "703", "tokyo", "东京", "STANDARD", "203.0.113.73", true)

			if code := h.doJSON(http.MethodPost, "/api/v1/policies", tok, apiv1.PolicyUpsertRequest{
				Name: "5GB 池", Members: []string{nk}, Targets: []string{nk}, Direction: "egress",
				LimitBytes: "5000000000", DisplayUnit: "GB", Mode: "auto_stop", Timezone: "UTC", ResetDay: 1,
				Enabled: true, AcceptHistoryGap: true, ConfirmedRiskAction: true,
			}, nil); code != http.StatusCreated {
				t.Fatalf("create policy HTTP %d", code)
			}

			// Seed 6GB over-quota egress and enable lost-response fault on StopInstance!
			h.addTraffic("proj-ls", "asia-northeast1-b", "703", "egress", "l1", h.now.Add(-4*time.Minute), h.now.Add(-3*time.Minute), 6_000_000_000)
			fProv.lostResponseOnStop = true
			fProv.lostStopTargetState = targetState

			// Initial tick at 10:00:00 -> StopInstance called ONCE, response lost -> HTTP 500, health NOT healthy.
			h.tickExpectDegraded()
			if fProv.stopCalls != 1 {
				t.Fatalf("expected 1 StopInstance call on initial breach, got %d", fProv.stopCalls)
			}
			assertProtectionNotHealthy(t, h, tok)

			// Clear fault flag (even if provider were healthy now, retry MUST check live state first and NOT re-stop!).
			fProv.lostResponseOnStop = false

			// Same-minute retry at 10:00:08 (inside 30s retry_wait window!):
			// Must inspect live state (STOPPING or TERMINATED), advance action without calling StopInstance again,
			// and NOT spawn a duplicate lock_enforce stop!
			h.now = h.now.Add(8 * time.Second)
			h.tick()

			if fProv.stopCalls != 1 {
				t.Fatalf("duplicate StopInstance detected on same-minute retry! want stopCalls=1 got %d", fProv.stopCalls)
			}
			assertProtectionHealthy(t, h, tok)

			// Verify power action status & next minute verification if STOPPING -> TERMINATED.
			acts, err := h.repo.ListPowerActions(context.Background(), "owner_lost_"+targetState, 10)
			if err != nil || len(acts) != 1 {
				t.Fatalf("expected exactly 1 PowerAction (no duplicate lock_enforce), got %d err=%v", len(acts), err)
			}
			if targetState == "TERMINATED" && acts[0].Status != "succeeded" {
				t.Fatalf("expected action succeeded when live VM is TERMINATED, got %s", acts[0].Status)
			}
			if targetState == "STOPPING" {
				if acts[0].Status != "verifying" {
					t.Fatalf("expected action verifying when live VM is STOPPING, got %s", acts[0].Status)
				}
				// Next minute: GCP finishes shutdown -> VM reaches TERMINATED -> tick confirms succeeded with ZERO extra stops!
				h.prov.SetInstanceState("proj-ls", "asia-northeast1-b", "tokyo", "TERMINATED")
				h.now = h.now.Add(time.Minute)
				h.tick()
				if fProv.stopCalls != 1 {
					t.Fatalf("expected stopCalls still 1 after STOPPING->TERMINATED confirmation, got %d", fProv.stopCalls)
				}
				acts, _ = h.repo.ListPowerActions(context.Background(), "owner_lost_"+targetState, 10)
				if acts[0].Status != "succeeded" {
					t.Fatalf("expected action succeeded after TERMINATED, got %s", acts[0].Status)
				}
			}
		})
	}
}
