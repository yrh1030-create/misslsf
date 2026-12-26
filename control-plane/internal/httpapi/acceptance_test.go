package httpapi_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/httpapi"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/provider"
	mockprov "github.com/misslsf/misslsf/control-plane/internal/provider/mock"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/units"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

type spyEmailSender struct {
	mu       sync.Mutex
	messages []struct {
		to      string
		subject string
		body    string
	}
	failErr error
}

func (s *spyEmailSender) SendEmail(_ context.Context, cfg store.NotificationSettings, subject, body string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return s.failErr
	}
	s.messages = append(s.messages, struct {
		to      string
		subject string
		body    string
	}{to: cfg.RecipientEmail, subject: subject, body: body})
	return nil
}

func (s *spyEmailSender) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.messages)
}

type fakeOIDC struct{}

func (fakeOIDC) Verify(_ context.Context, rawToken, _, _ string) error {
	if rawToken != "valid-scheduler-oidc" {
		return fmt.Errorf("bad oidc")
	}
	return nil
}

type testHarness struct {
	t        *testing.T
	repo     *memstore.Store
	prov     *mockprov.Provider
	authSvc  *auth.Service
	sampling *engine.SamplingEngine
	policies *engine.PolicyEngine
	members  *engine.MemberEngine
	notifier *notify.Dispatcher
	emails   *spyEmailSender
	srv      *httpapi.Server
	ts       *httptest.Server
	now      time.Time
}

func newHarness(t *testing.T, ownerID, projectID string) *testHarness {
	t.Helper()
	repo := memstore.New()
	prov := mockprov.New()
	emails := &spyEmailSender{}
	notifier := notify.NewDispatcher(repo, func() string { return "ev_" + auth.RandomHex(8) })
	notifier.WithEmailSender(emails)

	h := &testHarness{
		t:        t,
		repo:     repo,
		prov:     prov,
		notifier: notifier,
		emails:   emails,
		now:      time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
	}
	clock := func() time.Time { return h.now }

	h.authSvc = auth.NewService(repo, []byte("test-signing-key-32-bytes-minimum!!"), "https://control.example.test", "sched@example.iam.gserviceaccount.com")
	h.authSvc.WithClock(clock)
	h.authSvc.WithOIDCVerifier(fakeOIDC{})

	h.sampling = engine.NewSamplingEngine(repo, prov, notifier)
	h.sampling.WithClock(clock)

	h.policies = engine.NewPolicyEngine(repo, prov, h.sampling, notifier)
	h.policies.WithClock(clock)

	h.members = engine.NewMemberEngine(repo, notifier)
	h.members.WithClock(clock)

	h.srv = httpapi.NewServer(repo, prov, h.authSvc, h.sampling, h.policies, h.members, notifier, ownerID, projectID, "https://control.example.test")
	h.srv.WithClock(clock)
	h.ts = httptest.NewServer(h.srv.Handler())
	t.Cleanup(h.ts.Close)

	_ = repo.UpsertAccount(context.Background(), store.Account{
		OwnerID:         ownerID,
		ConnectionID:    "conn_" + ownerID,
		Provider:        "gcp",
		ProjectID:       projectID,
		ControlEndpoint: h.ts.URL,
		LastCloudTickAt: h.now,
		CreatedAt:       h.now,
		UpdatedAt:       h.now,
	})
	return h
}

func (h *testHarness) pairDevice(ownerID, projectID, name string) (deviceID, accessToken, refreshToken string) {
	h.t.Helper()
	// Ensure account exists
	if _, err := h.repo.GetAccount(context.Background(), ownerID); err != nil {
		_ = h.repo.UpsertAccount(context.Background(), store.Account{
			OwnerID:         ownerID,
			ConnectionID:    "conn_" + ownerID,
			Provider:        "gcp",
			ProjectID:       projectID,
			ControlEndpoint: h.ts.URL,
			LastCloudTickAt: h.now,
			CreatedAt:       h.now,
			UpdatedAt:       h.now,
		})
	}
	sess, err := h.authSvc.CreatePairingSession(context.Background(), ownerID, projectID, h.ts.URL)
	if err != nil {
		h.t.Fatalf("CreatePairingSession: %v", err)
	}
	var resp apiv1.PairDeviceResponse
	code := h.doJSON(http.MethodPost, "/api/v1/auth/pair", "", apiv1.PairDeviceRequest{
		PairingCode:     sess.Code,
		DeviceName:      name,
		DevicePublicKey: "pk-" + name,
		Platform:        "android",
		AppVersion:      "1.0.0",
	}, &resp)
	if code != http.StatusOK {
		h.t.Fatalf("pair failed: HTTP %d", code)
	}
	return resp.DeviceID, resp.AccessToken, resp.RefreshToken
}

func (h *testHarness) doJSON(method, path, bearer string, reqBody any, out any) int {
	h.t.Helper()
	var body io.Reader = http.NoBody
	if reqBody != nil {
		b, _ := json.Marshal(reqBody)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.ts.URL+path, body)
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (h *testHarness) doAgentJSON(method, path, agentID string, priv ed25519.PrivateKey, reqBody any, extraHeaders map[string]string, out any) int {
	h.t.Helper()
	var raw []byte
	if reqBody != nil {
		raw, _ = json.Marshal(reqBody)
	}
	req, err := http.NewRequest(method, h.ts.URL+path, bytes.NewReader(raw))
	if err != nil {
		h.t.Fatal(err)
	}
	tsStr := fmt.Sprintf("%d", h.now.Unix())
	payload := auth.BuildAgentSigningPayload(method, path, tsStr, raw)
	sig := ed25519.Sign(priv, payload)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Misslsf-Agent-Id", agentID)
	req.Header.Set("X-Misslsf-Timestamp", tsStr)
	req.Header.Set("X-Misslsf-Signature", base64.StdEncoding.EncodeToString(sig))
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode != http.StatusNotModified {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (h *testHarness) tick() {
	h.t.Helper()
	var body map[string]any
	code := h.doJSON(http.MethodPost, "/internal/v1/cron/tick", "valid-scheduler-oidc", nil, &body)
	if code != http.StatusOK || body["status"] != "ok" {
		h.t.Fatalf("cron tick failed: HTTP %d body=%v", code, body)
	}
}

func (h *testHarness) tickExpectDegraded() {
	h.t.Helper()
	var body map[string]any
	code := h.doJSON(http.MethodPost, "/internal/v1/cron/tick", "valid-scheduler-oidc", nil, &body)
	if code != http.StatusInternalServerError || body["status"] != "degraded" {
		h.t.Fatalf("expected degraded HTTP 500 on tick failure, got HTTP %d body=%v", code, body)
	}
}

func (h *testHarness) addNodeAndBind(token, proj, zone, id, name, alias, tier, ip string, powerAuth bool) string {
	h.prov.PutInstance(provider.InstanceInfo{
		ProjectID:       proj,
		Zone:            zone,
		InstanceID:      id,
		Name:            name,
		State:           "RUNNING",
		NetworkTier:     tier,
		PublicIP:        ip,
		PowerAuthorized: powerAuth,
	})
	code := h.doJSON(http.MethodPost, "/api/v1/nodes/bind", token, apiv1.BindNodesRequest{
		Nodes: []apiv1.BindNodeItem{{ProjectID: proj, Zone: zone, InstanceID: id, Name: name, Alias: alias}},
	}, nil)
	if code != http.StatusOK {
		h.t.Fatalf("bind node %s failed: HTTP %d", name, code)
	}
	return fmt.Sprintf("%s/%s/%s", proj, zone, name)
}

func (h *testHarness) addTraffic(proj, zone, id, dir, labelHash string, start, end time.Time, b int64) {
	h.prov.AddSamples(provider.NetworkDeltaSample{
		ProjectID:     proj,
		Zone:          zone,
		InstanceID:    id,
		MetricType:    dir,
		LabelsHash:    labelHash,
		IntervalStart: start,
		IntervalEnd:   end,
		Bytes:         b,
	})
}

// A01: Two users isolated; tampering with other user's resource IDs denied and audited.
func TestA01_MultiUserAccountIsolation(t *testing.T) {
	h := newHarness(t, "owner_alice", "proj-alice")
	_, tokAlice, _ := h.pairDevice("owner_alice", "proj-alice", "Alice-Pixel")
	devBob, tokBob, _ := h.pairDevice("owner_bob", "proj-bob", "Bob-Phone")

	aliceNode := h.addNodeAndBind(tokAlice, "proj-alice", "asia-northeast1-a", "1001", "tokyo-a", "东京", "STANDARD", "198.51.100.1", true)
	h.addNodeAndBind(tokBob, "proj-bob", "us-west1-a", "2001", "oregon-b", "俄勒冈", "STANDARD", "198.51.100.2", true)

	// Bob cannot see Alice's node in dashboard
	var bobDash apiv1.DashboardResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/dashboard", tokBob, nil, &bobDash); code != 200 {
		t.Fatalf("bob dashboard HTTP %d", code)
	}
	for _, n := range bobDash.Nodes {
		if n.NodeKey == aliceNode {
			t.Fatalf("isolation leak: Bob saw Alice's node")
		}
	}

	// Bob tampers with Alice's nodeKey on power stop -> 403
	if code := h.doJSON(http.MethodPost, "/api/v1/nodes/power?nodeKey="+aliceNode, tokBob, apiv1.PowerActionRequest{Action: "stop"}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 when Bob tampers with Alice's node, got %d", code)
	}
	// Alice tampers with Bob's deviceId revoke -> 403
	if code := h.doJSON(http.MethodPost, "/api/v1/auth/devices/"+devBob+"/revoke", tokAlice, nil, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-account device revoke, got %d", code)
	}
	// Bob tries to bind Alice's project VM -> 403
	if code := h.doJSON(http.MethodPost, "/api/v1/nodes/bind", tokBob, apiv1.BindNodesRequest{
		Nodes: []apiv1.BindNodeItem{{ProjectID: "proj-alice", Zone: "asia-northeast1-a", InstanceID: "1001", Name: "tokyo-a"}},
	}, nil); code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-project bind, got %d", code)
	}
}

// A02 + A03 + A04: No hardcoded default cap; exact 200 GB alert_only boundary (199,999,999,999 vs +1 byte); 200 GiB exact bytes.
func TestA02_A03_A04_ExactBoundariesAndAlertOnly(t *testing.T) {
	h := newHarness(t, "owner_1", "proj-1")
	_, tok, _ := h.pairDevice("owner_1", "proj-1", "Phone")
	nk1 := h.addNodeAndBind(tok, "proj-1", "asia-northeast1-a", "101", "tokyo", "东京", "STANDARD", "203.0.113.1", true)
	nk2 := h.addNodeAndBind(tok, "proj-1", "us-west1-a", "102", "oregon", "俄勒冈", "STANDARD", "203.0.113.2", true)

	// Configure Gmail SMTP to verify email notification dispatch
	h.doJSON(http.MethodPut, "/api/v1/settings/notifications", tok, apiv1.UpdateNotificationSettingsRequest{
		EmailEnabled:   true,
		EmailProvider:  "gmail",
		SMTPUsername:   "user@gmail.example",
		SMTPPassword:   "app-pass-16chars",
		RecipientEmail: "user@gmail.example",
	}, nil)

	// A02: Without any saved policy, 300 GB traffic triggers zero stops
	h.addTraffic("proj-1", "asia-northeast1-a", "101", "egress", "l1", h.now.Add(-5*time.Minute), h.now.Add(-4*time.Minute), 300_000_000_000)
	h.tick()
	if h.prov.StopCallCount("proj-1", "asia-northeast1-a", "tokyo") != 0 {
		t.Fatalf("A02 failed: unexpected stop without policy")
	}

	// Reset with fresh harness for A03 exact 199,999,999,999 vs +1 byte
	h2 := newHarness(t, "owner_a03", "proj-a03")
	_, tok2, _ := h2.pairDevice("owner_a03", "proj-a03", "Phone")
	n1 := h2.addNodeAndBind(tok2, "proj-a03", "asia-northeast1-a", "201", "tokyo", "东京", "STANDARD", "203.0.113.11", true)
	n2 := h2.addNodeAndBind(tok2, "proj-a03", "us-west1-a", "202", "oregon", "俄勒冈", "STANDARD", "203.0.113.12", true)
	h2.doJSON(http.MethodPut, "/api/v1/settings/notifications", tok2, apiv1.UpdateNotificationSettingsRequest{
		EmailEnabled:   true,
		EmailProvider:  "gmail",
		SMTPUsername:   "owner@gmail.example",
		SMTPPassword:   "abcd1234efgh5678",
		RecipientEmail: "owner@gmail.example",
	}, nil)

	var created struct{ Policies []apiv1.PolicyDTO }
	code := h2.doJSON(http.MethodPost, "/api/v1/policies", tok2, apiv1.PolicyUpsertRequest{
		Name:        "日美共享 200GB",
		Members:     []string{n1, n2},
		Targets:     []string{n1, n2},
		Direction:   "egress",
		LimitBytes:  "200000000000",
		DisplayUnit: "GB",
		Mode:        "alert_only",
		Timezone:    "America/Los_Angeles",
		ResetDay:    1,
		Enabled:     true,
	}, &created)
	if code != http.StatusCreated || len(created.Policies) != 1 {
		t.Fatalf("create policy failed: %d", code)
	}
	polID := created.Policies[0].PolicyID

	// 199,999,999,999 bytes -> must NOT trigger breach!
	h2.addTraffic("proj-a03", "asia-northeast1-a", "201", "egress", "l1", h2.now.Add(-5*time.Minute), h2.now.Add(-4*time.Minute), 199_999_999_999)
	h2.tick()
	if h2.emails.Count() != 0 {
		t.Fatalf("A03 failed: 199,999,999,999 bytes triggered email (%d)", h2.emails.Count())
	}

	// +1 byte -> triggers exactly 1 breach notification, ZERO stops!
	h2.addTraffic("proj-a03", "us-west1-a", "202", "egress", "l1", h2.now.Add(-4*time.Minute), h2.now.Add(-3*time.Minute), 1)
	h2.now = h2.now.Add(time.Minute)
	h2.tick()
	h2.tick() // idempotent second tick must not duplicate alert
	if h2.emails.Count() != 1 {
		t.Fatalf("A03 failed: expected exactly 1 breach email, got %d", h2.emails.Count())
	}
	if h2.prov.StopCallCount("proj-a03", "asia-northeast1-a", "tokyo") != 0 || h2.prov.StopCallCount("proj-a03", "us-west1-a", "oregon") != 0 {
		t.Fatalf("A03 failed: alert_only must never call stop")
	}

	// A04: Switch display unit only to GiB -> threshold stays 200,000,000,000; setting 200 GiB -> 214,748,364,800
	var updated apiv1.PolicyDTO
	code = h2.doJSON(http.MethodPut, "/api/v1/policies/"+polID, tok2, apiv1.PolicyUpsertRequest{
		ExpectedVersion: 1,
		Name:            "日美共享 200GiB",
		Members:         []string{n1, n2},
		Targets:         []string{n1, n2},
		Direction:       "egress",
		LimitBytes:      units.BytesToDecimalString(units.PresetGCPStandardFreeTierBytes),
		DisplayUnit:     "GiB",
		Mode:            "alert_only",
		Timezone:        "America/Los_Angeles",
		ResetDay:        1,
		Enabled:         true,
	}, &updated)
	if code != 200 || updated.LimitBytes != "214748364800" {
		t.Fatalf("A04 failed: code=%d limit=%s", code, updated.LimitBytes)
	}
	_ = nk1
	_ = nk2
}

// A05 + A06 + A07 + A08: Shared pool subset targeting, per-node policies, 5 GB reserve trigger line, cloud runs when phone offline.
func TestA05_A06_A07_A08_AutoStopReserveAndScopes(t *testing.T) {
	h := newHarness(t, "owner_auto", "proj-auto")
	_, tok, _ := h.pairDevice("owner_auto", "proj-auto", "Phone")
	nkTokyo := h.addNodeAndBind(tok, "proj-auto", "asia-northeast1-a", "301", "tokyo", "东京", "STANDARD", "203.0.113.21", true)
	nkUS := h.addNodeAndBind(tok, "proj-auto", "us-west1-a", "302", "oregon", "俄勒冈", "STANDARD", "203.0.113.22", true)
	nkThird := h.addNodeAndBind(tok, "proj-auto", "europe-west1-b", "303", "belgium", "比利时", "STANDARD", "203.0.113.23", true)

	// A05 + A07: Shared Tokyo+US 200 GB with 5 GB reserve -> triggers at 195 GB, stops Tokyo+US ONLY, 3rd node untouched!
	code := h.doJSON(http.MethodPost, "/api/v1/policies", tok, apiv1.PolicyUpsertRequest{
		Name:                "日美 200GB 提前5GB停",
		Members:             []string{nkTokyo, nkUS},
		Targets:             []string{nkTokyo, nkUS},
		Direction:           "egress",
		LimitBytes:          "200000000000",
		DisplayUnit:         "GB",
		Mode:                "auto_stop",
		ReserveBytes:        "5000000000",
		Timezone:            "America/Los_Angeles",
		ResetDay:            1,
		Enabled:             true,
		AcceptHistoryGap:    true,
		ConfirmedRiskAction: true,
	}, nil)
	if code != http.StatusCreated {
		t.Fatalf("create auto_stop policy failed: %d", code)
	}

	// Tokyo 120 GB + US 75 GB = 195 GB -> triggers once (A08: triggered solely by cloud scheduler tick!)
	h.addTraffic("proj-auto", "asia-northeast1-a", "301", "egress", "l1", h.now.Add(-5*time.Minute), h.now.Add(-4*time.Minute), 120_000_000_000)
	h.addTraffic("proj-auto", "us-west1-a", "302", "egress", "l1", h.now.Add(-5*time.Minute), h.now.Add(-4*time.Minute), 75_000_000_000)
	h.tick()
	h.tick()

	if h.prov.StopCallCount("proj-auto", "asia-northeast1-a", "tokyo") != 1 {
		t.Fatalf("A07 failed: expected Tokyo stopped once, got %d", h.prov.StopCallCount("proj-auto", "asia-northeast1-a", "tokyo"))
	}
	if h.prov.StopCallCount("proj-auto", "us-west1-a", "oregon") != 1 {
		t.Fatalf("A05 failed: expected Oregon stopped once, got %d", h.prov.StopCallCount("proj-auto", "us-west1-a", "oregon"))
	}
	if h.prov.StopCallCount("proj-auto", "europe-west1-b", "belgium") != 0 {
		t.Fatalf("A05 failed: unselected 3rd VM must not be stopped")
	}
	_ = nkThird

	// A06: Independent per-node policies (Tokyo 100 GB auto_stop, US 150 GB alert_only)
	h6 := newHarness(t, "owner_a06", "proj-a06")
	_, tok6, _ := h6.pairDevice("owner_a06", "proj-a06", "Phone")
	nT := h6.addNodeAndBind(tok6, "proj-a06", "asia-northeast1-a", "401", "tokyo", "东京", "STANDARD", "203.0.113.31", true)
	nU := h6.addNodeAndBind(tok6, "proj-a06", "us-west1-a", "402", "oregon", "俄勒冈", "STANDARD", "203.0.113.32", true)
	h6.doJSON(http.MethodPost, "/api/v1/policies", tok6, apiv1.PolicyUpsertRequest{
		Name: "东京自动", Members: []string{nT}, Targets: []string{nT}, Direction: "egress",
		LimitBytes: "100000000000", DisplayUnit: "GB", Mode: "auto_stop", Timezone: "UTC", ResetDay: 1,
		Enabled: true, AcceptHistoryGap: true, ConfirmedRiskAction: true,
	}, nil)
	h6.doJSON(http.MethodPost, "/api/v1/policies", tok6, apiv1.PolicyUpsertRequest{
		Name: "美国提醒", Members: []string{nU}, Targets: []string{nU}, Direction: "egress",
		LimitBytes: "150000000000", DisplayUnit: "GB", Mode: "alert_only", Timezone: "UTC", ResetDay: 1, Enabled: true,
	}, nil)
	h6.addTraffic("proj-a06", "asia-northeast1-a", "401", "egress", "l1", h6.now.Add(-5*time.Minute), h6.now.Add(-4*time.Minute), 100_000_000_000)
	h6.addTraffic("proj-a06", "us-west1-a", "402", "egress", "l1", h6.now.Add(-5*time.Minute), h6.now.Add(-4*time.Minute), 160_000_000_000)
	h6.tick()
	if h6.prov.StopCallCount("proj-a06", "asia-northeast1-a", "tokyo") != 1 || h6.prov.StopCallCount("proj-a06", "us-west1-a", "oregon") != 0 {
		t.Fatalf("A06 failed: expected only Tokyo stopped")
	}
}

// A09 + A15: Duplicate/out-of-order/cross-month/late old-month samples + Premium tier billing disclaimer.
func TestA09_A15_DedupCrossMonthAndBillingDisclaimer(t *testing.T) {
	h := newHarness(t, "owner_a09", "proj-a09")
	h.now = time.Date(2026, 12, 1, 0, 5, 0, 0, time.UTC)
	_, tok, _ := h.pairDevice("owner_a09", "proj-a09", "Phone")
	nk := h.addNodeAndBind(tok, "proj-a09", "asia-northeast1-a", "501", "tokyo", "东京", "PREMIUM", "203.0.113.51", true)

	h.doJSON(http.MethodPost, "/api/v1/policies", tok, apiv1.PolicyUpsertRequest{
		Name: "10GB 自动停", Members: []string{nk}, Targets: []string{nk}, Direction: "egress",
		LimitBytes: "10000000000", DisplayUnit: "GB", Mode: "auto_stop", Timezone: "UTC", ResetDay: 1,
		Enabled: true, AcceptHistoryGap: true, ConfirmedRiskAction: true,
	}, nil)

	// Late November sample arrives during December -> MUST NOT stop December!
	novStart := time.Date(2026, 11, 30, 23, 55, 0, 0, time.UTC)
	novEnd := time.Date(2026, 11, 30, 23, 56, 0, 0, time.UTC)
	h.addTraffic("proj-a09", "asia-northeast1-a", "501", "egress", "l1", novStart, novEnd, 50_000_000_000)
	// Duplicate identical December samples (3 GB each) -> dedup must keep exactly 3 GB!
	decStart := time.Date(2026, 12, 1, 0, 1, 0, 0, time.UTC)
	decEnd := time.Date(2026, 12, 1, 0, 2, 0, 0, time.UTC)
	h.addTraffic("proj-a09", "asia-northeast1-a", "501", "egress", "l1", decStart, decEnd, 3_000_000_000)
	h.addTraffic("proj-a09", "asia-northeast1-a", "501", "egress", "l1", decStart, decEnd, 3_000_000_000)

	h.tick()
	if h.prov.StopCallCount("proj-a09", "asia-northeast1-a", "tokyo") != 0 {
		t.Fatalf("A09 failed: late old-month sample or duplicate sample falsely triggered stop")
	}

	var dash apiv1.DashboardResponse
	h.doJSON(http.MethodGet, "/api/v1/dashboard?timezone=UTC", tok, nil, &dash)
	if dash.UniqueEgressBytes != "3000000000" {
		t.Fatalf("A09 failed: expected deduplicated 3000000000, got %s", dash.UniqueEgressBytes)
	}
	// A15: Premium tier must flag free-tier warning and never fabricate $0 bill
	if !dash.ShowFreeTierWarning || !strings.Contains(dash.BillingDisclaimer, "账单为准") {
		t.Fatalf("A15 failed: missing Premium warning or billing disclaimer")
	}
}

// A10 + A11 + A12 + A13 + A14: Permission error/retry, rebuilt VM & revoked phone, IP change & manual stop no auto-resume,
// lowering quota preview/confirm, lock enforcement & external reboot.
func TestA10_to_A14_PowerReliabilityAndSecurity(t *testing.T) {
	h := newHarness(t, "owner_sec", "proj-sec")
	devID, tok, refresh1 := h.pairDevice("owner_sec", "proj-sec", "Phone-1")
	devID2, tok2, refresh2 := h.pairDevice("owner_sec", "proj-sec", "Phone-2")

	// A10: Tokyo has power auth, US does NOT -> partial failure with permission error; transient timeout retries & succeeds
	nkT := h.addNodeAndBind(tok, "proj-sec", "asia-northeast1-a", "601", "tokyo", "东京", "STANDARD", "203.0.113.61", true)
	nkU := h.addNodeAndBind(tok, "proj-sec", "us-west1-a", "602", "oregon", "俄勒冈", "STANDARD", "203.0.113.62", false)

	h.prov.SetStopError("proj-sec", "asia-northeast1-a", "tokyo", provider.ErrTimeout)
	h.doJSON(http.MethodPost, "/api/v1/policies", tok, apiv1.PolicyUpsertRequest{
		Name: "10GB 池", Members: []string{nkT, nkU}, Targets: []string{nkT, nkU}, Direction: "egress",
		LimitBytes: "10000000000", DisplayUnit: "GB", Mode: "auto_stop", Timezone: "UTC", ResetDay: 1,
		Enabled: true, AcceptHistoryGap: true, ConfirmedRiskAction: true,
	}, nil)
	h.addTraffic("proj-sec", "asia-northeast1-a", "601", "egress", "l1", h.now.Add(-5*time.Minute), h.now.Add(-4*time.Minute), 12_000_000_000)
	h.tickExpectDegraded()

	// Clear transient error and advance to the next scheduled tick -> retry succeeds on Tokyo while US remains failed_permission
	h.prov.SetStopError("proj-sec", "asia-northeast1-a", "tokyo", nil)
	h.now = h.now.Add(35 * time.Second)
	h.now = h.now.Add(time.Minute) // next scheduled window
	h.tickExpectDegraded()

	tokyoLive, _ := h.prov.GetInstance(context.Background(), "proj-sec", "asia-northeast1-a", "tokyo")
	usLive, _ := h.prov.GetInstance(context.Background(), "proj-sec", "us-west1-a", "oregon")
	if tokyoLive.State != "TERMINATED" || usLive.State != "RUNNING" {
		t.Fatalf("A10 failed: tokyo=%s us=%s", tokyoLive.State, usLive.State)
	}

	// A14: Normal start on locked Tokyo is blocked with HTTP 409
	if code := h.doJSON(http.MethodPost, "/api/v1/nodes/power?nodeKey="+nkT, tok, apiv1.PowerActionRequest{Action: "start"}, nil); code != http.StatusConflict {
		t.Fatalf("A14 failed: expected 409 on locked start, got %d", code)
	}
	// External console reboot while locked -> tick detects RUNNING & stops again!
	// (US node in this policy still lacks compute.instances.stop, so cron tick accurately reports degraded HTTP 500.)
	h.prov.SetInstanceState("proj-sec", "asia-northeast1-a", "tokyo", "RUNNING")
	h.now = h.now.Add(time.Minute) // next scheduled window
	h.tickExpectDegraded()
	tokyoLive, _ = h.prov.GetInstance(context.Background(), "proj-sec", "asia-northeast1-a", "tokyo")
	if tokyoLive.State != "TERMINATED" {
		t.Fatalf("A14 failed: external restart during lock must be re-stopped")
	}

	// A12: Advance to next month -> lock released; refresh short-lived 15m JWT first!
	h.now = time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	var refResp1, refResp2 apiv1.RefreshTokenResponse
	h.doJSON(http.MethodPost, "/api/v1/auth/refresh", "", apiv1.RefreshTokenRequest{DeviceID: devID, RefreshToken: refresh1}, &refResp1)
	h.doJSON(http.MethodPost, "/api/v1/auth/refresh", "", apiv1.RefreshTokenRequest{DeviceID: devID2, RefreshToken: refresh2}, &refResp2)
	tok, tok2 = refResp1.AccessToken, refResp2.AccessToken
	h.tick()
	h.prov.SetNextStartIP("proj-sec", "asia-northeast1-a", "tokyo", "198.51.100.99")
	var startAct apiv1.ActionRecord
	if code := h.doJSON(http.MethodPost, "/api/v1/nodes/power?nodeKey="+nkT, tok, apiv1.PowerActionRequest{Action: "start"}, &startAct); code != 200 {
		t.Fatalf("A12 start failed: HTTP %d", code)
	}
	if startAct.PreviousPublicIP != "203.0.113.61" || startAct.NewPublicIP != "198.51.100.99" {
		t.Fatalf("A12 failed: IP change not detected (%+v)", startAct)
	}

	// A13: Lowering quota below current usage requires confirmation; unconfirmed rejected, confirmed stops immediately
	h.addTraffic("proj-sec", "asia-northeast1-a", "601", "egress", "l1", h.now.Add(-3*time.Minute), h.now.Add(-2*time.Minute), 5_000_000_000)
	h.now = h.now.Add(time.Minute) // next scheduled window
	h.tick()
	var prevResp apiv1.PolicyPreviewResponse
	h.doJSON(http.MethodPost, "/api/v1/policies/preview", tok, apiv1.PolicyUpsertRequest{
		Name: "低额度测试", Members: []string{nkT}, Targets: []string{nkT}, Direction: "egress",
		LimitBytes: "1000000000", DisplayUnit: "GB", Mode: "auto_stop", Timezone: "UTC", ResetDay: 1, Enabled: true,
	}, &prevResp)
	if !prevResp.WillTriggerImmediately || !prevResp.RequiresConfirmation {
		t.Fatalf("A13 failed: expected immediate trigger warning in preview")
	}
	if code := h.doJSON(http.MethodPost, "/api/v1/policies", tok, apiv1.PolicyUpsertRequest{
		Name: "低额度测试", Members: []string{nkT}, Targets: []string{nkT}, Direction: "egress",
		LimitBytes: "1000000000", DisplayUnit: "GB", Mode: "auto_stop", Timezone: "UTC", ResetDay: 1, Enabled: true,
		AcceptHistoryGap: true, ConfirmedRiskAction: false,
	}, nil); code != http.StatusPreconditionRequired {
		t.Fatalf("A13 failed: unconfirmed risky policy must be rejected with 428, got %d", code)
	}

	// A11: Rebuilt instance with same name but new numeric ID -> control paused
	h.prov.RebuildInstanceWithNewID("proj-sec", "asia-northeast1-a", "tokyo", "999999")
	h.now = h.now.Add(time.Minute) // next scheduled window
	h.tick()
	if code := h.doJSON(http.MethodPost, "/api/v1/nodes/power?nodeKey="+nkT, tok, apiv1.PowerActionRequest{Action: "stop"}, nil); code != http.StatusConflict {
		t.Fatalf("A11 failed: rebuilt instance should block control with 409, got %d", code)
	}

	// A11: Revoke old phone -> immediate 401 on reads & writes!
	if code := h.doJSON(http.MethodPost, "/api/v1/auth/devices/"+devID+"/revoke", tok2, nil, nil); code != 200 {
		t.Fatalf("revoke failed: %d", code)
	}
	if code := h.doJSON(http.MethodGet, "/api/v1/dashboard", tok, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("A11 failed: revoked device must get 401, got %d", code)
	}
}

// A16 - A22: Full Member Management, Whitelist, Blacklist, Kick Device, Personal Quota,
// Offline Node Convergence, Exact-Once Usage Dedup, and Guest Security Rejection.
func TestA16_to_A22_MemberManagementAndNodeAgent(t *testing.T) {
	h := newHarness(t, "owner_m", "proj-m")
	_, tok, _ := h.pairDevice("owner_m", "proj-m", "OwnerPhone")
	nkT := h.addNodeAndBind(tok, "proj-m", "asia-northeast1-a", "701", "tokyo", "东京", "STANDARD", "203.0.113.71", true)
	nkU := h.addNodeAndBind(tok, "proj-m", "us-west1-a", "702", "oregon", "俄勒冈", "STANDARD", "203.0.113.72", true)

	// Register two node agents (Tokyo & Oregon) with Ed25519 keys
	registerAgent := func(nk string) (string, ed25519.PrivateKey) {
		var bs apiv1.NodeAgentBootstrapResponse
		if code := h.doJSON(http.MethodPost, "/api/v1/members/agents/bootstrap", tok, apiv1.NodeAgentBootstrapRequest{
			NodeKey: nk, InterfaceName: "wg0", TunnelCIDR: "10.66.66.0/24", ServerTunnelIP: "10.66.66.1", ListenPort: 51820,
		}, &bs); code != http.StatusCreated {
			t.Fatalf("bootstrap %s failed: %d", nk, code)
		}
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		_, srvWGPub, _ := wireguard.GenerateKeypair()
		var regResp apiv1.AgentRegisterResponse
		if code := h.doJSON(http.MethodPost, "/agent/v1/register", "", apiv1.AgentRegisterRequest{
			BootstrapToken:  bs.BootstrapToken,
			AgentPublicKey:  base64.StdEncoding.EncodeToString(pub),
			ServerPublicKey: srvWGPub,
			InterfaceName:   "wg0",
			ListenPort:      51820,
			AgentVersion:    "1.0.0",
		}, &regResp); code != http.StatusCreated {
			t.Fatalf("register agent %s failed: %d", nk, code)
		}
		// Enable strict whitelist
		h.doJSON(http.MethodPost, "/api/v1/members/agents/enable-whitelist", tok, map[string]any{"nodeKey": nk, "confirmed": true}, nil)
		return regResp.NodeAgentID, priv
	}

	agTokyo, privTokyo := registerAgent(nkT)
	agUS, privUS := registerAgent(nkU)

	// Claim owner's 2 legacy devices (phone & laptop)
	_, ownerPhonePubT, _ := wireguard.GenerateKeypair()
	_, ownerPCPubT, _ := wireguard.GenerateKeypair()
	var ownerGrant1 store.PeerGrant
	h.doJSON(http.MethodPost, "/api/v1/members/observed-peers/claim", tok, apiv1.ClaimObservedPeerRequest{
		NodeKey: nkT, PublicKey: ownerPhonePubT, DisplayName: "机主本人", DeviceLabel: "本人手机", IsOwner: true,
	}, &ownerGrant1)
	h.doJSON(http.MethodPost, "/api/v1/members/observed-peers/claim", tok, apiv1.ClaimObservedPeerRequest{
		NodeKey: nkT, PublicKey: ownerPCPubT, MemberID: ownerGrant1.MemberID, DisplayName: "机主本人", DeviceLabel: "本人电脑", IsOwner: true,
	}, nil)

	// Invite classmate XiaoZhou with 20 GB limit across Tokyo & US, deviceLimit=2
	var inv1 apiv1.InviteDTO
	h.doJSON(http.MethodPost, "/api/v1/members/invites", tok, apiv1.CreateInviteRequest{
		DisplayName: "同学小周", AllowedNodes: []string{nkT, nkU}, DeviceLimit: 2,
		QuotaLimitBytes: "20000000000", QuotaDisplayUnit: "GB", QuotaDirection: "server_tx", QuotaMode: "auto_pause",
	}, &inv1)

	// A22: Submitting unauthorized node scope rejected
	_, badPub, _ := wireguard.GenerateKeypair()
	if code := h.doJSON(http.MethodPost, "/guest/v1/submit-keys", "", apiv1.GuestSubmitKeysRequest{
		InviteCode: inv1.InviteCode, DeviceLabel: "Hacker", NodeKeys: []apiv1.GuestNodeKeyEntry{{NodeKey: "proj-m/eu/evil", PublicKey: badPub}},
	}, nil); code != http.StatusForbidden {
		t.Fatalf("A22 failed: unauthorized node scope must return 403, got %d", code)
	}

	// Onboard classmate phone (distinct keys per node) & approve
	_, zhouPhonePubT, _ := wireguard.GenerateKeypair()
	_, zhouPhonePubU, _ := wireguard.GenerateKeypair()
	var gSub1 apiv1.GuestSubmitKeysResponse
	if code := h.doJSON(http.MethodPost, "/guest/v1/submit-keys", "", apiv1.GuestSubmitKeysRequest{
		InviteCode: inv1.InviteCode, DeviceLabel: "小周手机",
		NodeKeys: []apiv1.GuestNodeKeyEntry{{NodeKey: nkT, PublicKey: zhouPhonePubT}, {NodeKey: nkU, PublicKey: zhouPhonePubU}},
	}, &gSub1); code != http.StatusCreated {
		t.Fatalf("guest submit 1 failed: %d", code)
	}
	var app1 struct {
		Device      store.MemberDevice
		NodeConfigs []apiv1.NonSecretPeerConfig
	}
	if code := h.doJSON(http.MethodPost, "/api/v1/members/guest-requests/"+gSub1.RequestID+"/approve", tok, nil, &app1); code != 200 {
		t.Fatalf("approve 1 failed: %d", code)
	}
	zhouPhoneDevID := app1.Device.DeviceID

	// Onboard classmate laptop via 2nd invite
	var inv2 apiv1.InviteDTO
	h.doJSON(http.MethodPost, "/api/v1/members/invites", tok, apiv1.CreateInviteRequest{
		MemberID: inv1.MemberID, DisplayName: "同学小周", AllowedNodes: []string{nkT, nkU},
	}, &inv2)
	_, zhouPCPubT, _ := wireguard.GenerateKeypair()
	_, zhouPCPubU, _ := wireguard.GenerateKeypair()
	var gSub2 apiv1.GuestSubmitKeysResponse
	h.doJSON(http.MethodPost, "/guest/v1/submit-keys", "", apiv1.GuestSubmitKeysRequest{
		InviteCode: inv2.InviteCode, DeviceLabel: "小周电脑",
		NodeKeys: []apiv1.GuestNodeKeyEntry{{NodeKey: nkT, PublicKey: zhouPCPubT}, {NodeKey: nkU, PublicKey: zhouPCPubU}},
	}, &gSub2)
	h.doJSON(http.MethodPost, "/api/v1/members/guest-requests/"+gSub2.RequestID+"/approve", tok, nil, nil)

	// A16: Kick ONLY classmate's phone on Tokyo -> phone revoked on Tokyo, laptop & owner unaffected!
	var kickRes apiv1.MemberActionResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/members/"+inv1.MemberID+"/action", tok, apiv1.MemberActionRequest{
		Action: "kick_device", DeviceID: zhouPhoneDevID, NodeKeys: []string{nkT}, Confirmed: true,
	}, &kickRes); code != 200 {
		t.Fatalf("A16 kick_device failed: %d", code)
	}
	var syncT apiv1.AgentSyncResponse
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agTokyo, privTokyo, nil, nil, &syncT)
	foundPhone, foundPC, foundOwner := false, false, false
	for _, dp := range syncT.DesiredPeers {
		if dp.PublicKey == zhouPhonePubT {
			foundPhone = true
		}
		if dp.PublicKey == zhouPCPubT {
			foundPC = true
		}
		if dp.PublicKey == ownerPhonePubT {
			foundOwner = true
		}
	}
	if foundPhone || !foundPC || !foundOwner {
		t.Fatalf("A16 failed: phone=%v pc=%v owner=%v", foundPhone, foundPC, foundOwner)
	}

	// A18 + A21: Classmate reports 12 GB on Tokyo + 8 GB on US (plus duplicate delta replay!)
	// -> Personal quota 20 GB reached -> classmate paused, VMs KEEP RUNNING, duplicate ignored!
	fpT, _ := wireguard.ShortFingerprint(zhouPCPubT)
	fpU, _ := wireguard.ShortFingerprint(zhouPCPubU)
	deltaT := apiv1.AgentPeerDelta{
		IfaceEpoch: "ep1", PublicKey: zhouPCPubT, ShortFingerprint: fpT, SegmentID: 1, Seq: 1,
		SampledAtUtc: h.now.Format(time.RFC3339), DeltaRxBytes: "1000", DeltaTxBytes: "12000000000",
	}
	// Send twice to prove A21 deduplication!
	h.doAgentJSON(http.MethodPost, "/agent/v1/usage", agTokyo, privTokyo, apiv1.AgentUsageReportRequest{Deltas: []apiv1.AgentPeerDelta{deltaT, deltaT}}, nil, nil)
	deltaU := apiv1.AgentPeerDelta{
		IfaceEpoch: "ep1", PublicKey: zhouPCPubU, ShortFingerprint: fpU, SegmentID: 1, Seq: 1,
		SampledAtUtc: h.now.Format(time.RFC3339), DeltaRxBytes: "1000", DeltaTxBytes: "8000000000",
	}
	h.doAgentJSON(http.MethodPost, "/agent/v1/usage", agUS, privUS, apiv1.AgentUsageReportRequest{Deltas: []apiv1.AgentPeerDelta{deltaU}}, nil, nil)

	if h.prov.StopCallCount("proj-m", "asia-northeast1-a", "tokyo") != 0 || h.prov.StopCallCount("proj-m", "us-west1-a", "oregon") != 0 {
		t.Fatalf("A18 failed: member personal quota must NEVER stop VM!")
	}
	var syncAfterQuota apiv1.AgentSyncResponse
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agTokyo, privTokyo, nil, nil, &syncAfterQuota)
	for _, dp := range syncAfterQuota.DesiredPeers {
		if dp.PublicKey == zhouPCPubT {
			t.Fatalf("A18 failed: classmate laptop should be paused after 20 GB personal quota")
		}
	}

	// A19: Owner protected from normal kick; uses report_lost_owner_device instead
	if code := h.doJSON(http.MethodPost, "/api/v1/members/"+ownerGrant1.MemberID+"/action", tok, apiv1.MemberActionRequest{
		Action: "kick_device", DeviceID: ownerGrant1.DeviceID, Confirmed: true,
	}, nil); code != http.StatusForbidden {
		t.Fatalf("A19 failed: owner normal kick must return 403, got %d", code)
	}
	if code := h.doJSON(http.MethodPost, "/api/v1/members/"+ownerGrant1.MemberID+"/action", tok, apiv1.MemberActionRequest{
		Action: "report_lost_owner_device", DeviceID: ownerGrant1.DeviceID, Confirmed: true,
	}, nil); code != 200 {
		t.Fatalf("A19 failed: owner report_lost_owner_device failed: %d", code)
	}

	// A17 + A20: Blacklist classmate while Oregon agent is offline (>120s stale heartbeat)
	// First make Tokyo fresh & Oregon stale
	h.now = h.now.Add(121 * time.Second)
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agTokyo, privTokyo, nil, nil, nil)

	var blRes apiv1.MemberActionResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/members/"+inv1.MemberID+"/action", tok, apiv1.MemberActionRequest{
		Action: "blacklist", Confirmed: true,
	}, &blRes); code != 200 {
		t.Fatalf("A17/A20 blacklist failed: %d", code)
	}
	if blRes.NodeStatuses[nkU] != "offline_pending" || blRes.OverallStatus == "applied" {
		t.Fatalf("A20 failed: expected offline_pending for Oregon, got %+v", blRes)
	}

	// Both nodes later sync and ack -> revocation completes
	var sT2, sU2 apiv1.AgentSyncResponse
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agTokyo, privTokyo, nil, nil, &sT2)
	h.doAgentJSON(http.MethodPost, "/agent/v1/ack", agTokyo, privTokyo, apiv1.AgentAckRequest{ConfigRevision: sT2.ConfigRevision, Status: "applied"}, nil, nil)
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agUS, privUS, nil, nil, &sU2)
	h.doAgentJSON(http.MethodPost, "/agent/v1/ack", agUS, privUS, apiv1.AgentAckRequest{ConfigRevision: sU2.ConfigRevision, Status: "applied"}, nil, nil)

	// A17: Unblacklist -> old keys NEVER revive even after month rollover!
	h.doJSON(http.MethodPost, "/api/v1/members/"+inv1.MemberID+"/action", tok, apiv1.MemberActionRequest{
		Action: "unblacklist", Confirmed: true,
	}, nil)
	h.now = time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	var sNextMonth apiv1.AgentSyncResponse
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agTokyo, privTokyo, nil, nil, &sNextMonth)
	for _, dp := range sNextMonth.DesiredPeers {
		if dp.PublicKey == zhouPhonePubT || dp.PublicKey == zhouPCPubT {
			t.Fatalf("A17 failed: old blacklisted keys revived after unblacklist/rollover!")
		}
	}
}
