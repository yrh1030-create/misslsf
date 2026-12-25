package httpapi_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

func sha256HexStr(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestV12_WebGuestSecurityHeadersAndNoThirdParty(t *testing.T) {
	h := newHarness(t, "owner_websec", "proj-websec")
	paths := []string{
		"/invite",
		"/invite/assets/v12/style.css",
		"/invite/assets/v12/x25519.js",
		"/invite/assets/v12/yaml.js",
		"/invite/assets/v12/app.js",
	}
	for _, p := range paths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("GET %s weak CSP: %q", p, csp)
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("GET %s missing Referrer-Policy: no-referrer", p)
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("GET %s missing Cache-Control: no-store", p)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("GET %s missing X-Frame-Options: DENY", p)
		}
		body := rec.Body.String()
		for _, forbidden := range []string{"http://", "https://", "localStorage", "sessionStorage", "serviceWorker", "indexedDB"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("GET %s contains forbidden token %q", p, forbidden)
			}
		}
	}
}

func TestV12_C02_to_C20_CompleteAcceptance(t *testing.T) {
	h := newHarness(t, "owner_v12", "proj-v12-secret")
	_, tok, _ := h.pairDevice("owner_v12", "proj-v12-secret", "OwnerPhone")
	_, tokOther, _ := h.pairDevice("owner_other", "proj-other", "OtherPhone")
	nkT := h.addNodeAndBind(tok, "proj-v12-secret", "asia-northeast1-b", "9101", "wg-tokyo-v12", "东京", "STANDARD", "203.0.113.101", true)
	nkU := h.addNodeAndBind(tok, "proj-v12-secret", "us-west1-b", "9102", "wg-oregon-v12", "俄勒冈", "STANDARD", "198.51.100.102", true)

	regManagedAgent := func(nk string) (string, ed25519.PrivateKey) {
		var bs apiv1.NodeAgentBootstrapResponse
		h.doJSON(http.MethodPost, "/api/v1/members/agents/bootstrap", tok, apiv1.NodeAgentBootstrapRequest{
			NodeKey: nk, InterfaceName: "wg0", TunnelCIDR: "10.66.66.0/24", ServerTunnelIP: "10.66.66.1", ListenPort: 51820,
		}, &bs)
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		_, sPub, _ := wireguard.GenerateKeypair()
		var reg apiv1.AgentRegisterResponse
		h.doJSON(http.MethodPost, "/agent/v1/register", "", apiv1.AgentRegisterRequest{
			BootstrapToken: bs.BootstrapToken, AgentPublicKey: base64.StdEncoding.EncodeToString(pub),
			ServerPublicKey: sPub, InterfaceName: "wg0", ListenPort: 51820, AgentVersion: "1.2.0",
		}, &reg)
		h.doJSON(http.MethodPost, "/api/v1/members/agents/enable-whitelist", tok, map[string]any{"nodeKey": nk, "confirmed": true}, nil)
		return reg.NodeAgentID, priv
	}
	agT, privT := regManagedAgent(nkT)
	agU, privU := regManagedAgent(nkU)

	// Verify Unified Health advertises web_clash_v2 capability
	var uh apiv1.UnifiedHealthResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/health/unified", tok, nil, &uh); code != 200 || len(uh.Capabilities) == 0 || uh.Capabilities[0] != "web_clash_v2" {
		t.Fatalf("expected web_clash_v2 capability, got HTTP %d %+v", code, uh.Capabilities)
	}

	// New guest invite MUST explicitly choose nodes (empty allowedNodes rejected!)
	if code := h.doJSON(http.MethodPost, "/api/v1/members/invites", tok, apiv1.CreateInviteRequest{
		Mode: "web_clash", DisplayName: "空节点", AllowedNodes: nil,
	}, nil); code != 400 {
		t.Fatalf("expected 400 for empty allowedNodes, got %d", code)
	}

	// Create 2 web_clash invites: one unused (for C03 10min cleanup), one for 小周 (2 nodes: Tokyo + Oregon)
	var invUnused apiv1.InviteDTO
	if code := h.doJSON(http.MethodPost, "/api/v1/members/invites", tok, apiv1.CreateInviteRequest{
		Mode: "web_clash", DisplayName: "超时未申请", AllowedNodes: []string{nkT}, DeviceLimit: 1,
		QuotaLimitBytes: "10000000000", QuotaDisplayUnit: "GB", QuotaMode: "auto_pause",
	}, &invUnused); code != 201 {
		t.Fatalf("create unused web invite failed: %d", code)
	}

	var invXZ apiv1.InviteDTO
	if code := h.doJSON(http.MethodPost, "/api/v1/members/invites", tok, apiv1.CreateInviteRequest{
		Mode: "web_clash", DisplayName: "小周", AllowedNodes: []string{nkT, nkU}, DeviceLimit: 1,
		QuotaLimitBytes: "20000000000", QuotaDisplayUnit: "GB", QuotaMode: "auto_pause",
	}, &invXZ); code != 201 || !strings.Contains(invXZ.ShareURL, "/invite#") {
		t.Fatalf("create web_clash invite failed: %d %+v", code, invXZ)
	}
	ticketXZ := strings.SplitN(invXZ.ShareURL, "#", 2)[1]

	// C02: Repeated previews do NOT consume ticket and NEVER expose projectId/zone/vmName!
	for i := 0; i < 3; i++ {
		var pv apiv1.GuestV2PreviewResponse
		if code := h.doJSON(http.MethodPost, "/guest/v2/preview", "", apiv1.GuestV2PreviewRequest{Ticket: ticketXZ}, &pv); code != 200 {
			t.Fatalf("preview #%d failed: %d", i+1, code)
		}
		if len(pv.Nodes) != 2 || strings.Contains(pv.Nodes[0].NodeRef, "proj-v12-secret") || strings.Contains(pv.Nodes[0].NodeRef, "wg-tokyo") {
			t.Fatalf("C02 preview leaked internal node info: %+v", pv)
		}
	}

	// C03: Advance clock to 9 minutes -> submit 小周 application (C16 malicious device label chars!)
	h.now = h.now.Add(9 * time.Minute)
	_, pubT, _ := wireguard.GenerateKeypair()
	_, pubU, _ := wireguard.GenerateKeypair()
	pollTok := "pt_xiaozhou_secret_token_001"
	pollHash := sha256HexStr(pollTok)
	subReq := apiv1.GuestV2ApplicationRequest{
		Ticket:          ticketXZ,
		ClientRequestID: "cr_xz_001",
		PollTokenHash:   pollHash,
		DeviceLabel:     "小周\"电脑\n/../../evil",
		Platform:        "windows",
		NodeKeys: []apiv1.GuestV2NodeKeyInput{
			{NodeRef: "n1", PublicKey: pubT},
			{NodeRef: "n2", PublicKey: pubU},
		},
	}
	var app1 apiv1.GuestV2ApplicationResponse
	if code := h.doJSON(http.MethodPost, "/guest/v2/applications", "", subReq, &app1); code != 201 || len(app1.VerifyCode) != 8 {
		t.Fatalf("C03 submit failed: %d %+v", code, app1)
	}

	// C04: Lost-response retry with identical (ticket, clientRequestId, pollTokenHash, payload) returns SAME app & code!
	var appRetry apiv1.GuestV2ApplicationResponse
	if code := h.doJSON(http.MethodPost, "/guest/v2/applications", "", subReq, &appRetry); code != 201 ||
		appRetry.ApplicationID != app1.ApplicationID || appRetry.VerifyCode != app1.VerifyCode {
		t.Fatalf("C04 idempotent retry failed: %d %+v vs %+v", code, appRetry, app1)
	}

	// C02 & C04: Second competing device using same ticket with different credentials MUST be rejected!
	_, racePub1, _ := wireguard.GenerateKeypair()
	_, racePub2, _ := wireguard.GenerateKeypair()
	if code := h.doJSON(http.MethodPost, "/guest/v2/applications", "", apiv1.GuestV2ApplicationRequest{
		Ticket: ticketXZ, ClientRequestID: "cr_rival", PollTokenHash: sha256HexStr("pt_rival"),
		DeviceLabel: "Rival", Platform: "android",
		NodeKeys: []apiv1.GuestV2NodeKeyInput{{NodeRef: "n1", PublicKey: racePub1}, {NodeRef: "n2", PublicKey: racePub2}},
	}, nil); code != 403 {
		t.Fatalf("C02 competing submit must fail 403, got %d", code)
	}

	// C03: At T=10m02s cron cleans up unused pending member, but MUST keep 小周's submitted application!
	h.now = h.now.Add(62 * time.Second)
	if code := h.doJSON(http.MethodPost, "/internal/v1/cron/tick", "valid-scheduler-oidc", nil, nil); code != 200 {
		t.Fatalf("cron tick failed: %d", code)
	}
	if _, err := h.repo.GetMember(context.Background(), "owner_v12", invUnused.MemberID); err == nil {
		t.Fatalf("C03 failed: unused pending member was not cleaned up after 10 min")
	}
	if _, err := h.repo.GetMember(context.Background(), "owner_v12", invXZ.MemberID); err != nil {
		t.Fatalf("C03 failed: submitted member 小周 was prematurely deleted!")
	}

	// C15: Query-string token MUST be rejected with HTTP 400!
	{
		req := httptest.NewRequest(http.MethodGet, "/guest/v2/applications/"+app1.ApplicationID+"?pollToken="+pollTok, nil)
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		if rec.Code != 400 {
			t.Fatalf("C15 failed: query-string pollToken must return 400, got %d", rec.Code)
		}
	}

	// C19: Legacy V1 approve (empty body {}) MUST return 426 UPGRADE_REQUIRED on web_clash request!
	if code := h.doJSON(http.MethodPost, "/api/v1/members/guest-requests/"+app1.ApplicationID+"/approve", tok, map[string]any{}, nil); code != http.StatusUpgradeRequired {
		t.Fatalf("C19 failed: legacy approve must return 426, got %d", code)
	}
	// C20: Other owner CANNOT approve or view owner_v12's request!
	if code := h.doJSON(http.MethodPost, "/api/v2/guest-requests/"+app1.ApplicationID+"/approve", tokOther, apiv1.ApproveGuestRequestV12{
		VerifiedCodeConfirmed: true, ExpectedRequestVersion: 1, ExpectedPermissionVersion: 1,
	}, nil); code != 404 {
		t.Fatalf("C20 cross-owner approve must fail 404, got %d", code)
	}

	// Helper to call guest poll & prepare with X-Poll-Token header
	guestPoll := func(appID, pt string) (int, apiv1.GuestV2PollResponse) {
		req := httptest.NewRequest(http.MethodGet, "/guest/v2/applications/"+appID, nil)
		req.Header.Set("X-Poll-Token", pt)
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		var out apiv1.GuestV2PollResponse
		if rec.Code == 200 {
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
		}
		return rec.Code, out
	}
	guestPrepare := func(appID, pt string, body apiv1.GuestV2PrepareRequest) (int, apiv1.GuestV2PrepareResponse) {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/guest/v2/applications/"+appID+"/prepare", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Poll-Token", pt)
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		var out apiv1.GuestV2PrepareResponse
		if rec.Code == 200 {
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
		}
		return rec.Code, out
	}

	// C06: Unapproved application cannot prepare config!
	if code, _ := guestPrepare(app1.ApplicationID, pollTok, apiv1.GuestV2PrepareRequest{}); code != 409 {
		t.Fatalf("C06 unapproved prepare must fail 409, got %d", code)
	}

	// Approve at T=11m with verifiedCodeConfirmed=true!
	h.now = h.now.Add(1 * time.Minute)
	var approved apiv1.OwnerGuestRequestDTO
	if code := h.doJSON(http.MethodPost, "/api/v2/guest-requests/"+app1.ApplicationID+"/approve", tok, apiv1.ApproveGuestRequestV12{
		VerifiedCodeConfirmed: true, ExpectedRequestVersion: 1, ExpectedPermissionVersion: 1,
	}, &approved); code != 200 || approved.ApprovedDeviceID == "" {
		t.Fatalf("V1.2 approve failed: %d %+v", code, approved)
	}

	// C07: Before live readback ack (and even if legacy agent sends ack WITHOUT VerifiedPresent!), prepare MUST fail 409!
	var syncT apiv1.AgentSyncResponse
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agT, privT, nil, nil, &syncT)
	h.doAgentJSON(http.MethodPost, "/agent/v1/ack", agT, privT, apiv1.AgentAckRequest{
		ConfigRevision: syncT.ConfigRevision, AppliedAtUtc: h.now.Format(time.RFC3339), Status: "applied",
		// Intentionally OMIT VerifiedPresent to simulate legacy V1.1 agent!
	}, nil, nil)
	if code, pollLegacy := guestPoll(app1.ApplicationID, pollTok); code != 200 || pollLegacy.Status != "approved_syncing" {
		t.Fatalf("C07 failed: legacy ack without VerifiedPresent must NOT mark ready! got %d %+v", code, pollLegacy)
	}
	if code, _ := guestPrepare(app1.ApplicationID, pollTok, apiv1.GuestV2PrepareRequest{}); code != 409 {
		t.Fatalf("C07 failed: prepare must reject unverified node with 409, got %d", code)
	}

	// C09: Tokyo sends V1.2 VerifiedPresent ack while Oregon stays offline -> partial_ready!
	var tokyoAssignedIP string
	for _, dp := range syncT.DesiredPeers {
		if dp.PublicKey == pubT {
			tokyoAssignedIP = dp.AllowedIP
		}
	}
	h.doAgentJSON(http.MethodPost, "/agent/v1/ack", agT, privT, apiv1.AgentAckRequest{
		ConfigRevision:  syncT.ConfigRevision,
		AppliedAtUtc:    h.now.Format(time.RFC3339),
		Mode:            "managed",
		VerifiedPresent: []apiv1.AgentVerifiedPeer{{PublicKey: pubT, AllowedIP: tokyoAssignedIP}},
		Status:          "applied",
	}, nil, nil)

	code, pollPartial := guestPoll(app1.ApplicationID, pollTok)
	if code != 200 || pollPartial.Status != "partial_ready" || !pollPartial.CanPreparePartial || pollPartial.CanPrepareAll {
		t.Fatalf("C09 expected partial_ready, got %d %+v", code, pollPartial)
	}
	// Prepare ONLY Tokyo
	pCode, prepPartial := guestPrepare(app1.ApplicationID, pollTok, apiv1.GuestV2PrepareRequest{SelectedNodeRefs: []string{"n1"}})
	if pCode != 200 || len(prepPartial.Nodes) != 1 || prepPartial.Nodes[0].ExpectedClientPublicKey != pubT || prepPartial.ConfigVersion != 1 {
		t.Fatalf("C09 partial prepare failed: %d %+v", pCode, prepPartial)
	}
	// C16: Filename safe (no quotes/slashes/project ID)
	if strings.ContainsAny(prepPartial.SuggestedFilename, "\"/\\\n") || strings.Contains(prepPartial.SuggestedFilename, "proj-v12-secret") {
		t.Fatalf("C16 unsafe filename: %q", prepPartial.SuggestedFilename)
	}

	// C18: Recording download event MUST NOT claim ConnectedObserved=true!
	{
		b, _ := json.Marshal(apiv1.GuestV2DeliveryEventRequest{Action: "download_triggered", Platform: "windows", Tier: "B"})
		req := httptest.NewRequest(http.MethodPost, "/guest/v2/applications/"+app1.ApplicationID+"/delivery-event", strings.NewReader(string(b)))
		req.Header.Set("X-Poll-Token", pollTok)
		rec := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("delivery-event failed: %d", rec.Code)
		}
	}
	_, pollBeforeHS := guestPoll(app1.ApplicationID, pollTok)
	if pollBeforeHS.Nodes[0].ConnectedObserved {
		t.Fatalf("C18 failed: download alone must NOT report ConnectedObserved=true")
	}

	// C09: Oregon comes online & acks VerifiedPresent -> status becomes ready, prepare returns BOTH nodes in same session!
	var syncU apiv1.AgentSyncResponse
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agU, privU, nil, nil, &syncU)
	var oregonAssignedIP string
	for _, dp := range syncU.DesiredPeers {
		if dp.PublicKey == pubU {
			oregonAssignedIP = dp.AllowedIP
		}
	}
	h.doAgentJSON(http.MethodPost, "/agent/v1/ack", agU, privU, apiv1.AgentAckRequest{
		ConfigRevision:  syncU.ConfigRevision,
		AppliedAtUtc:    h.now.Format(time.RFC3339),
		Mode:            "managed",
		VerifiedPresent: []apiv1.AgentVerifiedPeer{{PublicKey: pubU, AllowedIP: oregonAssignedIP}},
		Status:          "applied",
	}, nil, nil)
	_, pollReady := guestPoll(app1.ApplicationID, pollTok)
	if pollReady.Status != "ready" || !pollReady.CanPrepareAll {
		t.Fatalf("C08/C09 expected ready, got %+v", pollReady)
	}
	pCode2, prepFull := guestPrepare(app1.ApplicationID, pollTok, apiv1.GuestV2PrepareRequest{})
	if pCode2 != 200 || len(prepFull.Nodes) != 2 || prepFull.ConfigVersion != 2 {
		t.Fatalf("C08/C09 full prepare failed: %d %+v", pCode2, prepFull)
	}

	// C18: Report handshake strictly AFTER AppliedAtUtc -> ConnectedObserved becomes true!
	h.now = h.now.Add(20 * time.Second)
	fpT, _ := wireguard.ShortFingerprint(pubT)
	h.doAgentJSON(http.MethodPost, "/agent/v1/usage", agT, privT, apiv1.AgentUsageReportRequest{
		AgentVersion: "1.2.0", ReportedAtUtc: h.now.Format(time.RFC3339),
		Deltas: []apiv1.AgentPeerDelta{{
			IfaceEpoch: "e1", PublicKey: pubT, ShortFingerprint: fpT, SegmentID: 1, Seq: 1,
			SampledAtUtc: h.now.Format(time.RFC3339), DeltaTxBytes: "5000000", DeltaRxBytes: "1000000",
			LastHandshakeUtc: h.now.Format(time.RFC3339),
		}},
	}, nil, nil)
	_, pollAfterHS := guestPoll(app1.ApplicationID, pollTok)
	if !pollAfterHS.Nodes[0].ConnectedObserved || pollAfterHS.Nodes[1].ConnectedObserved {
		t.Fatalf("C18 failed: expected Tokyo ConnectedObserved=true & Oregon=false, got %+v", pollAfterHS.Nodes)
	}

	// C05 + C06: Test permission-change invalidates pending approval AND reject does NOT blacklist member!
	var inv2 apiv1.InviteDTO
	h.doJSON(http.MethodPost, "/api/v1/members/invites", tok, apiv1.CreateInviteRequest{
		Mode: "web_clash", DisplayName: "小李", AllowedNodes: []string{nkT}, DeviceLimit: 2,
		QuotaLimitBytes: "10000000000", QuotaDisplayUnit: "GB", QuotaMode: "auto_pause",
	}, &inv2)
	tk2 := strings.SplitN(inv2.ShareURL, "#", 2)[1]
	_, pubLi, _ := wireguard.GenerateKeypair()
	var appLi apiv1.GuestV2ApplicationResponse
	h.doJSON(http.MethodPost, "/guest/v2/applications", "", apiv1.GuestV2ApplicationRequest{
		Ticket: tk2, ClientRequestID: "cr_li", PollTokenHash: sha256HexStr("pt_li"),
		DeviceLabel: "小李手机", Platform: "android",
		NodeKeys: []apiv1.GuestV2NodeKeyInput{{NodeRef: "n1", PublicKey: pubLi}},
	}, &appLi)
	// Change 小李's quota BEFORE owner approves -> PermissionVersion increments -> approve fails 409!
	h.doJSON(http.MethodPut, "/api/v1/members/"+inv2.MemberID+"/quota", tok, map[string]any{
		"quotaUnlimited": false, "quotaLimitBytes": "5000000000", "quotaDisplayUnit": "GB", "quotaDirection": "server_tx", "quotaMode": "auto_pause", "deviceLimit": 2,
	}, nil)
	if code := h.doJSON(http.MethodPost, "/api/v2/guest-requests/"+appLi.ApplicationID+"/approve", tok, apiv1.ApproveGuestRequestV12{
		VerifiedCodeConfirmed: true, ExpectedRequestVersion: 1, ExpectedPermissionVersion: 1,
	}, nil); code != 409 {
		t.Fatalf("C05 failed: approve after permission change must return 409, got %d", code)
	}
	// Reject 小李's pending application -> status rejected, member NOT blacklisted!
	if code := h.doJSON(http.MethodPost, "/api/v2/guest-requests/"+appLi.ApplicationID+"/reject", tok, apiv1.RejectGuestRequestV12{
		ExpectedRequestVersion: 1, Reason: "scope_changed",
	}, nil); code != 200 {
		t.Fatalf("C06 reject failed: %d", code)
	}
	memLi, _ := h.repo.GetMember(context.Background(), "owner_v12", inv2.MemberID)
	if memLi.Blacklisted {
		t.Fatalf("C06 failed: rejecting application must NOT blacklist member")
	}

	// Feature Rollback Test (PRD §7 threshold 4): disable web_clash -> blocks new invites & web prepare,
	// while keeping 小周's approved device & grants intact!
	if code := h.doJSON(http.MethodPut, "/api/v1/settings/web-clash", tok, apiv1.WebClashToggleRequest{Enabled: false}, nil); code != 200 {
		t.Fatalf("rollback toggle failed: %d", code)
	}
	if code := h.doJSON(http.MethodPost, "/api/v1/members/invites", tok, apiv1.CreateInviteRequest{
		Mode: "web_clash", DisplayName: "停发测试", AllowedNodes: []string{nkT},
	}, nil); code != 403 {
		t.Fatalf("disabled web_clash must reject new web invite with 403, got %d", code)
	}
	if code, _ := guestPrepare(app1.ApplicationID, pollTok, apiv1.GuestV2PrepareRequest{}); code != 410 {
		t.Fatalf("disabled web_clash must close web delivery with 410, got %d", code)
	}
	// Approved device MUST still be active!
	devXZ, err := h.repo.GetMemberDevice(context.Background(), "owner_v12", approved.ApprovedDeviceID)
	if err != nil || devXZ.Status != "active" {
		t.Fatalf("rollback must preserve approved devices, got %+v err=%v", devXZ, err)
	}

	// Re-enable and verify C12: delete member revokes grants & invalidates web session!
	h.doJSON(http.MethodPut, "/api/v1/settings/web-clash", tok, apiv1.WebClashToggleRequest{Enabled: true}, nil)
	if code := h.doJSON(http.MethodPost, "/api/v1/members/"+invXZ.MemberID+"/action", tok, apiv1.MemberActionRequest{
		Action: "delete_member", Confirmed: true,
	}, nil); code != 200 {
		t.Fatalf("C12 delete member failed: %d", code)
	}
	if code, _ := guestPrepare(app1.ApplicationID, pollTok, apiv1.GuestV2PrepareRequest{}); code == 200 {
		t.Fatalf("C12 failed: deleted member session must NOT prepare config")
	}

	// C15: Audit log check — zero ticket, pollToken, or verifyCode leaked into audit events!
	evs, _ := h.repo.ListAuditEvents(context.Background(), "owner_v12", 200)
	for _, ev := range evs {
		for _, secret := range []string{ticketXZ, pollTok, app1.VerifyCode, pubT} {
			if secret != "" && strings.Contains(ev.Message, secret) {
				t.Fatalf("C15 SECURITY FAILURE: secret %q leaked into audit event %q", secret, ev.Message)
			}
		}
	}
}
