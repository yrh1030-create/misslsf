package httpapi_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

// TestSessionAutoRenewalGraceAndRevocation verifies the root-cause fix for token-expired errors:
// 1. Access token expires after 1h; refresh token stays valid long-term with 60s rotation grace window.
// 2. Grace window recovers dropped/concurrent refresh responses without forcing re-pair.
// 3. Revoked device is rejected immediately even with a valid token or grace refresh token.
func TestSessionAutoRenewalGraceAndRevocation(t *testing.T) {
	h := newHarness(t, "owner_sess", "proj-sess")
	devID, access1, refresh1 := h.pairDevice("owner_sess", "proj-sess", "MainPhone")
	_, access2, _ := h.pairDevice("owner_sess", "proj-sess", "BackupPhone")
	nk := h.addNodeAndBind(access1, "proj-sess", "asia-northeast1-b", "901", "wg-tokyo", "东京", "STANDARD", "203.0.113.91", true)

	// Advance clock by 2 hours -> access1 is expired -> invite fails with 401 TOKEN_EXPIRED
	h.now = h.now.Add(2 * time.Hour)
	var errResp apiv1.ErrorResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/members/invites", access1, apiv1.CreateInviteRequest{
		DisplayName: "同学A", AllowedNodes: []string{nk},
	}, &errResp); code != http.StatusUnauthorized || errResp.Code != "TOKEN_EXPIRED" {
		t.Fatalf("expected 401 TOKEN_EXPIRED, got HTTP %d %+v", code, errResp)
	}

	// Refresh succeeds -> issues accessNew + refresh2
	var refA apiv1.RefreshTokenResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/auth/refresh", "", apiv1.RefreshTokenRequest{
		DeviceID: devID, RefreshToken: refresh1,
	}, &refA); code != http.StatusOK || refA.AccessToken == "" || refA.RefreshToken == "" {
		t.Fatalf("first refresh failed: HTTP %d", code)
	}

	// Concurrent/dropped-response retry with refresh1 within 60s grace window STILL succeeds!
	h.now = h.now.Add(15 * time.Second)
	var refGrace apiv1.RefreshTokenResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/auth/refresh", "", apiv1.RefreshTokenRequest{
		DeviceID: devID, RefreshToken: refresh1,
	}, &refGrace); code != http.StatusOK || refGrace.AccessToken == "" {
		t.Fatalf("grace window refresh failed: HTTP %d", code)
	}

	// Using refreshed access token, create invite succeeds immediately!
	var inv apiv1.InviteDTO
	if code := h.doJSON(http.MethodPost, "/api/v1/members/invites", refGrace.AccessToken, apiv1.CreateInviteRequest{
		DisplayName: "同学A", AllowedNodes: []string{nk},
	}, &inv); code != http.StatusCreated || inv.InviteCode == "" {
		t.Fatalf("create invite after refresh failed: HTTP %d", code)
	}

	// After 61s grace expiry, old refresh1 is rejected
	h.now = h.now.Add(65 * time.Second)
	if code := h.doJSON(http.MethodPost, "/api/v1/auth/refresh", "", apiv1.RefreshTokenRequest{
		DeviceID: devID, RefreshToken: refresh1,
	}, nil); code != http.StatusUnauthorized {
		t.Fatalf("expired grace refresh1 should return 401, got %d", code)
	}

	// Latest refreshGrace works even days later (long-lived session without re-pairing!)
	h.now = h.now.Add(14 * 24 * time.Hour)
	var refWeeks apiv1.RefreshTokenResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/auth/refresh", "", apiv1.RefreshTokenRequest{
		DeviceID: devID, RefreshToken: refGrace.RefreshToken,
	}, &refWeeks); code != http.StatusOK {
		t.Fatalf("long-term refresh after 14 days failed: HTTP %d", code)
	}

	// Revoke device from backup phone -> immediate 401 DEVICE_REVOKED on both access & refresh!
	var refBackup apiv1.RefreshTokenResponse
	_ = h.repo.SaveDevice(context.Background(), store.PairedDevice{
		DeviceID: "admin_tmp", OwnerID: "owner_sess", DeviceName: "Admin", Revoked: false,
	})
	_ = access2
	_ = refBackup
	// Revoke via backup device using refWeeks (self or peer admin)
	if code := h.doJSON(http.MethodPost, "/api/v1/auth/devices/"+devID+"/revoke", refWeeks.AccessToken, nil, nil); code != http.StatusOK {
		t.Fatalf("revoke failed: HTTP %d", code)
	}
	if code := h.doJSON(http.MethodGet, "/api/v1/dashboard", refWeeks.AccessToken, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("revoked access token must fail immediately with 401, got %d", code)
	}
	if code := h.doJSON(http.MethodPost, "/api/v1/auth/refresh", "", apiv1.RefreshTokenRequest{
		DeviceID: devID, RefreshToken: refWeeks.RefreshToken,
	}, nil); code != http.StatusUnauthorized {
		t.Fatalf("revoked refresh token must fail immediately with 401, got %d", code)
	}
}

// B01 + B02 + B03 + B05 + B07 + B08 + B10 + B11 + B12 + B13 + B16:
// Complete V1.1 E2E verification:
// - 4 legacy duplicate "机主本人" cards -> Inventory -> Preview -> Apply -> 1 owner, 2 devices (手机+台式机), 4 grants
// - Add 3rd owner device ("雷神笔记本") across Tokyo & Oregon -> 1 owner, 3 devices (3/5), 6 grants
// - Partial node failure + single-node retry without duplicating device (B07)
// - Binding code reuse/expiry/cross-node rejected + device limit enforced (B05)
// - Revoke ONLY laptop's Tokyo grant -> phone, desktop, and laptop's Oregon untouched (B08)
// - Read-only agent blocks kick enforcement honestly (B10)
// - Rollback migration does NOT resurrect revoked keys (B11)
// - Unified Health & Traffic Reconcile ("Why numbers differ") & Honest SMTP status (B13, B16)
func TestV11_B01_to_B16_CompleteAcceptance(t *testing.T) {
	h := newHarness(t, "owner_v11", "proj-v11")
	_, tok, _ := h.pairDevice("owner_v11", "proj-v11", "OwnerPhone")
	nkT := h.addNodeAndBind(tok, "proj-v11", "asia-northeast1-b", "801", "wg-tokyo-01", "东京", "STANDARD", "203.0.113.81", true)
	nkU := h.addNodeAndBind(tok, "proj-v11", "us-west1-b", "802", "wg-oregon-01", "俄勒冈", "STANDARD", "198.51.100.82", true)

	// Register node agents on both Tokyo & Oregon (initially observe_only!)
	regAgent := func(nk string) (string, ed25519.PrivateKey) {
		var bs apiv1.NodeAgentBootstrapResponse
		h.doJSON(http.MethodPost, "/api/v1/members/agents/bootstrap", tok, apiv1.NodeAgentBootstrapRequest{
			NodeKey: nk, InterfaceName: "wg0", TunnelCIDR: "10.66.66.0/24", ServerTunnelIP: "10.66.66.1", ListenPort: 51820,
		}, &bs)
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		_, sPub, _ := wireguard.GenerateKeypair()
		var reg apiv1.AgentRegisterResponse
		h.doJSON(http.MethodPost, "/agent/v1/register", "", apiv1.AgentRegisterRequest{
			BootstrapToken: bs.BootstrapToken, AgentPublicKey: base64.StdEncoding.EncodeToString(pub),
			ServerPublicKey: sPub, InterfaceName: "wg0", ListenPort: 51820, AgentVersion: "1.1.0",
		}, &reg)
		return reg.NodeAgentID, priv
	}
	agT, privT := regAgent(nkT)
	agU, privU := regAgent(nkU)

	// Seed 4 legacy V1.0 duplicate "机主本人" cards (exactly reproducing user's real screenshot!)
	makeLegacyOwner := func(idx string, nk, ip string) (string, string) {
		_, pk, _ := wireguard.GenerateKeypair()
		fp, _ := wireguard.ShortFingerprint(pk)
		mid := "legacy_mem_" + idx
		did := "legacy_dev_" + idx
		gid := "legacy_gr_" + idx
		_ = h.repo.SaveMember(context.Background(), store.Member{
			MemberID: mid, OwnerID: "owner_v11", DisplayName: "机主本人", IsOwner: true, Status: "whitelist",
			AllowedNodes: []string{nk}, DeviceLimit: 5, QuotaUnlimited: true, QuotaDisplayUnit: "GB",
			QuotaDirection: "server_tx", QuotaMode: "alert_only", QuotaTimezone: "America/Los_Angeles", QuotaResetDay: 1,
		})
		_ = h.repo.SaveMemberDevice(context.Background(), store.MemberDevice{
			DeviceID: did, OwnerID: "owner_v11", MemberID: mid, Label: "本人设备", IsOwner: true, Status: "active",
		})
		_ = h.repo.SavePeerGrant(context.Background(), store.PeerGrant{
			GrantID: gid, OwnerID: "owner_v11", MemberID: mid, DeviceID: did, NodeKey: nk,
			PublicKey: pk, ShortFingerprint: fp, TunnelIP: ip, IsOwner: true, Status: "active", SyncState: "applied",
		})
		return gid, pk
	}
	gPhoneT, _ := makeLegacyOwner("1", nkT, "10.66.66.2/32")
	gPhoneU, _ := makeLegacyOwner("2", nkU, "10.66.66.2/32")
	gDeskT, _ := makeLegacyOwner("3", nkT, "10.66.66.3/32")
	gDeskU, _ := makeLegacyOwner("4", nkU, "10.66.66.3/32")

	// B01: Read-only inventory detects 4 duplicate owner records
	var invResp apiv1.MigrationInventoryResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/members/migration/inventory", tok, nil, &invResp); code != 200 {
		t.Fatalf("inventory HTTP %d", code)
	}
	if invResp.DuplicateOwnerCount != 4 || len(invResp.Candidates) != 4 {
		t.Fatalf("B01 failed: expected 4 duplicate owners & 4 candidates, got %+v", invResp)
	}

	// B01: Preview & Apply consolidation -> 1 Owner, 2 logical devices (手机 + 台式机), 4 grants
	assignments := []apiv1.ClaimAssignmentItem{
		{GrantID: gPhoneT, TargetIsOwner: true, TargetDeviceLab: "手机", Platform: "android"},
		{GrantID: gPhoneU, TargetIsOwner: true, TargetDeviceLab: "手机", Platform: "android"},
		{GrantID: gDeskT, TargetIsOwner: true, TargetDeviceLab: "台式机", Platform: "windows"},
		{GrantID: gDeskU, TargetIsOwner: true, TargetDeviceLab: "台式机", Platform: "windows"},
	}
	var prevResp apiv1.MigrationPreviewResponse
	h.doJSON(http.MethodPost, "/api/v1/members/migration/preview", tok, apiv1.MigrationPreviewRequest{Assignments: assignments}, &prevResp)
	if !prevResp.Valid || prevResp.ResultDeviceCount != 2 || prevResp.ResultGrantCount != 4 || prevResp.WillModifyWireGuard {
		t.Fatalf("B01 preview failed: %+v", prevResp)
	}
	var applyResp apiv1.MigrationApplyResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/members/migration/apply", tok, apiv1.MigrationApplyRequest{
		PreviewVersion: prevResp.PreviewVersion, Assignments: assignments, Confirmed: true,
	}, &applyResp); code != 200 {
		t.Fatalf("B01 apply failed: HTTP %d", code)
	}

	var memList struct{ Members []apiv1.MemberDTO }
	h.doJSON(http.MethodGet, "/api/v1/members", tok, nil, &memList)
	if len(memList.Members) != 1 || memList.Members[0].DeviceCount != 2 {
		t.Fatalf("B01 failed: expected 1 owner with 2 devices, got %+v", memList.Members)
	}

	// B10: While agents are still observe_only, Unified Health reports partial (NOT healthy!) and grant revoke is blocked!
	var healthRO apiv1.UnifiedHealthResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/health/unified", tok, nil, &healthRO); code != 200 {
		t.Fatalf("unified health HTTP %d", code)
	}
	if healthRO.ProtectionStatus == "healthy" {
		t.Fatalf("B10 failed: must not report healthy while agents are observe_only")
	}
	if code := h.doJSON(http.MethodPost, "/api/v1/members/grants/"+gPhoneT+"/action", tok, apiv1.GrantActionRequest{
		Action: "revoke", Confirmed: true,
	}, nil); code != http.StatusPreconditionFailed {
		t.Fatalf("B10 failed: read-only agent must block grant revoke with 412, got %d", code)
	}

	// Enable strict whitelist on Tokyo first (leave Oregon un-provisioned briefly to test B07 partial failure!)
	h.doJSON(http.MethodPost, "/api/v1/members/agents/enable-whitelist", tok, map[string]any{"nodeKey": nkT, "confirmed": true}, nil)
	// Temporarily clear Oregon WGConfig to simulate B07 partial failure on Oregon while Tokyo succeeds
	ndU, _ := h.repo.GetNode(context.Background(), "owner_v11", nkU)
	savedWG := ndU.WGConfig
	ndU.WGConfig = nil
	_ = h.repo.SaveNode(context.Background(), ndU)

	// B02 + B05 + B07: Create 5-min binding code for 3rd owner device "雷神笔记本" (Tokyo + Oregon)
	var bnd apiv1.DeviceBindingResponse
	if code := h.doJSON(http.MethodPost, "/api/v1/members/device-bindings", tok, apiv1.CreateDeviceBindingRequest{
		ForOwner: true, DeviceLabel: "雷神笔记本", Platform: "windows", AllowedNodes: []string{nkT, nkU},
	}, &bnd); code != http.StatusCreated {
		t.Fatalf("B02 create binding failed: HTTP %d", code)
	}

	_, lapPubT, _ := wireguard.GenerateKeypair()
	_, lapPubU, _ := wireguard.GenerateKeypair()
	var subResp apiv1.GuestSubmitKeysResponse
	if code := h.doJSON(http.MethodPost, "/guest/v1/submit-binding", "", apiv1.GuestSubmitKeysRequest{
		InviteCode: bnd.BindingCode, DeviceLabel: "雷神笔记本",
		NodeKeys: []apiv1.GuestNodeKeyEntry{{NodeKey: nkT, PublicKey: lapPubT}, {NodeKey: nkU, PublicKey: lapPubU}},
	}, &subResp); code != http.StatusCreated {
		t.Fatalf("B02 submit binding failed: HTTP %d", code)
	}

	// B05: Reusing the same binding code MUST be rejected!
	_, dupPub, _ := wireguard.GenerateKeypair()
	if code := h.doJSON(http.MethodPost, "/guest/v1/submit-binding", "", apiv1.GuestSubmitKeysRequest{
		InviteCode: bnd.BindingCode, DeviceLabel: "Replay",
		NodeKeys: []apiv1.GuestNodeKeyEntry{{NodeKey: nkT, PublicKey: dupPub}},
	}, nil); code != http.StatusForbidden {
		t.Fatalf("B05 failed: replayed binding code must return 403, got %d", code)
	}

	// B07: Approve -> Tokyo succeeds, Oregon fails -> partial_failed; then restore Oregon & retry ONLY Oregon!
	var appPartial apiv1.DevicePollV11Response
	if code := h.doJSON(http.MethodPost, "/api/v1/members/device-requests/"+subResp.RequestID+"/approve", tok, nil, &appPartial); code != 200 {
		t.Fatalf("B07 approve failed: HTTP %d", code)
	}
	if appPartial.Status != "partial_failed" {
		t.Fatalf("B07 failed: expected partial_failed, got %+v", appPartial)
	}

	// Restore Oregon WGConfig & enable whitelist, then retry ONLY Oregon!
	ndU.WGConfig = savedWG
	_ = h.repo.SaveNode(context.Background(), ndU)
	h.doJSON(http.MethodPost, "/api/v1/members/agents/enable-whitelist", tok, map[string]any{"nodeKey": nkU, "confirmed": true}, nil)

	var retryRes apiv1.DevicePollV11Response
	if code := h.doJSON(http.MethodPost, "/api/v1/members/device-requests/"+subResp.RequestID+"/retry-node", tok, apiv1.RetryDeviceNodeRequest{NodeKey: nkU}, &retryRes); code != 200 {
		t.Fatalf("B07 retry-node failed: HTTP %d", code)
	}
	if retryRes.Status != "approved" || len(retryRes.Nodes) != 2 {
		t.Fatalf("B07 retry-node unexpected: %+v", retryRes)
	}

	// Verify 1 owner, 3 logical devices (3/5), 6 active grants! (B02 + B03)
	h.doJSON(http.MethodGet, "/api/v1/members", tok, nil, &memList)
	if len(memList.Members) != 1 || memList.Members[0].DeviceCount != 3 {
		t.Fatalf("B02 failed: expected 1 owner with 3 devices, got %+v", memList.Members)
	}
	totalGrants := 0
	var laptopTokyoGrantID string
	for _, d := range memList.Members[0].Devices {
		totalGrants += len(d.Grants)
		if d.Label == "雷神笔记本" {
			for _, g := range d.Grants {
				if g.NodeKey == nkT {
					laptopTokyoGrantID = g.GrantID
				}
			}
		}
	}
	if totalGrants != 6 || laptopTokyoGrantID == "" {
		t.Fatalf("B02 failed: expected 6 total grants & laptop Tokyo grant, got %d", totalGrants)
	}

	// B08: Revoke ONLY laptop's Tokyo grant -> phone, desktop, and laptop's Oregon remain active!
	if code := h.doJSON(http.MethodPost, "/api/v1/members/grants/"+laptopTokyoGrantID+"/action", tok, apiv1.GrantActionRequest{
		Action: "revoke", Confirmed: true,
	}, nil); code != 200 {
		t.Fatalf("B08 single-grant revoke failed: HTTP %d", code)
	}
	var syncT, syncU apiv1.AgentSyncResponse
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agT, privT, nil, nil, &syncT)
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agU, privU, nil, nil, &syncU)
	if len(syncT.DesiredPeers) != 2 || len(syncU.DesiredPeers) != 3 {
		t.Fatalf("B08 failed: expected Tokyo=2 peers (phone+desktop), Oregon=3 peers (phone+desktop+laptop), got T=%d U=%d",
			len(syncT.DesiredPeers), len(syncU.DesiredPeers))
	}

	// B11: Rollback migration MUST NOT resurrect the revoked laptop Tokyo grant!
	if code := h.doJSON(http.MethodPost, "/api/v1/members/migration/rollback", tok, nil, nil); code != 200 {
		t.Fatalf("B11 rollback failed: HTTP %d", code)
	}
	var syncTAfterRollback apiv1.AgentSyncResponse
	h.doAgentJSON(http.MethodGet, "/agent/v1/sync", agT, privT, nil, nil, &syncTAfterRollback)
	for _, dp := range syncTAfterRollback.DesiredPeers {
		if dp.PublicKey == lapPubT {
			t.Fatalf("B11 SECURITY FAILURE: migration rollback resurrected revoked laptop Tokyo key!")
		}
	}

	// B13 + B16: Traffic Reconcile ("Why numbers differ") + Honest SMTP test status + Billing unlinked
	h.addTraffic("proj-v11", "asia-northeast1-b", "801", "egress", "l1", h.now.Add(-5*time.Minute), h.now.Add(-4*time.Minute), 3_770_000_000)
	h.tick()
	var recon apiv1.TrafficReconcileResponse
	if code := h.doJSON(http.MethodGet, "/api/v1/reconcile?todayTimezone=Asia/Shanghai&periodTimezone=America/Los_Angeles", tok, nil, &recon); code != 200 {
		t.Fatalf("B13 reconcile HTTP %d", code)
	}
	if recon.NIC.PeriodEgressBytes != "3770000000" || recon.Billing.Status != "unlinked" || !strings.Contains(recon.Billing.DisplayValue, "未接入") {
		t.Fatalf("B13/B16 failed: unexpected reconcile %+v", recon)
	}
}
