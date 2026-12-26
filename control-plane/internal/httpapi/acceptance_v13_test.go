package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
	api "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

func TestV13Web(t *testing.T) {
	ctx := context.Background()
	owner := "owner13"
	h := newHarness(t, owner, "proj")
	_, tok, _ := h.pairDevice(owner, "proj", "admin")
	nk := h.addNodeAndBind(tok, "proj", "us-west1-b", "1051", "oregon", "俄勒冈", "STANDARD", "192.0.2.4", true)
	n, _ := h.repo.GetNode(ctx, owner, nk)
	_, server, _ := wireguard.GenerateKeypair()
	n.WGConfig = &store.NodeWireGuardConfig{ServerPublicKey: server, ListenPort: 51820, TunnelCIDR: "10.10.0.0/24", ServerTunnelIP: "10.10.0.1"}
	h.repo.SaveNode(ctx, n)
	h.repo.SaveNodeAgent(ctx, store.NodeAgent{NodeAgentID: "agent13", OwnerID: owner, NodeKey: nk, Mode: "managed", LastHeartbeatAt: h.now})
	path := "/api/v3/device-codes"
	req := api.IssueDeviceCode{Purpose: "new", CreateInviteRequest: api.CreateInviteRequest{AllowedNodes: []string{nk}, DisplayName: "小周", QuotaLimitBytes: "20000000000"}}
	issue := func(r api.IssueDeviceCode) api.DeviceCodeDTO {
		var out api.DeviceCodeDTO
		if status := h.doJSON("POST", path, tok, r, &out); status != 200 || out.JoinURL != "https://control.example.test/join" || len(out.Code) != 14 {
			t.Fatalf("issue %d", status)
		}
		return out
	}
	session := strings.Repeat("a", 64)
	join := func(route string, body any, want int, out any) {
		t.Helper()
		b, _ := json.Marshal(body)
		method := "POST"
		if body == nil {
			method = "GET"
		}
		r := httptest.NewRequest(method, route, strings.NewReader(string(b)))
		r.Header.Set("X-Join-Session", session)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.srv.Handler().ServeHTTP(w, r)
		if w.Code != want || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("%s: %d expected %d", route, w.Code, want)
		}
		if out != nil {
			if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	if h.doJSON(http.MethodPost, path, "", req, nil) == 200 {
		t.Fatal("unauthenticated")
	}
	first := issue(req)
	// Even owners sending Idempotency-Key must not persist a plaintext response.
	data, _ := json.Marshal(req)
	rr := httptest.NewRequest("POST", path, strings.NewReader(string(data)))
	rr.Header.Set("Authorization", "Bearer "+tok)
	rr.Header.Set("Idempotency-Key", "v13-test")
	wr := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(wr, rr)
	if wr.Code != 200 {
		t.Fatalf("authenticated issue: %d", wr.Code)
	}
	if _, err := h.repo.GetIdempotency(ctx, owner+"|POST|"+path+"|v13-test"); err == nil {
		t.Fatal("plaintext persisted in replay cache")
	}
	i := issue(api.IssueDeviceCode{ReplaceID: first.InviteID})
	inv, _ := h.repo.GetInviteByID(ctx, owner, i.InviteID)
	if inv.InviteCode != "" || inv.TicketHash == "" || inv.TicketHash == i.Code {
		t.Fatal("plaintext code")
	}
	join("/join", nil, 200, nil)
	join("/join", nil, 200, nil)
	join("/join/v3/preview", map[string]string{"code": first.Code}, 400, nil)
	var pv api.DevicePreview
	join("/join/v3/preview", map[string]string{"code": i.Code}, 200, &pv)
	if len(pv.Nodes) != 1 || pv.Preview == "" || pv.DisplayName != "小周" {
		t.Fatal("preview")
	}
	if d, _ := h.repo.ListMemberDevices(ctx, owner, ""); len(d) != 0 {
		t.Fatal("preview reserved slot")
	}
	_, pub, _ := wireguard.GenerateKeypair()
	red := api.RedeemDeviceCode{Code: i.Code, Preview: pv.Preview, ClientRequestID: strings.Repeat("1", 32), NodeKeys: []api.GuestV2NodeKeyInput{{NodeRef: "n1", PublicKey: pub}}}
	var got struct {
		JobID string `json:"jobId"`
	}
	join("/join/v3/redeem", red, 200, &got)
	job := "/join/v3/jobs/" + got.JobID
	join(job, nil, 200, nil)
	join(job+"/prepare", map[string]string{}, 409, nil)
	session = strings.Repeat("b", 64)
	join(job, nil, 410, nil)
	join("/join/v3/redeem", red, 400, nil)
	session = strings.Repeat("a", 64)
	if h.doJSON("POST", path+"/"+i.InviteID+"/revoke", tok, struct{}{}, nil) != 409 {
		t.Fatal("redeemed code reported revoked")
	}
	m, _ := h.repo.GetMember(ctx, owner, i.MemberID)
	if m.Status != "whitelist" || m.QuotaLimitBytes != 20000000000 || m.DeviceLimit != 1 || m.IsOwner {
		t.Fatal("wrong grant")
	}
	g, _ := h.repo.ListPeerGrants(ctx, owner)
	a, _ := h.repo.GetNodeAgent(ctx, "agent13")
	h.members.HandleAgentAck(ctx, a, api.AgentAckRequest{
		ConfigRevision: a.ConfigRevision,
		Status:         "applied",
		VerifiedPresent: []api.AgentVerifiedPeer{{PublicKey: pub,
			AllowedIP: g[0].TunnelIP}},
	})
	var f api.GuestV2PrepareResponse
	join(job+"/prepare", struct{}{}, 200, &f)
	if len(f.Nodes) != 1 || f.Nodes[0].ExpectedClientPublicKey != pub {
		t.Fatal("prepare")
	}
	join(job+"/events", struct{}{}, 204, nil)
	var info api.DeviceCodeDTO
	h.doJSON("GET", path+"/"+i.InviteID, tok, nil, &info)
	if info.Code != "" || info.Status != "download_requested" {
		t.Fatal("download event")
	}
	if h.doJSON("GET", path, session, nil, nil) == 200 {
		t.Fatal("job token accepted as administrator")
	}
	g, _ = h.repo.ListPeerGrants(ctx, owner)
	g[0].LastHandshakeAt = h.now.Add(time.Second)
	h.repo.SavePeerGrant(ctx, g[0])
	h.doJSON("GET", path+"/"+i.InviteID, tok, nil, &info)
	if info.Status != "connected" {
		t.Fatal("missing actual handshake observation")
	}
	h.now = h.now.Add(15 * time.Minute)
	join(job+"/prepare", struct{}{}, 410, nil)
	h.now = h.now.Add(-15 * time.Minute)
	m.Status = "paused"
	h.repo.SaveMember(ctx, m)
	join(job+"/prepare", struct{}{}, 410, nil)
	unused := issue(req)
	toggle := func(enabled bool) {
		t.Helper()
		if h.doJSON("PUT", "/api/v1/settings/web-clash", tok, map[string]bool{"enabled": enabled}, nil) != 200 {
			t.Fatal("feature toggle")
		}
	}
	toggle(false)
	if h.doJSON("POST", path, tok, req, nil) == 200 {
		t.Fatal("issued while disabled")
	}
	toggle(true)
	join("/join/v3/preview", map[string]string{"code": unused.Code}, 400, nil)
	if devices, _ := h.repo.ListMemberDevices(ctx, owner, i.MemberID); len(devices) != 1 {
		t.Fatal("rollback removed device")
	}
	unused = issue(req)
	h.now = h.now.Add(10 * time.Minute)
	join("/join/v3/preview", map[string]string{"code": unused.Code}, 400, nil)
	for n := 0; n < 7; n++ {
		join("/join/v3/preview", map[string]string{"code": "invalid"}, 400, nil)
	}
	join("/join/v3/preview", map[string]string{"code": "invalid"}, 429, nil)
	join(job, nil, 410, nil)
}
