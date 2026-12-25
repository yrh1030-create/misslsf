package httpapi_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

func TestRegistrationWindow(t *testing.T) {
	ctx := context.Background()
	const owner = "registration"
	h := newHarness(t, owner, "proj")
	_, tok, _ := h.pairDevice(owner, "proj", "phone")
	nk := h.addNodeAndBind(tok, "proj", "us-west1-b", "456", "oregon", "US", "STANDARD", "203.0.113.21", true)
	invite := func() apiv1.InviteDTO {
		t.Helper()
		inv, err := h.members.CreateInvite(ctx, owner, "https://control.example.test", apiv1.CreateInviteRequest{DisplayName: "guest", AllowedNodes: []string{nk}, InviteTTLMinutes: 60})
		if err != nil {
			t.Fatal(err)
		}
		return inv
	}
	unused, submitted := invite(), invite()
	if unused.ExpiresAtUtc != h.now.Add(10*time.Minute).Format(time.RFC3339) {
		t.Fatal("invite exceeded registration window")
	}
	h.now = h.now.Add(10*time.Minute - time.Second)
	members, err := h.members.ComputeMemberSummaries(ctx, owner)
	if err != nil || len(members) != 2 || members[0].RegistrationDeadlineUtc == "" {
		t.Fatalf("premature removal: %v, %v", members, err)
	}
	_, pub, err := wireguard.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	req := apiv1.GuestSubmitKeysRequest{InviteCode: submitted.InviteCode, DeviceLabel: "phone", NodeKeys: []apiv1.GuestNodeKeyEntry{{NodeKey: nk, PublicKey: pub}}}
	pending, err := h.members.SubmitGuestKeys(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Second)
	req.InviteCode = unused.InviteCode
	if _, err = h.members.SubmitGuestKeys(ctx, req); err == nil {
		t.Fatal("accepted late invite")
	}
	if code := h.doJSON("POST", "/internal/v1/cron/tick", "valid-scheduler-oidc", nil, nil); code != 200 {
		t.Fatalf("tick: %d", code)
	}
	if _, err := h.repo.GetMember(ctx, owner, unused.MemberID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cron left expired member: %v", err)
	}
	members, err = h.members.ComputeMemberSummaries(ctx, owner)
	if err != nil || len(members) != 1 || members[0].MemberID != submitted.MemberID {
		t.Fatalf("lost valid application: %v %v", members, err)
	}
	old := invite()
	h.now = h.now.Add(30 * time.Minute)
	if _, err = h.members.ApproveDeviceRequestV11(ctx, owner, pending.RequestID); err == nil {
		t.Fatal("approved expired registration")
	}
	members, err = h.members.ComputeMemberSummaries(ctx, owner)
	if err != nil || len(members) != 0 {
		t.Fatalf("expired entries remain: %v %v", members, err)
	}
	inv, err := h.repo.GetInviteByCode(ctx, old.InviteCode)
	if err != nil || inv.Status != "revoked" {
		t.Fatal("unused invite not revoked")
	}
}

func TestMemberDelete(t *testing.T) {
	ctx := context.Background()
	const owner = "delete"
	h := newHarness(t, owner, "proj")
	_, tok, _ := h.pairDevice(owner, "proj", "phone")
	nk := h.addNodeAndBind(tok, "proj", "us-west1-b", "456", "oregon", "US", "STANDARD", "203.0.113.21", true)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	m := store.Member{MemberID: "guest", OwnerID: owner, Status: "whitelist", DisplayName: "访客", CreatedAt: h.now.Add(-time.Hour)}
	must(h.repo.SaveMember(ctx, m))
	must(h.repo.SaveMember(ctx, store.Member{MemberID: "owner", OwnerID: owner, IsOwner: true, Status: "whitelist"}))
	must(h.repo.SaveMember(ctx, store.Member{MemberID: "guest", OwnerID: "other", Status: "whitelist"}))
	must(h.repo.SaveMemberDevice(ctx, store.MemberDevice{DeviceID: "d", OwnerID: owner, MemberID: "guest", Status: "active"}))
	must(h.repo.SavePeerGrant(ctx, store.PeerGrant{OwnerID: owner, GrantID: "g", MemberID: "guest", DeviceID: "d", NodeKey: nk, PublicKey: "key", Status: "active"}))
	must(h.repo.SaveInvite(ctx, store.Invite{OwnerID: owner, MemberID: "guest", InviteID: "i", InviteCode: "code", Status: "active"}))
	must(h.repo.SaveDeviceBinding(ctx, store.DeviceBinding{OwnerID: owner, MemberID: "guest", BindingID: "b", BindingCode: "bind", Status: "active"}))
	must(h.repo.SaveGuestRequest(ctx, store.PendingGuestRequest{OwnerID: owner, MemberID: "guest", RequestID: "r", Status: "pending_approval"}))
	ag := store.NodeAgent{OwnerID: owner, NodeKey: nk, NodeAgentID: "agent", Mode: "observe_only", ConfigRevision: 7}
	must(h.repo.SaveNodeAgent(ctx, ag))
	var result apiv1.MemberActionResponse
	del := func(id string, confirmed bool) int {
		return h.doJSON("POST", "/api/v1/members/"+id+"/action", tok, apiv1.MemberActionRequest{Action: "delete_member", Confirmed: confirmed}, &result)
	}
	if del("owner", true) != 403 || del("guest", false) == 200 || del("guest", true) == 200 {
		t.Fatal("missing deletion safeguards")
	}
	before, err := h.repo.GetPeerGrant(ctx, owner, "g")
	must(err)
	if before.Status != "active" {
		t.Fatal("read-only failure partially committed")
	}
	ag.Mode = "managed"
	must(h.repo.SaveNodeAgent(ctx, ag))
	if code := del("guest", true); code != 200 || result.OverallStatus != "offline_pending" {
		t.Fatalf("delete: %d %+v", code, result)
	}
	if !errors.Is(h.repo.SaveMember(ctx, m), store.ErrNotFound) {
		t.Fatal("stale write revived member")
	}
	members, err := h.members.ComputeMemberSummaries(ctx, owner)
	must(err)
	if len(members) != 1 || !members[0].IsOwner {
		t.Fatalf("unexpected members %+v", members)
	}
	_, err = h.repo.GetMember(ctx, "other", "guest")
	must(err)
	i, err := h.repo.GetInviteByCode(ctx, "code")
	must(err)
	b, err := h.repo.GetDeviceBindingByCode(ctx, "bind")
	must(err)
	r, err := h.repo.GetGuestRequest(ctx, "r")
	must(err)
	d, err := h.repo.GetMemberDevice(ctx, owner, "d")
	must(err)
	g, err := h.repo.GetPeerGrant(ctx, owner, "g")
	must(err)
	if i.Status != "revoked" || b.Status != "revoked" || r.Status != "rejected" || d.Status != "revoked" || g.Status != "revoked" || g.RequiredRevision != 8 {
		t.Fatal("incomplete revocation")
	}
	if _, err := h.members.ApproveDeviceRequestV11(ctx, owner, "r"); err == nil {
		t.Fatal("approved after deletion")
	}
	ag, err = h.repo.GetNodeAgent(ctx, "agent")
	must(err)
	sync, err := h.members.BuildAgentSync(ctx, ag)
	must(err)
	if ag.ConfigRevision != 8 || len(sync.RevokedPublicKeys) != 1 || sync.RevokedPublicKeys[0] != "key" {
		t.Fatalf("bad agent sync: %+v", sync)
	}
}
