package store_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/firestore"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
	api "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

func TestV13Transactions(t *testing.T) {
	t.Run("memstore", func(t *testing.T) { deviceContract(t, memstore.New()) })
	t.Run("firestore", func(t *testing.T) {
		if !strings.HasPrefix(os.Getenv("FIRESTORE_EMULATOR_HOST"), "127.0.0.1:") {
			t.Skip("requires local emulator")
		}
		repo, err := firestore.New(context.Background(), "demo-misslsf", "")
		if err != nil {
			t.Fatal(err)
		}
		defer repo.Close()
		deviceContract(t, repo)
	})
}

func deviceContract(t *testing.T, repo store.Repository) {
	ctx := context.Background()
	owner := "acct_" + auth.RandomHex(8)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(repo.UpsertAccount(ctx, store.Account{OwnerID: owner}))
	now := time.Now().UTC().Truncate(time.Second)
	mk := func() *engine.MemberEngine {
		e := engine.NewMemberEngine(repo, notify.NewDispatcher(repo, func() string { return auth.RandomHex(12) }))
		e.WithClock(func() time.Time { return now })
		return e
	}
	e := mk()
	keys := []string{"p/z/a", "p/z/b"}
	for _, k := range keys {
		_, pub, _ := wireguard.GenerateKeypair()
		must(repo.SaveNode(ctx, store.BoundNode{
			OwnerID:  owner,
			NodeKey:  k,
			Alias:    k[4:],
			State:    "RUNNING",
			PublicIP: "192.0.2.4",
			WGConfig: &store.NodeWireGuardConfig{ServerPublicKey: pub,
				ListenPort:     51820,
				TunnelCIDR:     "10.10.0.0/24",
				ServerTunnelIP: "10.10.0.1"},
		}))
		must(repo.SaveNodeAgent(ctx, store.NodeAgent{OwnerID: owner, NodeKey: k, NodeAgentID: auth.RandomHex(12), Mode: "managed", LastHeartbeatAt: now}))
	}
	self := store.Member{OwnerID: owner, MemberID: "self", DisplayName: "本人", IsOwner: true, Status: "whitelist", DeviceLimit: 3, QuotaUnlimited: true}
	must(repo.SaveMember(ctx, self))
	peer := store.Member{OwnerID: owner, MemberID: "friend", DisplayName: "小周", Status: "whitelist", DeviceLimit: 1, AllowedNodes: keys[:1]}
	must(repo.SaveMember(ctx, peer))
	issue := func(p, id string, nodes []string) store.Invite {
		i, err := e.IssueCode(ctx, owner, auth.RandomHex(32), "TEST", api.IssueDeviceCode{Purpose: p, CreateInviteRequest: api.CreateInviteRequest{MemberID: id, AllowedNodes: nodes}})
		must(err)
		return i
	}
	type attempt struct {
		i           store.Invite
		r           api.RedeemDeviceCode
		session, id string
		err         error
	}
	makeAttempt := func(i store.Invite) attempt {
		a := attempt{i: i, session: auth.RandomHex(32)}
		a.r.Platform = "windows"
		a.r.ClientRequestID = auth.RandomHex(16)
		for ref := range i.NodeRefs {
			_, pub, _ := wireguard.GenerateKeypair()
			a.r.NodeKeys = append(a.r.NodeKeys, api.GuestV2NodeKeyInput{NodeRef: ref, PublicKey: pub})
		}
		return a
	}
	race := func(i, j store.Invite) attempt {
		result := make(chan attempt, 2)
		for _, v := range []store.Invite{i, j} {
			go func(a attempt) { a.id, a.err = mk().RedeemCode(ctx, a.i, a.r, a.session, true); result <- a }(makeAttempt(v))
		}
		a, b := <-result, <-result
		if (a.err == nil) == (b.err == nil) {
			t.Fatalf("expected one winner: %v / %v", a.err, b.err)
		}
		if a.err != nil {
			a, b = b, a
		}
		recovered, err := mk().RedeemCode(ctx, a.i, a.r, a.session, false)
		must(err)
		if recovered != a.id {
			t.Fatal("lost-response retry created new job")
		}
		if _, err := e.RedeemCode(ctx, a.i, a.r, b.session, true); err == nil {
			t.Fatal("foreign recovery")
		}
		return a
	}
	// D07/D08/D09, including two processes sharing only the database.
	i := issue("self", "", keys)
	if i.ExpiresAtUtc.Sub(now) != 5*time.Minute {
		t.Fatal("self ttl")
	}
	win := race(i, i)
	race(issue("member", "friend", keys[:1]), issue("member", "friend", keys[:1]))
	devices, _ := repo.ListMemberDevices(ctx, owner, "")
	grants, _ := repo.ListPeerGrants(ctx, owner)
	if len(devices) != 2 || len(grants) != 3 {
		t.Fatalf("devices=%d grants=%d", len(devices), len(grants))
	}
	seen := map[string]bool{}
	for _, g := range grants {
		if seen[g.NodeKey+g.TunnelIP] {
			t.Fatal("reused ip")
		}
		seen[g.NodeKey+g.TunnelIP] = true
	}
	// D02/D12/D13. A heartbeat or an old/non-readback ack must never deliver a file.
	if _, _, err := e.DeviceJob(ctx, win.id, win.session, "prepare"); err == nil {
		t.Fatal("premature")
	}
	for idx, k := range keys {
		ag, err := repo.GetNodeAgentByNodeKey(ctx, owner, k)
		must(err)
		ack := api.AgentAckRequest{Mode: "managed", Status: "applied", ConfigRevision: ag.ConfigRevision}
		must(e.HandleAgentAck(ctx, ag, ack))
		for _, g := range grants {
			if g.NodeKey == k {
				ack.VerifiedPresent = append(ack.VerifiedPresent, api.AgentVerifiedPeer{PublicKey: g.PublicKey, AllowedIP: g.TunnelIP})
			}
		}
		if idx == 0 {
			if _, _, err := e.DeviceJob(ctx, win.id, win.session, "prepare"); err == nil {
				t.Fatal("legacy agent")
			}
			ack.ConfigRevision = 0
			must(e.HandleAgentAck(ctx, ag, ack))
			ack.ConfigRevision = ag.ConfigRevision
			if _, _, err := e.DeviceJob(ctx, win.id, win.session, "prepare"); err == nil {
				t.Fatal("old receipt")
			}
		}
		must(e.HandleAgentAck(ctx, ag, ack))
		p, file, err := e.DeviceJob(ctx, win.id, win.session, "prepare")
		must(err)
		if len(file.Nodes) != idx+1 || p.CanPrepareAll != (idx == 1) {
			t.Fatal(p.Status)
		}
	}
	// D03/D11. Add a second device and report only that device lost.
	second := makeAttempt(issue("self", "", keys[:1]))
	jid, err := e.RedeemCode(ctx, second.i, second.r, second.session, true)
	must(err)
	job, err := repo.GetGuestRequest(ctx, jid)
	must(err)
	_, err = repo.PutPeerUsageRecords(ctx, []store.PeerUsageRecord{{
		DedupKey: "reissue-test", OwnerID: owner, MemberID: "self", DeviceID: job.ApprovedDeviceID,
		NodeKey: keys[0], SampledAtUtc: now, DeltaTxBytes: 8192,
	}})
	must(err)
	_, err = e.ExecuteMemberAction(ctx, owner, "self", "test", api.MemberActionRequest{Action: "report_lost_owner_device", DeviceID: job.ApprovedDeviceID, Confirmed: true})
	must(err)
	if _, _, err = e.DeviceJob(ctx, jid, second.session, ""); err == nil {
		t.Fatal("revoked job")
	}
	_, _, err = e.DeviceJob(ctx, win.id, win.session, "prepare")
	must(err)
	if _, err = e.IssueCode(ctx, owner, auth.RandomHex(16), "TEST", api.IssueDeviceCode{Purpose: "self", CreateInviteRequest: api.CreateInviteRequest{AllowedNodes: keys}}); err != engine.ErrRevocationPending {
		t.Fatalf("missing revocation guard: %v", err)
	}
	ag, err := repo.GetNodeAgentByNodeKey(ctx, owner, keys[0])
	must(err)
	ack := api.AgentAckRequest{ConfigRevision: ag.ConfigRevision, Status: "applied", VerifiedAbsent: []string{job.NodeKeys[keys[0]]}}
	for _, g := range grants {
		if g.NodeKey == keys[0] {
			ack.VerifiedPresent = append(ack.VerifiedPresent, api.AgentVerifiedPeer{PublicKey: g.PublicKey, AllowedIP: g.TunnelIP})
		}
	}
	must(e.HandleAgentAck(ctx, ag, ack))
	replacement := makeAttempt(issue("self", "", keys[:1]))
	_, err = e.RedeemCode(ctx, replacement.i, replacement.r, replacement.session, true)
	must(err)
	usage, err := repo.ListPeerUsageRecords(ctx, owner, now.Add(-time.Hour), now.Add(time.Hour))
	must(err)
	if len(usage) != 1 || usage[0].DeltaTxBytes != 8192 {
		t.Fatal("replacement changed usage")
	}
	if _, err = e.RedeemCode(ctx, second.i, second.r, auth.RandomHex(32), true); err == nil {
		t.Fatal("old invitation reused")
	}
	for _, status := range []string{"deleted", "blacklisted", "quota_locked", "paused"} {
		target := peer
		target.MemberID = "test_" + status
		must(repo.SaveMember(ctx, target))
		try := makeAttempt(issue("member", target.MemberID, keys[:1]))
		target.Status = status
		target.Blacklisted = status == "blacklisted"
		must(repo.SaveMember(ctx, target))
		if _, err = e.RedeemCode(ctx, try.i, try.r, try.session, true); err == nil {
			t.Fatalf("accepted %s", status)
		}
	}
	stale := makeAttempt(issue("self", "", keys))
	self.PermissionVersion++
	must(repo.SaveMember(ctx, self))
	if _, err = e.RedeemCode(ctx, stale.i, stale.r, stale.session, true); err == nil {
		t.Fatal("stale policy")
	}
	self.MemberID = "other"
	must(repo.SaveMember(ctx, self))
	if _, err = e.IssueCode(ctx, owner, "other", "NONE", api.IssueDeviceCode{Purpose: "self", CreateInviteRequest: api.CreateInviteRequest{AllowedNodes: keys}}); err == nil {
		t.Fatal("ambiguous owner")
	}
	must(repo.ExpireDeviceCodes(ctx, owner, now.Add(time.Hour)))
	expired, err := repo.GetInviteByID(ctx, owner, i.InviteID)
	must(err)
	old, err := repo.GetGuestRequest(ctx, win.id)
	must(err)
	if expired.TicketHash != "" || old.PollToken != "" || old.ApprovedDeviceID == "" {
		t.Fatal("unsafe cleanup")
	}
}
