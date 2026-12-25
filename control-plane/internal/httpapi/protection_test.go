package httpapi_test

import (
	"context"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

func TestRollbackExistingCredential(t *testing.T) {
	ctx := context.Background()
	const owner = "rollback"
	h := newHarness(t, owner, "project")
	m := store.Member{OwnerID: owner, MemberID: "old", Status: "whitelist"}
	d := store.MemberDevice{OwnerID: owner, MemberID: "old", DeviceID: "d", Status: "active"}
	g := store.PeerGrant{OwnerID: owner, MemberID: "old", DeviceID: "d", GrantID: "g", Status: "active", PublicKey: "original", NodeKey: "tokyo"}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(h.repo.SaveMigrationSnapshot(ctx, store.MigrationSnapshot{MigrationID: "snap", OwnerID: owner, Members: []store.Member{m}, Devices: []store.MemberDevice{d}, Grants: []store.PeerGrant{g}}))
	m.MigratedIntoID = "new"
	m.Blacklisted = true
	m.Status = "blacklisted"
	d.Status = "revoked"
	check(h.repo.SaveMember(ctx, m))
	check(h.repo.SaveMemberDevice(ctx, d))
	// An absent live grant must not be recreated from the old active snapshot.
	if h.members.RollbackMigration(ctx, owner) == nil {
		t.Fatal("missing live grant accepted")
	}
	got, err := h.repo.GetMember(ctx, owner, "old")
	check(err)
	events, err := h.repo.ListAuditEvents(ctx, owner, 10)
	check(err)
	if got.MigratedIntoID != "new" || len(events) != 0 {
		t.Fatal("partial restore or false success")
	}
	g.MemberID = "new"
	g.DeviceID = "newDev"
	g.Status = "revoked"
	g.RequiredRevision = 9
	check(h.repo.SavePeerGrant(ctx, g))
	check(h.members.RollbackMigration(ctx, owner))
	got, err = h.repo.GetMember(ctx, owner, "old")
	check(err)
	gd, err := h.repo.GetMemberDevice(ctx, owner, "d")
	check(err)
	gg, err := h.repo.GetPeerGrant(ctx, owner, "g")
	check(err)
	if got.MigratedIntoID != "" || !got.Blacklisted || got.Status != "blacklisted" || gd.Status != "revoked" || gg.Status != "revoked" || gg.RequiredRevision != 9 || gg.MemberID != "old" || gg.DeviceID != "d" {
		t.Fatal("ownership restore changed live access or did not restore mapping")
	}
	events, err = h.repo.ListAuditEvents(ctx, owner, 10)
	check(err)
	if len(events) != 1 || events[0].Result != "succeeded" {
		t.Fatal("missing rollback audit")
	}
}

func TestMissingSamplesAcrossEpisodes(t *testing.T) {
	for _, mode := range []string{"auto_stop", "alert_only"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			const owner, project, zone = "gap", "proj", "us-west1-b"
			h := newHarness(t, owner, project)
			_, tok, _ := h.pairDevice(owner, project, "Phone")
			nk := h.addNodeAndBind(tok, project, zone, "321", "oregon", "US", "STANDARD", "203.0.113.21", true)
			if code := h.doJSON("POST", "/api/v1/policies", tok, apiv1.PolicyUpsertRequest{Name: "Gap", Members: []string{nk}, Targets: []string{nk}, Direction: "egress", LimitBytes: "200000000000", DisplayUnit: "GB", Mode: mode, ReserveBytes: "0", Timezone: "America/Los_Angeles", ResetDay: 1, Enabled: true, AcceptHistoryGap: true, ConfirmedRiskAction: true, MissingDataProtectEnabled: true}, nil); code != 201 {
				t.Fatalf("policy %d", code)
			}
			setGap := func(since time.Time) {
				n, err := h.repo.GetNode(ctx, owner, nk)
				if err != nil {
					t.Fatal(err)
				}
				n.State = "RUNNING"
				n.MissingDataSince = since
				h.prov.SetInstanceState(project, zone, "oregon", "RUNNING")
				if err := h.repo.SaveNode(ctx, n); err != nil {
					t.Fatal(err)
				}
			}
			evaluate := func(want int, locked bool) {
				t.Helper()
				if err := h.policies.EvaluateAccount(ctx, owner); err != nil {
					t.Fatal(err)
				}
				n, err := h.repo.GetNode(ctx, owner, nk)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "alert_only" {
					want = 0
					locked = false
				}
				if calls := h.prov.StopCallCount(project, zone, "oregon"); calls != want || (len(n.ActiveLocks) > 0) != locked {
					t.Fatalf("calls=%d locks=%d want %d locked=%v", calls, len(n.ActiveLocks), want, locked)
				}
			}
			setGap(h.now.Add(-14 * time.Minute))
			evaluate(0, false)
			for i := 1; i <= 2; i++ {
				h.now = h.now.Add(20 * time.Minute)
				setGap(h.now.Add(-15 * time.Minute))
				evaluate(i, true)
				evaluate(i, true)
				setGap(time.Time{})
				evaluate(i, false)
			}
		})
	}
}
