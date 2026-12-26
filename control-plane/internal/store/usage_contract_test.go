package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/firestore"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
	api "github.com/misslsf/misslsf/pkg/api/v1"
)

type meter struct {
	store.Repository
	txs, reads, writes, grantWrites, issues, failAt int
	failGrant                                       bool
}
type measured struct {
	store.UsageTx
	m *meter
}

func (t measured) Read(c, k string, x any) (bool, error) { t.m.reads++; return t.UsageTx.Read(c, k, x) }
func (t measured) Grant(n, p string) (store.PeerGrant, bool, error) {
	t.m.reads++
	if t.m.failGrant {
		return store.PeerGrant{}, false, errors.New("grant unavailable")
	}
	return t.UsageTx.Grant(n, p)
}
func (t measured) Put(c, k string, x any) {
	t.m.writes++
	if c == "peer_grants" {
		t.m.grantWrites++
	}
	if c == store.Issues {
		t.m.issues++
	}
	t.UsageTx.Put(c, k, x)
}
func (m *meter) UsageTransaction(ctx context.Context, o string, fn func(store.UsageTx) error) error {
	m.txs++
	if m.txs == m.failAt {
		return errors.New("injected interruption")
	}
	return m.Repository.UsageTransaction(ctx, o, func(tx store.UsageTx) error { return fn(measured{tx, m}) })
}
func TestUsage131(t *testing.T) {
	t.Run("memory", func(t *testing.T) { usageContract(t, memstore.New()) })
	t.Run("firestore", func(t *testing.T) {
		if !strings.HasPrefix(os.Getenv("FIRESTORE_EMULATOR_HOST"), "127.0.0.1:") {
			t.Skip("requires loopback emulator")
		}
		repo, err := firestore.New(context.Background(), "demo-misslsf", "")
		if err != nil {
			t.Fatal(err)
		}
		defer repo.Close()
		usageContract(t, repo)
	})
}
func usageContract(t *testing.T, repo store.Repository) {
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	owner := "use" + auth.RandomHex(8)
	at := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	now := at.Add(30 * time.Hour)
	ag := store.NodeAgent{OwnerID: owner, NodeAgentID: owner + "ag", NodeKey: "p/z/n", LastHeartbeatAt: now, LastUsageAt: now}
	must(repo.SaveNodeAgent(ctx, ag))
	g := store.PeerGrant{GrantID: "g", MemberID: "m", DeviceID: "d", OwnerID: owner, NodeKey: ag.NodeKey, PublicKey: "pub", Status: "active"}
	must(repo.SavePeerGrant(ctx, g))
	must(repo.SaveMember(ctx, store.Member{OwnerID: owner, MemberID: "m", IsOwner: true, QuotaTimezone: "America/Los_Angeles"}))
	must(repo.SaveMemberDevice(ctx, store.MemberDevice{OwnerID: owner, MemberID: "m", DeviceID: "d"}))
	req := func(start, n int, when time.Time) api.AgentUsageReportRequest {
		r := api.AgentUsageReportRequest{ObservedPeers: []api.AgentObservedPeer{{PublicKey: "pub"}}}
		for i := start; i < start+n; i++ {
			r.Deltas = append(r.Deltas, api.AgentPeerDelta{PublicKey: "pub", ShortFingerprint: "fp", IfaceEpoch: "ep", SegmentID: 1, Seq: int64(i), DeltaRxBytes: "7", DeltaTxBytes: fmt.Sprint(i), SampledAtUtc: when.Format(time.RFC3339), LastHandshakeUtc: when.Add(time.Duration(i) * time.Second).Format(time.RFC3339), MultiSourceHint: i == 150})
		}
		return r
	}
	mk := func(r store.Repository) *engine.MemberEngine {
		e := engine.NewMemberEngine(r, nil)
		e.WithClock(func() time.Time { return now })
		return e
	}
	check := func(n int) {
		t.Helper()
		all, err := repo.ListPeerUsageRecords(ctx, owner, at, now)
		must(err)
		var tx, rx int64
		for _, r := range all {
			tx += r.DeltaTxBytes
			rx += r.DeltaRxBytes
		}
		if len(all) != n || tx != int64(n*(n+1)/2) || rx != int64(n*7) {
			t.Fatalf("want %d got %d tx=%d rx=%d", n, len(all), tx, rx)
		}
	}
	t.Setenv("MISSLSF_USAGE_HOURLY", "1")
	m := &meter{Repository: repo}
	e := mk(m)
	idle := req(1, 0, at)
	must(e.IngestAgentUsage(ctx, ag, idle))
	must(e.IngestAgentUsage(ctx, ag, idle))
	if m.writes != 1 {
		t.Fatal("idle peer rewritten")
	}
	t.Logf("idle x2 tx=%d read calls=%d puts=%d", m.txs, m.reads, m.writes)
	*m = meter{Repository: repo}
	first := req(1, 200, at)
	must(e.IngestAgentUsage(ctx, ag, first))
	check(200)
	if m.grantWrites != 1 {
		t.Fatal("grant writes", m.grantWrites)
	}
	t.Logf("active 200 tx=%d read calls=%d puts=%d grant=%d", m.txs, m.reads, m.writes, m.grantWrites)
	*m = meter{Repository: repo}
	for i := 0; i < 100; i++ {
		must(mk(m).IngestAgentUsage(ctx, ag, first))
	}
	check(200)
	if m.writes != 0 || m.reads != 100 {
		t.Fatal("replay", m)
	}
	t.Logf("replay x100 tx=%d read calls=%d puts=%d", m.txs, m.reads, m.writes)
	// Independent engines, overlapping submission and lost response.
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { results <- mk(repo).IngestAgentUsage(ctx, ag, req(101, 200, at)) }()
	}
	must(<-results)
	must(<-results)
	check(300)
	var shard store.UsageBucket
	must(repo.UsageTransaction(ctx, owner, func(tx store.UsageTx) error {
		ok, err := tx.Read(store.Hourly, store.UsageHash(ag.NodeKey)+"_2026123123_000001", &shard)
		if err != nil {
			return err
		}
		if !ok || len(shard.Records) != 50 {
			return fmt.Errorf("shard two: %d", len(shard.Records))
		}
		return nil
	}))
	conflict := req(1, 2, at)
	conflict.Deltas[0].DeltaTxBytes = "900"
	conflict.Deltas[1].SampledAtUtc = "bad"
	must(e.IngestAgentUsage(ctx, ag, conflict))
	must(e.IngestAgentUsage(ctx, ag, conflict))
	if m.issues != 2 {
		t.Fatal("isolation count", m.issues)
	}
	check(300)
	g, err := repo.GetPeerGrant(ctx, owner, "g")
	must(err)
	if !g.MultiSourceHint || !g.LastHandshakeAt.Equal(at.Add(300*time.Second)) {
		t.Fatal("metadata regression")
	}
	g.Status = "revoked"
	must(repo.SavePeerGrant(ctx, g))
	m.failGrant = true
	split := req(301, 2, at.Add(time.Hour))
	split.Deltas[1].SampledAtUtc = at.Add(9 * time.Hour).Format(time.RFC3339)
	if e.IngestAgentUsage(ctx, ag, split) == nil {
		t.Fatal("failed read acknowledged")
	}
	check(300)
	m.failGrant = false
	m.failAt = m.txs + 2
	if e.IngestAgentUsage(ctx, ag, split) == nil {
		t.Fatal("partial acknowledged")
	}
	check(301)
	must(e.IngestAgentUsage(ctx, ag, split))
	check(302)
	g, err = repo.GetPeerGrant(ctx, owner, "g")
	must(err)
	if g.Status != "revoked" {
		t.Fatal("resurrected")
	}
	old, err := repo.ListPeerUsageRecords(ctx, owner, at, at.Add(9*time.Hour))
	must(err)
	if len(old) != 301 {
		t.Fatal("local month boundary", len(old))
	}
	t.Setenv("MISSLSF_USAGE_HOURLY", "0")
	legacy := req(303, 1, at)
	must(e.IngestAgentUsage(ctx, ag, legacy))
	t.Setenv("MISSLSF_USAGE_HOURLY", "1")
	must(e.IngestAgentUsage(ctx, ag, req(303, 2, at)))
	check(304)
	// Simulate pre-v1.3.1 data, without a key page.
	_, err = repo.PutPeerUsageRecords(ctx, []store.PeerUsageRecord{{OwnerID: owner, MemberID: "m", NodeKey: ag.NodeKey, DedupKey: ag.NodeAgentID + "|ep|fp|1|305", SampledAtUtc: at, DeltaTxBytes: 305, DeltaRxBytes: 7}})
	must(err)
	must(e.IngestAgentUsage(ctx, ag, req(305, 2, at)))
	check(306)
}
