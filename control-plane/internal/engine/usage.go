package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	api "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/units"
	"log"
	"os"
	"sort"
	"strings"
	"time"
)

func parseUsage(id string, d api.AgentPeerDelta) store.UsageItem {
	prefix := fmt.Sprintf("%s|%s|%s|%d", id, d.IfaceEpoch, d.ShortFingerprint, d.SegmentID)
	x := store.UsageItem{Key: fmt.Sprintf("%s|%d", prefix, d.Seq), Page: store.UsageHash(fmt.Sprintf("%s|%d", prefix, (d.Seq-1)/250)), Multi: d.MultiSourceHint}
	rx, e1 := units.ParseBytesString(d.DeltaRxBytes)
	tx, e2 := units.ParseBytesString(d.DeltaTxBytes)
	at, e3 := time.Parse(time.RFC3339, d.SampledAtUtc)
	x.At = at.UTC()
	x.Bytes = store.BytePair{Rx: rx, Tx: tx}
	if d.LastHandshakeUtc != "" {
		x.Handshake, _ = time.Parse(time.RFC3339, d.LastHandshakeUtc)
	}
	switch {
	case e1 != nil || e2 != nil:
		x.Invalid = "invalid_bytes"
	case e3 != nil || at.IsZero() || at.Year() < 1 || at.Year() > 9999:
		x.Invalid = "invalid_time"
	case d.Seq <= 0 || d.SegmentID <= 0 || d.PublicKey == "" || d.IfaceEpoch == "" || d.ShortFingerprint == "" || len(d.PublicKey) > 256 || len(prefix) > 512 || strings.ContainsAny(d.ShortFingerprint+d.IfaceEpoch, "|"):
		x.Invalid = "invalid_identity"
	}
	if x.Invalid != "" {
		raw, _ := json.Marshal(d)
		x.Evidence = store.UsageHash(string(raw))
	}
	return x
}

func (e *MemberEngine) IngestAgentUsage(ctx context.Context, ag store.NodeAgent, req api.AgentUsageReportRequest) error {
	now := e.nowFunc().UTC()
	peers := map[string]*store.UsageBatch{}
	batch := func(pub string) *store.UsageBatch {
		if peers[pub] == nil {
			peers[pub] = &store.UsageBatch{Pub: pub, Node: ag.NodeKey, Now: now, Hourly: os.Getenv("MISSLSF_USAGE_HOURLY") == "1"}
		}
		return peers[pub]
	}
	for _, op := range req.ObservedPeers {
		if len(op.PublicKey) == 0 || len(op.PublicKey) > 256 || len(op.AllowedIPs) > 4096 || len(op.ShortFingerprint) > 256 {
			continue
		}
		hs, _ := time.Parse(time.RFC3339, op.LastHandshakeUtc)
		batch(op.PublicKey).Seen = &store.ObservedPeer{OwnerID: ag.OwnerID, NodeKey: ag.NodeKey, PublicKey: op.PublicKey, ShortFingerprint: op.ShortFingerprint, AllowedIPs: op.AllowedIPs, LastHandshakeAt: hs, FirstSeenAt: now, LastSeenAt: now}
	}
	for _, d := range req.Deltas {
		b := batch(d.PublicKey)
		b.Items = append(b.Items, parseUsage(ag.NodeAgentID, d))
	}
	jobs := map[string]store.QuotaJob{}
	for _, b := range peers {
		sort.SliceStable(b.Items, func(i, j int) bool { return b.Items[i].At.Before(b.Items[j].At) })
		var cached *store.PeerGrant
		// Bound each transaction to one UTC hour and at most 200 records.
		// Carry the latest peer metadata on the first new slice only.
		var latest time.Time
		multi := false
		for _, x := range b.Items {
			if x.Invalid == "" {
				multi = multi || x.Multi
				if x.Handshake.After(latest) {
					latest = x.Handshake
				}
			}
		}
		for {
			n := 0
			for n < len(b.Items) && n < 200 && b.Items[n].At.Truncate(time.Hour).Equal(b.Items[0].At.Truncate(time.Hour)) {
				n++
			}
			part := *b
			part.Items = b.Items[:n]
			part.Latest = latest
			part.Multi = multi
			var result store.UsageResult
			err := e.repo.UsageTransaction(ctx, ag.OwnerID, func(tx store.UsageTx) error {
				var err error
				result, err = store.CommitUsage(tx, ag.OwnerID, part, cached)
				return err
			})
			if err != nil {
				return err
			}
			if result.Isolated > 0 {
				log.Printf("usage isolated %d records; check peer_usage_issues", result.Isolated)
			}
			if result.Grant != nil {
				cached = result.Grant
				b.Seen = nil
			}
			if result.Job != nil {
				jobs[result.Job.MemberID] = *result.Job
			}
			if n == len(b.Items) {
				break
			}
			b.Items = b.Items[n:]
		}
	}
	for _, job := range jobs {
		if err := e.finishQuota(ctx, ag.OwnerID, job); err != nil {
			return err
		}
	}
	if req.AgentVersion != "" && len(req.AgentVersion) <= 64 {
		ag.AgentVersion = req.AgentVersion
	}
	if now.Sub(ag.LastUsageAt) >= time.Minute || now.Sub(ag.LastHeartbeatAt) >= time.Minute || ag.LastUsageAt.IsZero() {
		ag.LastHeartbeatAt = now
		ag.LastUsageAt = now
		if q := req.Queue; q != nil && q.Pending >= 0 && len(q.Oldest) <= 40 {
			ag.QueueAt = now
			ag.PendingDeltas = &q.Pending
			ag.OldestPendingUtc = q.Oldest
			ag.UploadError = ""
		}
		return e.repo.SaveNodeAgent(ctx, ag)
	}
	return nil
}

// A failed evaluation leaves its token intact. Another upload supersedes it
// only with a job covering the newer cumulative total as well.
func (e *MemberEngine) DrainQuotas(ctx context.Context, owner string) error {
	jobs, err := e.repo.PendingQuotas(ctx, owner)
	if err != nil {
		return err
	}
	var errs []error
	for _, j := range jobs {
		errs = append(errs, e.finishQuota(ctx, owner, j))
	}
	return errors.Join(errs...)
}
func (e *MemberEngine) finishQuota(ctx context.Context, owner string, job store.QuotaJob) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, err := e.repo.GetMember(ctx, owner, job.MemberID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err == nil {
		if err = e.evaluateMemberQuotaLocked(ctx, owner, m, e.nowFunc()); err != nil {
			return err
		}
	}
	return e.repo.UsageTransaction(ctx, owner, func(tx store.UsageTx) error {
		var live store.QuotaJob
		ok, err := tx.Read(store.Jobs, job.MemberID, &live)
		if err == nil && ok && live == job {
			tx.Put(store.Jobs, job.MemberID, nil)
		}
		return err
	})
}

// Re-read mutable records inside the transaction. A concurrent revocation or
// manual policy change must never be overwritten by a stale usage snapshot.
func (e *MemberEngine) applyBreach(ctx context.Context, m store.Member, period string, now time.Time, pause bool) (bool, error) {
	var grants []store.PeerGrant
	var agents []store.NodeAgent
	var err error
	if pause {
		grants, err = e.repo.ListPeerGrants(ctx, m.OwnerID)
		if err != nil {
			return false, err
		}
		agents, err = e.repo.ListNodeAgents(ctx, m.OwnerID)
		if err != nil {
			return false, err
		}
	}
	changed := false
	err = e.repo.UsageTransaction(ctx, m.OwnerID, func(tx store.UsageTx) error {
		changed = false
		var live store.Member
		ok, err := tx.Read("members", m.MemberID, &live)
		if err != nil {
			return err
		}
		if !ok || live.IsOwner || live.Blacklisted || live.Status == "deleted" || live.Status == "revoked" {
			return nil
		}
		if (pause && live.QuotaLockedPeriod == period) || (!pause && live.BreachNotifiedKey == period) {
			return nil
		}
		if live.PermissionVersion != m.PermissionVersion || live.Status != m.Status {
			return store.ErrVersionConflict
		}
		if pause {
			live.QuotaLockedPeriod = period
			live.PermissionVersion++
			live.Status = "quota_locked"
			nodes := map[string]bool{}
			for _, old := range grants {
				if old.MemberID != m.MemberID || old.Status != "active" {
					continue
				}
				var g store.PeerGrant
				ok, err := tx.Read("peer_grants", old.GrantID, &g)
				if err != nil {
					return err
				}
				if !ok || g.Status != "active" || g.MemberID != m.MemberID || g.IsOwner {
					continue
				}
				g.Status = "paused"
				g.SyncState = "submitted"
				g.UpdatedAt = now
				tx.Put("peer_grants", g.GrantID, g)
				nodes[g.NodeKey] = true
			}
			for _, old := range agents {
				if !nodes[old.NodeKey] {
					continue
				}
				var a store.NodeAgent
				ok, err := tx.Read("node_agents", old.NodeAgentID, &a)
				if err != nil {
					return err
				}
				if ok && !a.Revoked && a.OwnerID == m.OwnerID && nodes[a.NodeKey] {
					a.ConfigRevision++
					a.UpdatedAt = now
					tx.Put("node_agents", a.NodeAgentID, a)
				}
			}
		} else {
			live.BreachNotifiedKey = period
		}
		live.UpdatedAt = now
		tx.Put("members", live.MemberID, live)
		changed = true
		return nil
	})
	return changed, err
}
