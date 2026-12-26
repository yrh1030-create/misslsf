package firestore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	cfirestore "cloud.google.com/go/firestore"
	"cloud.google.com/go/firestore/apiv1/firestorepb"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Store implements store.Repository backed by Google Cloud Firestore Native Mode.
// Minute metric samples are merged into hourly bucket documents to stay inside the 20,000 writes/day free tier.
type Store struct {
	client  *cfirestore.Client
	nowFunc func() time.Time
}

func New(ctx context.Context, projectID, databaseID string) (*Store, error) {
	var c *cfirestore.Client
	var err error
	if databaseID != "" && databaseID != "(default)" {
		c, err = cfirestore.NewClientWithDatabase(ctx, projectID, databaseID)
	} else {
		c, err = cfirestore.NewClient(ctx, projectID)
	}
	if err != nil {
		return nil, fmt.Errorf("init firestore client: %w", err)
	}
	return &Store{
		client:  c,
		nowFunc: func() time.Time { return time.Now().UTC() },
	}, nil
}

func (s *Store) WithClock(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

func (s *Store) Close() error { return s.client.Close() }

func docKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

func isNotFound(err error) bool {
	return status.Code(err) == codes.NotFound
}

func (s *Store) UpsertAccount(ctx context.Context, acc store.Account) error {
	_, err := s.client.Collection("accounts").Doc(acc.OwnerID).Set(ctx, acc)
	return err
}

func (s *Store) GetAccount(ctx context.Context, ownerID string) (store.Account, error) {
	snap, err := s.client.Collection("accounts").Doc(ownerID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.Account{}, store.ErrNotFound
		}
		return store.Account{}, err
	}
	var out store.Account
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ListAccounts(ctx context.Context) ([]store.Account, error) {
	it := s.client.Collection("accounts").Documents(ctx)
	var out []store.Account
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var a store.Account
		if err := snap.DataTo(&a); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *Store) SavePairingSession(ctx context.Context, sess store.PairingSession) error {
	_, err := s.client.Collection("pairing_sessions").Doc(sess.Code).Set(ctx, sess)
	return err
}

func (s *Store) GetPairingSession(ctx context.Context, code string) (store.PairingSession, error) {
	snap, err := s.client.Collection("pairing_sessions").Doc(code).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.PairingSession{}, store.ErrNotFound
		}
		return store.PairingSession{}, err
	}
	var out store.PairingSession
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ConsumePairingSession(ctx context.Context, code string, now time.Time) (store.PairingSession, error) {
	ref := s.client.Collection("pairing_sessions").Doc(code)
	var consumed store.PairingSession
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
		snap, err := tx.Get(ref)
		if err != nil {
			if isNotFound(err) {
				return store.ErrNotFound
			}
			return err
		}
		var sess store.PairingSession
		if err := snap.DataTo(&sess); err != nil {
			return err
		}
		if sess.Consumed || sess.FailedAttempts >= 5 || now.After(sess.ExpiresAt) {
			return store.ErrUnauthorized
		}
		sess.Consumed = true
		consumed = sess
		return tx.Set(ref, sess)
	})
	return consumed, err
}

func (s *Store) IncrementPairingFailure(ctx context.Context, code string) error {
	ref := s.client.Collection("pairing_sessions").Doc(code)
	return s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
		snap, err := tx.Get(ref)
		if err != nil {
			return nil
		}
		var sess store.PairingSession
		if err := snap.DataTo(&sess); err != nil {
			return nil
		}
		sess.FailedAttempts++
		return tx.Set(ref, sess)
	})
}

func (s *Store) SaveDevice(ctx context.Context, dev store.PairedDevice) error {
	_, err := s.client.Collection("devices").Doc(dev.DeviceID).Set(ctx, dev)
	return err
}

func (s *Store) UpdateDevice(ctx context.Context, deviceID string, fn func(*store.PairedDevice) error) (store.PairedDevice, error) {
	ref := s.client.Collection("devices").Doc(deviceID)
	var updated store.PairedDevice
	err := s.client.RunTransaction(ctx, func(_ context.Context, tx *cfirestore.Transaction) error {
		snap, err := tx.Get(ref)
		if err != nil {
			if isNotFound(err) {
				return store.ErrNotFound
			}
			return err
		}
		var dev store.PairedDevice
		if err := snap.DataTo(&dev); err != nil {
			return err
		}
		if err := fn(&dev); err != nil {
			return err
		}
		updated = dev
		return tx.Set(ref, dev)
	})
	if err != nil {
		return store.PairedDevice{}, err
	}
	return updated, nil
}

func (s *Store) GetDevice(ctx context.Context, deviceID string) (store.PairedDevice, error) {
	snap, err := s.client.Collection("devices").Doc(deviceID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.PairedDevice{}, store.ErrNotFound
		}
		return store.PairedDevice{}, err
	}
	var out store.PairedDevice
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ListDevices(ctx context.Context, ownerID string) ([]store.PairedDevice, error) {
	it := s.client.Collection("devices").Where("OwnerID", "==", ownerID).Documents(ctx)
	var out []store.PairedDevice
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var d store.PairedDevice
		if err := snap.DataTo(&d); err == nil {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *Store) ownerSub(ownerID, sub string) *cfirestore.CollectionRef {
	return s.client.Collection("accounts").Doc(ownerID).Collection(sub)
}

func (s *Store) SaveNode(ctx context.Context, node store.BoundNode) error {
	if node.ActiveLocks == nil {
		node.ActiveLocks = make(map[string]store.InstanceLock)
	}
	_, err := s.ownerSub(node.OwnerID, "nodes").Doc(docKey(node.NodeKey)).Set(ctx, node)
	return err
}

func (s *Store) GetNode(ctx context.Context, ownerID, nodeKey string) (store.BoundNode, error) {
	snap, err := s.ownerSub(ownerID, "nodes").Doc(docKey(nodeKey)).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.BoundNode{}, store.ErrNotFound
		}
		return store.BoundNode{}, err
	}
	var out store.BoundNode
	if err := snap.DataTo(&out); err != nil {
		return store.BoundNode{}, err
	}
	if out.ActiveLocks == nil {
		out.ActiveLocks = make(map[string]store.InstanceLock)
	}
	return out, nil
}

func (s *Store) ListNodes(ctx context.Context, ownerID string) ([]store.BoundNode, error) {
	it := s.ownerSub(ownerID, "nodes").Documents(ctx)
	var out []store.BoundNode
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var n store.BoundNode
		if err := snap.DataTo(&n); err == nil {
			if n.ActiveLocks == nil {
				n.ActiveLocks = make(map[string]store.InstanceLock)
			}
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeKey < out[j].NodeKey })
	return out, nil
}

func (s *Store) DeleteNode(ctx context.Context, ownerID, nodeKey string) error {
	_, err := s.ownerSub(ownerID, "nodes").Doc(docKey(nodeKey)).Delete(ctx)
	return err
}

// Hourly bucket document keeps Firestore writes low (~1 write/node/min merged in-place).
type usageBucketDoc struct {
	OwnerID    string                        `firestore:"ownerId"`
	NodeKey    string                        `firestore:"nodeKey"`
	BucketHour time.Time                     `firestore:"bucketHour"`
	Samples    map[string]store.MetricSample `firestore:"samples"`
}

func (s *Store) PutMetricSamples(ctx context.Context, samples []store.MetricSample) (int, error) {
	if len(samples) == 0 {
		return 0, nil
	}
	now := store.MetricWriteNow(ctx, s.nowFunc)
	lateCutoff := now.UTC().Truncate(time.Hour).Add(-store.MetricClosedGrace + time.Hour)

	type bucketKey struct {
		ownerID string
		nodeKey string
		hour    time.Time
	}
	grouped := make(map[bucketKey][]store.MetricSample)
	for _, sm := range samples {
		hr := sm.IntervalStart.UTC().Truncate(time.Hour)
		bk := bucketKey{ownerID: sm.OwnerID, nodeKey: sm.NodeKey, hour: hr}
		grouped[bk] = append(grouped[bk], sm)
	}

	inserted := 0
	for bk, list := range grouped {
		docID := fmt.Sprintf("%s_%s", docKey(bk.nodeKey), bk.hour.Format("2006010215"))
		ref := s.ownerSub(bk.ownerID, "usage_buckets").Doc(docID)
		isLate := bk.hour.Before(lateCutoff)
		// Pre-generate invalidation token outside the retryable transaction callback (v1.3.4 §3.2).
		var lateToken string
		if isLate {
			lateToken = store.NewMetaToken()
		}
		metaRef := s.ownerSub(bk.ownerID, store.UsageMetaCollection).Doc(store.MetricLateDocID)
		var committed int
		err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
			count := 0
			var doc usageBucketDoc
			snap, err := tx.Get(ref)
			if err != nil {
				if !isNotFound(err) {
					return err
				}
				doc = usageBucketDoc{
					OwnerID:    bk.ownerID,
					NodeKey:    bk.nodeKey,
					BucketHour: bk.hour,
					Samples:    make(map[string]store.MetricSample),
				}
			} else if err := snap.DataTo(&doc); err != nil {
				return err
			}
			if doc.Samples == nil {
				doc.Samples = make(map[string]store.MetricSample)
			}
			changed := false
			for _, sm := range list {
				k := docKey(sm.DedupKey)
				if _, exists := doc.Samples[k]; !exists {
					doc.Samples[k] = sm
					count++
					changed = true
				}
			}
			committed = count
			if !changed {
				return nil
			}
			if err := tx.Set(ref, doc); err != nil {
				return err
			}
			if isLate && count > 0 {
				if err := tx.Set(metaRef, store.UsageMetaToken{
					Token: lateToken,
					At:    now.UTC(),
				}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return inserted, err
		}
		inserted += committed
	}
	return inserted, nil
}

func (s *Store) GetMetricLateToken(ctx context.Context, ownerID string) (string, error) {
	snap, err := s.ownerSub(ownerID, store.UsageMetaCollection).Doc(store.MetricLateDocID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return "", nil
		}
		return "", err
	}
	var meta store.UsageMetaToken
	if err := snap.DataTo(&meta); err != nil {
		return "", err
	}
	return meta.Token, nil
}

func (s *Store) ListMetricSamples(ctx context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]store.MetricSample, error) {
	q := s.ownerSub(ownerID, "usage_buckets").Query
	if nodeKey != "" {
		q = q.Where("nodeKey", "==", nodeKey)
	}
	if !startUtc.IsZero() {
		q = q.Where("bucketHour", ">=", startUtc.UTC().Add(-time.Hour).Truncate(time.Hour))
	}
	if !endUtc.IsZero() {
		q = q.Where("bucketHour", "<=", endUtc.UTC().Add(-time.Nanosecond).Truncate(time.Hour))
	}
	it := q.Documents(ctx)
	var out []store.MetricSample
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var doc usageBucketDoc
		if err := snap.DataTo(&doc); err != nil {
			return nil, err
		}
		for _, sm := range doc.Samples {
			if !endUtc.IsZero() && !sm.IntervalStart.Before(endUtc) {
				continue
			}
			if !startUtc.IsZero() && !sm.IntervalEnd.After(startUtc) {
				continue
			}
			out = append(out, sm)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IntervalStart.Before(out[j].IntervalStart) })
	return out, nil
}

func (s *Store) PruneMetricSamplesBefore(ctx context.Context, cutoffUtc time.Time) (int, error) {
	accs, err := s.ListAccounts(ctx)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, a := range accs {
		it := s.ownerSub(a.OwnerID, "usage_buckets").Where("bucketHour", "<", cutoffUtc.UTC()).Documents(ctx)
		for {
			snap, err := it.Next()
			if errors.Is(err, iterator.Done) {
				break
			}
			if err != nil {
				break
			}
			if _, err := snap.Ref.Delete(ctx); err == nil {
				removed++
			}
		}
	}
	return removed, nil
}

func (s *Store) SavePolicy(ctx context.Context, p store.Policy, expectedVersion int64) (store.Policy, error) {
	ref := s.ownerSub(p.OwnerID, "policies").Doc(p.PolicyID)
	var saved store.Policy
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
		snap, err := tx.Get(ref)
		if err != nil {
			if !isNotFound(err) {
				return err
			}
			if expectedVersion != 0 {
				return store.ErrVersionConflict
			}
			p.Version = 1
		} else {
			var existing store.Policy
			if err := snap.DataTo(&existing); err != nil {
				return err
			}
			if existing.Version != expectedVersion {
				return store.ErrVersionConflict
			}
			p.Version = existing.Version + 1
		}
		saved = p
		return tx.Set(ref, p)
	})
	return saved, err
}

func (s *Store) GetPolicy(ctx context.Context, ownerID, policyID string) (store.Policy, error) {
	snap, err := s.ownerSub(ownerID, "policies").Doc(policyID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.Policy{}, store.ErrNotFound
		}
		return store.Policy{}, err
	}
	var out store.Policy
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ListPolicies(ctx context.Context, ownerID string) ([]store.Policy, error) {
	it := s.ownerSub(ownerID, "policies").Documents(ctx)
	var out []store.Policy
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var p store.Policy
		if err := snap.DataTo(&p); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *Store) DeletePolicy(ctx context.Context, ownerID, policyID string) error {
	_, err := s.ownerSub(ownerID, "policies").Doc(policyID).Delete(ctx)
	return err
}

func (s *Store) SavePolicyPeriod(ctx context.Context, st store.PolicyPeriodState) error {
	if st.FiredAlertKeys == nil {
		st.FiredAlertKeys = make(map[string]bool)
	}
	_, err := s.ownerSub(st.OwnerID, "policy_periods").Doc(st.PolicyID+"_"+st.PeriodKey).Set(ctx, st)
	return err
}

func (s *Store) GetPolicyPeriod(ctx context.Context, ownerID, policyID, periodKey string) (store.PolicyPeriodState, error) {
	snap, err := s.ownerSub(ownerID, "policy_periods").Doc(policyID + "_" + periodKey).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.PolicyPeriodState{}, store.ErrNotFound
		}
		return store.PolicyPeriodState{}, err
	}
	var out store.PolicyPeriodState
	if err := snap.DataTo(&out); err != nil {
		return store.PolicyPeriodState{}, err
	}
	if out.FiredAlertKeys == nil {
		out.FiredAlertKeys = make(map[string]bool)
	}
	return out, nil
}

func (s *Store) ListPolicyPeriods(ctx context.Context, ownerID, policyID string) ([]store.PolicyPeriodState, error) {
	it := s.ownerSub(ownerID, "policy_periods").Where("PolicyID", "==", policyID).Documents(ctx)
	var out []store.PolicyPeriodState
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var st store.PolicyPeriodState
		if err := snap.DataTo(&st); err == nil {
			out = append(out, st)
		}
	}
	return out, nil
}

func (s *Store) PutPowerActionIfAbsent(ctx context.Context, act store.PowerAction) (bool, store.PowerAction, error) {
	ref := s.ownerSub(act.OwnerID, "power_actions").Doc(act.ActionKey)
	var created bool
	var existing store.PowerAction
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
		snap, err := tx.Get(ref)
		if err == nil {
			_ = snap.DataTo(&existing)
			created = false
			return nil
		}
		if !isNotFound(err) {
			return err
		}
		created = true
		existing = act
		return tx.Set(ref, act)
	})
	return created, existing, err
}

func (s *Store) UpdatePowerAction(ctx context.Context, act store.PowerAction) error {
	_, err := s.ownerSub(act.OwnerID, "power_actions").Doc(act.ActionKey).Set(ctx, act)
	return err
}

func (s *Store) GetPowerAction(ctx context.Context, ownerID, actionKey string) (store.PowerAction, error) {
	snap, err := s.ownerSub(ownerID, "power_actions").Doc(actionKey).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.PowerAction{}, store.ErrNotFound
		}
		return store.PowerAction{}, err
	}
	var out store.PowerAction
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ListPowerActions(ctx context.Context, ownerID string, limit int) ([]store.PowerAction, error) {
	it := s.ownerSub(ownerID, "power_actions").Documents(ctx)
	var out []store.PowerAction
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var a store.PowerAction
		if err := snap.DataTo(&a); err == nil {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) ListPendingPowerActions(ctx context.Context, ownerID string) ([]store.PowerAction, error) {
	all, err := s.ListPowerActions(ctx, ownerID, 0)
	if err != nil {
		return nil, err
	}
	var out []store.PowerAction
	for _, a := range all {
		if a.Status == "pending" || a.Status == "submitted" || a.Status == "verifying" || a.Status == "retry_wait" {
			out = append(out, a)
		}
	}
	return out, nil
}

func (s *Store) SaveMember(ctx context.Context, m store.Member) error {
	ref := s.ownerSub(m.OwnerID, "members").Doc(m.MemberID)
	return s.client.RunTransaction(ctx, func(_ context.Context, tx *cfirestore.Transaction) error {
		doc, err := tx.Get(ref)
		if err != nil && !isNotFound(err) {
			return err
		}
		if err == nil && doc.Data()["Status"] == "deleted" {
			return store.ErrNotFound
		}
		return tx.Set(ref, m)
	})
}

func (s *Store) GetMember(ctx context.Context, ownerID, memberID string) (store.Member, error) {
	snap, err := s.ownerSub(ownerID, "members").Doc(memberID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.Member{}, store.ErrNotFound
		}
		return store.Member{}, err
	}
	var out store.Member
	err = snap.DataTo(&out)
	if out.Status == "deleted" {
		return store.Member{}, store.ErrNotFound
	}
	return out, err
}

func (s *Store) ListMembers(ctx context.Context, ownerID string) ([]store.Member, error) {
	return listMembers(s.ownerSub(ownerID, "members").Documents(ctx))
}

func (s *Store) ListPendingMembers(ctx context.Context, ownerID string) ([]store.Member, error) {
	return listMembers(s.ownerSub(ownerID, "members").Where("Status", "==", "pending").Documents(ctx))
}

func listMembers(it *cfirestore.DocumentIterator) ([]store.Member, error) {
	defer it.Stop()
	var out []store.Member
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var m store.Member
		if err := snap.DataTo(&m); err != nil {
			return nil, err
		}
		if m.Status != "deleted" {
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *Store) SaveMemberDevice(ctx context.Context, d store.MemberDevice) error {
	_, err := s.ownerSub(d.OwnerID, "member_devices").Doc(d.DeviceID).Set(ctx, d)
	return err
}

func (s *Store) GetMemberDevice(ctx context.Context, ownerID, deviceID string) (store.MemberDevice, error) {
	snap, err := s.ownerSub(ownerID, "member_devices").Doc(deviceID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.MemberDevice{}, store.ErrNotFound
		}
		return store.MemberDevice{}, err
	}
	var out store.MemberDevice
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ListMemberDevices(ctx context.Context, ownerID, memberID string) ([]store.MemberDevice, error) {
	q := s.ownerSub(ownerID, "member_devices").Query
	if memberID != "" {
		q = q.Where("MemberID", "==", memberID)
	}
	it := q.Documents(ctx)
	var out []store.MemberDevice
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var d store.MemberDevice
		if err := snap.DataTo(&d); err == nil {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *Store) SavePeerGrant(ctx context.Context, g store.PeerGrant) error {
	_, err := s.ownerSub(g.OwnerID, "peer_grants").Doc(g.GrantID).Set(ctx, g)
	return err
}

func (s *Store) GetPeerGrant(ctx context.Context, ownerID, grantID string) (store.PeerGrant, error) {
	snap, err := s.ownerSub(ownerID, "peer_grants").Doc(grantID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.PeerGrant{}, store.ErrNotFound
		}
		return store.PeerGrant{}, err
	}
	var out store.PeerGrant
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) FindPeerGrantByPublicKey(ctx context.Context, ownerID, publicKey string) (store.PeerGrant, error) {
	it := s.ownerSub(ownerID, "peer_grants").Where("PublicKey", "==", publicKey).Limit(1).Documents(ctx)
	snap, err := it.Next()
	if err != nil {
		if errors.Is(err, iterator.Done) {
			return store.PeerGrant{}, store.ErrNotFound
		}
		return store.PeerGrant{}, err
	}
	var out store.PeerGrant
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ListPeerGrants(ctx context.Context, ownerID string) ([]store.PeerGrant, error) {
	it := s.ownerSub(ownerID, "peer_grants").Documents(ctx)
	var out []store.PeerGrant
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var g store.PeerGrant
		if err := snap.DataTo(&g); err == nil {
			out = append(out, g)
		}
	}
	return out, nil
}

func (s *Store) ListPeerGrantsByNode(ctx context.Context, ownerID, nodeKey string) ([]store.PeerGrant, error) {
	it := s.ownerSub(ownerID, "peer_grants").Where("NodeKey", "==", nodeKey).Documents(ctx)
	var out []store.PeerGrant
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var g store.PeerGrant
		if err := snap.DataTo(&g); err == nil {
			out = append(out, g)
		}
	}
	return out, nil
}

func (s *Store) SaveInvite(ctx context.Context, inv store.Invite) error {
	_, err := s.client.Collection("invites").Doc(inv.InviteID).Set(ctx, inv)
	return err
}

func (s *Store) GetInviteByCode(ctx context.Context, code string) (store.Invite, error) {
	it := s.client.Collection("invites").Where("InviteCode", "==", code).Limit(1).Documents(ctx)
	snap, err := it.Next()
	if err != nil {
		if errors.Is(err, iterator.Done) {
			return store.Invite{}, store.ErrNotFound
		}
		return store.Invite{}, err
	}
	var out store.Invite
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) GetInviteByID(ctx context.Context, ownerID, inviteID string) (store.Invite, error) {
	snap, err := s.client.Collection("invites").Doc(inviteID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.Invite{}, store.ErrNotFound
		}
		return store.Invite{}, err
	}
	var out store.Invite
	if err := snap.DataTo(&out); err != nil {
		return store.Invite{}, err
	}
	if out.OwnerID != ownerID {
		return store.Invite{}, store.ErrNotFound
	}
	return out, nil
}

func (s *Store) ListInvites(ctx context.Context, ownerID string) ([]store.Invite, error) {
	it := s.client.Collection("invites").Where("OwnerID", "==", ownerID).Documents(ctx)
	var out []store.Invite
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var inv store.Invite
		if err := snap.DataTo(&inv); err == nil {
			out = append(out, inv)
		}
	}
	return out, nil
}

func (s *Store) SaveGuestRequest(ctx context.Context, req store.PendingGuestRequest) error {
	_, err := s.client.Collection("guest_requests").Doc(req.RequestID).Set(ctx, req)
	return err
}

func (s *Store) GetGuestRequest(ctx context.Context, requestID string) (store.PendingGuestRequest, error) {
	snap, err := s.client.Collection("guest_requests").Doc(requestID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.PendingGuestRequest{}, store.ErrNotFound
		}
		return store.PendingGuestRequest{}, err
	}
	var out store.PendingGuestRequest
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ListGuestRequests(ctx context.Context, ownerID string) ([]store.PendingGuestRequest, error) {
	it := s.client.Collection("guest_requests").Where("OwnerID", "==", ownerID).Documents(ctx)
	var out []store.PendingGuestRequest
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var r store.PendingGuestRequest
		if err := snap.DataTo(&r); err == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Store) SaveRevocation(ctx context.Context, rev store.Revocation) error {
	_, err := s.ownerSub(rev.OwnerID, "revocations").Doc(rev.RevocationID).Set(ctx, rev)
	return err
}

func (s *Store) ListRevocations(ctx context.Context, ownerID string) ([]store.Revocation, error) {
	it := s.ownerSub(ownerID, "revocations").Documents(ctx)
	var out []store.Revocation
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var r store.Revocation
		if err := snap.DataTo(&r); err == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Store) SaveNodeBootstrapToken(ctx context.Context, tok store.NodeBootstrapToken) error {
	_, err := s.client.Collection("node_bootstrap_tokens").Doc(tok.Token).Set(ctx, tok)
	return err
}

func (s *Store) ConsumeNodeBootstrapToken(ctx context.Context, token string, now time.Time) (store.NodeBootstrapToken, error) {
	ref := s.client.Collection("node_bootstrap_tokens").Doc(token)
	var consumed store.NodeBootstrapToken
	err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
		snap, err := tx.Get(ref)
		if err != nil {
			if isNotFound(err) {
				return store.ErrNotFound
			}
			return err
		}
		var t store.NodeBootstrapToken
		if err := snap.DataTo(&t); err != nil {
			return err
		}
		if t.Consumed || now.After(t.ExpiresAtUtc) {
			return store.ErrUnauthorized
		}
		t.Consumed = true
		consumed = t
		return tx.Set(ref, t)
	})
	return consumed, err
}

func (s *Store) SaveNodeAgent(ctx context.Context, ag store.NodeAgent) error {
	ref := s.client.Collection("node_agents").Doc(ag.NodeAgentID)
	return s.client.RunTransaction(ctx, func(_ context.Context, tx *cfirestore.Transaction) error {
		doc, err := tx.Get(ref)
		if isNotFound(err) {
			return tx.Create(ref, ag)
		}
		if err != nil {
			return err
		}
		var old store.NodeAgent
		if err := doc.DataTo(&old); err != nil {
			return err
		}
		next := store.KeepRevision(old, ag)
		if reflect.DeepEqual(next, old) {
			return nil
		}
		return tx.Set(ref, next)
	})
}

func (s *Store) GetNodeAgent(ctx context.Context, nodeAgentID string) (store.NodeAgent, error) {
	snap, err := s.client.Collection("node_agents").Doc(nodeAgentID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.NodeAgent{}, store.ErrNotFound
		}
		return store.NodeAgent{}, err
	}
	var out store.NodeAgent
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) GetNodeAgentByNodeKey(ctx context.Context, ownerID, nodeKey string) (store.NodeAgent, error) {
	it := s.client.Collection("node_agents").
		Where("OwnerID", "==", ownerID).
		Where("NodeKey", "==", nodeKey).
		Where("Revoked", "==", false).
		Limit(1).Documents(ctx)
	snap, err := it.Next()
	if err != nil {
		if errors.Is(err, iterator.Done) {
			return store.NodeAgent{}, store.ErrNotFound
		}
		return store.NodeAgent{}, err
	}
	var out store.NodeAgent
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) ListNodeAgents(ctx context.Context, ownerID string) ([]store.NodeAgent, error) {
	it := s.client.Collection("node_agents").Where("OwnerID", "==", ownerID).Where("Revoked", "==", false).Documents(ctx)
	var out []store.NodeAgent
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var ag store.NodeAgent
		if err := snap.DataTo(&ag); err == nil {
			out = append(out, ag)
		}
	}
	return out, nil
}

func (s *Store) UpsertObservedPeer(ctx context.Context, op store.ObservedPeer) error {
	ref := s.ownerSub(op.OwnerID, "observed_peers").Doc(docKey(op.NodeKey + "|" + op.PublicKey))
	return s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
		if snap, err := tx.Get(ref); err == nil {
			var prev store.ObservedPeer
			if err := snap.DataTo(&prev); err == nil {
				op.FirstSeenAt = prev.FirstSeenAt
				if prev.Claimed {
					op.Claimed = true
				}
			}
		}
		return tx.Set(ref, op)
	})
}

func (s *Store) ListObservedPeers(ctx context.Context, ownerID, nodeKey string) ([]store.ObservedPeer, error) {
	q := s.ownerSub(ownerID, "observed_peers").Query
	if nodeKey != "" {
		q = q.Where("NodeKey", "==", nodeKey)
	}
	it := q.Documents(ctx)
	var out []store.ObservedPeer
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var op store.ObservedPeer
		if err := snap.DataTo(&op); err == nil {
			out = append(out, op)
		}
	}
	return out, nil
}

type peerUsageBucketDoc struct {
	OwnerID   string                           `firestore:"ownerId"`
	BucketDay time.Time                        `firestore:"bucketDay"`
	Records   map[string]store.PeerUsageRecord `firestore:"records"`
}

func (s *Store) PutPeerUsageRecords(ctx context.Context, recs []store.PeerUsageRecord) (int, error) {
	if len(recs) == 0 {
		return 0, nil
	}
	type bKey struct {
		ownerID string
		day     time.Time
	}
	grouped := make(map[bKey][]store.PeerUsageRecord)
	for _, r := range recs {
		day := time.Date(r.SampledAtUtc.UTC().Year(), r.SampledAtUtc.UTC().Month(), r.SampledAtUtc.UTC().Day(), 0, 0, 0, 0, time.UTC)
		grouped[bKey{ownerID: r.OwnerID, day: day}] = append(grouped[bKey{ownerID: r.OwnerID, day: day}], r)
	}

	inserted := 0
	for bk, list := range grouped {
		ref := s.ownerSub(bk.ownerID, "peer_usage_buckets").Doc(bk.day.Format("20060102"))
		var committed int
		err := s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
			count := 0
			var doc peerUsageBucketDoc
			snap, err := tx.Get(ref)
			if err != nil {
				if !isNotFound(err) {
					return err
				}
				doc = peerUsageBucketDoc{
					OwnerID:   bk.ownerID,
					BucketDay: bk.day,
					Records:   make(map[string]store.PeerUsageRecord),
				}
			} else if err := snap.DataTo(&doc); err != nil {
				return err
			}
			if doc.Records == nil {
				doc.Records = make(map[string]store.PeerUsageRecord)
			}
			changed := false
			for _, r := range list {
				k := docKey(r.DedupKey)
				if _, exists := doc.Records[k]; !exists {
					doc.Records[k] = r
					count++
					changed = true
				}
			}
			committed = count
			if !changed {
				return nil
			}
			return tx.Set(ref, doc)
		})
		if err != nil {
			return inserted, err
		}
		inserted += committed
	}
	return inserted, nil
}

func (s *Store) AppendAuditEvent(ctx context.Context, ev store.AuditEvent) error {
	_, err := s.ownerSub(ev.OwnerID, "audit_events").Doc(ev.EventID).Set(ctx, ev)
	return err
}

func (s *Store) ListAuditEvents(ctx context.Context, ownerID string, limit int) ([]store.AuditEvent, error) {
	q := s.ownerSub(ownerID, "audit_events").OrderBy("TimestampUtc", cfirestore.Desc)
	if limit > 0 {
		q = q.Limit(limit)
	}
	it := q.Documents(ctx)
	var out []store.AuditEvent
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var ev store.AuditEvent
		if err := snap.DataTo(&ev); err == nil {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (s *Store) CountUnreadAuditEvents(ctx context.Context, ownerID string) (int, error) {
	q := s.ownerSub(ownerID, "audit_events").Where("Read", "==", false)
	res, err := q.NewAggregationQuery().WithCount("unread").Get(ctx)
	if err != nil {
		return 0, err
	}
	raw, ok := res["unread"]
	if !ok {
		return 0, nil
	}
	val, ok := raw.(*firestorepb.Value)
	if !ok {
		return 0, fmt.Errorf("unexpected unread count aggregation type %T", raw)
	}
	return int(val.GetIntegerValue()), nil
}

func (s *Store) GetLatestUnreadAuditEvent(ctx context.Context, ownerID string) (*store.AuditEvent, error) {
	it := s.ownerSub(ownerID, "audit_events").
		Where("Read", "==", false).
		OrderBy("TimestampUtc", cfirestore.Desc).
		Limit(1).
		Documents(ctx)
	defer it.Stop()
	snap, err := it.Next()
	if errors.Is(err, iterator.Done) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ev store.AuditEvent
	if err := snap.DataTo(&ev); err != nil {
		return nil, err
	}
	return &ev, nil
}

func (s *Store) MarkAuditEventsRead(ctx context.Context, ownerID string) error {
	it := s.ownerSub(ownerID, "audit_events").Where("Read", "==", false).Documents(ctx)
	batch := s.client.Batch()
	count := 0
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return err
		}
		batch.Update(snap.Ref, []cfirestore.Update{{Path: "Read", Value: true}})
		count++
		if count == 400 {
			if _, err := batch.Commit(ctx); err != nil {
				return err
			}
			batch = s.client.Batch()
			count = 0
		}
	}
	if count > 0 {
		_, err := batch.Commit(ctx)
		return err
	}
	return nil
}

func (s *Store) SaveNotificationSettings(ctx context.Context, cfg store.NotificationSettings) error {
	_, err := s.ownerSub(cfg.OwnerID, "settings").Doc("notifications").Set(ctx, cfg)
	return err
}

func (s *Store) GetNotificationSettings(ctx context.Context, ownerID string) (store.NotificationSettings, error) {
	snap, err := s.ownerSub(ownerID, "settings").Doc("notifications").Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.NotificationSettings{
				OwnerID:       ownerID,
				EmailProvider: "gmail",
				SMTPHost:      "smtp.gmail.com",
				SMTPPort:      587,
			}, nil
		}
		return store.NotificationSettings{}, err
	}
	var out store.NotificationSettings
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) SaveDeviceBinding(ctx context.Context, b store.DeviceBinding) error {
	_, err := s.client.Collection("device_bindings").Doc(b.BindingID).Set(ctx, b)
	return err
}

func (s *Store) GetDeviceBindingByCode(ctx context.Context, code string) (store.DeviceBinding, error) {
	it := s.client.Collection("device_bindings").Where("BindingCode", "==", code).Limit(1).Documents(ctx)
	snap, err := it.Next()
	if err != nil {
		if errors.Is(err, iterator.Done) {
			return store.DeviceBinding{}, store.ErrNotFound
		}
		return store.DeviceBinding{}, err
	}
	var out store.DeviceBinding
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) GetDeviceBindingByID(ctx context.Context, ownerID, bindingID string) (store.DeviceBinding, error) {
	snap, err := s.client.Collection("device_bindings").Doc(bindingID).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.DeviceBinding{}, store.ErrNotFound
		}
		return store.DeviceBinding{}, err
	}
	var out store.DeviceBinding
	if err := snap.DataTo(&out); err != nil {
		return store.DeviceBinding{}, err
	}
	if out.OwnerID != ownerID {
		return store.DeviceBinding{}, store.ErrNotFound
	}
	return out, nil
}

func (s *Store) ListDeviceBindings(ctx context.Context, ownerID string) ([]store.DeviceBinding, error) {
	it := s.client.Collection("device_bindings").Where("OwnerID", "==", ownerID).Documents(ctx)
	var out []store.DeviceBinding
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		var b store.DeviceBinding
		if err := snap.DataTo(&b); err == nil {
			out = append(out, b)
		}
	}
	return out, nil
}

func (s *Store) SaveMigrationSnapshot(ctx context.Context, snap store.MigrationSnapshot) error {
	_, err := s.ownerSub(snap.OwnerID, "migrations").Doc("latest").Set(ctx, snap)
	return err
}

func (s *Store) GetLatestMigrationSnapshot(ctx context.Context, ownerID string) (store.MigrationSnapshot, error) {
	snap, err := s.ownerSub(ownerID, "migrations").Doc("latest").Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.MigrationSnapshot{}, store.ErrNotFound
		}
		return store.MigrationSnapshot{}, err
	}
	var out store.MigrationSnapshot
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) SaveCreditReminder(ctx context.Context, rem store.CreditReminder) error {
	_, err := s.ownerSub(rem.OwnerID, "settings").Doc("credit_reminder").Set(ctx, rem)
	return err
}

func (s *Store) GetCreditReminder(ctx context.Context, ownerID string) (store.CreditReminder, error) {
	snap, err := s.ownerSub(ownerID, "settings").Doc("credit_reminder").Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.CreditReminder{OwnerID: ownerID, Currency: "USD"}, nil
		}
		return store.CreditReminder{}, err
	}
	var out store.CreditReminder
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) GetIdempotency(ctx context.Context, key string) (store.IdempotencyRecord, error) {
	snap, err := s.client.Collection("idempotency").Doc(docKey(key)).Get(ctx)
	if err != nil {
		if isNotFound(err) {
			return store.IdempotencyRecord{}, store.ErrNotFound
		}
		return store.IdempotencyRecord{}, err
	}
	var out store.IdempotencyRecord
	err = snap.DataTo(&out)
	return out, err
}

func (s *Store) SaveIdempotency(ctx context.Context, rec store.IdempotencyRecord) error {
	_, err := s.client.Collection("idempotency").Doc(docKey(rec.Key)).Set(ctx, rec)
	return err
}

// RestoreOwnership commits only mapping changes and the success event together.
// Never replace a live credential or its access state with a snapshot.
func (s *Store) RestoreOwnership(ctx context.Context, migrationID string, event store.AuditEvent) error {
	owner := event.OwnerID
	return s.client.RunTransaction(ctx, func(ctx context.Context, tx *cfirestore.Transaction) error {
		read := func(collection, id string, dst any) error {
			doc, err := tx.Get(s.ownerSub(owner, collection).Doc(id))
			if err != nil {
				return err
			}
			return doc.DataTo(dst)
		}
		var snap store.MigrationSnapshot
		if err := read("migrations", "latest", &snap); err != nil {
			return err
		}
		if snap.OwnerID != owner || snap.MigrationID != migrationID {
			return store.ErrVersionConflict
		}
		var live store.MigrationSnapshot
		for _, old := range snap.Members {
			var v store.Member
			if err := read("members", old.MemberID, &v); err != nil {
				return err
			}
			live.Members = append(live.Members, v)
		}
		for _, old := range snap.Devices {
			var v store.MemberDevice
			if err := read("member_devices", old.DeviceID, &v); err != nil {
				return err
			}
			live.Devices = append(live.Devices, v)
		}
		for _, old := range snap.Grants {
			var v store.PeerGrant
			if err := read("peer_grants", old.GrantID, &v); err != nil {
				return err
			}
			live.Grants = append(live.Grants, v)
		}
		if err := store.RestoreMappings(snap, &live, event.TimestampUtc); err != nil {
			return err
		}
		for _, v := range live.Members {
			if err := tx.Set(s.ownerSub(owner, "members").Doc(v.MemberID), v); err != nil {
				return err
			}
		}
		for _, v := range live.Devices {
			if err := tx.Set(s.ownerSub(owner, "member_devices").Doc(v.DeviceID), v); err != nil {
				return err
			}
		}
		for _, v := range live.Grants {
			if err := tx.Set(s.ownerSub(owner, "peer_grants").Doc(v.GrantID), v); err != nil {
				return err
			}
		}
		return tx.Create(s.ownerSub(owner, "audit_events").Doc(event.EventID), event)
	})
}
