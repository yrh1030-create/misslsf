package memstore

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
)

// Store is a thread-safe in-memory Repository implementation used in tests and local dev.
type Store struct {
	usageDocs          map[string][]byte
	nowFunc            func() time.Time
	mu                 sync.RWMutex
	accounts           map[string]store.Account
	pairings           map[string]store.PairingSession
	devices            map[string]store.PairedDevice
	nodes              map[string]store.BoundNode // key: ownerID + "|" + nodeKey
	samples            map[string]store.MetricSample
	policies           map[string]store.Policy            // key: ownerID + "|" + policyID
	policyPeriods      map[string]store.PolicyPeriodState // key: ownerID + "|" + policyID + "|" + periodKey
	powerActions       map[string]store.PowerAction       // key: ownerID + "|" + actionKey
	members            map[string]store.Member            // key: ownerID + "|" + memberID
	memberDevices      map[string]store.MemberDevice      // key: ownerID + "|" + deviceID
	peerGrants         map[string]store.PeerGrant         // key: ownerID + "|" + grantID
	invites            map[string]store.Invite            // key: inviteID
	invitesByCode      map[string]string                  // code -> inviteID
	guestRequests      map[string]store.PendingGuestRequest
	revocations        map[string]store.Revocation // key: revocationID
	bootstrapTokens    map[string]store.NodeBootstrapToken
	nodeAgents         map[string]store.NodeAgent    // key: nodeAgentID
	observedPeers      map[string]store.ObservedPeer // key: ownerID + "|" + nodeKey + "|" + pubKey
	peerUsage          map[string]store.PeerUsageRecord
	auditEvents        map[string][]store.AuditEvent // ownerID -> []AuditEvent
	notifySettings     map[string]store.NotificationSettings
	deviceBindings     map[string]store.DeviceBinding
	bindingsByCode     map[string]string
	migrationSnapshots map[string]store.MigrationSnapshot // ownerID -> latest snapshot
	creditReminders    map[string]store.CreditReminder
	idempotency        map[string]store.IdempotencyRecord
}

func New() *Store {
	return &Store{
		usageDocs:          map[string][]byte{},
		nowFunc:            func() time.Time { return time.Now().UTC() },
		accounts:           make(map[string]store.Account),
		pairings:           make(map[string]store.PairingSession),
		devices:            make(map[string]store.PairedDevice),
		nodes:              make(map[string]store.BoundNode),
		samples:            make(map[string]store.MetricSample),
		policies:           make(map[string]store.Policy),
		policyPeriods:      make(map[string]store.PolicyPeriodState),
		powerActions:       make(map[string]store.PowerAction),
		members:            make(map[string]store.Member),
		memberDevices:      make(map[string]store.MemberDevice),
		peerGrants:         make(map[string]store.PeerGrant),
		invites:            make(map[string]store.Invite),
		invitesByCode:      make(map[string]string),
		guestRequests:      make(map[string]store.PendingGuestRequest),
		revocations:        make(map[string]store.Revocation),
		bootstrapTokens:    make(map[string]store.NodeBootstrapToken),
		nodeAgents:         make(map[string]store.NodeAgent),
		observedPeers:      make(map[string]store.ObservedPeer),
		peerUsage:          make(map[string]store.PeerUsageRecord),
		auditEvents:        make(map[string][]store.AuditEvent),
		notifySettings:     make(map[string]store.NotificationSettings),
		deviceBindings:     make(map[string]store.DeviceBinding),
		bindingsByCode:     make(map[string]string),
		migrationSnapshots: make(map[string]store.MigrationSnapshot),
		creditReminders:    make(map[string]store.CreditReminder),
		idempotency:        make(map[string]store.IdempotencyRecord),
	}
}

func key2(a, b string) string    { return a + "|" + b }
func key3(a, b, c string) string { return a + "|" + b + "|" + c }

func (s *Store) UpsertAccount(_ context.Context, acc store.Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accounts[acc.OwnerID] = acc
	return nil
}

func (s *Store) GetAccount(_ context.Context, ownerID string) (store.Account, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.accounts[ownerID]
	if !ok {
		return store.Account{}, store.ErrNotFound
	}
	return a, nil
}

func (s *Store) ListAccounts(_ context.Context) ([]store.Account, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]store.Account, 0, len(s.accounts))
	for _, a := range s.accounts {
		out = append(out, a)
	}
	return out, nil
}

func (s *Store) SavePairingSession(_ context.Context, sess store.PairingSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pairings[sess.Code] = sess
	return nil
}

func (s *Store) GetPairingSession(_ context.Context, code string) (store.PairingSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.pairings[code]
	if !ok {
		return store.PairingSession{}, store.ErrNotFound
	}
	return p, nil
}

func (s *Store) ConsumePairingSession(_ context.Context, code string, now time.Time) (store.PairingSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairings[code]
	if !ok {
		return store.PairingSession{}, store.ErrNotFound
	}
	if p.Consumed || p.FailedAttempts >= 5 || now.After(p.ExpiresAt) {
		return store.PairingSession{}, store.ErrUnauthorized
	}
	p.Consumed = true
	s.pairings[code] = p
	return p, nil
}

func (s *Store) IncrementPairingFailure(_ context.Context, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.pairings[code]; ok {
		p.FailedAttempts++
		s.pairings[code] = p
	}
	return nil
}

func (s *Store) SaveDevice(_ context.Context, dev store.PairedDevice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.devices[dev.DeviceID] = dev
	return nil
}

func (s *Store) UpdateDevice(_ context.Context, deviceID string, fn func(*store.PairedDevice) error) (store.PairedDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.devices[deviceID]
	if !ok {
		return store.PairedDevice{}, store.ErrNotFound
	}
	if err := fn(&dev); err != nil {
		return store.PairedDevice{}, err
	}
	s.devices[deviceID] = dev
	return dev, nil
}

func (s *Store) GetDevice(_ context.Context, deviceID string) (store.PairedDevice, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[deviceID]
	if !ok {
		return store.PairedDevice{}, store.ErrNotFound
	}
	return d, nil
}

func (s *Store) ListDevices(_ context.Context, ownerID string) ([]store.PairedDevice, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.PairedDevice
	for _, d := range s.devices {
		if d.OwnerID == ownerID {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PairedAt.After(out[j].PairedAt) })
	return out, nil
}

func (s *Store) SaveNode(_ context.Context, node store.BoundNode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if node.ActiveLocks == nil {
		node.ActiveLocks = make(map[string]store.InstanceLock)
	} else {
		cp := make(map[string]store.InstanceLock, len(node.ActiveLocks))
		for k, v := range node.ActiveLocks {
			cp[k] = v
		}
		node.ActiveLocks = cp
	}
	s.nodes[key2(node.OwnerID, node.NodeKey)] = node
	return nil
}

func (s *Store) GetNode(_ context.Context, ownerID, nodeKey string) (store.BoundNode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.nodes[key2(ownerID, nodeKey)]
	if !ok {
		return store.BoundNode{}, store.ErrNotFound
	}
	cp := make(map[string]store.InstanceLock, len(n.ActiveLocks))
	for k, v := range n.ActiveLocks {
		cp[k] = v
	}
	n.ActiveLocks = cp
	return n, nil
}

func (s *Store) ListNodes(_ context.Context, ownerID string) ([]store.BoundNode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.BoundNode
	for _, n := range s.nodes {
		if n.OwnerID == ownerID {
			cp := make(map[string]store.InstanceLock, len(n.ActiveLocks))
			for k, v := range n.ActiveLocks {
				cp[k] = v
			}
			n.ActiveLocks = cp
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeKey < out[j].NodeKey })
	return out, nil
}

func (s *Store) DeleteNode(_ context.Context, ownerID, nodeKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nodes, key2(ownerID, nodeKey))
	return nil
}

func (s *Store) WithClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn != nil {
		s.nowFunc = fn
	}
}

func (s *Store) PutMetricSamples(ctx context.Context, samples []store.MetricSample) (int, error) {
	if len(samples) == 0 {
		return 0, nil
	}
	s.mu.RLock()
	clockFn := s.nowFunc
	s.mu.RUnlock()
	now := store.MetricWriteNow(ctx, clockFn)
	lateCutoff := now.UTC().Truncate(time.Hour).Add(-store.MetricClosedGrace + time.Hour)

	// Generate random invalidation tokens outside the critical section.
	lateTokens := make(map[string]string)
	for _, sm := range samples {
		if sm.IntervalStart.UTC().Truncate(time.Hour).Before(lateCutoff) {
			if _, ok := lateTokens[sm.OwnerID]; !ok {
				lateTokens[sm.OwnerID] = store.NewMetaToken()
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	inserted := 0
	lateOwners := make(map[string]bool)
	for _, sm := range samples {
		k := key2(sm.OwnerID, sm.DedupKey)
		if _, exists := s.samples[k]; !exists {
			s.samples[k] = sm
			inserted++
			if sm.IntervalStart.UTC().Truncate(time.Hour).Before(lateCutoff) {
				lateOwners[sm.OwnerID] = true
			}
		}
	}
	for ownerID := range lateOwners {
		raw, _ := json.Marshal(store.UsageMetaToken{
			Token: lateTokens[ownerID],
			At:    now.UTC(),
		})
		s.usageDocs[key3(ownerID, store.UsageMetaCollection, store.MetricLateDocID)] = raw
	}
	return inserted, nil
}

func (s *Store) GetMetricLateToken(_ context.Context, ownerID string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	raw, ok := s.usageDocs[key3(ownerID, store.UsageMetaCollection, store.MetricLateDocID)]
	if !ok {
		return "", nil
	}
	var meta store.UsageMetaToken
	if err := json.Unmarshal(raw, &meta); err != nil {
		return "", err
	}
	return meta.Token, nil
}

func (s *Store) ListMetricSamples(_ context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]store.MetricSample, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.MetricSample
	for _, sm := range s.samples {
		if sm.OwnerID != ownerID {
			continue
		}
		if nodeKey != "" && sm.NodeKey != nodeKey {
			continue
		}
		if !endUtc.IsZero() && !sm.IntervalStart.Before(endUtc) {
			continue
		}
		if !startUtc.IsZero() && !sm.IntervalEnd.After(startUtc) {
			continue
		}
		out = append(out, sm)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IntervalStart.Before(out[j].IntervalStart) })
	return out, nil
}

func (s *Store) PruneMetricSamplesBefore(_ context.Context, cutoffUtc time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for k, sm := range s.samples {
		if sm.IntervalEnd.Before(cutoffUtc) {
			delete(s.samples, k)
			removed++
		}
	}
	return removed, nil
}

func (s *Store) SavePolicy(_ context.Context, p store.Policy, expectedVersion int64) (store.Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key2(p.OwnerID, p.PolicyID)
	existing, exists := s.policies[k]
	if exists {
		if existing.Version != expectedVersion {
			return store.Policy{}, store.ErrVersionConflict
		}
		p.Version = existing.Version + 1
	} else {
		if expectedVersion != 0 {
			return store.Policy{}, store.ErrVersionConflict
		}
		p.Version = 1
	}
	s.policies[k] = p
	return p, nil
}

func (s *Store) GetPolicy(_ context.Context, ownerID, policyID string) (store.Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.policies[key2(ownerID, policyID)]
	if !ok {
		return store.Policy{}, store.ErrNotFound
	}
	return p, nil
}

func (s *Store) ListPolicies(_ context.Context, ownerID string) ([]store.Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.Policy
	for _, p := range s.policies {
		if p.OwnerID == ownerID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) DeletePolicy(_ context.Context, ownerID, policyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.policies, key2(ownerID, policyID))
	return nil
}

func (s *Store) SavePolicyPeriod(_ context.Context, st store.PolicyPeriodState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.FiredAlertKeys == nil {
		st.FiredAlertKeys = make(map[string]bool)
	}
	s.policyPeriods[key3(st.OwnerID, st.PolicyID, st.PeriodKey)] = st
	return nil
}

func (s *Store) GetPolicyPeriod(_ context.Context, ownerID, policyID, periodKey string) (store.PolicyPeriodState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.policyPeriods[key3(ownerID, policyID, periodKey)]
	if !ok {
		return store.PolicyPeriodState{}, store.ErrNotFound
	}
	cp := make(map[string]bool, len(st.FiredAlertKeys))
	for k, v := range st.FiredAlertKeys {
		cp[k] = v
	}
	st.FiredAlertKeys = cp
	return st, nil
}

func (s *Store) ListPolicyPeriods(_ context.Context, ownerID, policyID string) ([]store.PolicyPeriodState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.PolicyPeriodState
	for _, st := range s.policyPeriods {
		if st.OwnerID == ownerID && st.PolicyID == policyID {
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeriodStartUtc.After(out[j].PeriodStartUtc) })
	return out, nil
}

func (s *Store) PutPowerActionIfAbsent(_ context.Context, act store.PowerAction) (bool, store.PowerAction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key2(act.OwnerID, act.ActionKey)
	if ex, ok := s.powerActions[k]; ok {
		return false, ex, nil
	}
	s.powerActions[k] = act
	return true, act, nil
}

func (s *Store) UpdatePowerAction(_ context.Context, act store.PowerAction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.powerActions[key2(act.OwnerID, act.ActionKey)] = act
	return nil
}

func (s *Store) GetPowerAction(_ context.Context, ownerID, actionKey string) (store.PowerAction, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.powerActions[key2(ownerID, actionKey)]
	if !ok {
		return store.PowerAction{}, store.ErrNotFound
	}
	return a, nil
}

func (s *Store) ListPowerActions(_ context.Context, ownerID string, limit int) ([]store.PowerAction, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.PowerAction
	for _, a := range s.powerActions {
		if a.OwnerID == ownerID {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) ListPendingPowerActions(_ context.Context, ownerID string) ([]store.PowerAction, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.PowerAction
	for _, a := range s.powerActions {
		if a.OwnerID != ownerID {
			continue
		}
		switch a.Status {
		case "pending", "submitted", "verifying", "retry_wait":
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) SaveMember(_ context.Context, m store.Member) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.members[key2(m.OwnerID, m.MemberID)].Status == "deleted" {
		return store.ErrNotFound
	}
	s.members[key2(m.OwnerID, m.MemberID)] = m
	return nil
}

func (s *Store) GetMember(_ context.Context, ownerID, memberID string) (store.Member, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.members[key2(ownerID, memberID)]
	if !ok || m.Status == "deleted" {
		return store.Member{}, store.ErrNotFound
	}
	return m, nil
}

func (s *Store) ListMembers(_ context.Context, ownerID string) ([]store.Member, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.Member
	for _, m := range s.members {
		if m.OwnerID == ownerID && m.Status != "deleted" {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsOwner != out[j].IsOwner {
			return out[i].IsOwner
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Store) SaveMemberDevice(_ context.Context, d store.MemberDevice) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.memberDevices[key2(d.OwnerID, d.DeviceID)] = d
	return nil
}

func (s *Store) GetMemberDevice(_ context.Context, ownerID, deviceID string) (store.MemberDevice, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.memberDevices[key2(ownerID, deviceID)]
	if !ok {
		return store.MemberDevice{}, store.ErrNotFound
	}
	return d, nil
}

func (s *Store) ListMemberDevices(_ context.Context, ownerID, memberID string) ([]store.MemberDevice, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.MemberDevice
	for _, d := range s.memberDevices {
		if d.OwnerID == ownerID && (memberID == "" || d.MemberID == memberID) {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) SavePeerGrant(_ context.Context, g store.PeerGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerGrants[key2(g.OwnerID, g.GrantID)] = g
	return nil
}

func (s *Store) GetPeerGrant(_ context.Context, ownerID, grantID string) (store.PeerGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.peerGrants[key2(ownerID, grantID)]
	if !ok {
		return store.PeerGrant{}, store.ErrNotFound
	}
	return g, nil
}

func (s *Store) FindPeerGrantByPublicKey(_ context.Context, ownerID, publicKey string) (store.PeerGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.peerGrants {
		if g.OwnerID == ownerID && g.PublicKey == publicKey {
			return g, nil
		}
	}
	return store.PeerGrant{}, store.ErrNotFound
}

func (s *Store) ListPeerGrants(_ context.Context, ownerID string) ([]store.PeerGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.PeerGrant
	for _, g := range s.peerGrants {
		if g.OwnerID == ownerID {
			out = append(out, g)
		}
	}
	return out, nil
}

func (s *Store) ListPeerGrantsByNode(_ context.Context, ownerID, nodeKey string) ([]store.PeerGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.PeerGrant
	for _, g := range s.peerGrants {
		if g.OwnerID == ownerID && g.NodeKey == nodeKey {
			out = append(out, g)
		}
	}
	return out, nil
}

func (s *Store) SaveInvite(_ context.Context, inv store.Invite) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invites[inv.InviteID] = inv
	s.invitesByCode[inv.InviteCode] = inv.InviteID
	return nil
}

func (s *Store) GetInviteByCode(_ context.Context, code string) (store.Invite, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.invitesByCode[code]
	if !ok {
		return store.Invite{}, store.ErrNotFound
	}
	return s.invites[id], nil
}

func (s *Store) GetInviteByID(_ context.Context, ownerID, inviteID string) (store.Invite, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	inv, ok := s.invites[inviteID]
	if !ok || inv.OwnerID != ownerID {
		return store.Invite{}, store.ErrNotFound
	}
	return inv, nil
}

func (s *Store) ListInvites(_ context.Context, ownerID string) ([]store.Invite, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.Invite
	for _, inv := range s.invites {
		if inv.OwnerID == ownerID {
			out = append(out, inv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) SaveGuestRequest(_ context.Context, req store.PendingGuestRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.guestRequests[req.RequestID] = req
	return nil
}

func (s *Store) GetGuestRequest(_ context.Context, requestID string) (store.PendingGuestRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.guestRequests[requestID]
	if !ok {
		return store.PendingGuestRequest{}, store.ErrNotFound
	}
	return r, nil
}

func (s *Store) ListGuestRequests(_ context.Context, ownerID string) ([]store.PendingGuestRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.PendingGuestRequest
	for _, r := range s.guestRequests {
		if r.OwnerID == ownerID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) SaveRevocation(_ context.Context, rev store.Revocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revocations[rev.RevocationID] = rev
	return nil
}

func (s *Store) ListRevocations(_ context.Context, ownerID string) ([]store.Revocation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.Revocation
	for _, r := range s.revocations {
		if r.OwnerID == ownerID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) SaveNodeBootstrapToken(_ context.Context, tok store.NodeBootstrapToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bootstrapTokens[tok.Token] = tok
	return nil
}

func (s *Store) ConsumeNodeBootstrapToken(_ context.Context, token string, now time.Time) (store.NodeBootstrapToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.bootstrapTokens[token]
	if !ok {
		return store.NodeBootstrapToken{}, store.ErrNotFound
	}
	if t.Consumed || now.After(t.ExpiresAtUtc) {
		return store.NodeBootstrapToken{}, store.ErrUnauthorized
	}
	t.Consumed = true
	s.bootstrapTokens[token] = t
	return t, nil
}

func (s *Store) SaveNodeAgent(_ context.Context, ag store.NodeAgent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodeAgents[ag.NodeAgentID] = store.KeepRevision(s.nodeAgents[ag.NodeAgentID], ag)
	return nil
}

func (s *Store) GetNodeAgent(_ context.Context, nodeAgentID string) (store.NodeAgent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ag, ok := s.nodeAgents[nodeAgentID]
	if !ok {
		return store.NodeAgent{}, store.ErrNotFound
	}
	return ag, nil
}

func (s *Store) GetNodeAgentByNodeKey(_ context.Context, ownerID, nodeKey string) (store.NodeAgent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ag := range s.nodeAgents {
		if ag.OwnerID == ownerID && ag.NodeKey == nodeKey && !ag.Revoked {
			return ag, nil
		}
	}
	return store.NodeAgent{}, store.ErrNotFound
}

func (s *Store) ListNodeAgents(_ context.Context, ownerID string) ([]store.NodeAgent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.NodeAgent
	for _, ag := range s.nodeAgents {
		if ag.OwnerID == ownerID && !ag.Revoked {
			out = append(out, ag)
		}
	}
	return out, nil
}

func (s *Store) UpsertObservedPeer(_ context.Context, op store.ObservedPeer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key3(op.OwnerID, op.NodeKey, op.PublicKey)
	if prev, ok := s.observedPeers[k]; ok {
		op.FirstSeenAt = prev.FirstSeenAt
		if prev.Claimed {
			op.Claimed = true
		}
	}
	s.observedPeers[k] = op
	return nil
}

func (s *Store) ListObservedPeers(_ context.Context, ownerID, nodeKey string) ([]store.ObservedPeer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.ObservedPeer
	for _, op := range s.observedPeers {
		if op.OwnerID == ownerID && (nodeKey == "" || op.NodeKey == nodeKey) {
			out = append(out, op)
		}
	}
	return out, nil
}

func (s *Store) PutPeerUsageRecords(_ context.Context, recs []store.PeerUsageRecord) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inserted := 0
	for _, r := range recs {
		k := key2(r.OwnerID, r.DedupKey)
		if _, exists := s.peerUsage[k]; !exists {
			s.peerUsage[k] = r
			inserted++
		}
	}
	return inserted, nil
}

func (s *Store) ListPeerUsageRecords(_ context.Context, ownerID string, startUtc, endUtc time.Time) ([]store.PeerUsageRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.PeerUsageRecord
	for _, r := range s.peerUsage {
		if r.OwnerID != ownerID {
			continue
		}
		if !startUtc.IsZero() && r.SampledAtUtc.Before(startUtc) {
			continue
		}
		if !endUtc.IsZero() && !r.SampledAtUtc.Before(endUtc) {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) AppendAuditEvent(_ context.Context, ev store.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditEvents[ev.OwnerID] = append(s.auditEvents[ev.OwnerID], ev)
	return nil
}

func (s *Store) ListAuditEvents(_ context.Context, ownerID string, limit int) ([]store.AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.auditEvents[ownerID]
	cp := make([]store.AuditEvent, len(list))
	copy(cp, list)
	sort.Slice(cp, func(i, j int) bool { return cp[i].TimestampUtc.After(cp[j].TimestampUtc) })
	if limit > 0 && len(cp) > limit {
		cp = cp[:limit]
	}
	return cp, nil
}

func (s *Store) CountUnreadAuditEvents(_ context.Context, ownerID string) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, ev := range s.auditEvents[ownerID] {
		if !ev.Read {
			n++
		}
	}
	return n, nil
}

func (s *Store) GetLatestUnreadAuditEvent(_ context.Context, ownerID string) (*store.AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var latest *store.AuditEvent
	for i := range s.auditEvents[ownerID] {
		ev := s.auditEvents[ownerID][i]
		if ev.Read {
			continue
		}
		if latest == nil || ev.TimestampUtc.After(latest.TimestampUtc) {
			cp := ev
			latest = &cp
		}
	}
	return latest, nil
}

func (s *Store) MarkAuditEventsRead(_ context.Context, ownerID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.auditEvents[ownerID]
	for i := range list {
		list[i].Read = true
	}
	s.auditEvents[ownerID] = list
	return nil
}

func (s *Store) SaveNotificationSettings(_ context.Context, cfg store.NotificationSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notifySettings[cfg.OwnerID] = cfg
	return nil
}

func (s *Store) GetNotificationSettings(_ context.Context, ownerID string) (store.NotificationSettings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.notifySettings[ownerID]
	if !ok {
		return store.NotificationSettings{
			OwnerID:       ownerID,
			EmailProvider: "gmail",
			SMTPHost:      "smtp.gmail.com",
			SMTPPort:      587,
		}, nil
	}
	return c, nil
}

func (s *Store) SaveDeviceBinding(_ context.Context, b store.DeviceBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceBindings[b.BindingID] = b
	s.bindingsByCode[b.BindingCode] = b.BindingID
	return nil
}

func (s *Store) GetDeviceBindingByCode(_ context.Context, code string) (store.DeviceBinding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.bindingsByCode[code]
	if !ok {
		return store.DeviceBinding{}, store.ErrNotFound
	}
	return s.deviceBindings[id], nil
}

func (s *Store) GetDeviceBindingByID(_ context.Context, ownerID, bindingID string) (store.DeviceBinding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.deviceBindings[bindingID]
	if !ok || b.OwnerID != ownerID {
		return store.DeviceBinding{}, store.ErrNotFound
	}
	return b, nil
}

func (s *Store) ListDeviceBindings(_ context.Context, ownerID string) ([]store.DeviceBinding, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.DeviceBinding
	for _, b := range s.deviceBindings {
		if b.OwnerID == ownerID {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) SaveMigrationSnapshot(_ context.Context, snap store.MigrationSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.migrationSnapshots[snap.OwnerID] = snap
	return nil
}

func (s *Store) GetLatestMigrationSnapshot(_ context.Context, ownerID string) (store.MigrationSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap, ok := s.migrationSnapshots[ownerID]
	if !ok {
		return store.MigrationSnapshot{}, store.ErrNotFound
	}
	return snap, nil
}

func (s *Store) SaveCreditReminder(_ context.Context, rem store.CreditReminder) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creditReminders[rem.OwnerID] = rem
	return nil
}

func (s *Store) GetCreditReminder(_ context.Context, ownerID string) (store.CreditReminder, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rem, ok := s.creditReminders[ownerID]
	if !ok {
		return store.CreditReminder{OwnerID: ownerID, Currency: "USD"}, nil
	}
	return rem, nil
}

func (s *Store) GetIdempotency(_ context.Context, key string) (store.IdempotencyRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.idempotency[key]
	if !ok {
		return store.IdempotencyRecord{}, store.ErrNotFound
	}
	return r, nil
}

func (s *Store) SaveIdempotency(_ context.Context, rec store.IdempotencyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idempotency[rec.Key] = rec
	return nil
}

// RestoreOwnership commits only mapping changes and the success event together.
// Never replace a live credential or its access state with a snapshot.
func (s *Store) RestoreOwnership(ctx context.Context, migrationID string, event store.AuditEvent) error {
	owner := event.OwnerID
	s.mu.Lock()
	defer s.mu.Unlock()
	snap, ok := s.migrationSnapshots[owner]
	if !ok {
		return store.ErrNotFound
	}
	if snap.OwnerID != owner || snap.MigrationID != migrationID {
		return store.ErrVersionConflict
	}
	var live store.MigrationSnapshot
	for _, old := range snap.Members {
		v, ok := s.members[key2(owner, old.MemberID)]
		if !ok {
			return store.ErrNotFound
		}
		live.Members = append(live.Members, v)
	}
	for _, old := range snap.Devices {
		v, ok := s.memberDevices[key2(owner, old.DeviceID)]
		if !ok {
			return store.ErrNotFound
		}
		live.Devices = append(live.Devices, v)
	}
	for _, old := range snap.Grants {
		v, ok := s.peerGrants[key2(owner, old.GrantID)]
		if !ok {
			return store.ErrNotFound
		}
		live.Grants = append(live.Grants, v)
	}
	if err := store.RestoreMappings(snap, &live, event.TimestampUtc); err != nil {
		return err
	}
	for _, v := range live.Members {
		s.members[key2(owner, v.MemberID)] = v
	}
	for _, v := range live.Devices {
		s.memberDevices[key2(owner, v.DeviceID)] = v
	}
	for _, v := range live.Grants {
		s.peerGrants[key2(owner, v.GrantID)] = v
	}
	s.auditEvents[owner] = append(s.auditEvents[owner], event)
	return nil
}
