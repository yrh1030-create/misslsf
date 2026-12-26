package memstore

import (
	"context"
	"encoding/json"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"strings"
)

type usageTx struct {
	s      *Store
	owner  string
	writes map[[2]string]any
}

func (t *usageTx) Grant(node, pub string) (store.PeerGrant, bool, error) {
	for _, g := range t.s.peerGrants {
		if g.OwnerID == t.owner && g.NodeKey == node && g.PublicKey == pub {
			return g, true, nil
		}
	}
	return store.PeerGrant{}, false, nil
}
func (t *usageTx) Read(c, k string, out any) (bool, error) {
	id := key2(t.owner, k)
	switch c {
	case "node_agents":
		a, ok := t.s.nodeAgents[k]
		if a.OwnerID != t.owner {
			return false, nil
		}
		*out.(*store.NodeAgent) = a
		return ok, nil
	case "peer_grants":
		g, ok := t.s.peerGrants[id]
		*out.(*store.PeerGrant) = g
		return ok, nil
	case "members":
		m, ok := t.s.members[id]
		*out.(*store.Member) = m
		return ok, nil
	case "member_devices":
		d, ok := t.s.memberDevices[id]
		*out.(*store.MemberDevice) = d
		return ok, nil
	case "observed_peers":
		for _, op := range t.s.observedPeers {
			if op.OwnerID == t.owner && store.UsageHash(op.NodeKey+"|"+op.PublicKey) == k {
				*out.(*store.ObservedPeer) = op
				return true, nil
			}
		}
		return false, nil
	case store.Legacy:
		doc := out.(*store.UsageBucket)
		doc.Records = map[string]store.PeerUsageRecord{}
		for _, r := range t.s.peerUsage {
			if r.OwnerID == t.owner && r.SampledAtUtc.UTC().Format("20060102") == k {
				doc.Records[store.UsageHash(r.DedupKey)] = r
			}
		}
		return len(doc.Records) > 0, nil
	}
	raw, ok := t.s.usageDocs[key3(t.owner, c, k)]
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, out)
}
func (t *usageTx) Put(c, k string, v any) { t.writes[[2]string{c, k}] = v }
func (s *Store) UsageTransaction(_ context.Context, owner string, fn func(store.UsageTx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := &usageTx{s, owner, map[[2]string]any{}}
	if err := fn(u); err != nil {
		return err
	}
	for k, v := range u.writes {
		id := key2(owner, k[1])
		switch x := v.(type) {
		case store.Member:
			s.members[id] = x
		case store.NodeAgent:
			s.nodeAgents[k[1]] = x
		case store.PeerGrant:
			s.peerGrants[id] = x
		case store.MemberDevice:
			s.memberDevices[id] = x
		case store.ObservedPeer:
			s.observedPeers[key3(owner, x.NodeKey, x.PublicKey)] = x
		case store.UsageBucket:
			for _, r := range x.Records {
				s.peerUsage[key2(owner, r.DedupKey)] = r
			}
		}
		key := key3(owner, k[0], k[1])
		if v == nil {
			delete(s.usageDocs, key)
		} else {
			s.usageDocs[key], _ = json.Marshal(v)
		}
	}
	return nil
}
func (s *Store) PendingQuotas(_ context.Context, owner string) ([]store.QuotaJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []store.QuotaJob
	for k, v := range s.usageDocs {
		if strings.HasPrefix(k, key3(owner, store.Jobs, "")) {
			var j store.QuotaJob
			if err := json.Unmarshal(v, &j); err != nil {
				return nil, err
			}
			out = append(out, j)
		}
	}
	return out, nil
}
