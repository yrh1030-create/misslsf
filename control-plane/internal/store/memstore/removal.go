package memstore

import (
	"context"
	"github.com/misslsf/misslsf/control-plane/internal/store"
)

func (s *Store) ListPendingMembers(_ context.Context, ownerID string) ([]store.Member, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []store.Member
	for _, m := range s.members {
		if m.OwnerID == ownerID && m.Status == "pending" {
			result = append(result, m)
		}
	}
	return result, nil
}

func (s *Store) RemoveMember(_ context.Context, op store.Removal) (store.Revocation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key2(op.OwnerID, op.MemberID)
	data := store.RemovalState{Member: s.members[k]}
	for _, v := range s.memberDevices {
		if v.OwnerID == op.OwnerID && v.MemberID == op.MemberID {
			data.Devices = append(data.Devices, v)
		}
	}
	for _, v := range s.peerGrants {
		if v.OwnerID == op.OwnerID && v.MemberID == op.MemberID {
			data.Grants = append(data.Grants, v)
		}
	}
	for _, v := range s.invites {
		if v.OwnerID == op.OwnerID && v.MemberID == op.MemberID {
			data.Invites = append(data.Invites, v)
		}
	}
	for _, v := range s.deviceBindings {
		if v.OwnerID == op.OwnerID && v.MemberID == op.MemberID {
			data.Bindings = append(data.Bindings, v)
		}
	}
	for _, v := range s.guestRequests {
		if v.OwnerID == op.OwnerID && v.MemberID == op.MemberID {
			data.Requests = append(data.Requests, v)
		}
	}
	for _, v := range s.nodeAgents {
		if v.OwnerID == op.OwnerID && !v.Revoked {
			data.Agents = append(data.Agents, v)
		}
	}
	if err := data.Apply(op); err != nil {
		return store.Revocation{}, err
	}
	s.members[k] = data.Member
	for _, v := range data.Devices {
		s.memberDevices[key2(op.OwnerID, v.DeviceID)] = v
	}
	for _, v := range data.Grants {
		s.peerGrants[key2(op.OwnerID, v.GrantID)] = v
	}
	for _, v := range data.Invites {
		s.invites[v.InviteID] = v
	}
	for _, v := range data.Bindings {
		s.deviceBindings[v.BindingID] = v
	}
	for _, v := range data.Requests {
		s.guestRequests[v.RequestID] = v
	}
	for _, a := range data.Agents {
		s.nodeAgents[a.NodeAgentID] = a
	}
	s.auditEvents[op.OwnerID] = append(s.auditEvents[op.OwnerID], data.Event)
	if !op.ExpiredOnly {
		s.revocations[data.Rev.RevocationID] = data.Rev
	}
	return data.Rev, nil
}
