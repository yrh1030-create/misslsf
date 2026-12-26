package memstore

import (
	"context"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
)

func (s *Store) ExpireDeviceCodes(ctx context.Context, owner string, now time.Time) error {
	s.mu.RLock()
	var ids []string
	for id, i := range s.invites {
		if i.OwnerID == owner && i.CodeCleanupUtc != nil && !i.CodeCleanupUtc.After(now) {
			ids = append(ids, id)
		}
	}
	s.mu.RUnlock()
	for _, id := range ids {
		if err := s.DeviceTransaction(ctx, store.CodeRead{Owner: owner, ID: id, ControlOnly: true}, func(x *store.CodeState) error { x.Purge(now); return nil }); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) DeviceTransaction(_ context.Context, q store.CodeRead, apply func(*store.CodeState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := store.CodeState{Account: s.accounts[q.Owner], Invite: s.invites[q.ID]}
	if x.Account.OwnerID == "" || q.ID != "" && x.Invite.OwnerID != q.Owner {
		return store.ErrNotFound
	}
	if q.CollisionHash != "" {
		for _, i := range s.invites {
			if i.TicketHash == q.CollisionHash {
				return store.ErrAlreadyExists
			}
		}
	}
	if id := x.Invite.ApplicationID; id != "" {
		x.Job = s.guestRequests[id]
		if x.Job.OwnerID != q.Owner {
			return store.ErrNotFound
		}
	}
	if !q.ControlOnly {

		for _, v := range s.members {
			if v.OwnerID == q.Owner {
				x.Members = append(x.Members, v)
			}
		}

		for _, v := range s.memberDevices {
			if v.OwnerID == q.Owner {
				x.Devices = append(x.Devices, v)
			}
		}

		for _, v := range s.nodes {
			if v.OwnerID == q.Owner {
				x.Nodes = append(x.Nodes, v)
			}
		}

		for _, v := range s.nodeAgents {
			if v.OwnerID == q.Owner {
				x.Agents = append(x.Agents, v)
			}
		}

		for _, v := range s.peerGrants {
			if v.OwnerID == q.Owner {
				x.Grants = append(x.Grants, v)
			}
		}
		if q.Redeem {
			for _, v := range s.observedPeers {
				if v.OwnerID == q.Owner {
					x.Observed = append(x.Observed, v)
				}
			}

			for _, v := range s.guestRequests {
				if v.OwnerID == q.Owner && v.Status == "pending_approval" {
					x.Pending = append(x.Pending, v)
				}
			}
		}
	}
	if err := apply(&x); err != nil {
		return err
	}
	if x.NewInvite != nil {
		s.invites[x.NewInvite.InviteID] = *x.NewInvite
	}
	if x.SaveInvite {
		s.invites[q.ID] = x.Invite
	}
	if x.SaveJob {
		s.guestRequests[x.Job.RequestID] = x.Job
	}
	if v := x.AddMember; v != nil {
		s.members[key2(q.Owner, v.MemberID)] = *v
	}
	if v := x.AddDevice; v != nil {
		s.memberDevices[key2(q.Owner, v.DeviceID)] = *v
	}
	for _, v := range x.AddGrants {
		s.peerGrants[key2(q.Owner, v.GrantID)] = v
	}
	for _, v := range x.UpdateAgents {
		s.nodeAgents[v.NodeAgentID] = v
	}
	if x.Event != nil {
		s.auditEvents[q.Owner] = append(s.auditEvents[q.Owner], *x.Event)
	}
	return nil
}
