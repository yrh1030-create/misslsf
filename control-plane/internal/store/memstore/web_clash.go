package memstore

import (
	"context"

	"github.com/misslsf/misslsf/control-plane/internal/store"
)

func (s *Store) GetInviteByTicketHash(_ context.Context, ticketHash string) (store.Invite, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, inv := range s.invites {
		if inv.TicketHash != "" && inv.TicketHash == ticketHash {
			return inv, nil
		}
	}
	return store.Invite{}, store.ErrNotFound
}

func (s *Store) SubmitWebApplication(_ context.Context, op store.SubmitWebAppOp) (store.PendingGuestRequest, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var foundInvite store.Invite
	for _, inv := range s.invites {
		if inv.TicketHash != "" && inv.TicketHash == op.TicketHash {
			foundInvite = inv
			break
		}
	}
	if foundInvite.InviteID == "" {
		return store.PendingGuestRequest{}, false, store.ErrWebTicketUnavailable
	}

	st := store.SubmitWebAppState{
		Invite: foundInvite,
		Member: s.members[key2(foundInvite.OwnerID, foundInvite.MemberID)],
	}
	if foundInvite.ApplicationID != "" {
		if existing, ok := s.guestRequests[foundInvite.ApplicationID]; ok {
			cp := existing
			st.ExistingApp = &cp
		}
	}
	for _, d := range s.memberDevices {
		if d.OwnerID == foundInvite.OwnerID && d.MemberID == foundInvite.MemberID {
			st.ExistingDevices = append(st.ExistingDevices, d)
		}
	}
	for _, g := range s.peerGrants {
		if g.OwnerID == foundInvite.OwnerID {
			st.ExistingGrants = append(st.ExistingGrants, g)
		}
	}
	for _, r := range s.guestRequests {
		if r.OwnerID == foundInvite.OwnerID {
			st.OwnerRequests = append(st.OwnerRequests, r)
		}
	}

	if err := st.Apply(op); err != nil {
		return store.PendingGuestRequest{}, false, err
	}
	if st.IdempotentHit {
		return st.Result, true, nil
	}
	s.invites[st.Invite.InviteID] = st.Invite
	s.guestRequests[st.Result.RequestID] = st.Result
	return st.Result, false, nil
}

func (s *Store) RejectWebApplication(_ context.Context, op store.RejectWebAppOp) (store.PendingGuestRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	req, ok := s.guestRequests[op.RequestID]
	if !ok {
		return store.PendingGuestRequest{}, store.ErrNotFound
	}
	var invPtr *store.Invite
	if req.InviteID != "" {
		if inv, exists := s.invites[req.InviteID]; exists {
			cp := inv
			invPtr = &cp
		}
	}
	ev, err := store.ApplyRejectWebApp(&req, invPtr, op)
	if err != nil {
		return store.PendingGuestRequest{}, err
	}
	s.guestRequests[req.RequestID] = req
	if invPtr != nil {
		s.invites[invPtr.InviteID] = *invPtr
	}
	s.auditEvents[op.OwnerID] = append(s.auditEvents[op.OwnerID], ev)
	return req, nil
}

func (s *Store) CancelWebApplication(_ context.Context, op store.CancelWebAppOp) (store.PendingGuestRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	req, ok := s.guestRequests[op.RequestID]
	if !ok {
		return store.PendingGuestRequest{}, store.ErrNotFound
	}
	var invPtr *store.Invite
	if req.InviteID != "" {
		if inv, exists := s.invites[req.InviteID]; exists {
			cp := inv
			invPtr = &cp
		}
	}
	if err := store.ApplyCancelWebApp(&req, invPtr, op); err != nil {
		return store.PendingGuestRequest{}, err
	}
	s.guestRequests[req.RequestID] = req
	if invPtr != nil {
		s.invites[invPtr.InviteID] = *invPtr
	}
	return req, nil
}
