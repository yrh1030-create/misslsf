package firestore

import (
	"context"
	"errors"

	cfirestore "cloud.google.com/go/firestore"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"google.golang.org/api/iterator"
)

func (s *Store) GetInviteByTicketHash(ctx context.Context, ticketHash string) (store.Invite, error) {
	it := s.client.Collection("invites").Where("TicketHash", "==", ticketHash).Limit(1).Documents(ctx)
	defer it.Stop()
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

// SubmitWebApplication runs inside a single Firestore transaction so concurrent submissions
// across multiple Cloud Run instances strictly allow at most ONE winner per ticket (C02, C04).
func (s *Store) SubmitWebApplication(ctx context.Context, op store.SubmitWebAppOp) (store.PendingGuestRequest, bool, error) {
	// Resolve invite document ID first via indexed single-field query, then lock inside transaction.
	preInv, err := s.GetInviteByTicketHash(ctx, op.TicketHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.PendingGuestRequest{}, false, store.ErrWebTicketUnavailable
		}
		return store.PendingGuestRequest{}, false, err
	}

	var result store.PendingGuestRequest
	var idempHit bool
	err = s.client.RunTransaction(ctx, func(_ context.Context, tx *cfirestore.Transaction) error {
		invRef := s.client.Collection("invites").Doc(preInv.InviteID)
		invSnap, err := tx.Get(invRef)
		if err != nil {
			if isNotFound(err) {
				return store.ErrWebTicketUnavailable
			}
			return err
		}
		var st store.SubmitWebAppState
		if err := invSnap.DataTo(&st.Invite); err != nil {
			return err
		}
		owner := st.Invite.OwnerID
		memRef := s.ownerSub(owner, "members").Doc(st.Invite.MemberID)
		memSnap, err := tx.Get(memRef)
		if err != nil {
			if isNotFound(err) {
				return store.ErrWebTicketUnavailable
			}
			return err
		}
		if err := memSnap.DataTo(&st.Member); err != nil {
			return err
		}

		if st.Invite.ApplicationID != "" {
			appSnap, err := tx.Get(s.client.Collection("guest_requests").Doc(st.Invite.ApplicationID))
			if err == nil {
				var existing store.PendingGuestRequest
				if err := appSnap.DataTo(&existing); err == nil {
					st.ExistingApp = &existing
				}
			}
		}

		if err := loadRemovalRows(tx, s.ownerSub(owner, "member_devices").Where("MemberID", "==", st.Invite.MemberID), owner, &st.ExistingDevices); err != nil {
			return err
		}
		if err := loadRemovalRows(tx, s.ownerSub(owner, "peer_grants").Query, owner, &st.ExistingGrants); err != nil {
			return err
		}
		if err := loadRemovalRows(tx, s.client.Collection("guest_requests").Where("OwnerID", "==", owner).Where("Status", "==", "pending_approval"), owner, &st.OwnerRequests); err != nil {
			return err
		}

		if err := st.Apply(op); err != nil {
			return err
		}
		result = st.Result
		idempHit = st.IdempotentHit
		if st.IdempotentHit {
			return nil
		}
		if err := tx.Set(invRef, st.Invite); err != nil {
			return err
		}
		return tx.Create(s.client.Collection("guest_requests").Doc(st.Result.RequestID), st.Result)
	})
	return result, idempHit, err
}

func (s *Store) RejectWebApplication(ctx context.Context, op store.RejectWebAppOp) (store.PendingGuestRequest, error) {
	var result store.PendingGuestRequest
	err := s.client.RunTransaction(ctx, func(_ context.Context, tx *cfirestore.Transaction) error {
		reqRef := s.client.Collection("guest_requests").Doc(op.RequestID)
		reqSnap, err := tx.Get(reqRef)
		if err != nil {
			if isNotFound(err) {
				return store.ErrNotFound
			}
			return err
		}
		var req store.PendingGuestRequest
		if err := reqSnap.DataTo(&req); err != nil {
			return err
		}
		var invPtr *store.Invite
		var invRef *cfirestore.DocumentRef
		if req.InviteID != "" {
			invRef = s.client.Collection("invites").Doc(req.InviteID)
			if invSnap, err := tx.Get(invRef); err == nil {
				var inv store.Invite
				if err := invSnap.DataTo(&inv); err == nil {
					invPtr = &inv
				}
			}
		}
		ev, err := store.ApplyRejectWebApp(&req, invPtr, op)
		if err != nil {
			return err
		}
		if err := tx.Set(reqRef, req); err != nil {
			return err
		}
		if invPtr != nil && invRef != nil {
			if err := tx.Set(invRef, *invPtr); err != nil {
				return err
			}
		}
		result = req
		return tx.Create(s.ownerSub(op.OwnerID, "audit_events").Doc(ev.EventID), ev)
	})
	return result, err
}

func (s *Store) CancelWebApplication(ctx context.Context, op store.CancelWebAppOp) (store.PendingGuestRequest, error) {
	var result store.PendingGuestRequest
	err := s.client.RunTransaction(ctx, func(_ context.Context, tx *cfirestore.Transaction) error {
		reqRef := s.client.Collection("guest_requests").Doc(op.RequestID)
		reqSnap, err := tx.Get(reqRef)
		if err != nil {
			if isNotFound(err) {
				return store.ErrNotFound
			}
			return err
		}
		var req store.PendingGuestRequest
		if err := reqSnap.DataTo(&req); err != nil {
			return err
		}
		var invPtr *store.Invite
		var invRef *cfirestore.DocumentRef
		if req.InviteID != "" {
			invRef = s.client.Collection("invites").Doc(req.InviteID)
			if invSnap, err := tx.Get(invRef); err == nil {
				var inv store.Invite
				if err := invSnap.DataTo(&inv); err == nil {
					invPtr = &inv
				}
			}
		}
		if err := store.ApplyCancelWebApp(&req, invPtr, op); err != nil {
			return err
		}
		if err := tx.Set(reqRef, req); err != nil {
			return err
		}
		if invPtr != nil && invRef != nil {
			if err := tx.Set(invRef, *invPtr); err != nil {
				return err
			}
		}
		result = req
		return nil
	})
	return result, err
}
