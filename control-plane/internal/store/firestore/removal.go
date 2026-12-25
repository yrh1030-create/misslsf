package firestore

import (
	"context"
	"errors"

	cfirestore "cloud.google.com/go/firestore"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"google.golang.org/api/iterator"
)

// Read every related record before writing. Global collections must also
// match the owner, even if another project has an identical member ID.
func loadRemovalRows[T any](tx *cfirestore.Transaction, q cfirestore.Query, owner string, dst *[]T) error {
	it := tx.Documents(q)
	defer it.Stop()
	for {
		doc, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return nil
		}
		if err != nil {
			return err
		}
		if doc.Data()["OwnerID"] != owner {
			continue
		}
		var row T
		if err := doc.DataTo(&row); err != nil {
			return err
		}
		*dst = append(*dst, row)
	}
}

func (s *Store) RemoveMember(ctx context.Context, op store.Removal) (store.Revocation, error) {
	owner, id := op.OwnerID, op.MemberID
	var result store.Revocation
	err := s.client.RunTransaction(ctx, func(_ context.Context, tx *cfirestore.Transaction) error {
		ref := s.ownerSub(owner, "members").Doc(id)
		doc, err := tx.Get(ref)
		if isNotFound(err) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		var data store.RemovalState
		if err := doc.DataTo(&data.Member); err != nil {
			return err
		}
		if err := loadRemovalRows(tx, s.ownerSub(owner, "member_devices").Where("MemberID", "==", id), owner, &data.Devices); err != nil {
			return err
		}
		if err := loadRemovalRows(tx, s.ownerSub(owner, "peer_grants").Where("MemberID", "==", id), owner, &data.Grants); err != nil {
			return err
		}
		if err := loadRemovalRows(tx, s.client.Collection("invites").Where("MemberID", "==", id), owner, &data.Invites); err != nil {
			return err
		}
		if err := loadRemovalRows(tx, s.client.Collection("device_bindings").Where("MemberID", "==", id), owner, &data.Bindings); err != nil {
			return err
		}
		if err := loadRemovalRows(tx, s.client.Collection("guest_requests").Where("MemberID", "==", id), owner, &data.Requests); err != nil {
			return err
		}
		if len(data.Grants) > 0 {
			q := s.client.Collection("node_agents").Where("OwnerID", "==", owner).Where("Revoked", "==", false)
			if err := loadRemovalRows(tx, q, owner, &data.Agents); err != nil {
				return err
			}
		}
		if err := data.Apply(op); err != nil {
			return err
		}
		if err := tx.Set(ref, data.Member); err != nil {
			return err
		}
		for _, v := range data.Devices {
			if err := tx.Set(s.ownerSub(owner, "member_devices").Doc(v.DeviceID), v); err != nil {
				return err
			}
		}
		for _, v := range data.Grants {
			if err := tx.Set(s.ownerSub(owner, "peer_grants").Doc(v.GrantID), v); err != nil {
				return err
			}
		}
		for _, v := range data.Invites {
			if err := tx.Set(s.client.Collection("invites").Doc(v.InviteID), v); err != nil {
				return err
			}
		}
		for _, v := range data.Bindings {
			if err := tx.Set(s.client.Collection("device_bindings").Doc(v.BindingID), v); err != nil {
				return err
			}
		}
		for _, v := range data.Requests {
			if err := tx.Set(s.client.Collection("guest_requests").Doc(v.RequestID), v); err != nil {
				return err
			}
		}
		for _, a := range data.Agents {
			if _, ok := data.Rev.NodeRevisions[a.NodeKey]; !ok {
				continue
			}
			if err := tx.Update(s.client.Collection("node_agents").Doc(a.NodeAgentID), []cfirestore.Update{{Path: "ConfigRevision", Value: a.ConfigRevision}, {Path: "UpdatedAt", Value: a.UpdatedAt}}); err != nil {
				return err
			}
		}
		if !op.ExpiredOnly {
			if err := tx.Create(s.ownerSub(owner, "revocations").Doc(data.Rev.RevocationID), data.Rev); err != nil {
				return err
			}
		}
		result = data.Rev
		return tx.Create(s.ownerSub(owner, "audit_events").Doc(data.Event.EventID), data.Event)
	})
	return result, err
}
