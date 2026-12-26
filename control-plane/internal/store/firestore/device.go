package firestore

import (
	"context"
	"time"

	cf "cloud.google.com/go/firestore"
	"github.com/misslsf/misslsf/control-plane/internal/store"
)

func (s *Store) ExpireDeviceCodes(ctx context.Context, owner string, now time.Time) error {
	docs, err := s.client.Collection("invites").Where("CodeCleanupUtc", "<=", now).Documents(ctx).GetAll()
	if err != nil {
		return err
	}
	for _, doc := range docs {
		if doc.Data()["OwnerID"] != owner {
			continue
		}
		if err := s.DeviceTransaction(ctx, store.CodeRead{Owner: owner, ID: doc.Ref.ID, ControlOnly: true}, func(x *store.CodeState) error { x.Purge(now); return nil }); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) DeviceTransaction(ctx context.Context, q store.CodeRead, apply func(*store.CodeState) error) error {
	return s.client.RunTransaction(ctx, func(_ context.Context, tx *cf.Transaction) error {
		var x store.CodeState
		read := func(doc *cf.DocumentRef, v any) error {
			snap, err := tx.Get(doc)
			if err != nil {
				return err
			}
			return snap.DataTo(v)
		}
		sub := func(name string) *cf.CollectionRef { return s.ownerSub(q.Owner, name) }
		invites := s.client.Collection("invites")
		jobs := s.client.Collection("guest_requests")
		if err := read(s.client.Collection("accounts").Doc(q.Owner), &x.Account); err != nil {
			return err
		}
		if q.CollisionHash != "" {
			docs, err := tx.Documents(invites.Where("TicketHash", "==", q.CollisionHash).Limit(1)).GetAll()
			if err != nil {
				return err
			}
			if len(docs) > 0 {
				return store.ErrAlreadyExists
			}
		}
		if q.ID != "" {
			if err := read(invites.Doc(q.ID), &x.Invite); err != nil {
				return err
			}
			if x.Invite.OwnerID != q.Owner {
				return store.ErrNotFound
			}
			if id := x.Invite.ApplicationID; id != "" {
				if err := read(jobs.Doc(id), &x.Job); err != nil {
					return err
				}
				if x.Job.OwnerID != q.Owner {
					return store.ErrNotFound
				}
			}
		}
		if !q.ControlOnly {

			members, devices, grants := sub("members").Query, sub("member_devices").Query, sub("peer_grants").Query
			if x.Invite.MemberID != "" && !q.Redeem {
				if x.Invite.Purpose != "self" {
					members = members.Where("MemberID", "==", x.Invite.MemberID)
				}
				devices = devices.Where("MemberID", "==", x.Invite.MemberID)
				grants = grants.Where("MemberID", "==", x.Invite.MemberID)
			}
			if err := loadRemovalRows(tx, members, q.Owner, &x.Members); err != nil {
				return err
			}

			if err := loadRemovalRows(tx, devices, q.Owner, &x.Devices); err != nil {
				return err
			}

			if err := loadRemovalRows(tx, sub("nodes").Query, q.Owner, &x.Nodes); err != nil {
				return err
			}

			if err := loadRemovalRows(tx, s.client.Collection("node_agents").Where("OwnerID", "==", q.Owner), q.Owner, &x.Agents); err != nil {
				return err
			}

			if err := loadRemovalRows(tx, grants, q.Owner, &x.Grants); err != nil {
				return err
			}
			if q.Redeem {
				if err := loadRemovalRows(tx, sub("observed_peers").Query, q.Owner, &x.Observed); err != nil {
					return err
				}

				if err := loadRemovalRows(tx, s.client.Collection("guest_requests").Where("OwnerID", "==", q.Owner).Where("Status", "==", "pending_approval"), q.Owner, &x.Pending); err != nil {
					return err
				}
			}
		}
		if err := apply(&x); err != nil {
			return err
		}
		if v := x.NewInvite; v != nil {
			if err := tx.Create(invites.Doc(v.InviteID), *v); err != nil {
				return err
			}
		}
		if x.SaveInvite {
			if err := tx.Set(invites.Doc(q.ID), x.Invite); err != nil {
				return err
			}
		}
		if x.SaveJob {
			if err := tx.Set(jobs.Doc(x.Job.RequestID), x.Job); err != nil {
				return err
			}
		}
		if v := x.AddMember; v != nil {
			if err := tx.Create(sub("members").Doc(v.MemberID), *v); err != nil {
				return err
			}
		}
		if v := x.AddDevice; v != nil {
			if err := tx.Create(sub("member_devices").Doc(v.DeviceID), *v); err != nil {
				return err
			}
		}
		for _, v := range x.AddGrants {
			if err := tx.Create(sub("peer_grants").Doc(v.GrantID), v); err != nil {
				return err
			}
		}
		for _, v := range x.UpdateAgents {
			if err := tx.Set(s.client.Collection("node_agents").Doc(v.NodeAgentID), v); err != nil {
				return err
			}
		}
		if v := x.Event; v != nil {
			return tx.Create(sub("audit_events").Doc(v.EventID), *v)
		}
		return nil
	})
}
