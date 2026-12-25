package store

import (
	"errors"
	"time"
)

const RegistrationWindow = 10 * time.Minute

var ErrKeepMember = errors.New("member is not eligible for automatic removal")
var ErrReadOnlyMember = errors.New("成员仍有只读节点授权，请先切换到托管模式再删除")

func (m Member) RegistrationDeadline() time.Time {
	if m.IsOwner || m.Status != "pending" || m.CreatedAt.IsZero() || m.MigratedIntoID != "" || m.Blacklisted {
		return time.Time{}
	}
	return m.CreatedAt.Add(RegistrationWindow)
}

// Requests submitted before the deadline get their full review window.
func (r PendingGuestRequest) ReviewPending(now time.Time) bool {
	return r.Status == "pending_approval" && (r.ExpiresAtUtc.IsZero() || now.Before(r.ExpiresAtUtc))
}

type Removal struct {
	OwnerID, MemberID, Actor, ID string
	Now, OnlineSince             time.Time
	ExpiredOnly                  bool
}

// RemovalState is loaded and committed within one owner-scoped transaction.
// Keep a tombstone, usage records and revoked keys for audit and migration rollback.
type RemovalState struct {
	Member   Member
	Devices  []MemberDevice
	Grants   []PeerGrant
	Invites  []Invite
	Bindings []DeviceBinding
	Requests []PendingGuestRequest
	Agents   []NodeAgent
	Event    AuditEvent
	Rev      Revocation
}

func (s *RemovalState) Apply(op Removal) error {
	m := &s.Member
	if m.OwnerID != op.OwnerID || m.MemberID != op.MemberID || m.Status == "deleted" {
		return ErrNotFound
	}
	if m.IsOwner || m.MigratedIntoID != "" {
		return ErrUnauthorized
	}
	now := op.Now
	action := "delete_member"
	message := "已删除成员「" + m.DisplayName + "」，撤销相关邀请和设备授权"
	if op.ExpiredOnly {
		deadline := m.RegistrationDeadline()
		if deadline.IsZero() || now.Before(deadline) || len(s.Devices) > 0 || len(s.Grants) > 0 {
			return ErrKeepMember
		}
		for _, r := range s.Requests {
			if r.ReviewPending(now) || r.Status == "approved" || r.Status == "partial_failed" || r.ApprovedDeviceID != "" {
				return ErrKeepMember
			}
		}
		action = "expire_registration"
		message = "成员「" + m.DisplayName + "」未在 10 分钟内完成注册，已自动清理"
	}
	s.Rev = Revocation{RevocationID: "rev_" + op.ID, OwnerID: op.OwnerID, MemberID: op.MemberID, ActionType: action, Actor: op.Actor, CreatedAt: now, UpdatedAt: now, OverallStatus: "applied", NodeStatuses: map[string]string{}, NodeRevisions: map[string]int64{}}
	rev := &s.Rev
	for i := range s.Grants {
		g := &s.Grants[i]
		if g.Status == "revoked" || g.Status == "blacklisted" {
			continue
		}
		if g.IsOwner {
			return ErrUnauthorized
		}
		if _, ok := rev.NodeStatuses[g.NodeKey]; !ok {
			status := "offline_pending"
			for j := range s.Agents {
				a := &s.Agents[j]
				if a.NodeKey != g.NodeKey || a.Revoked {
					continue
				}
				if a.Mode != "managed" {
					return ErrReadOnlyMember
				}
				a.ConfigRevision++
				a.UpdatedAt = now
				rev.NodeRevisions[g.NodeKey] = a.ConfigRevision
				if !a.LastHeartbeatAt.Before(op.OnlineSince) {
					status = "submitted"
				}
			}
			rev.NodeStatuses[g.NodeKey] = status
			if status == "offline_pending" || rev.OverallStatus == "applied" {
				rev.OverallStatus = status
			}
		}
		g.Status, g.UpdatedAt, g.SyncState, g.RequiredRevision = "revoked", now, rev.NodeStatuses[g.NodeKey], rev.NodeRevisions[g.NodeKey]
		rev.PublicKeys = append(rev.PublicKeys, g.PublicKey)
		rev.Fingerprints = append(rev.Fingerprints, g.ShortFingerprint)
	}
	for i := range s.Devices {
		d := &s.Devices[i]
		if d.IsOwner {
			return ErrUnauthorized
		}
		if d.Status != "blacklisted" {
			d.Status, d.UpdatedAt = "revoked", now
		}
	}
	for i := range s.Invites {
		v := &s.Invites[i]
		if v.Status == "active" || v.Status == "submitted" {
			v.Status = "revoked"
		}
	}
	for i := range s.Bindings {
		b := &s.Bindings[i]
		if b.Status == "active" || b.Status == "submitted" {
			b.Status = "revoked"
		}
	}
	for i := range s.Requests {
		r := &s.Requests[i]
		if r.Status == "pending_approval" || r.Status == "partial_failed" || r.Status == "approved" {
			r.Status = "rejected"
			if op.ExpiredOnly {
				r.Status = "expired"
			}
			r.RequestVersion++
			r.ApprovedCfgs = nil
			r.NodeDelivery = nil
			r.DeliveryExpiresAtUtc = time.Time{}
			r.PollToken = ""
			r.CancelReason = "member_removed"
		}
	}
	m.PermissionVersion++
	m.Status, m.UpdatedAt = "deleted", now
	s.Event = AuditEvent{EventID: "ev_" + op.ID, OwnerID: op.OwnerID, TimestampUtc: now, Category: "member", Severity: "info", Action: action, Result: rev.OverallStatus, Message: message}
	return nil
}
