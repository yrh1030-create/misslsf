package store

import "time"

// CodeRead specifies the scope of one consistent read. No external work in the
// callback: Firestore may invoke it more than once after contention.
type CodeRead struct {
	Owner, ID, CollisionHash string
	Redeem, ControlOnly      bool
}
type CodeState struct {
	Account  Account
	Invite   Invite
	Job      PendingGuestRequest
	Members  []Member
	Devices  []MemberDevice
	Nodes    []BoundNode
	Agents   []NodeAgent
	Grants   []PeerGrant
	Observed []ObservedPeer
	Pending  []PendingGuestRequest

	// Only explicit changes are committed, after a successful callback.
	SaveInvite, SaveJob bool
	NewInvite           *Invite
	AddMember           *Member
	AddDevice           *MemberDevice
	AddGrants           []PeerGrant
	UpdateAgents        []NodeAgent
	Event               *AuditEvent
}

// Purge only recovery material. Never delete an enrolled device or grant.
func (x *CodeState) Purge(now time.Time) {
	if at := x.Invite.CodeCleanupUtc; at == nil || at.After(now) {
		return
	}
	x.Invite.TicketHash = ""
	x.Invite.CodeCleanupUtc = nil
	if x.Invite.Status == "active" {
		x.Invite.Status = "expired"
	}
	x.SaveInvite = true
	if x.Job.RequestID != "" {
		x.Job.PollToken = ""
		x.Job.ClientRequestID = ""
		x.Job.RequestDigest = ""
		x.SaveJob = true
	}
}

func KeepRevision(old NodeAgent, incoming NodeAgent) NodeAgent {
	if old.LastHeartbeatAt.After(incoming.LastHeartbeatAt) {
		incoming.LastHeartbeatAt = old.LastHeartbeatAt
	}
	if old.LastUsageAt.After(incoming.LastUsageAt) {
		incoming.LastUsageAt = old.LastUsageAt
		incoming.AgentVersion = old.AgentVersion
	}
	if old.QueueAt.After(incoming.QueueAt) {
		incoming.QueueAt = old.QueueAt
		incoming.PendingDeltas = old.PendingDeltas
		incoming.OldestPendingUtc = old.OldestPendingUtc
		incoming.UploadError = old.UploadError
	}
	if old.ConfigRevision > incoming.ConfigRevision {
		incoming.ConfigRevision = old.ConfigRevision
	}
	if old.AppliedRevision > incoming.AppliedRevision {
		incoming.AppliedRevision = old.AppliedRevision
	}
	if old.Revoked {
		incoming.Revoked = true
	}
	return incoming
}
