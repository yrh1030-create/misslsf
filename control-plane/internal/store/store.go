package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

const (
	UsageMetaCollection = "usage_meta"
	MetricLateDocID     = "metric_late"
	MetricClosedGrace   = 2 * time.Hour
)

// UsageMetaToken records a random invalidation token updated transactionally when late data arrives.
type UsageMetaToken struct {
	Token string    `firestore:"token" json:"token"`
	At    time.Time `firestore:"at" json:"at"`
}

var metaTokenFallbackSeq atomic.Uint64

// NewMetaToken generates a random 128-bit hex token for usage_meta invalidation docs.
// Must be called outside retryable transaction callbacks.
func NewMetaToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("tok-%d-%d", time.Now().UTC().UnixNano(), metaTokenFallbackSeq.Add(1))
}

type metricWriteNowKey struct{}

// WithMetricWriteNow overrides the wall clock used by PutMetricSamples when deciding
// whether newly inserted samples fall into the late/closed-hour window.
func WithMetricWriteNow(ctx context.Context, now time.Time) context.Context {
	if now.IsZero() {
		return ctx
	}
	return context.WithValue(ctx, metricWriteNowKey{}, now.UTC())
}

// MetricWriteNow resolves the reference time for PutMetricSamples late-write checks.
func MetricWriteNow(ctx context.Context, fallback func() time.Time) time.Time {
	if ctx != nil {
		if t, ok := ctx.Value(metricWriteNowKey{}).(time.Time); ok && !t.IsZero() {
			return t.UTC()
		}
	}
	if fallback != nil {
		return fallback().UTC()
	}
	return time.Now().UTC()
}

var (
	ErrNotFound        = errors.New("record not found")
	ErrVersionConflict = errors.New("optimistic locking version conflict")
	ErrAlreadyExists   = errors.New("record already exists")
	ErrUnauthorized    = errors.New("unauthorized resource access")
)

// Repository defines all persistence operations for the control plane.
// Implementations: memstore (tests & local dev) and firestore (production Cloud Run).
type Repository interface {
	UsageRepository
	ExpireDeviceCodes(ctx context.Context, owner string, now time.Time) error
	DeviceTransaction(context.Context, CodeRead, func(*CodeState) error) error
	// Accounts & Auth
	UpsertAccount(ctx context.Context, acc Account) error
	GetAccount(ctx context.Context, ownerID string) (Account, error)
	ListAccounts(ctx context.Context) ([]Account, error)

	SavePairingSession(ctx context.Context, sess PairingSession) error
	GetPairingSession(ctx context.Context, code string) (PairingSession, error)
	ConsumePairingSession(ctx context.Context, code string, now time.Time) (PairingSession, error)
	IncrementPairingFailure(ctx context.Context, code string) error

	SaveDevice(ctx context.Context, dev PairedDevice) error
	// UpdateDevice atomically reads, mutates and writes one device. fn may run
	// more than once and must not have side effects outside its argument.
	UpdateDevice(ctx context.Context, deviceID string, fn func(*PairedDevice) error) (PairedDevice, error)
	GetDevice(ctx context.Context, deviceID string) (PairedDevice, error)
	ListDevices(ctx context.Context, ownerID string) ([]PairedDevice, error)

	// Bound Nodes
	SaveNode(ctx context.Context, node BoundNode) error
	GetNode(ctx context.Context, ownerID, nodeKey string) (BoundNode, error)
	ListNodes(ctx context.Context, ownerID string) ([]BoundNode, error)
	DeleteNode(ctx context.Context, ownerID, nodeKey string) error

	// Metric Samples (deduplicated)
	PutMetricSamples(ctx context.Context, samples []MetricSample) (inserted int, err error)
	ListMetricSamples(ctx context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]MetricSample, error)
	GetMetricLateToken(ctx context.Context, ownerID string) (string, error)
	PruneMetricSamplesBefore(ctx context.Context, cutoffUtc time.Time) (int, error)

	// Policies & Periods
	SavePolicy(ctx context.Context, p Policy, expectedVersion int64) (Policy, error)
	GetPolicy(ctx context.Context, ownerID, policyID string) (Policy, error)
	ListPolicies(ctx context.Context, ownerID string) ([]Policy, error)
	DeletePolicy(ctx context.Context, ownerID, policyID string) error

	SavePolicyPeriod(ctx context.Context, st PolicyPeriodState) error
	GetPolicyPeriod(ctx context.Context, ownerID, policyID, periodKey string) (PolicyPeriodState, error)
	ListPolicyPeriods(ctx context.Context, ownerID, policyID string) ([]PolicyPeriodState, error)

	// Power Actions (idempotent)
	PutPowerActionIfAbsent(ctx context.Context, act PowerAction) (created bool, existing PowerAction, err error)
	UpdatePowerAction(ctx context.Context, act PowerAction) error
	GetPowerAction(ctx context.Context, ownerID, actionKey string) (PowerAction, error)
	ListPowerActions(ctx context.Context, ownerID string, limit int) ([]PowerAction, error)
	ListPendingPowerActions(ctx context.Context, ownerID string) ([]PowerAction, error)

	// Members, Devices, Grants, Invites, Revocations, Node Agents
	SaveMember(ctx context.Context, m Member) error
	GetMember(ctx context.Context, ownerID, memberID string) (Member, error)
	ListMembers(ctx context.Context, ownerID string) ([]Member, error)
	ListPendingMembers(ctx context.Context, ownerID string) ([]Member, error)
	RemoveMember(ctx context.Context, op Removal) (Revocation, error)

	SaveMemberDevice(ctx context.Context, d MemberDevice) error
	GetMemberDevice(ctx context.Context, ownerID, deviceID string) (MemberDevice, error)
	ListMemberDevices(ctx context.Context, ownerID, memberID string) ([]MemberDevice, error)

	SavePeerGrant(ctx context.Context, g PeerGrant) error
	GetPeerGrant(ctx context.Context, ownerID, grantID string) (PeerGrant, error)
	FindPeerGrantByPublicKey(ctx context.Context, ownerID, publicKey string) (PeerGrant, error)
	ListPeerGrants(ctx context.Context, ownerID string) ([]PeerGrant, error)
	ListPeerGrantsByNode(ctx context.Context, ownerID, nodeKey string) ([]PeerGrant, error)

	SaveInvite(ctx context.Context, inv Invite) error
	GetInviteByCode(ctx context.Context, code string) (Invite, error)
	GetInviteByTicketHash(ctx context.Context, ticketHash string) (Invite, error)
	GetInviteByID(ctx context.Context, ownerID, inviteID string) (Invite, error)
	ListInvites(ctx context.Context, ownerID string) ([]Invite, error)

	SaveGuestRequest(ctx context.Context, req PendingGuestRequest) error
	GetGuestRequest(ctx context.Context, requestID string) (PendingGuestRequest, error)
	ListGuestRequests(ctx context.Context, ownerID string) ([]PendingGuestRequest, error)

	// V1.2: Cross-instance atomic web Clash application transactions (memstore & firestore)
	SubmitWebApplication(ctx context.Context, op SubmitWebAppOp) (PendingGuestRequest, bool, error)
	RejectWebApplication(ctx context.Context, op RejectWebAppOp) (PendingGuestRequest, error)
	CancelWebApplication(ctx context.Context, op CancelWebAppOp) (PendingGuestRequest, error)

	SaveRevocation(ctx context.Context, rev Revocation) error
	ListRevocations(ctx context.Context, ownerID string) ([]Revocation, error)

	SaveNodeBootstrapToken(ctx context.Context, tok NodeBootstrapToken) error
	ConsumeNodeBootstrapToken(ctx context.Context, token string, now time.Time) (NodeBootstrapToken, error)

	SaveNodeAgent(ctx context.Context, ag NodeAgent) error
	GetNodeAgent(ctx context.Context, nodeAgentID string) (NodeAgent, error)
	GetNodeAgentByNodeKey(ctx context.Context, ownerID, nodeKey string) (NodeAgent, error)
	ListNodeAgents(ctx context.Context, ownerID string) ([]NodeAgent, error)

	UpsertObservedPeer(ctx context.Context, op ObservedPeer) error
	ListObservedPeers(ctx context.Context, ownerID, nodeKey string) ([]ObservedPeer, error)

	PutPeerUsageRecords(ctx context.Context, recs []PeerUsageRecord) (inserted int, err error)
	ListPeerUsageRecords(ctx context.Context, ownerID string, startUtc, endUtc time.Time) ([]PeerUsageRecord, error)

	// Audit Events, Notification Settings & Idempotency
	AppendAuditEvent(ctx context.Context, ev AuditEvent) error
	ListAuditEvents(ctx context.Context, ownerID string, limit int) ([]AuditEvent, error)
	CountUnreadAuditEvents(ctx context.Context, ownerID string) (int, error)
	GetLatestUnreadAuditEvent(ctx context.Context, ownerID string) (*AuditEvent, error)
	MarkAuditEventsRead(ctx context.Context, ownerID string) error

	SaveNotificationSettings(ctx context.Context, cfg NotificationSettings) error
	GetNotificationSettings(ctx context.Context, ownerID string) (NotificationSettings, error)

	// V1.1: Device Bindings, Migration Snapshots & Credit Reminder
	SaveDeviceBinding(ctx context.Context, b DeviceBinding) error
	GetDeviceBindingByCode(ctx context.Context, code string) (DeviceBinding, error)
	GetDeviceBindingByID(ctx context.Context, ownerID, bindingID string) (DeviceBinding, error)
	ListDeviceBindings(ctx context.Context, ownerID string) ([]DeviceBinding, error)

	RestoreOwnership(ctx context.Context, migrationID string, event AuditEvent) error
	SaveMigrationSnapshot(ctx context.Context, snap MigrationSnapshot) error
	GetLatestMigrationSnapshot(ctx context.Context, ownerID string) (MigrationSnapshot, error)

	SaveCreditReminder(ctx context.Context, rem CreditReminder) error
	GetCreditReminder(ctx context.Context, ownerID string) (CreditReminder, error)

	GetIdempotency(ctx context.Context, key string) (IdempotencyRecord, error)
	SaveIdempotency(ctx context.Context, rec IdempotencyRecord) error
}
