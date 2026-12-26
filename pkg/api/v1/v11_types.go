package v1

// V1.1 Incremental Contracts:
// - Single Owner Hierarchy & Claim/Migration Preview/Apply/Rollback
// - Owner & Member Device Onboarding (5-min single-use binding code, per-node delivery state & partial retry)
// - Per-Grant & Per-Device Management (pause, resume, revoke, reissue, rename, node scope edit)
// - Unified Health Check (shared by Home & Settings, granular per-capability status)
// - Traffic Reconciliation ("Why numbers differ": NIC vs WireGuard vs Cloud Billing)
// - Node/Account Alias Editing & Manual Credit Expiry Reminder

const APIVersionV11 = "1.1.0"

// --- Unified Health Check (V1.1 §4.3, B10, B16) ---

type HealthComponentStatus struct {
	Status           string `json:"status"` // healthy | degraded | read_only | offline | unauthorized | unknown | untested
	Label            string `json:"label"`
	LastSuccessAtUtc string `json:"lastSuccessAtUtc,omitempty"`
	Reason           string `json:"reason,omitempty"`
	RepairHint       string `json:"repairHint,omitempty"`
}

type NodeCapabilityHealth struct {
	AgentVersion     string `json:"agentVersion,omitempty"`
	LastUsageAtUtc   string `json:"lastUsageAtUtc,omitempty"`
	PendingDeltas    *int64 `json:"pendingDeltas,omitempty"`
	OldestPendingUtc string `json:"oldestPendingUtc,omitempty"`
	UploadError      string `json:"uploadError,omitempty"`
	NodeKey          string `json:"nodeKey"`
	Alias            string `json:"alias"`
	Zone             string `json:"zone"`
	InstanceState    string `json:"instanceState"`
	AgentStatus      string `json:"agentStatus"` // online | observe_only | offline | not_installed
	CanKickMember    bool   `json:"canKickMember"`
	CanPowerControl  bool   `json:"canPowerControl"`
	IsMig            bool   `json:"isMig"`
	RebuiltMismatch  bool   `json:"rebuiltMismatch"`
	LastSampleAtUtc  string `json:"lastSampleAtUtc,omitempty"`
	LastAgentBeatUtc string `json:"lastAgentBeatUtc,omitempty"`
	Reason           string `json:"reason,omitempty"`
	RepairHint       string `json:"repairHint,omitempty"`
}

type UnifiedHealthResponse struct {
	Status              string                 `json:"status"`           // healthy | degraded | unknown
	ProtectionStatus    string                 `json:"protectionStatus"` // healthy | partial | delayed | failed | unknown
	ProtectionSummary   string                 `json:"protectionSummary"`
	APIVersion          string                 `json:"apiVersion"`
	MinAppVersion       string                 `json:"minAppVersion"`
	ProjectID           string                 `json:"projectId"`
	Provider            string                 `json:"provider"`
	ServerTimeUtc       string                 `json:"serverTimeUtc"`
	SuggestedRefreshSec int                    `json:"suggestedRefreshSec"`
	ControlService      HealthComponentStatus  `json:"controlService"`
	CloudScheduler      HealthComponentStatus  `json:"cloudScheduler"`
	NotificationChannel HealthComponentStatus  `json:"notificationChannel"`
	Nodes               []NodeCapabilityHealth `json:"nodes"`
	Capabilities        []string               `json:"capabilities,omitempty"`
}

// --- V1.1 Migration Inventory, Preview, Apply & Rollback (V1.1 §3.2, B01, B11) ---

type MigrationCandidateGrant struct {
	GrantID          string `json:"grantId"`
	LegacyMemberID   string `json:"legacyMemberId"`
	LegacyMemberName string `json:"legacyMemberName"`
	LegacyDeviceID   string `json:"legacyDeviceId"`
	NodeKey          string `json:"nodeKey"`
	NodeAlias        string `json:"nodeAlias"`
	PublicKey        string `json:"publicKey"`
	ShortFingerprint string `json:"shortFingerprint"`
	TunnelIP         string `json:"tunnelIp"`
	Status           string `json:"status"`
	LastHandshakeUtc string `json:"lastHandshakeUtc,omitempty"`
	PeriodTxBytes    string `json:"periodTxBytes"`
	PeriodRxBytes    string `json:"periodRxBytes"`
	NeedsClaim       bool   `json:"needsClaim"`
}

type MigrationInventoryResponse struct {
	OwnerMemberID        string                    `json:"ownerMemberId"`
	DuplicateOwnerCount  int                       `json:"duplicateOwnerCount"`
	UnclaimedCount       int                       `json:"unclaimedCount"`
	MigrationVersion     int64                     `json:"migrationVersion"`
	CanRollback          bool                      `json:"canRollback"`
	Candidates           []MigrationCandidateGrant `json:"candidates"`
	UnassignedUsageBytes string                    `json:"unassignedUsageBytes"`
}

type ClaimAssignmentItem struct {
	GrantID         string `json:"grantId,omitempty"`   // existing grant ID
	PublicKey       string `json:"publicKey,omitempty"` // or observed peer public key
	NodeKey         string `json:"nodeKey,omitempty"`
	TargetMemberID  string `json:"targetMemberId,omitempty"` // empty + TargetIsOwner=true -> single Owner profile
	TargetIsOwner   bool   `json:"targetIsOwner"`
	TargetMemberNew string `json:"targetMemberName,omitempty"`
	TargetDeviceID  string `json:"targetDeviceId,omitempty"` // empty -> create/reuse named logical device
	TargetDeviceLab string `json:"targetDeviceLabel"`
	Platform        string `json:"platform,omitempty"` // android | ios | windows | macos | linux
}

type MigrationPreviewRequest struct {
	Assignments []ClaimAssignmentItem `json:"assignments"`
}

type MigrationConflict struct {
	GrantID string `json:"grantId,omitempty"`
	NodeKey string `json:"nodeKey,omitempty"`
	Reason  string `json:"reason"`
}

type MigrationPreviewResponse struct {
	PreviewVersion      int64               `json:"previewVersion"`
	Valid               bool                `json:"valid"`
	ResultMemberCount   int                 `json:"resultMemberCount"`
	ResultDeviceCount   int                 `json:"resultDeviceCount"`
	ResultGrantCount    int                 `json:"resultGrantCount"`
	SummaryText         string              `json:"summaryText"`
	Conflicts           []MigrationConflict `json:"conflicts"`
	WillModifyWireGuard bool                `json:"willModifyWireGuard"` // always false!
}

type MigrationApplyRequest struct {
	PreviewVersion int64                 `json:"previewVersion"`
	Assignments    []ClaimAssignmentItem `json:"assignments"`
	Confirmed      bool                  `json:"confirmed"`
}

type MigrationApplyResponse struct {
	MigrationID      string `json:"migrationId"`
	MigrationVersion int64  `json:"migrationVersion"`
	OwnerMemberID    string `json:"ownerMemberId"`
	DeviceCount      int    `json:"deviceCount"`
	GrantCount       int    `json:"grantCount"`
	Message          string `json:"message"`
}

// --- V1.1 Device Onboarding: Add Owner Device / Add Member Device (V1.1 §3.3, B02-B05, B07) ---

type CreateDeviceBindingRequest struct {
	TargetMemberID    string   `json:"targetMemberId,omitempty"` // empty when ForOwner=true
	ForOwner          bool     `json:"forOwner"`
	DeviceLabel       string   `json:"deviceLabel"` // e.g. "雷神笔记本"
	Platform          string   `json:"platform"`    // windows | macos | android | ios | linux
	AllowedNodes      []string `json:"allowedNodes"`
	DeviceQuotaBytes  string   `json:"deviceQuotaBytes,omitempty"` // empty/"0" -> inherit member quota
	ExpiresAtUtc      string   `json:"expiresAtUtc,omitempty"`
	BindingTTLMinutes int      `json:"bindingTtlMinutes,omitempty"` // default 5
}

type DeviceBindingResponse struct {
	BindingID    string   `json:"bindingId"`
	BindingCode  string   `json:"bindingCode"`
	Endpoint     string   `json:"endpoint"`
	MemberID     string   `json:"memberId"`
	ForOwner     bool     `json:"forOwner"`
	DeviceLabel  string   `json:"deviceLabel"`
	Platform     string   `json:"platform"`
	AllowedNodes []string `json:"allowedNodes"`
	Status       string   `json:"status"` // active | submitted | approved | revoked | expired
	ExpiresAtUtc string   `json:"expiresAtUtc"`
	QRPayload    string   `json:"qrPayload"`
	CLICommand   string   `json:"cliCommand"`
}

type DeviceNodeDeliveryStatus struct {
	NodeKey          string               `json:"nodeKey"`
	NodeAlias        string               `json:"nodeAlias"`
	GrantID          string               `json:"grantId,omitempty"`
	ShortFingerprint string               `json:"shortFingerprint"`
	Status           string               `json:"status"` // pending_approval | provisioning | configured_awaiting_handshake | recent_handshake | failed
	ErrorMessage     string               `json:"errorMessage,omitempty"`
	Config           *NonSecretPeerConfig `json:"config,omitempty"`
}

type DevicePollV11Response struct {
	RequestID   string                     `json:"requestId"`
	DeviceID    string                     `json:"deviceId,omitempty"`
	DeviceLabel string                     `json:"deviceLabel"`
	Platform    string                     `json:"platform"`
	Status      string                     `json:"status"` // pending_approval | approved | partial_failed | rejected | expired
	Nodes       []DeviceNodeDeliveryStatus `json:"nodes"`
}

type RetryDeviceNodeRequest struct {
	NodeKey string `json:"nodeKey"`
}

// --- Per-Grant & Per-Device Management (V1.1 §3.4, B08) ---

type GrantActionRequest struct {
	Action    string `json:"action"` // pause | resume | revoke | reissue
	Reason    string `json:"reason,omitempty"`
	Confirmed bool   `json:"confirmed"`
}

type DeviceUpdateRequest struct {
	Label            string   `json:"label,omitempty"`
	Platform         string   `json:"platform,omitempty"`
	DeviceQuotaBytes string   `json:"deviceQuotaBytes,omitempty"`
	AddNodes         []string `json:"addNodes,omitempty"`
}

// --- Traffic Reconciliation ("Why numbers differ", V1.1 §4.2, B13) ---

type ReconcileSourceNIC struct {
	PeriodEgressBytes    string `json:"periodEgressBytes"`
	PeriodIngressBytes   string `json:"periodIngressBytes"`
	TodayEgressBytes     string `json:"todayEgressBytes"`
	TodayIngressBytes    string `json:"todayIngressBytes"`
	TodayStatus          string `json:"todayStatus"` // has_data | verified_zero | no_samples | backfilling
	TodayStartUtc        string `json:"todayStartUtc"`
	TodayEndUtc          string `json:"todayEndUtc"`
	TodayTimezone        string `json:"todayTimezone"`
	PeriodStartUtc       string `json:"periodStartUtc"`
	PeriodEndUtc         string `json:"periodEndUtc"`
	PeriodTimezone       string `json:"periodTimezone"`
	MonitoringStartAtUtc string `json:"monitoringStartAtUtc,omitempty"`
	LastSampleAtUtc      string `json:"lastSampleAtUtc,omitempty"`
	Note                 string `json:"note"`
}

type ReconcileSourceWG struct {
	PeriodTxBytes          string `json:"periodTxBytes"`
	PeriodRxBytes          string `json:"periodRxBytes"`
	TodayTxBytes           string `json:"todayTxBytes"`
	TodayRxBytes           string `json:"todayRxBytes"`
	CollectionStartAtUtc   string `json:"collectionStartAtUtc,omitempty"`
	LastReportAtUtc        string `json:"lastReportAtUtc,omitempty"`
	UnassignedBytes        string `json:"unassignedBytes"`
	HasComparableWindow    bool   `json:"hasComparableWindow"`
	ComparableWindowNotice string `json:"comparableWindowNotice"`
	Note                   string `json:"note"`
}

type ReconcileSourceBilling struct {
	Status       string `json:"status"` // unlinked
	DisplayValue string `json:"displayValue"`
	Disclaimer   string `json:"disclaimer"`
}

type TrafficReconcileResponse struct {
	NodeScopeLabel string                 `json:"nodeScopeLabel"`
	NIC            ReconcileSourceNIC     `json:"nic"`
	WireGuard      ReconcileSourceWG      `json:"wireguard"`
	Billing        ReconcileSourceBilling `json:"billing"`
	Differences    []string               `json:"differences"`
}

// --- P1: Node Alias, Account Label & Manual Credit Reminder (V1.1 §5) ---

type UpdateNodeAliasRequest struct {
	NodeKey string `json:"nodeKey"`
	Alias   string `json:"alias"`
	Group   string `json:"group,omitempty"`
}

type CreditReminderDTO struct {
	Enabled      bool   `json:"enabled"`
	Label        string `json:"label"`
	AmountText   string `json:"amountText"`
	Currency     string `json:"currency"`
	ExpiresDate  string `json:"expiresDate"` // YYYY-MM-DD (manual user entry)
	SourceNotice string `json:"sourceNotice"`
	UpdatedAtUtc string `json:"updatedAtUtc,omitempty"`
}
