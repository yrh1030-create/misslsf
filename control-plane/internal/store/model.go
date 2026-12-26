package store

import (
	"time"

	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

// Account represents an isolated owner tenancy inside a self-hosted control plane.
type Account struct {
	OwnerID             string    `json:"ownerId"`
	ConnectionID        string    `json:"connectionId"`
	Provider            string    `json:"provider"` // "gcp"
	ProjectID           string    `json:"projectId"`
	ControlEndpoint     string    `json:"controlEndpoint"`
	LastCloudTickAt     time.Time `json:"lastCloudTickAt"`
	LastTickAttemptAt   time.Time `json:"lastTickAttemptAt,omitempty"`
	LastTickSuccessAt   time.Time `json:"lastTickSuccessAt,omitempty"`
	LastTickError       string    `json:"lastTickError,omitempty"`
	LastTickFailedSteps []string  `json:"lastTickFailedSteps,omitempty"`
	WebClashMode        string    `json:"webClashMode,omitempty"` // "" (inherit server default) | "enabled" | "disabled"
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

// PairingSession is a one-time 5-minute pairing token for onboarding an Android device.
type PairingSession struct {
	Code           string    `json:"code"`
	OwnerID        string    `json:"ownerId"`
	ProjectID      string    `json:"projectId"`
	Endpoint       string    `json:"endpoint"`
	ExpiresAt      time.Time `json:"expiresAt"`
	Consumed       bool      `json:"consumed"`
	FailedAttempts int       `json:"failedAttempts"`
	CreatedAt      time.Time `json:"createdAt"`
}

// PairedDevice represents a bound Android management device with revocable credentials.
type PairedDevice struct {
	DeviceID                  string    `json:"deviceId"`
	OwnerID                   string    `json:"ownerId"`
	DeviceName                string    `json:"deviceName"`
	DevicePublicKey           string    `json:"devicePublicKey"`
	Platform                  string    `json:"platform"`
	RefreshTokenHash          string    `json:"refreshTokenHash"`
	PreviousRefreshTokenHash  string    `json:"previousRefreshTokenHash,omitempty"`
	PreviousRefreshGraceUntil time.Time `json:"previousRefreshGraceUntil,omitempty"`
	Permissions               []string  `json:"permissions"`
	Revoked                   bool      `json:"revoked"`
	RevokedAt                 time.Time `json:"revokedAt,omitempty"`
	PairedAt                  time.Time `json:"pairedAt"`
	LastSeenAt                time.Time `json:"lastSeenAt"`
}

// InstanceLock records an active quota-triggered stop lock on a node.
type InstanceLock struct {
	PolicyID            string    `json:"policyId"`
	PolicyName          string    `json:"policyName"`
	PeriodKey           string    `json:"periodKey"`
	Reason              string    `json:"reason"`
	PolicyVersion       int64     `json:"policyVersion"`
	LockedAt            time.Time `json:"lockedAt"`
	StoppedByThisPolicy bool      `json:"stoppedByThisPolicy"`
}

// NodeWireGuardConfig holds non-secret WireGuard parameters for a managed node.
type NodeWireGuardConfig struct {
	InterfaceName       string `json:"interfaceName"`
	ServerPublicKey     string `json:"serverPublicKey"`
	ListenPort          int    `json:"listenPort"`
	TunnelCIDR          string `json:"tunnelCidr"`
	ServerTunnelIP      string `json:"serverTunnelIp"`
	DNS                 string `json:"dns"`
	MTU                 int    `json:"mtu"`
	DefaultAllowedIPs   string `json:"defaultAllowedIps"`
	PersistentKeepalive int    `json:"persistentKeepalive"`
}

// BoundNode represents a user-selected VM instance bound to an account.
type BoundNode struct {
	NodeKey                string                  `json:"nodeKey"` // "{projectId}/{zone}/{name}"
	OwnerID                string                  `json:"ownerId"`
	ConnectionID           string                  `json:"connectionId"`
	ProjectID              string                  `json:"projectId"`
	Zone                   string                  `json:"zone"`
	InstanceID             string                  `json:"instanceId"` // Immutable 64-bit numeric ID string
	Name                   string                  `json:"name"`
	Alias                  string                  `json:"alias"`
	Group                  string                  `json:"group"`
	State                  string                  `json:"state"`       // RUNNING, STOPPING, TERMINATED, UNKNOWN
	NetworkTier            string                  `json:"networkTier"` // STANDARD, PREMIUM, UNKNOWN
	PublicIP               string                  `json:"publicIp"`
	PreviousPublicIP       string                  `json:"previousPublicIp"`
	IPChanged              bool                    `json:"ipChanged"`
	IsManagedInstanceGroup bool                    `json:"isManagedInstanceGroup"`
	PowerAuthorized        bool                    `json:"powerAuthorized"`
	RebuiltMismatch        bool                    `json:"rebuiltMismatch"`
	ManualHold             bool                    `json:"manualHold"` // true when manually stopped; blocks autoResume
	LastSampleAt           time.Time               `json:"lastSampleAt"`
	TrackingStartAt        time.Time               `json:"trackingStartAt"`
	MissingDataSince       time.Time               `json:"missingDataSince"`
	CurrentEgressMbps      float64                 `json:"currentEgressMbps"`
	CurrentIngressMbps     float64                 `json:"currentIngressMbps"`
	ActiveLocks            map[string]InstanceLock `json:"activeLocks"`
	LastExternalStopAt     time.Time               `json:"lastExternalStopAt"`
	ExternalStopCount      int                     `json:"externalStopCount"`
	WGConfig               *NodeWireGuardConfig    `json:"wgConfig,omitempty"`
	CreatedAt              time.Time               `json:"createdAt"`
	UpdatedAt              time.Time               `json:"updatedAt"`
}

// MetricSample is a deduplicated cloud monitoring interval delta.
type MetricSample struct {
	DedupKey      string    `json:"dedupKey"` // project|zone|instanceId|metric|labelsHash|startUnix|endUnix
	OwnerID       string    `json:"ownerId"`
	NodeKey       string    `json:"nodeKey"`
	MetricType    string    `json:"metricType"` // "egress" | "ingress"
	LabelsHash    string    `json:"labelsHash"`
	IntervalStart time.Time `json:"intervalStart"`
	IntervalEnd   time.Time `json:"intervalEnd"`
	Bytes         int64     `json:"bytes"`
}

// ManualAdjustment records user-entered backfill for missing monitoring periods.
type ManualAdjustment struct {
	ID              string    `json:"id"`
	PolicyID        string    `json:"policyId"`
	PeriodKey       string    `json:"periodKey"`
	CoveredStartUtc time.Time `json:"coveredStartUtc"`
	CoveredEndUtc   time.Time `json:"coveredEndUtc"`
	Bytes           int64     `json:"bytes"`
	Direction       string    `json:"direction"`
	Source          string    `json:"source"`
	Actor           string    `json:"actor"`
	Note            string    `json:"note"`
	CreatedAt       time.Time `json:"createdAt"`
}

// Policy defines a single-node or shared-pool quota rule.
type Policy struct {
	PolicyID                  string                    `json:"policyId"`
	OwnerID                   string                    `json:"ownerId"`
	Version                   int64                     `json:"version"`
	Name                      string                    `json:"name"`
	Members                   []string                  `json:"members"`   // nodeKeys in quota sum
	Targets                   []string                  `json:"targets"`   // nodeKeys to stop on breach
	Direction                 string                    `json:"direction"` // egress | ingress | both
	Unlimited                 bool                      `json:"unlimited"`
	LimitBytes                int64                     `json:"limitBytes"`
	DisplayUnit               string                    `json:"displayUnit"` // GB | GiB | TB
	Mode                      string                    `json:"mode"`        // alert_only | auto_stop
	ReserveBytes              int64                     `json:"reserveBytes"`
	Alerts                    []apiv1.AlertThresholdDTO `json:"alerts"`
	Timezone                  string                    `json:"timezone"`
	ResetDay                  int                       `json:"resetDay"`
	AutoResume                bool                      `json:"autoResume"`
	MissingDataProtectEnabled bool                      `json:"missingDataProtectEnabled"`
	Enabled                   bool                      `json:"enabled"`
	PausedForPeriodKey        string                    `json:"pausedForPeriodKey,omitempty"`
	ExtraAllowancePeriodKey   string                    `json:"extraAllowancePeriodKey,omitempty"`
	ExtraAllowanceBytes       int64                     `json:"extraAllowanceBytes"`
	MemberJoinedAt            map[string]time.Time      `json:"memberJoinedAt,omitempty"`
	CreatedAt                 time.Time                 `json:"createdAt"`
	UpdatedAt                 time.Time                 `json:"updatedAt"`
}

// PolicyPeriodState stores evaluated usage, fired alerts, and lock state per policy period.
type PolicyPeriodState struct {
	PolicyID            string             `json:"policyId"`
	OwnerID             string             `json:"ownerId"`
	PeriodKey           string             `json:"periodKey"`
	PeriodStartUtc      time.Time          `json:"periodStartUtc"`
	PeriodEndUtc        time.Time          `json:"periodEndUtc"`
	UsedBytes           int64              `json:"usedBytes"`
	ManualBytes         int64              `json:"manualBytes"`
	ExcludedManualBytes int64              `json:"excludedManualBytes"`
	NeedsReconciliation bool               `json:"needsReconciliation"`
	CoverageStatus      string             `json:"coverageStatus"` // complete | partial_backfill | missing_history
	TrackingStartAt     time.Time          `json:"trackingStartAt,omitempty"`
	FiredAlertKeys      map[string]bool    `json:"firedAlertKeys"`
	BreachNotified      bool               `json:"breachNotified"`
	MissingDataEpisode  int                `json:"missingDataEpisode"`
	MissingDataAlerted  bool               `json:"missingDataAlerted"`
	ManualAdjustments   []ManualAdjustment `json:"manualAdjustments,omitempty"`
	LastEvaluatedAt     time.Time          `json:"lastEvaluatedAt"`
	HealthStatus        string             `json:"healthStatus"`
}

// PowerAction tracks an idempotent start/stop request and its retry lifecycle.
type PowerAction struct {
	EventID          string    `json:"eventId"`
	ActionKey        string    `json:"actionKey"` // deterministic idempotency key
	OwnerID          string    `json:"ownerId"`
	NodeKey          string    `json:"nodeKey"`
	NodeAlias        string    `json:"nodeAlias"`
	InstanceID       string    `json:"instanceId"`
	PolicyID         string    `json:"policyId,omitempty"`
	PeriodKey        string    `json:"periodKey,omitempty"`
	PolicyVersion    int64     `json:"policyVersion,omitempty"`
	Trigger          string    `json:"trigger"` // manual | quota_auto | lock_enforce | missing_data | period_resume
	Action           string    `json:"action"`  // start | stop
	SnapshotBytes    int64     `json:"snapshotBytes,omitempty"`
	OperationID      string    `json:"operationId,omitempty"`
	Status           string    `json:"status"` // pending | submitted | verifying | succeeded | already_stopped | retry_wait | failed_permission | failed_permanent | cancelled
	Attempts         int       `json:"attempts"`
	NextRetryAt      time.Time `json:"nextRetryAt,omitempty"`
	Actor            string    `json:"actor"`
	ErrorCode        string    `json:"errorCode,omitempty"`
	ErrorMessage     string    `json:"errorMessage,omitempty"`
	PreviousPublicIP string    `json:"previousPublicIp,omitempty"`
	NewPublicIP      string    `json:"newPublicIp,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

// --- Section 4: Member Management & Node Agent Entities ---

type Member struct {
	MemberID          string    `json:"memberId"`
	OwnerID           string    `json:"ownerId"`
	DisplayName       string    `json:"displayName"`
	Anonymized        bool      `json:"anonymized"`
	IsOwner           bool      `json:"isOwner"`
	Status            string    `json:"status"` // whitelist | pending | paused | quota_locked | expired | blacklisted | revoked | deleted
	AllowedNodes      []string  `json:"allowedNodes"`
	DeviceLimit       int       `json:"deviceLimit"`
	QuotaUnlimited    bool      `json:"quotaUnlimited"`
	QuotaLimitBytes   int64     `json:"quotaLimitBytes"`
	QuotaDisplayUnit  string    `json:"quotaDisplayUnit"`
	QuotaDirection    string    `json:"quotaDirection"` // server_tx (default) | both
	QuotaMode         string    `json:"quotaMode"`      // alert_only | auto_pause
	QuotaTimezone     string    `json:"quotaTimezone"`
	QuotaResetDay     int       `json:"quotaResetDay"`
	Blacklisted       bool      `json:"blacklisted"`
	PausedUntilUtc    time.Time `json:"pausedUntilUtc,omitempty"`
	PausedUntilCycle  bool      `json:"pausedUntilCycle"`
	PausedPeriodKey   string    `json:"pausedPeriodKey,omitempty"`
	ExpiresAtUtc      time.Time `json:"expiresAtUtc,omitempty"`
	QuotaLockedPeriod string    `json:"quotaLockedPeriod,omitempty"`
	BreachNotifiedKey string    `json:"breachNotifiedKey,omitempty"`
	LegacyMemberIDs   []string  `json:"legacyMemberIds,omitempty"`   // Preserves usage history across V1.1 owner consolidation
	MigratedIntoID    string    `json:"migratedIntoId,omitempty"`    // Non-empty when legacy duplicate shell was merged
	PermissionVersion int64     `json:"permissionVersion,omitempty"` // V1.2: bumped whenever scope/quota/limit/expiry/status changes
	CreatedAt         time.Time `json:"createdAt"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

type MemberDevice struct {
	DeviceID        string    `json:"deviceId"`
	OwnerID         string    `json:"ownerId"`
	MemberID        string    `json:"memberId"`
	Label           string    `json:"label"`
	Platform        string    `json:"platform,omitempty"` // android | ios | windows | macos | linux
	IsOwner         bool      `json:"isOwner"`
	Status          string    `json:"status"`          // active | pending | paused | quota_locked | revoked | blacklisted
	QuotaLimitBytes int64     `json:"quotaLimitBytes"` // 0 = inherit member quota
	MultiSourceHint bool      `json:"multiSourceHint"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

type PeerGrant struct {
	FromDeviceCode   bool      `json:"-"`
	GrantID          string    `json:"grantId"`
	OwnerID          string    `json:"ownerId"`
	MemberID         string    `json:"memberId"`
	DeviceID         string    `json:"deviceId"`
	NodeKey          string    `json:"nodeKey"`
	PublicKey        string    `json:"publicKey"`
	ShortFingerprint string    `json:"shortFingerprint"`
	TunnelIP         string    `json:"tunnelIp"` // strictly single /32
	IsOwner          bool      `json:"isOwner"`
	Status           string    `json:"status"`    // pending | active | paused | revoked | blacklisted
	SyncState        string    `json:"syncState"` // submitted | executing | applied | partial | offline_pending | failed
	RequiredRevision int64     `json:"requiredRevision"`
	GrantVersion     int64     `json:"grantVersion,omitempty"`    // V1.2: per-grant version for prepare verification
	AppliedRevision  int64     `json:"appliedRevision,omitempty"` // V1.2: last verified node revision
	AppliedAtUtc     time.Time `json:"appliedAtUtc,omitempty"`    // V1.2: timestamp when live wg dump confirmed grant active
	VerifiedLive     bool      `json:"verifiedLive,omitempty"`    // V1.2: strictly set ONLY from live VerifiedPresent ack
	LastHandshakeAt  time.Time `json:"lastHandshakeAt,omitempty"`
	MultiSourceHint  bool      `json:"multiSourceHint"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type Invite struct {
	CodeCleanupUtc    *time.Time `json:"-"`
	Purpose           string
	Tail              string
	DeviceNote        string
	PolicyStamp       string
	InviteID          string            `json:"inviteId"`
	InviteCode        string            `json:"inviteCode"`
	Mode              string            `json:"mode,omitempty"`       // "" | "legacy" | "web_clash"
	TicketHash        string            `json:"ticketHash,omitempty"` // V1.2: SHA-256 hex of high-entropy web ticket
	OwnerID           string            `json:"ownerId"`
	MemberID          string            `json:"memberId"`
	DisplayName       string            `json:"displayName"`
	AllowedNodes      []string          `json:"allowedNodes"`
	NodeRefs          map[string]string `json:"nodeRefs,omitempty"`          // V1.2: opaque nodeRef -> nodeKey
	PermissionVersion int64             `json:"permissionVersion,omitempty"` // V1.2: member permission version when issued
	DeviceLimit       int               `json:"deviceLimit"`
	QuotaUnlimited    bool              `json:"quotaUnlimited"`
	QuotaLimitBytes   int64             `json:"quotaLimitBytes"`
	QuotaDisplayUnit  string            `json:"quotaDisplayUnit"`
	QuotaDirection    string            `json:"quotaDirection"`
	QuotaMode         string            `json:"quotaMode"`
	MemberExpiresUtc  time.Time         `json:"memberExpiresUtc,omitempty"`
	Status            string            `json:"status"` // active | submitted | approved | revoked | expired
	ApplicationID     string            `json:"applicationId,omitempty"`
	ExpiresAtUtc      time.Time         `json:"expiresAtUtc"`
	CreatedAt         time.Time         `json:"createdAt"`
}

type PendingGuestRequest struct {
	RequestID              string                                    `json:"requestId"`
	OwnerID                string                                    `json:"ownerId"`
	Mode                   string                                    `json:"mode,omitempty"` // "" | "legacy" | "web_clash" | "device_binding"
	InviteID               string                                    `json:"inviteId,omitempty"`
	BindingID              string                                    `json:"bindingId,omitempty"`
	ForOwner               bool                                      `json:"forOwner"`
	MemberID               string                                    `json:"memberId"`
	DeviceLabel            string                                    `json:"deviceLabel"`
	Platform               string                                    `json:"platform,omitempty"`
	DeviceQuotaBytes       int64                                     `json:"deviceQuotaBytes,omitempty"`
	ApprovedDeviceID       string                                    `json:"approvedDeviceId,omitempty"`
	NodeKeys               map[string]string                         `json:"nodeKeys"`             // nodeKey -> publicKey
	NodeRefs               map[string]string                         `json:"nodeRefs,omitempty"`   // opaque nodeRef -> nodeKey
	Fingerprints           map[string]string                         `json:"fingerprints"`         // nodeKey -> shortFingerprint
	PollToken              string                                    `json:"pollToken"`            // SHA-256 hex of pollToken
	VerifyCode             string                                    `json:"verifyCode,omitempty"` // V1.2: 8-digit random verify code
	ClientRequestID        string                                    `json:"clientRequestId,omitempty"`
	RequestDigest          string                                    `json:"requestDigest,omitempty"`
	RequestVersion         int64                                     `json:"requestVersion,omitempty"`
	PermissionVersion      int64                                     `json:"permissionVersion,omitempty"`
	ConfigVersion          int64                                     `json:"configVersion,omitempty"`
	Status                 string                                    `json:"status"` // pending_approval | approved | partial_failed | rejected | cancelled | expired
	CancelReason           string                                    `json:"cancelReason,omitempty"`
	ApprovedCfgs           []apiv1.NonSecretPeerConfig               `json:"approvedCfgs,omitempty"`
	NodeDelivery           map[string]apiv1.DeviceNodeDeliveryStatus `json:"nodeDelivery,omitempty"`
	DeliveryExpiresAtUtc   time.Time                                 `json:"deliveryExpiresAtUtc,omitempty"`
	DeliveryRequestedAtUtc time.Time                                 `json:"deliveryRequestedAtUtc,omitempty"`
	LastDeliveryEvent      string                                    `json:"lastDeliveryEvent,omitempty"`
	ExpiresAtUtc           time.Time                                 `json:"expiresAtUtc"`
	CreatedAt              time.Time                                 `json:"createdAt"`
}

// DeviceBinding is a 5-minute single-use code for onboarding an owner laptop/phone or additional member device (V1.1 §3.3).
type DeviceBinding struct {
	BindingID        string    `json:"bindingId"`
	BindingCode      string    `json:"bindingCode"`
	OwnerID          string    `json:"ownerId"`
	MemberID         string    `json:"memberId"`
	ForOwner         bool      `json:"forOwner"`
	DeviceLabel      string    `json:"deviceLabel"`
	Platform         string    `json:"platform"`
	AllowedNodes     []string  `json:"allowedNodes"`
	DeviceQuotaBytes int64     `json:"deviceQuotaBytes"`
	MemberExpiresUtc time.Time `json:"memberExpiresUtc,omitempty"`
	Status           string    `json:"status"` // active | submitted | approved | revoked | expired
	FailedAttempts   int       `json:"failedAttempts"`
	ExpiresAtUtc     time.Time `json:"expiresAtUtc"`
	CreatedAt        time.Time `json:"createdAt"`
}

// MigrationSnapshot stores restorable pre-migration ownership mappings (never revives revoked/blacklisted keys!).
type MigrationSnapshot struct {
	OwnerID          string         `json:"ownerId"`
	MigrationID      string         `json:"migrationId"`
	MigrationVersion int64          `json:"migrationVersion"`
	Members          []Member       `json:"members"`
	Devices          []MemberDevice `json:"devices"`
	Grants           []PeerGrant    `json:"grants"`
	CreatedAt        time.Time      `json:"createdAt"`
}

// CreditReminder stores user-entered GCP credit expiry reminder metadata (V1.1 §5, never hardcoded).
type CreditReminder struct {
	OwnerID     string    `json:"ownerId"`
	Enabled     bool      `json:"enabled"`
	Label       string    `json:"label"`
	AmountText  string    `json:"amountText"`
	Currency    string    `json:"currency"`
	ExpiresDate string    `json:"expiresDate"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type Revocation struct {
	RevocationID  string            `json:"revocationId"`
	OwnerID       string            `json:"ownerId"`
	MemberID      string            `json:"memberId"`
	DeviceID      string            `json:"deviceId,omitempty"`
	ActionType    string            `json:"actionType"` // kick_device | kick_member | blacklist | remove_whitelist | pause | quota_pause | report_lost_owner_device
	PublicKeys    []string          `json:"publicKeys"`
	Fingerprints  []string          `json:"fingerprints"`
	NodeRevisions map[string]int64  `json:"nodeRevisions"` // nodeKey -> required ConfigRevision
	NodeStatuses  map[string]string `json:"nodeStatuses"`  // nodeKey -> submitted|applied|offline_pending|failed
	OverallStatus string            `json:"overallStatus"`
	Reason        string            `json:"reason,omitempty"`
	Actor         string            `json:"actor"`
	CreatedAt     time.Time         `json:"createdAt"`
	UpdatedAt     time.Time         `json:"updatedAt"`
}

type NodeBootstrapToken struct {
	Token        string              `json:"token"`
	OwnerID      string              `json:"ownerId"`
	NodeKey      string              `json:"nodeKey"`
	WGConfig     NodeWireGuardConfig `json:"wgConfig"`
	ExpiresAtUtc time.Time           `json:"expiresAtUtc"`
	Consumed     bool                `json:"consumed"`
	CreatedAt    time.Time           `json:"createdAt"`
}

type NodeAgent struct {
	LastUsageAt      time.Time
	QueueAt          time.Time
	PendingDeltas    *int64
	OldestPendingUtc string
	UploadError      string
	NodeAgentID      string    `json:"nodeAgentId"`
	OwnerID          string    `json:"ownerId"`
	NodeKey          string    `json:"nodeKey"`
	AgentPublicKey   string    `json:"agentPublicKey"` // Base64 Ed25519
	Mode             string    `json:"mode"`           // observe_only | managed
	ConfigRevision   int64     `json:"configRevision"`
	AppliedRevision  int64     `json:"appliedRevision"`
	AgentVersion     string    `json:"agentVersion"`
	LastHeartbeatAt  time.Time `json:"lastHeartbeatAt"`
	Revoked          bool      `json:"revoked"`
	CreatedAt        time.Time `json:"createdAt"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type ObservedPeer struct {
	OwnerID          string    `json:"ownerId"`
	NodeKey          string    `json:"nodeKey"`
	PublicKey        string    `json:"publicKey"`
	ShortFingerprint string    `json:"shortFingerprint"`
	AllowedIPs       string    `json:"allowedIps"`
	LastHandshakeAt  time.Time `json:"lastHandshakeAt,omitempty"`
	Claimed          bool      `json:"claimed"`
	FirstSeenAt      time.Time `json:"firstSeenAt"`
	LastSeenAt       time.Time `json:"lastSeenAt"`
}

type PeerUsageRecord struct {
	DedupKey         string    `json:"dedupKey"` // nodeAgentId|ifaceEpoch|fp|segmentId|seq
	OwnerID          string    `json:"ownerId"`
	NodeKey          string    `json:"nodeKey"`
	MemberID         string    `json:"memberId"`
	DeviceID         string    `json:"deviceId"`
	GrantID          string    `json:"grantId"`
	PublicKey        string    `json:"publicKey"`
	ShortFingerprint string    `json:"shortFingerprint"`
	SampledAtUtc     time.Time `json:"sampledAtUtc"`
	DeltaRxBytes     int64     `json:"deltaRxBytes"`
	DeltaTxBytes     int64     `json:"deltaTxBytes"`
}

// AuditEvent is an immutable event log entry for operations, alerts, and security checks.
type AuditEvent struct {
	EventID      string    `json:"eventId"`
	OwnerID      string    `json:"ownerId"`
	TimestampUtc time.Time `json:"timestampUtc"`
	Category     string    `json:"category"`
	Severity     string    `json:"severity"`
	NodeAlias    string    `json:"nodeAlias,omitempty"`
	PeriodKey    string    `json:"periodKey,omitempty"`
	Direction    string    `json:"direction,omitempty"`
	Bytes        int64     `json:"bytes,omitempty"`
	Action       string    `json:"action"`
	Result       string    `json:"result"`
	Message      string    `json:"message"`
	Read         bool      `json:"read"`
}

// NotificationSettings stores per-account Gmail/SMTP and optional webhook settings.
type NotificationSettings struct {
	OwnerID        string    `json:"ownerId"`
	EmailEnabled   bool      `json:"emailEnabled"`
	EmailProvider  string    `json:"emailProvider"` // "gmail" (default) | "custom_smtp"
	SMTPHost       string    `json:"smtpHost"`      // default "smtp.gmail.com"
	SMTPPort       int       `json:"smtpPort"`      // default 587
	SMTPUsername   string    `json:"smtpUsername"`
	SMTPPassword   string    `json:"smtpPassword"` // AES-GCM sealed by SealedRepository, never logged or returned
	RecipientEmail string    `json:"recipientEmail"`
	WebhookEnabled bool      `json:"webhookEnabled"`
	WebhookType    string    `json:"webhookType,omitempty"`
	WebhookURL     string    `json:"webhookUrl,omitempty"`
	WebhookToken   string    `json:"webhookToken,omitempty"`
	LastTestStatus string    `json:"lastTestStatus,omitempty"` // untested | smtp_accepted | request_accepted | delivery_unknown | failed
	LastTestDetail string    `json:"lastTestDetail,omitempty"`
	LastTestAt     time.Time `json:"lastTestAt,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// IdempotencyRecord caches completed write responses keyed by (ownerId, method, path, key).
type IdempotencyRecord struct {
	Key        string    `json:"key"`
	StatusCode int       `json:"statusCode"`
	Body       []byte    `json:"body"`
	CreatedAt  time.Time `json:"createdAt"`
}
