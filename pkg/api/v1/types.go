package v1

// APIVersion and minimum supported client version for compatibility checks.
const (
	APIVersion    = "1.0.0"
	MinAppVersion = "1.0.0"
)

// ErrorResponse is the standard structured API error envelope.
type ErrorResponse struct {
	Code               string   `json:"code"`
	Message            string   `json:"message"`
	MissingPermissions []string `json:"missingPermissions,omitempty"`
	RepairHint         string   `json:"repairHint,omitempty"`
	BlockingPolicyIDs  []string `json:"blockingPolicyIds,omitempty"`
}

// HealthResponse reports control-plane health, version compatibility, and heartbeat age.
type HealthResponse struct {
	Capabilities     []string `json:"capabilities,omitempty"`
	Status           string   `json:"status"` // "ok" | "degraded"
	APIVersion       string   `json:"apiVersion"`
	MinAppVersion    string   `json:"minAppVersion"`
	ProjectID        string   `json:"projectId"`
	Provider         string   `json:"provider"`
	LastTickAtUtc    string   `json:"lastTickAtUtc,omitempty"`
	ProtectionStatus string   `json:"protectionStatus"` // "healthy" | "delayed" | "unknown" | "failed"
	ServerTimeUtc    string   `json:"serverTimeUtc"`
}

// --- Auth & Pairing ---

type PairingSessionCreateResponse struct {
	PairingCode string `json:"pairingCode"`
	Endpoint    string `json:"endpoint"`
	ProjectID   string `json:"projectId"`
	ExpiresAt   string `json:"expiresAt"`
	QRPayload   string `json:"qrPayload"`
}

type PairDeviceRequest struct {
	PairingCode     string `json:"pairingCode"`
	DeviceName      string `json:"deviceName"`
	DevicePublicKey string `json:"devicePublicKey"` // Base64 Ed25519 / ECDSA P-256 SPKI
	Platform        string `json:"platform"`        // "android"
	AppVersion      string `json:"appVersion"`
}

type PairDeviceResponse struct {
	ConnectionID   string   `json:"connectionId"`
	OwnerID        string   `json:"ownerId"`
	DeviceID       string   `json:"deviceId"`
	ProjectID      string   `json:"projectId"`
	Provider       string   `json:"provider"`
	AccessToken    string   `json:"accessToken"`
	RefreshToken   string   `json:"refreshToken"`
	ExpiresAtUtc   string   `json:"expiresAtUtc"`
	Permissions    []string `json:"permissions"`
	ControlVersion string   `json:"controlVersion"`
}

type RefreshTokenRequest struct {
	DeviceID     string `json:"deviceId"`
	RefreshToken string `json:"refreshToken"`
}

type RefreshTokenResponse struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresAtUtc string `json:"expiresAtUtc"`
}

type DeviceSummary struct {
	DeviceID   string `json:"deviceId"`
	DeviceName string `json:"deviceName"`
	Platform   string `json:"platform"`
	PairedAt   string `json:"pairedAt"`
	LastSeenAt string `json:"lastSeenAt"`
	Revoked    bool   `json:"revoked"`
	IsCurrent  bool   `json:"isCurrent"`
}

// --- Nodes & Traffic ---

type DiscoveredInstance struct {
	ProjectID              string `json:"projectId"`
	Zone                   string `json:"zone"`
	InstanceID             string `json:"instanceId"` // 64-bit numeric ID as decimal string
	Name                   string `json:"name"`
	State                  string `json:"state"`       // RUNNING, STOPPING, TERMINATED, etc.
	NetworkTier            string `json:"networkTier"` // STANDARD, PREMIUM, UNKNOWN
	PublicIP               string `json:"publicIp,omitempty"`
	IsManagedInstanceGroup bool   `json:"isManagedInstanceGroup"`
	AlreadyBound           bool   `json:"alreadyBound"`
}

type BindNodesRequest struct {
	Nodes []BindNodeItem `json:"nodes"`
}

type BindNodeItem struct {
	ProjectID  string `json:"projectId"`
	Zone       string `json:"zone"`
	InstanceID string `json:"instanceId"`
	Name       string `json:"name"`
	Alias      string `json:"alias"`
	Group      string `json:"group"`
}

type NodeSummary struct {
	NodeKey                string       `json:"nodeKey"`
	ConnectionID           string       `json:"connectionId"`
	ProjectID              string       `json:"projectId"`
	Zone                   string       `json:"zone"`
	InstanceID             string       `json:"instanceId"`
	Name                   string       `json:"name"`
	Alias                  string       `json:"alias"`
	Group                  string       `json:"group"`
	State                  string       `json:"state"`
	NetworkTier            string       `json:"networkTier"`
	PublicIP               string       `json:"publicIp,omitempty"`
	PreviousPublicIP       string       `json:"previousPublicIp,omitempty"`
	IPChanged              bool         `json:"ipChanged"`
	IsManagedInstanceGroup bool         `json:"isManagedInstanceGroup"`
	PowerAuthorized        bool         `json:"powerAuthorized"`
	RebuiltMismatch        bool         `json:"rebuiltMismatch"`
	HealthStatus           string       `json:"healthStatus"` // healthy | delayed | failed | stopped
	LastSampleAtUtc        string       `json:"lastSampleAtUtc,omitempty"`
	TrackingStartAtUtc     string       `json:"trackingStartAtUtc,omitempty"`
	PeriodEgressBytes      string       `json:"periodEgressBytes"`
	PeriodIngressBytes     string       `json:"periodIngressBytes"`
	TodayEgressBytes       string       `json:"todayEgressBytes"`
	TodayIngressBytes      string       `json:"todayIngressBytes"`
	CurrentEgressMbps      float64      `json:"currentEgressMbps"`
	CurrentIngressMbps     float64      `json:"currentIngressMbps"`
	ActiveLocks            []ActiveLock `json:"activeLocks,omitempty"`
	AgentStatus            string       `json:"agentStatus"` // not_installed | observe_only | online | offline
}

type ActiveLock struct {
	PolicyID            string `json:"policyId"`
	PolicyName          string `json:"policyName"`
	PeriodKey           string `json:"periodKey"`
	Reason              string `json:"reason"`
	LockedAtUtc         string `json:"lockedAtUtc"`
	StoppedByThisPolicy bool   `json:"stoppedByThisPolicy"`
}

type TrendPoint struct {
	BucketStartUtc string  `json:"bucketStartUtc"`
	BucketEndUtc   string  `json:"bucketEndUtc"`
	EgressBytes    string  `json:"egressBytes"`
	IngressBytes   string  `json:"ingressBytes"`
	EgressMbps     float64 `json:"egressMbps"`
	IngressMbps    float64 `json:"ingressMbps"`
	HasGap         bool    `json:"hasGap"`
}

type NodeTrendsResponse struct {
	NodeKey     string       `json:"nodeKey"`
	Granularity string       `json:"granularity"` // hour | day | month
	Points      []TrendPoint `json:"points"`
}

type PowerActionRequest struct {
	Action string `json:"action"` // "start" | "stop"
	Force  bool   `json:"force,omitempty"`
}

type ActionRecord struct {
	EventID          string `json:"eventId"`
	ActionKey        string `json:"actionKey"`
	NodeKey          string `json:"nodeKey"`
	NodeAlias        string `json:"nodeAlias"`
	InstanceID       string `json:"instanceId"`
	PolicyID         string `json:"policyId,omitempty"`
	Trigger          string `json:"trigger"` // manual | quota_auto | lock_enforce | missing_data | period_resume
	Action           string `json:"action"`  // start | stop
	OperationID      string `json:"operationId,omitempty"`
	Status           string `json:"status"` // pending | submitted | verifying | succeeded | already_stopped | retry_wait | failed_permission | failed_permanent | cancelled
	Attempts         int    `json:"attempts"`
	Actor            string `json:"actor"`
	CreatedAtUtc     string `json:"createdAtUtc"`
	UpdatedAtUtc     string `json:"updatedAtUtc"`
	NextRetryAtUtc   string `json:"nextRetryAtUtc,omitempty"`
	ErrorCode        string `json:"errorCode,omitempty"`
	ErrorMessage     string `json:"errorMessage,omitempty"`
	PreviousPublicIP string `json:"previousPublicIp,omitempty"`
	NewPublicIP      string `json:"newPublicIp,omitempty"`
}

// --- Policies ---

type AlertThresholdDTO struct {
	Type       string `json:"type"` // "percent" | "bytes"
	Percent    int    `json:"percent,omitempty"`
	FixedBytes string `json:"fixedBytes,omitempty"`
}

type PolicyDTO struct {
	PolicyID                  string              `json:"policyId"`
	Version                   int64               `json:"version"`
	Name                      string              `json:"name"`
	Members                   []string            `json:"members"`   // nodeKeys in statistics scope
	Targets                   []string            `json:"targets"`   // nodeKeys to stop when breached
	Direction                 string              `json:"direction"` // egress | ingress | both
	Unlimited                 bool                `json:"unlimited"`
	LimitBytes                string              `json:"limitBytes"`       // decimal string ("0" when unlimited)
	DisplayUnit               string              `json:"displayUnit"`      // GB | GiB | TB
	Mode                      string              `json:"mode"`             // alert_only | auto_stop
	ReserveBytes              string              `json:"reserveBytes"`     // decimal string
	TriggerLineBytes          string              `json:"triggerLineBytes"` // limitBytes - reserveBytes
	Alerts                    []AlertThresholdDTO `json:"alerts"`
	Timezone                  string              `json:"timezone"`
	ResetDay                  int                 `json:"resetDay"`
	AutoResume                bool                `json:"autoResume"`
	MissingDataProtectEnabled bool                `json:"missingDataProtectEnabled"`
	Enabled                   bool                `json:"enabled"`
	PausedForPeriodKey        string              `json:"pausedForPeriodKey,omitempty"`
	ExtraAllowanceBytes       string              `json:"extraAllowanceBytes,omitempty"`
	Period                    *PolicyPeriodDTO    `json:"period,omitempty"`
	UpdatedAtUtc              string              `json:"updatedAtUtc"`
}

type PolicyPeriodDTO struct {
	PeriodKey            string  `json:"periodKey"`
	PeriodStartUtc       string  `json:"periodStartUtc"`
	PeriodEndUtc         string  `json:"periodEndUtc"`
	UsedBytes            string  `json:"usedBytes"`
	ManualBytes          string  `json:"manualBytes"`
	EffectiveLimitBytes  string  `json:"effectiveLimitBytes"`
	RemainingBytes       string  `json:"remainingBytes"`
	ExceededBytes        string  `json:"exceededBytes"`
	ExactRemainingText   string  `json:"exactRemainingText"`
	ProgressPercent      float64 `json:"progressPercent"`
	CoverageStatus       string  `json:"coverageStatus"` // complete | partial_backfill | missing_history
	TrackingStartAtUtc   string  `json:"trackingStartAtUtc,omitempty"`
	NeedsReconciliation  bool    `json:"needsReconciliation"`
	LastEvaluatedAtUtc   string  `json:"lastEvaluatedAtUtc,omitempty"`
	HealthStatus         string  `json:"healthStatus"` // healthy | delayed | failed | stopped
	SuggestedReserveByte string  `json:"suggestedReserveBytes,omitempty"`
}

type PolicyUpsertRequest struct {
	ExpectedVersion           int64               `json:"expectedVersion"`
	Name                      string              `json:"name"`
	ScopeMode                 string              `json:"scopeMode"` // shared | per_node
	Members                   []string            `json:"members"`
	Targets                   []string            `json:"targets"`
	Direction                 string              `json:"direction"`
	Unlimited                 bool                `json:"unlimited"`
	LimitBytes                string              `json:"limitBytes"`
	DisplayUnit               string              `json:"displayUnit"`
	Mode                      string              `json:"mode"`
	ReserveBytes              string              `json:"reserveBytes"`
	Alerts                    []AlertThresholdDTO `json:"alerts"`
	Timezone                  string              `json:"timezone"`
	ResetDay                  int                 `json:"resetDay"`
	AutoResume                bool                `json:"autoResume"`
	MissingDataProtectEnabled bool                `json:"missingDataProtectEnabled"`
	Enabled                   bool                `json:"enabled"`
	AcceptHistoryGap          bool                `json:"acceptHistoryGap"`
	ConfirmedRiskAction       bool                `json:"confirmedRiskAction"`
}

type PolicyPreviewResponse struct {
	HumanSummary            string   `json:"humanSummary"`
	ConfirmationPrompt      string   `json:"confirmationPrompt,omitempty"`
	RequiresConfirmation    bool     `json:"requiresConfirmation"`
	WillTriggerImmediately  bool     `json:"willTriggerImmediately"`
	ImmediateStopNodeKeys   []string `json:"immediateStopNodeKeys,omitempty"`
	ImmediateStopNodeNames  []string `json:"immediateStopNodeNames,omitempty"`
	CurrentUsedBytes        string   `json:"currentUsedBytes"`
	TriggerLineBytes        string   `json:"triggerLineBytes"`
	HasHistoryGap           bool     `json:"hasHistoryGap"`
	TrackingStartAtUtc      string   `json:"trackingStartAtUtc,omitempty"`
	MissingPowerNodeNames   []string `json:"missingPowerNodeNames,omitempty"`
	BatchPoliciesToGenerate int      `json:"batchPoliciesToGenerate"`
}

type PolicyOverrideRequest struct {
	Action          string `json:"action"` // add_quota | pause_period | resume_period
	AdditionalBytes string `json:"additionalBytes,omitempty"`
	Confirmed       bool   `json:"confirmed"`
}

type ManualAdjustmentRequest struct {
	CoveredStartUtc string `json:"coveredStartUtc"`
	CoveredEndUtc   string `json:"coveredEndUtc"`
	Bytes           string `json:"bytes"`
	Direction       string `json:"direction"`
	Note            string `json:"note"`
}

// --- Dashboard ---

type DashboardResponse struct {
	ProjectID            string        `json:"projectId"`
	ProtectionStatus     string        `json:"protectionStatus"` // healthy | delayed | failed | unknown
	LastCloudTickAtUtc   string        `json:"lastCloudTickAtUtc,omitempty"`
	LastCloudSampleAtUtc string        `json:"lastCloudSampleAtUtc,omitempty"`
	SyncedAtUtc          string        `json:"syncedAtUtc"`
	UniqueEgressBytes    string        `json:"uniqueEgressBytes"`
	UniqueIngressBytes   string        `json:"uniqueIngressBytes"`
	TodayUniqueEgress    string        `json:"todayUniqueEgress"`
	TodayUniqueIngress   string        `json:"todayUniqueIngress"`
	BillingDisclaimer    string        `json:"billingDisclaimer"`
	ShowFreeTierWarning  bool          `json:"showFreeTierWarning"`
	FreeTierWarningText  string        `json:"freeTierWarningText,omitempty"`
	DailySeries          []TrendPoint  `json:"dailySeries"`
	Nodes                []NodeSummary `json:"nodes"`
	Policies             []PolicyDTO   `json:"policies"`
	UnreadAlertCount     int           `json:"unreadAlertCount"`
}

// --- Members & Node Agents ---

type MemberDTO struct {
	RegistrationDeadlineUtc string            `json:"registrationDeadlineUtc,omitempty"`
	MemberID                string            `json:"memberId"`
	DisplayName             string            `json:"displayName"`
	IsOwner                 bool              `json:"isOwner"`
	Status                  string            `json:"status"` // whitelist | pending | paused | quota_locked | expired | blacklisted | revoked
	AllowedNodes            []string          `json:"allowedNodes"`
	DeviceLimit             int               `json:"deviceLimit"`
	DeviceCount             int               `json:"deviceCount"`
	QuotaUnlimited          bool              `json:"quotaUnlimited"`
	QuotaLimitBytes         string            `json:"quotaLimitBytes"`
	QuotaDisplayUnit        string            `json:"quotaDisplayUnit"`
	QuotaDirection          string            `json:"quotaDirection"` // server_tx (default) | both
	QuotaMode               string            `json:"quotaMode"`      // alert_only | auto_pause
	PeriodUsedBytes         string            `json:"periodUsedBytes"`
	PeriodRxBytes           string            `json:"periodRxBytes"`
	PeriodTxBytes           string            `json:"periodTxBytes"`
	ExpiresAtUtc            string            `json:"expiresAtUtc,omitempty"`
	PausedUntilUtc          string            `json:"pausedUntilUtc,omitempty"`
	LastHandshakeAtUtc      string            `json:"lastHandshakeAtUtc,omitempty"`
	ActivityLabel           string            `json:"activityLabel"` // 最近活动 | 暂无近期活动 | 未握手 | 数据未知
	MultiSourceHint         bool              `json:"multiSourceHint"`
	Devices                 []MemberDeviceDTO `json:"devices,omitempty"`
}

type MemberDeviceDTO struct {
	DeviceID           string         `json:"deviceId"`
	MemberID           string         `json:"memberId"`
	Label              string         `json:"label"`
	IsOwner            bool           `json:"isOwner"`
	Status             string         `json:"status"` // active | pending | paused | revoked | blacklisted
	QuotaLimitBytes    string         `json:"quotaLimitBytes,omitempty"`
	PeriodUsedBytes    string         `json:"periodUsedBytes"`
	LastHandshakeAtUtc string         `json:"lastHandshakeAtUtc,omitempty"`
	ActivityLabel      string         `json:"activityLabel"`
	MultiSourceHint    bool           `json:"multiSourceHint"`
	Grants             []PeerGrantDTO `json:"grants"`
}

type PeerGrantDTO struct {
	GrantID           string `json:"grantId"`
	NodeKey           string `json:"nodeKey"`
	NodeAlias         string `json:"nodeAlias"`
	PublicKey         string `json:"publicKey"`
	ShortFingerprint  string `json:"shortFingerprint"`
	TunnelIP          string `json:"tunnelIp"`
	Status            string `json:"status"`    // pending | active | paused | revoked | blacklisted
	SyncState         string `json:"syncState"` // submitted | executing | applied | partial | offline_pending | failed
	PeriodTxBytes     string `json:"periodTxBytes"`
	PeriodRxBytes     string `json:"periodRxBytes"`
	LastHandshakeUtc  string `json:"lastHandshakeUtc,omitempty"`
	AppliedAtUtc      string `json:"appliedAtUtc,omitempty"`
	VerifiedLive      bool   `json:"verifiedLive,omitempty"`
	ConnectedObserved bool   `json:"connectedObserved,omitempty"`
}

type CreateInviteRequest struct {
	MemberID          string   `json:"memberId,omitempty"` // optional when inviting an additional device for existing member
	DisplayName       string   `json:"displayName"`
	AllowedNodes      []string `json:"allowedNodes"`
	DeviceLimit       int      `json:"deviceLimit"`
	QuotaUnlimited    bool     `json:"quotaUnlimited"`
	QuotaLimitBytes   string   `json:"quotaLimitBytes"`
	QuotaDisplayUnit  string   `json:"quotaDisplayUnit"`
	QuotaDirection    string   `json:"quotaDirection"`
	QuotaMode         string   `json:"quotaMode"`
	MemberExpiresUtc  string   `json:"memberExpiresUtc,omitempty"`
	InviteTTLMinutes  int      `json:"inviteTtlMinutes,omitempty"`  // default 10
	Mode              string   `json:"mode,omitempty"`              // "" | "legacy" | "web_clash"
	SupersedePrevious bool     `json:"supersedePrevious,omitempty"` // revoke previous unused invite for same member
}

type InviteDTO struct {
	InviteID         string   `json:"inviteId"`
	InviteCode       string   `json:"inviteCode"`
	Mode             string   `json:"mode,omitempty"` // legacy | web_clash
	Endpoint         string   `json:"endpoint"`
	MemberID         string   `json:"memberId"`
	DisplayName      string   `json:"displayName"`
	AllowedNodes     []string `json:"allowedNodes"`
	Status           string   `json:"status"` // active | submitted | approved | revoked | expired
	ExpiresAtUtc     string   `json:"expiresAtUtc"`
	MemberExpiresUtc string   `json:"memberExpiresUtc,omitempty"`
	QRPayload        string   `json:"qrPayload"`
	ShareURL         string   `json:"shareUrl,omitempty"`  // V1.2 web_clash: https://host/invite#<ticket>
	ShareText        string   `json:"shareText,omitempty"` // V1.2 web_clash ready-to-share message
	SupersededCount  int      `json:"supersededCount,omitempty"`
}

type GuestSubmitKeysRequest struct {
	InviteCode  string              `json:"inviteCode"`
	DeviceLabel string              `json:"deviceLabel"`
	NodeKeys    []GuestNodeKeyEntry `json:"nodeKeys"` // one distinct public key per node
}

type GuestNodeKeyEntry struct {
	NodeKey   string `json:"nodeKey"`
	PublicKey string `json:"publicKey"`
}

type GuestSubmitKeysResponse struct {
	RequestID    string            `json:"requestId"`
	Status       string            `json:"status"` // pending_approval
	Fingerprints map[string]string `json:"fingerprints"`
	PollToken    string            `json:"pollToken"`
	ExpiresAtUtc string            `json:"expiresAtUtc"`
}

type GuestPollResponse struct {
	Status      string                `json:"status"` // pending_approval | approved | rejected | expired
	NodeConfigs []NonSecretPeerConfig `json:"nodeConfigs,omitempty"`
}

type NonSecretPeerConfig struct {
	NodeKey             string `json:"nodeKey"`
	NodeAlias           string `json:"nodeAlias"`
	ServerPublicKey     string `json:"serverPublicKey"`
	EndpointHost        string `json:"endpointHost"`
	EndpointPort        int    `json:"endpointPort"`
	AssignedTunnelIP    string `json:"assignedTunnelIp"`
	DNS                 string `json:"dns"`
	MTU                 int    `json:"mtu"`
	AllowedIPs          string `json:"allowedIps"`
	PersistentKeepalive int    `json:"persistentKeepalive"`
}

type MemberActionRequest struct {
	Action       string   `json:"action"` // approve | kick_device | kick_member | delete_member | pause | unpause | blacklist | unblacklist | remove_whitelist | report_lost_owner_device
	DeviceID     string   `json:"deviceId,omitempty"`
	NodeKeys     []string `json:"nodeKeys,omitempty"`
	PauseMinutes int      `json:"pauseMinutes,omitempty"`
	PauseToCycle bool     `json:"pauseToCycle,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	Confirmed    bool     `json:"confirmed"`
}

type MemberActionResponse struct {
	RevocationID  string            `json:"revocationId,omitempty"`
	OverallStatus string            `json:"overallStatus"` // submitted | executing | applied | partial | offline_pending | failed
	ImpactSummary string            `json:"impactSummary"`
	NodeStatuses  map[string]string `json:"nodeStatuses"`
}

type ClaimObservedPeerRequest struct {
	NodeKey     string `json:"nodeKey"`
	PublicKey   string `json:"publicKey"`
	MemberID    string `json:"memberId,omitempty"`
	DisplayName string `json:"displayName"`
	DeviceLabel string `json:"deviceLabel"`
	IsOwner     bool   `json:"isOwner"`
}

type NodeAgentBootstrapRequest struct {
	NodeKey        string `json:"nodeKey"`
	InterfaceName  string `json:"interfaceName"`  // default "wg0"
	TunnelCIDR     string `json:"tunnelCidr"`     // e.g. "10.66.66.0/24"
	ServerTunnelIP string `json:"serverTunnelIp"` // e.g. "10.66.66.1"
	ListenPort     int    `json:"listenPort"`     // default 51820
	DNS            string `json:"dns"`
	MTU            int    `json:"mtu"`
}

type NodeAgentBootstrapResponse struct {
	BootstrapToken string `json:"bootstrapToken"`
	ExpiresAtUtc   string `json:"expiresAtUtc"`
	InstallCommand string `json:"installCommand"`
}

// --- Node Agent <-> Control Plane Wire Contracts ---

type AgentRegisterRequest struct {
	BootstrapToken  string `json:"bootstrapToken"`
	AgentPublicKey  string `json:"agentPublicKey"` // Base64 Ed25519
	ServerPublicKey string `json:"serverPublicKey"`
	InterfaceName   string `json:"interfaceName"`
	ListenPort      int    `json:"listenPort"`
	AgentVersion    string `json:"agentVersion"`
}

type AgentRegisterResponse struct {
	NodeAgentID string `json:"nodeAgentId"`
	NodeKey     string `json:"nodeKey"`
	Mode        string `json:"mode"` // observe_only | managed
}

type AgentDesiredPeer struct {
	PublicKey        string `json:"publicKey"`
	ShortFingerprint string `json:"shortFingerprint"`
	AllowedIP        string `json:"allowedIp"` // strictly single /32
	IsOwner          bool   `json:"isOwner"`
	ExpiresAtUtc     string `json:"expiresAtUtc,omitempty"`
}

type AgentSyncResponse struct {
	ConfigRevision    int64              `json:"configRevision"`
	Mode              string             `json:"mode"` // observe_only | managed
	InterfaceName     string             `json:"interfaceName"`
	DesiredPeers      []AgentDesiredPeer `json:"desiredPeers"`
	RevokedPublicKeys []string           `json:"revokedPublicKeys"`
	ServerTimeUtc     string             `json:"serverTimeUtc"`
}

type AgentVerifiedPeer struct {
	PublicKey string `json:"publicKey"`
	AllowedIP string `json:"allowedIp"`
}

type AgentAckRequest struct {
	ConfigRevision  int64               `json:"configRevision"`
	AppliedAtUtc    string              `json:"appliedAtUtc"`
	Mode            string              `json:"mode,omitempty"`            // observe_only | managed
	VerifiedPresent []AgentVerifiedPeer `json:"verifiedPresent,omitempty"` // V1.2: live wg dump read-back verified peers
	VerifiedAbsent  []string            `json:"verifiedAbsent,omitempty"`
	Status          string              `json:"status"` // applied | partial | failed
	ErrorMessage    string              `json:"errorMessage,omitempty"`
}

type AgentPeerDelta struct {
	IfaceEpoch       string `json:"ifaceEpoch"`
	PublicKey        string `json:"publicKey"`
	ShortFingerprint string `json:"shortFingerprint"`
	SegmentID        int64  `json:"segmentId"`
	Seq              int64  `json:"seq"`
	SampledAtUtc     string `json:"sampledAtUtc"`
	DeltaRxBytes     string `json:"deltaRxBytes"` // server received (client upload)
	DeltaTxBytes     string `json:"deltaTxBytes"` // server transmitted (client download = default member usage)
	LastHandshakeUtc string `json:"lastHandshakeUtc,omitempty"`
	MultiSourceHint  bool   `json:"multiSourceHint,omitempty"`
	IsFinalBeforeRev bool   `json:"isFinalBeforeRevoke,omitempty"`
}

type AgentObservedPeer struct {
	PublicKey        string `json:"publicKey"`
	ShortFingerprint string `json:"shortFingerprint"`
	AllowedIPs       string `json:"allowedIps"`
	LastHandshakeUtc string `json:"lastHandshakeUtc,omitempty"`
}

type AgentUsageReportRequest struct {
	Queue         *QueueStats         `json:"queue,omitempty"`
	AgentVersion  string              `json:"agentVersion"`
	ReportedAtUtc string              `json:"reportedAtUtc"`
	ObservedPeers []AgentObservedPeer `json:"observedPeers,omitempty"`
	Deltas        []AgentPeerDelta    `json:"deltas"`
}

// --- Audit Events & Notifications & Billing ---

type AuditEventDTO struct {
	EventID      string `json:"eventId"`
	TimestampUtc string `json:"timestampUtc"`
	Category     string `json:"category"` // alert | trigger | power | retry | manual | auth | rollover | member | security
	Severity     string `json:"severity"` // info | warning | critical
	NodeAlias    string `json:"nodeAlias,omitempty"`
	PeriodKey    string `json:"periodKey,omitempty"`
	Direction    string `json:"direction,omitempty"`
	Bytes        string `json:"bytes,omitempty"`
	Action       string `json:"action"`
	Result       string `json:"result"`
	Message      string `json:"message"`
	Read         bool   `json:"read"`
}

type AlertsSummaryResponse struct {
	UnreadCount   int            `json:"unreadCount"`
	LatestUnread  *AuditEventDTO `json:"latestUnread,omitempty"`
	ServerTimeUtc string         `json:"serverTimeUtc"`
}

type NotificationSettingsDTO struct {
	EmailEnabled   bool   `json:"emailEnabled"`
	EmailProvider  string `json:"emailProvider"` // gmail | custom_smtp
	SMTPHost       string `json:"smtpHost"`
	SMTPPort       int    `json:"smtpPort"`
	SMTPUsername   string `json:"smtpUsername"`
	RecipientEmail string `json:"recipientEmail"`
	HasSMTPPass    bool   `json:"hasSmtpPassword"`
	WebhookEnabled bool   `json:"webhookEnabled"`
	WebhookType    string `json:"webhookType,omitempty"` // ntfy | webhook | telegram
	WebhookURL     string `json:"webhookUrl,omitempty"`
}

type UpdateNotificationSettingsRequest struct {
	EmailEnabled   bool   `json:"emailEnabled"`
	EmailProvider  string `json:"emailProvider"` // gmail -> presets smtp.gmail.com:587
	SMTPHost       string `json:"smtpHost"`
	SMTPPort       int    `json:"smtpPort"`
	SMTPUsername   string `json:"smtpUsername"`
	SMTPPassword   string `json:"smtpPassword,omitempty"` // omitted to keep existing secret
	RecipientEmail string `json:"recipientEmail"`
	WebhookEnabled bool   `json:"webhookEnabled"`
	WebhookType    string `json:"webhookType,omitempty"`
	WebhookURL     string `json:"webhookUrl,omitempty"`
	WebhookToken   string `json:"webhookToken,omitempty"`
}

type BillingLinksResponse struct {
	ProjectID         string `json:"projectId"`
	CostReportURL     string `json:"costReportUrl"`
	BudgetsURL        string `json:"budgetsUrl"`
	CreditsURL        string `json:"creditsUrl"`
	Disclaimer        string `json:"disclaimer"`
	BillingDataLinked bool   `json:"billingDataLinked"`
}

type QueueStats struct {
	Pending int64
	Oldest  string
	Failure string
}
