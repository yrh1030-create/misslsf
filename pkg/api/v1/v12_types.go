package v1

// V1.2 Incremental Contracts — Owner-Verified Browser Clash Onboarding (PRD v1.2).
// All V1 endpoints remain strictly backward-compatible.

const APIVersionV12 = "1.2.0"

// --- Guest V2 Public/Session Contracts (/guest/v2/*) ---

type GuestV2PreviewRequest struct {
	Ticket string `json:"ticket"`
}

// GuestV2NodeOption exposes ONLY sanitized regional aliases and opaque nodeRef IDs (zero projectId/zone/vmName!).
type GuestV2NodeOption struct {
	NodeRef string `json:"nodeRef"`
	Alias   string `json:"alias"`
	Status  string `json:"status"` // ready_for_apply | read_only | offline | stopped | limited
	Reason  string `json:"reason,omitempty"`
}

type GuestV2PreviewResponse struct {
	ServiceHost        string              `json:"serviceHost"`
	DisplayName        string              `json:"displayName"`
	QuotaSummary       string              `json:"quotaSummary"`
	DeviceLimit        int                 `json:"deviceLimit"`
	MemberExpiresUtc   string              `json:"memberExpiresUtc,omitempty"`
	InviteExpiresAtUtc string              `json:"inviteExpiresAtUtc"`
	ServerTimeUtc      string              `json:"serverTimeUtc"`
	Nodes              []GuestV2NodeOption `json:"nodes"`
}

type GuestV2NodeKeyInput struct {
	NodeRef   string `json:"nodeRef"`
	PublicKey string `json:"publicKey"`
}

type GuestV2ApplicationRequest struct {
	Ticket          string                `json:"ticket"`
	ClientRequestID string                `json:"clientRequestId"`
	PollTokenHash   string                `json:"pollTokenHash"` // hex SHA-256 of client-generated high-entropy pollToken
	DeviceLabel     string                `json:"deviceLabel"`
	Platform        string                `json:"platform"` // android | windows | macos | ios | linux | unknown
	NodeKeys        []GuestV2NodeKeyInput `json:"nodeKeys"`
}

type WebNodeProgressDTO struct {
	AppliedRevision   int64  `json:"appliedRevision,omitempty"`
	RequiredRevision  int64  `json:"requiredRevision,omitempty"`
	NodeRef           string `json:"nodeRef"`
	NodeKey           string `json:"nodeKey,omitempty"` // populated ONLY on owner-authenticated endpoints
	NodeAlias         string `json:"nodeAlias"`
	GrantID           string `json:"grantId,omitempty"`
	ShortFingerprint  string `json:"shortFingerprint"`
	Status            string `json:"status"` // pending_approval | preparing | ready | offline | read_only | agent_upgrade_required | failed | revoked
	Reason            string `json:"reason,omitempty"`
	AppliedAtUtc      string `json:"appliedAtUtc,omitempty"`
	LastHandshakeUtc  string `json:"lastHandshakeUtc,omitempty"`
	ConnectedObserved bool   `json:"connectedObserved"`
	CanRetry          bool   `json:"canRetry,omitempty"`
}

type GuestV2ApplicationResponse struct {
	ApplicationID      string               `json:"applicationId"`
	Status             string               `json:"status"` // pending_approval
	VerifyCode         string               `json:"verifyCode"`
	VerifyCodeDisplay  string               `json:"verifyCodeDisplay"` // e.g. "4821 7360"
	ReviewExpiresAtUtc string               `json:"reviewExpiresAtUtc"`
	ServerTimeUtc      string               `json:"serverTimeUtc"`
	Nodes              []WebNodeProgressDTO `json:"nodes"`
}

type GuestV2PollResponse struct {
	ApplicationID        string               `json:"applicationId"`
	Status               string               `json:"status"` // pending_approval | approved_syncing | partial_ready | ready | delivery_expired | rejected | cancelled | expired | revoked
	VerifyCode           string               `json:"verifyCode,omitempty"`
	VerifyCodeDisplay    string               `json:"verifyCodeDisplay,omitempty"`
	DeviceLabel          string               `json:"deviceLabel"`
	Platform             string               `json:"platform"`
	RequestVersion       int64                `json:"requestVersion"`
	PermissionVersion    int64                `json:"permissionVersion"`
	ReviewExpiresAtUtc   string               `json:"reviewExpiresAtUtc,omitempty"`
	DeliveryExpiresAtUtc string               `json:"deliveryExpiresAtUtc,omitempty"`
	MemberExpiresUtc     string               `json:"memberExpiresUtc,omitempty"`
	ServerTimeUtc        string               `json:"serverTimeUtc"`
	Nodes                []WebNodeProgressDTO `json:"nodes"`
	CanPreparePartial    bool                 `json:"canPreparePartial"`
	CanPrepareAll        bool                 `json:"canPrepareAll"`
	RecoveryHint         string               `json:"recoveryHint,omitempty"`
}

type GuestV2PrepareRequest struct {
	SelectedNodeRefs          []string `json:"selectedNodeRefs,omitempty"` // empty -> all currently ready nodes
	ExpectedRequestVersion    int64    `json:"expectedRequestVersion,omitempty"`
	ExpectedPermissionVersion int64    `json:"expectedPermissionVersion,omitempty"`
}

type GuestV2PreparedNode struct {
	NodeRef                 string `json:"nodeRef"`
	NodeAlias               string `json:"nodeAlias"`
	ExpectedClientPublicKey string `json:"expectedClientPublicKey"`
	ServerPublicKey         string `json:"serverPublicKey"`
	EndpointHost            string `json:"endpointHost"`
	EndpointPort            int    `json:"endpointPort"`
	AssignedTunnelIP        string `json:"assignedTunnelIp"`
	DNS                     string `json:"dns"`
	MTU                     int    `json:"mtu"`
	AllowedIPs              string `json:"allowedIps"`
	PersistentKeepalive     int    `json:"persistentKeepalive"`
	GrantVersion            int64  `json:"grantVersion"`
}

type GuestV2PrepareResponse struct {
	ApplicationID        string                `json:"applicationId"`
	ConfigVersion        int64                 `json:"configVersion"`
	SuggestedFilename    string                `json:"suggestedFilename"`
	DeviceLabel          string                `json:"deviceLabel"`
	DeliveryExpiresAtUtc string                `json:"deliveryExpiresAtUtc"`
	ServerTimeUtc        string                `json:"serverTimeUtc"`
	Nodes                []GuestV2PreparedNode `json:"nodes"`
}

type GuestV2DeliveryEventRequest struct {
	Action     string `json:"action"` // share_requested | share_succeeded | share_cancelled | download_triggered | fallback_download
	Platform   string `json:"platform,omitempty"`
	Tier       string `json:"tier,omitempty"` // A | B
	ClientHint string `json:"clientHint,omitempty"`
}

// --- Owner V1.2 Management Extensions ---

type OwnerGuestRequestDTO struct {
	RequestID            string               `json:"requestId"`
	InviteID             string               `json:"inviteId,omitempty"`
	Mode                 string               `json:"mode"` // legacy | web_clash | device_binding
	MemberID             string               `json:"memberId"`
	MemberName           string               `json:"memberName"`
	DeviceLabel          string               `json:"deviceLabel"`
	Platform             string               `json:"platform,omitempty"`
	VerifyCode           string               `json:"verifyCode,omitempty"`
	VerifyCodeDisplay    string               `json:"verifyCodeDisplay,omitempty"`
	RequestVersion       int64                `json:"requestVersion"`
	PermissionVersion    int64                `json:"permissionVersion"`
	QuotaSummary         string               `json:"quotaSummary,omitempty"`
	MemberExpiresUtc     string               `json:"memberExpiresUtc,omitempty"`
	ExpiresAtUtc         string               `json:"expiresAtUtc,omitempty"` // V1.1.1 backward-compat alias for reviewExpiresAtUtc
	ReviewExpiresAtUtc   string               `json:"reviewExpiresAtUtc,omitempty"`
	DeliveryExpiresAtUtc string               `json:"deliveryExpiresAtUtc,omitempty"`
	ApprovedDeviceID     string               `json:"approvedDeviceId,omitempty"`
	Fingerprints         map[string]string    `json:"fingerprints"`
	NodeAliases          map[string]string    `json:"nodeAliases,omitempty"`
	Status               string               `json:"status"`
	CreatedAt            string               `json:"createdAt"`
	Nodes                []WebNodeProgressDTO `json:"nodes,omitempty"`
}

type ApproveGuestRequestV12 struct {
	VerifiedCodeConfirmed     bool  `json:"verifiedCodeConfirmed"`
	ExpectedRequestVersion    int64 `json:"expectedRequestVersion"`
	ExpectedPermissionVersion int64 `json:"expectedPermissionVersion"`
}

type RejectGuestRequestV12 struct {
	ExpectedRequestVersion int64  `json:"expectedRequestVersion"`
	Reason                 string `json:"reason,omitempty"` // code_mismatch | wrong_person | scope_changed | cancelled_by_owner
}

type WebClashToggleRequest struct {
	Enabled bool `json:"enabled"`
}
