package v1

const APIVersionV13 = "1.3.2"
const DeviceCodeV3 = "device_code_v3"

type IssueDeviceCode struct {
	CreateInviteRequest
	Purpose    string `json:"purpose"`
	ReplaceID  string `json:"replaceId,omitempty"`
	DeviceNote string `json:"deviceNote,omitempty"`
}
type DeviceCodeDTO struct {
	InviteID    string   `json:"inviteId"`
	Code        string   `json:"code,omitempty"`
	Tail        string   `json:"tail"`
	JoinURL     string   `json:"joinUrl"`
	MemberID    string   `json:"memberId"`
	DisplayName string   `json:"displayName"`
	Purpose     string   `json:"purpose"`
	DeviceID    string   `json:"deviceId,omitempty"`
	ExpiresAt   string   `json:"expiresAtUtc"`
	Status      string   `json:"status"`
	Scope       []string `json:"scope"`
	Summary     string   `json:"summary"`
	Reason      string   `json:"reason,omitempty"`
}
type RedeemDeviceCode struct {
	Code            string                `json:"code"`
	Preview         string                `json:"preview"`
	ClientRequestID string                `json:"clientRequestId"`
	Platform        string                `json:"platform"`
	NodeKeys        []GuestV2NodeKeyInput `json:"nodeKeys"`
}
type DevicePreview struct {
	GuestV2PreviewResponse
	Preview string `json:"preview"`
}
