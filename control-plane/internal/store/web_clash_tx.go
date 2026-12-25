package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const (
	WebReviewWindow   = 30 * time.Minute
	WebDeliveryWindow = 15 * time.Minute
)

var (
	ErrWebTicketUnavailable = errors.New("邀请不可用，请联系机主")
	ErrWebAlreadyApproved   = errors.New("该申请已批准，无法拒绝；如需回收权限请直接撤销该设备")
	ErrWebNotPending        = errors.New("该申请已不再处于待审核状态")
	ErrWebDuplicatePubKey   = errors.New("WireGuard 公钥已被占用或已作废，请重新发起申请")
	ErrWebDeviceLimit       = errors.New("设备名额已满，请机主处理")
	ErrWebPermissionChanged = errors.New("成员权限在申请前已变更，请联系机主重新发放邀请")
)

type SubmitWebAppOp struct {
	TicketHash      string
	NewRequestID    string
	ClientRequestID string
	PollTokenHash   string
	RequestDigest   string
	DeviceLabel     string
	Platform        string
	NodeKeys        map[string]string // resolved nodeKey -> publicKey
	NodeRefs        map[string]string // opaque nodeRef -> nodeKey
	Fingerprints    map[string]string // nodeKey -> shortFingerprint
	Now             time.Time
}

type SubmitWebAppState struct {
	Invite          Invite
	Member          Member
	ExistingDevices []MemberDevice
	ExistingGrants  []PeerGrant
	OwnerRequests   []PendingGuestRequest
	ExistingApp     *PendingGuestRequest // populated if Invite.ApplicationID != ""
	Result          PendingGuestRequest
	IdempotentHit   bool
}

// Apply atomically validates ticket, member status, 10-minute registration window,
// device limit, public key uniqueness, and 8-digit owner-scoped verify code uniqueness,
// while supporting cross-instance lost-response idempotent recovery (C02, C03, C04).
func (s *SubmitWebAppState) Apply(op SubmitWebAppOp) error {
	inv := &s.Invite
	if inv.InviteID == "" || inv.Mode != "web_clash" || inv.TicketHash != op.TicketHash {
		return ErrWebTicketUnavailable
	}

	// Idempotent recovery on lost response: same (ticket, clientRequestId, pollTokenHash, requestDigest)
	if inv.Status == "submitted" && s.ExistingApp != nil && s.ExistingApp.RequestID != "" {
		app := s.ExistingApp
		if op.ClientRequestID != "" &&
			app.ClientRequestID == op.ClientRequestID &&
			app.PollToken == op.PollTokenHash &&
			app.RequestDigest == op.RequestDigest &&
			app.Status == "pending_approval" &&
			op.Now.Before(app.ExpiresAtUtc) {
			s.Result = *app
			s.IdempotentHit = true
			return nil
		}
		return ErrWebTicketUnavailable
	}

	if inv.Status != "active" || !op.Now.Before(inv.ExpiresAtUtc) {
		return ErrWebTicketUnavailable
	}

	m := s.Member
	if m.MemberID == "" || m.Status == "deleted" || m.Blacklisted {
		return ErrWebTicketUnavailable
	}
	if !m.ExpiresAtUtc.IsZero() && !op.Now.Before(m.ExpiresAtUtc) {
		return ErrWebTicketUnavailable
	}
	// Enforce 10-minute registration deadline for newly created pending members (C03)
	if deadline := m.RegistrationDeadline(); !deadline.IsZero() && !op.Now.Before(deadline) {
		return ErrWebTicketUnavailable
	}
	if inv.PermissionVersion > 0 && m.PermissionVersion > 0 && m.PermissionVersion != inv.PermissionVersion {
		return ErrWebPermissionChanged
	}

	// Device limit check
	activeDevs := 0
	for _, d := range s.ExistingDevices {
		if d.Status == "active" || d.Status == "pending" || d.Status == "paused" {
			activeDevs++
		}
	}
	if m.DeviceLimit > 0 && activeDevs >= m.DeviceLimit {
		return ErrWebDeviceLimit
	}

	// Ensure no public key collides with any existing/revoked grant or active pending request
	usedKeys := make(map[string]bool, len(s.ExistingGrants))
	for _, g := range s.ExistingGrants {
		usedKeys[g.PublicKey] = true
	}
	usedCodes := make(map[string]bool)
	for _, r := range s.OwnerRequests {
		if r.ReviewPending(op.Now) {
			if r.VerifyCode != "" {
				usedCodes[r.VerifyCode] = true
			}
			for _, pk := range r.NodeKeys {
				usedKeys[pk] = true
			}
		}
	}
	for _, pk := range op.NodeKeys {
		if usedKeys[pk] {
			return ErrWebDuplicatePubKey
		}
	}

	verifyCode, err := generateUnique8DigitCode(usedCodes)
	if err != nil {
		return err
	}

	permVer := m.PermissionVersion
	if permVer <= 0 {
		permVer = 1
	}
	req := PendingGuestRequest{
		RequestID:         op.NewRequestID,
		OwnerID:           inv.OwnerID,
		Mode:              "web_clash",
		InviteID:          inv.InviteID,
		MemberID:          inv.MemberID,
		DeviceLabel:       op.DeviceLabel,
		Platform:          op.Platform,
		NodeKeys:          op.NodeKeys,
		NodeRefs:          op.NodeRefs,
		Fingerprints:      op.Fingerprints,
		PollToken:         op.PollTokenHash,
		VerifyCode:        verifyCode,
		ClientRequestID:   op.ClientRequestID,
		RequestDigest:     op.RequestDigest,
		RequestVersion:    1,
		PermissionVersion: permVer,
		Status:            "pending_approval",
		ExpiresAtUtc:      op.Now.Add(WebReviewWindow),
		CreatedAt:         op.Now,
	}

	inv.Status = "submitted"
	inv.ApplicationID = req.RequestID
	s.Result = req
	return nil
}

type RejectWebAppOp struct {
	OwnerID         string
	RequestID       string
	ExpectedVersion int64
	Reason          string
	Actor           string
	EventID         string
	Now             time.Time
}

type CancelWebAppOp struct {
	RequestID     string
	PollTokenHash string
	Now           time.Time
}

func ApplyRejectWebApp(req *PendingGuestRequest, inv *Invite, op RejectWebAppOp) (AuditEvent, error) {
	if req.RequestID == "" || req.OwnerID != op.OwnerID {
		return AuditEvent{}, ErrNotFound
	}
	if req.Status == "approved" || req.Status == "partial_failed" {
		return AuditEvent{}, ErrWebAlreadyApproved
	}
	if req.Status != "pending_approval" {
		return AuditEvent{}, ErrWebNotPending
	}
	if op.ExpectedVersion > 0 && req.RequestVersion > 0 && req.RequestVersion != op.ExpectedVersion {
		return AuditEvent{}, ErrVersionConflict
	}
	req.Status = "rejected"
	req.RequestVersion++
	req.CancelReason = op.Reason
	req.ApprovedCfgs = nil
	req.NodeDelivery = nil
	req.DeliveryExpiresAtUtc = time.Time{}
	if inv != nil && inv.InviteID != "" && inv.Status != "revoked" {
		inv.Status = "revoked"
	}
	reasonText := op.Reason
	if reasonText == "" {
		reasonText = "owner_rejected"
	}
	ev := AuditEvent{
		EventID:      op.EventID,
		OwnerID:      op.OwnerID,
		TimestampUtc: op.Now,
		Category:     "member",
		Severity:     "info",
		Action:       "web_application_rejected",
		Result:       reasonText,
		Message:      fmt.Sprintf("已拒绝设备申请「%s」（原因：%s），成员未被拉黑", req.DeviceLabel, reasonText),
	}
	return ev, nil
}

func ApplyCancelWebApp(req *PendingGuestRequest, inv *Invite, op CancelWebAppOp) error {
	if req.RequestID == "" {
		return ErrNotFound
	}
	if req.PollToken == "" || req.PollToken != op.PollTokenHash {
		return ErrUnauthorized
	}
	if req.Status != "pending_approval" {
		return ErrWebNotPending
	}
	req.Status = "cancelled"
	req.RequestVersion++
	req.CancelReason = "cancelled_by_guest"
	req.DeliveryExpiresAtUtc = time.Time{}
	if inv != nil && inv.InviteID != "" && inv.Status != "revoked" {
		inv.Status = "revoked"
	}
	return nil
}

func generateUnique8DigitCode(used map[string]bool) (string, error) {
	max := big.NewInt(100000000)
	for i := 0; i < 64; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		code := fmt.Sprintf("%08d", n.Int64())
		if !used[code] {
			return code, nil
		}
	}
	return "", errors.New("failed to allocate unique 8-digit verification code")
}
