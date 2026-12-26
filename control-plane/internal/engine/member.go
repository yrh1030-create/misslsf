package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/period"
	"github.com/misslsf/misslsf/pkg/units"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

var (
	ErrMemberBlacklisted   = errors.New("member is blacklisted and cannot be bound")
	ErrOwnerProtected      = errors.New("owner device cannot be kicked or blacklisted via normal flow; use report_lost_owner_device")
	ErrDuplicatePublicKey  = errors.New("WireGuard public key already belongs to another grant or revoked key")
	ErrInviteInvalid       = errors.New("invite is invalid, expired, or revoked")
	ErrDeviceLimitExceeded = errors.New("member device limit exceeded")
	ErrNodeNotAllowed      = errors.New("requested node is not permitted by invite")
	ErrAgentNotInstalled   = errors.New("node agent is not installed on target node")
)

const (
	AgentOnlineTimeout       = 45 * time.Second
	RecentHandshakeThreshold = 5 * time.Minute
	IdleHandshakeThreshold   = 24 * time.Hour
)

// MemberEngine implements PRD §4 (member lifecycle, invite/guest key approval,
// observe-first adoption, whitelist/blacklist/kick/pause, personal quota, and agent sync).
type MemberEngine struct {
	repo     store.Repository
	notifier *notify.Dispatcher
	nowFunc  func() time.Time
	mu       sync.Mutex // Serializes transactional IP allocation & revision bumps per control plane
}

func NewMemberEngine(repo store.Repository, notifier *notify.Dispatcher) *MemberEngine {
	return &MemberEngine{
		repo:     repo,
		notifier: notifier,
		nowFunc:  func() time.Time { return time.Now().UTC() },
	}
}

func (e *MemberEngine) WithClock(fn func() time.Time) {
	if fn != nil {
		e.nowFunc = fn
	}
}

// CreateNodeBootstrap generates a 10-minute single-use token to onboard misslsf-agent on a Debian VM.
func (e *MemberEngine) CreateNodeBootstrap(ctx context.Context, ownerID, endpoint string, req apiv1.NodeAgentBootstrapRequest) (apiv1.NodeAgentBootstrapResponse, error) {
	nd, err := e.repo.GetNode(ctx, ownerID, req.NodeKey)
	if err != nil {
		return apiv1.NodeAgentBootstrapResponse{}, err
	}
	iface := req.InterfaceName
	if iface == "" {
		iface = "wg0"
	}
	cidr := req.TunnelCIDR
	if cidr == "" {
		cidr = "10.66.66.0/24"
	}
	srvIP := req.ServerTunnelIP
	if srvIP == "" {
		srvIP = "10.66.66.1"
	}
	port := req.ListenPort
	if port <= 0 {
		port = 51820
	}
	dns := req.DNS
	if dns == "" {
		dns = "1.1.1.1"
	}
	mtu := req.MTU
	if mtu <= 0 {
		mtu = 1420
	}

	now := e.nowFunc()
	tok := "nb_" + auth.RandomHex(24)
	exp := now.Add(10 * time.Minute)
	wgCfg := store.NodeWireGuardConfig{
		InterfaceName:       iface,
		ListenPort:          port,
		TunnelCIDR:          cidr,
		ServerTunnelIP:      srvIP,
		DNS:                 dns,
		MTU:                 mtu,
		DefaultAllowedIPs:   "0.0.0.0/0, ::/0",
		PersistentKeepalive: 25,
	}
	err = e.repo.SaveNodeBootstrapToken(ctx, store.NodeBootstrapToken{
		Token:        tok,
		OwnerID:      ownerID,
		NodeKey:      nd.NodeKey,
		WGConfig:     wgCfg,
		ExpiresAtUtc: exp,
		CreatedAt:    now,
	})
	if err != nil {
		return apiv1.NodeAgentBootstrapResponse{}, err
	}
	cmd := fmt.Sprintf("sudo ./agent-install.sh --endpoint %s --bootstrap-token %s --iface %s", strings.TrimRight(endpoint, "/"), tok, iface)
	return apiv1.NodeAgentBootstrapResponse{
		BootstrapToken: tok,
		ExpiresAtUtc:   exp.Format(time.RFC3339),
		InstallCommand: cmd,
	}, nil
}

// RegisterNodeAgent consumes a bootstrap token and registers the node's Ed25519 identity
// in non-destructive observe_only mode first (PRD §4.2 item 5).
func (e *MemberEngine) RegisterNodeAgent(ctx context.Context, req apiv1.AgentRegisterRequest) (apiv1.AgentRegisterResponse, error) {
	now := e.nowFunc()
	if _, err := wireguard.ValidatePublicKey(req.ServerPublicKey); err != nil {
		return apiv1.AgentRegisterResponse{}, fmt.Errorf("invalid WireGuard server public key: %w", err)
	}
	if strings.TrimSpace(req.AgentPublicKey) == "" {
		return apiv1.AgentRegisterResponse{}, errors.New("agentPublicKey required")
	}

	bt, err := e.repo.ConsumeNodeBootstrapToken(ctx, req.BootstrapToken, now)
	if err != nil {
		return apiv1.AgentRegisterResponse{}, auth.ErrUnauthenticated
	}

	nd, err := e.repo.GetNode(ctx, bt.OwnerID, bt.NodeKey)
	if err != nil {
		return apiv1.AgentRegisterResponse{}, err
	}
	wgCfg := bt.WGConfig
	wgCfg.ServerPublicKey = req.ServerPublicKey
	if req.InterfaceName != "" {
		wgCfg.InterfaceName = req.InterfaceName
	}
	if req.ListenPort > 0 {
		wgCfg.ListenPort = req.ListenPort
	}
	nd.WGConfig = &wgCfg
	nd.UpdatedAt = now
	_ = e.repo.SaveNode(ctx, nd)

	// Revoke any previous agent on the same node
	if old, err := e.repo.GetNodeAgentByNodeKey(ctx, bt.OwnerID, bt.NodeKey); err == nil {
		old.Revoked = true
		old.UpdatedAt = now
		_ = e.repo.SaveNodeAgent(ctx, old)
	}

	ag := store.NodeAgent{
		NodeAgentID:     "nag_" + auth.RandomHex(12),
		OwnerID:         bt.OwnerID,
		NodeKey:         bt.NodeKey,
		AgentPublicKey:  strings.TrimSpace(req.AgentPublicKey),
		Mode:            "observe_only", // Non-destructive until owner claims legacy peers & activates strict whitelist!
		ConfigRevision:  1,
		AppliedRevision: 0,
		AgentVersion:    req.AgentVersion,
		LastHeartbeatAt: now,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := e.repo.SaveNodeAgent(ctx, ag); err != nil {
		return apiv1.AgentRegisterResponse{}, err
	}
	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      bt.OwnerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "info",
		NodeAlias:    displayAlias(nd),
		Action:       "node_agent_registered",
		Result:       "observe_only",
		Message:      fmt.Sprintf("节点 %s 管理程序已接入（当前为只读认领模式，不会清空既有 WireGuard 配置）", displayAlias(nd)),
	})
	return apiv1.AgentRegisterResponse{
		NodeAgentID: ag.NodeAgentID,
		NodeKey:     ag.NodeKey,
		Mode:        ag.Mode,
	}, nil
}

// ClaimObservedPeer assigns an existing discovered WireGuard peer to the owner or a member (PRD §4.2 item 5).
func (e *MemberEngine) ClaimObservedPeer(ctx context.Context, ownerID string, req apiv1.ClaimObservedPeerRequest) (store.PeerGrant, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	fp, err := wireguard.ShortFingerprint(req.PublicKey)
	if err != nil {
		return store.PeerGrant{}, err
	}
	if _, err := e.repo.FindPeerGrantByPublicKey(ctx, ownerID, req.PublicKey); err == nil {
		return store.PeerGrant{}, ErrDuplicatePublicKey
	}

	nd, err := e.repo.GetNode(ctx, ownerID, req.NodeKey)
	if err != nil {
		return store.PeerGrant{}, err
	}

	// Find observed peer metadata to preserve its existing tunnel IP
	observed, _ := e.repo.ListObservedPeers(ctx, ownerID, req.NodeKey)
	var tunnelIP string
	var matchedObserved *store.ObservedPeer
	for i := range observed {
		if observed[i].PublicKey == req.PublicKey {
			cp := observed[i]
			matchedObserved = &cp
			tunnelIP = strings.Split(strings.TrimSpace(cp.AllowedIPs), ",")[0]
			break
		}
	}
	if tunnelIP == "" && nd.WGConfig != nil {
		tunnelIP, err = e.allocateTunnelIPLocked(ctx, ownerID, nd)
		if err != nil {
			return store.PeerGrant{}, err
		}
	}

	// Create or reuse member (V1.1 §3.1: enforce single canonical OWNER profile per management space!)
	var mem store.Member
	if req.IsOwner && req.MemberID == "" {
		mem, err = e.EnsureSingleOwnerLocked(ctx, ownerID, now)
		if err != nil {
			return store.PeerGrant{}, err
		}
		if !containsStr(mem.AllowedNodes, req.NodeKey) {
			mem.AllowedNodes = append(mem.AllowedNodes, req.NodeKey)
			mem.UpdatedAt = now
			_ = e.repo.SaveMember(ctx, mem)
		}
	} else if req.MemberID != "" {
		mem, err = e.repo.GetMember(ctx, ownerID, req.MemberID)
		if err != nil {
			return store.PeerGrant{}, err
		}
		if !containsStr(mem.AllowedNodes, req.NodeKey) {
			mem.AllowedNodes = append(mem.AllowedNodes, req.NodeKey)
			mem.UpdatedAt = now
			_ = e.repo.SaveMember(ctx, mem)
		}
	} else {
		mem = store.Member{
			MemberID:         "mem_" + auth.RandomHex(10),
			OwnerID:          ownerID,
			DisplayName:      strings.TrimSpace(req.DisplayName),
			IsOwner:          req.IsOwner,
			Status:           "whitelist",
			AllowedNodes:     []string{req.NodeKey},
			DeviceLimit:      5,
			QuotaUnlimited:   true,
			QuotaDisplayUnit: "GB",
			QuotaDirection:   "server_tx",
			QuotaMode:        "alert_only",
			QuotaTimezone:    period.DefaultGCPTimezone,
			QuotaResetDay:    1,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := e.repo.SaveMember(ctx, mem); err != nil {
			return store.PeerGrant{}, err
		}
	}

	dev := store.MemberDevice{
		DeviceID:  "mdev_" + auth.RandomHex(10),
		OwnerID:   ownerID,
		MemberID:  mem.MemberID,
		Label:     strings.TrimSpace(req.DeviceLabel),
		IsOwner:   mem.IsOwner || req.IsOwner,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := e.repo.SaveMemberDevice(ctx, dev); err != nil {
		return store.PeerGrant{}, err
	}

	grant := store.PeerGrant{
		GrantID:          "gr_" + auth.RandomHex(10),
		OwnerID:          ownerID,
		MemberID:         mem.MemberID,
		DeviceID:         dev.DeviceID,
		NodeKey:          req.NodeKey,
		PublicKey:        req.PublicKey,
		ShortFingerprint: fp,
		TunnelIP:         strings.TrimSpace(tunnelIP),
		IsOwner:          dev.IsOwner,
		Status:           "active",
		SyncState:        "applied",
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := e.repo.SavePeerGrant(ctx, grant); err != nil {
		return store.PeerGrant{}, err
	}
	if matchedObserved != nil {
		matchedObserved.Claimed = true
		_ = e.repo.UpsertObservedPeer(ctx, *matchedObserved)
	}
	_ = e.bumpNodeRevisionLocked(ctx, ownerID, req.NodeKey, now)
	return grant, nil
}

// EnableStrictWhitelist transitions a node's agent from observe_only to managed mode after owner confirms.
func (e *MemberEngine) EnableStrictWhitelist(ctx context.Context, ownerID, nodeKey string, confirmed bool) (store.NodeAgent, error) {
	if !confirmed {
		return store.NodeAgent{}, ErrConfirmRequired
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	ag, err := e.repo.GetNodeAgentByNodeKey(ctx, ownerID, nodeKey)
	if err != nil {
		return store.NodeAgent{}, ErrAgentNotInstalled
	}
	now := e.nowFunc()
	ag.Mode = "managed"
	ag.ConfigRevision++
	ag.UpdatedAt = now
	if err := e.repo.SaveNodeAgent(ctx, ag); err != nil {
		return store.NodeAgent{}, err
	}
	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "warning",
		Action:       "strict_whitelist_enabled",
		Result:       "succeeded",
		Message:      fmt.Sprintf("节点 %s 已切换为严格白名单托管模式 (revision %d)", nodeKey, ag.ConfigRevision),
	})
	return ag, nil
}

// CreateInvite creates a 10-minute single-use invitation for a new or existing member (PRD §4.2 item 1).
func (e *MemberEngine) CreateInvite(ctx context.Context, ownerID, endpoint string, req apiv1.CreateInviteRequest) (apiv1.InviteDTO, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	if len(req.AllowedNodes) == 0 {
		return apiv1.InviteDTO{}, errors.New("at least one allowed node must be selected")
	}
	for _, nk := range req.AllowedNodes {
		if _, err := e.repo.GetNode(ctx, ownerID, nk); err != nil {
			return apiv1.InviteDTO{}, fmt.Errorf("node %s not found", nk)
		}
	}

	var mem store.Member
	if req.MemberID != "" {
		var err error
		mem, err = e.repo.GetMember(ctx, ownerID, req.MemberID)
		if err != nil {
			return apiv1.InviteDTO{}, err
		}
		if mem.Blacklisted {
			return apiv1.InviteDTO{}, ErrMemberBlacklisted
		}
	} else {
		var quotaBytes int64
		if !req.QuotaUnlimited && req.QuotaLimitBytes != "" {
			var err error
			quotaBytes, err = units.ParseBytesString(req.QuotaLimitBytes)
			if err != nil {
				return apiv1.InviteDTO{}, err
			}
		}
		devLimit := req.DeviceLimit
		if devLimit <= 0 {
			devLimit = 2
		}
		dir := req.QuotaDirection
		if dir == "" {
			dir = "server_tx"
		}
		mode := req.QuotaMode
		if mode == "" {
			mode = "auto_pause"
		}
		dispUnit := req.QuotaDisplayUnit
		if dispUnit == "" {
			dispUnit = "GB"
		}
		var expAt time.Time
		if req.MemberExpiresUtc != "" {
			if t, err := time.Parse(time.RFC3339, req.MemberExpiresUtc); err == nil {
				expAt = t.UTC()
			}
		}
		mem = store.Member{
			MemberID:          "mem_" + auth.RandomHex(10),
			OwnerID:           ownerID,
			DisplayName:       strings.TrimSpace(req.DisplayName),
			IsOwner:           false,
			Status:            "pending",
			AllowedNodes:      append([]string{}, req.AllowedNodes...),
			DeviceLimit:       devLimit,
			QuotaUnlimited:    req.QuotaUnlimited,
			QuotaLimitBytes:   quotaBytes,
			QuotaDisplayUnit:  dispUnit,
			QuotaDirection:    dir,
			QuotaMode:         mode,
			QuotaTimezone:     period.DefaultGCPTimezone,
			QuotaResetDay:     1,
			PermissionVersion: 1,
			ExpiresAtUtc:      expAt,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := e.repo.SaveMember(ctx, mem); err != nil {
			return apiv1.InviteDTO{}, err
		}
	}

	ttl := req.InviteTTLMinutes
	if ttl <= 0 {
		ttl = 10
	}
	inv := store.Invite{
		InviteID:         "inv_" + auth.RandomHex(10),
		InviteCode:       "INV-" + strings.ToUpper(auth.RandomHex(8)),
		OwnerID:          ownerID,
		MemberID:         mem.MemberID,
		DisplayName:      mem.DisplayName,
		AllowedNodes:     append([]string{}, req.AllowedNodes...),
		DeviceLimit:      mem.DeviceLimit,
		QuotaUnlimited:   mem.QuotaUnlimited,
		QuotaLimitBytes:  mem.QuotaLimitBytes,
		QuotaDisplayUnit: mem.QuotaDisplayUnit,
		QuotaDirection:   mem.QuotaDirection,
		QuotaMode:        mem.QuotaMode,
		MemberExpiresUtc: mem.ExpiresAtUtc,
		Status:           "active",
		ExpiresAtUtc:     now.Add(time.Duration(ttl) * time.Minute),
		CreatedAt:        now,
	}
	if deadline := mem.RegistrationDeadline(); !deadline.IsZero() {
		if !now.Before(deadline) {
			return apiv1.InviteDTO{}, ErrInviteInvalid
		}
		if deadline.Before(inv.ExpiresAtUtc) {
			inv.ExpiresAtUtc = deadline
		}
	}
	if err := e.repo.SaveInvite(ctx, inv); err != nil {
		return apiv1.InviteDTO{}, err
	}
	qr := fmt.Sprintf(`{"v":1,"type":"invite","endpoint":%q,"inviteCode":%q,"nodes":%q}`,
		strings.TrimRight(endpoint, "/"), inv.InviteCode, strings.Join(inv.AllowedNodes, ","))
	return apiv1.InviteDTO{
		InviteID:     inv.InviteID,
		InviteCode:   inv.InviteCode,
		Endpoint:     strings.TrimRight(endpoint, "/"),
		MemberID:     inv.MemberID,
		DisplayName:  inv.DisplayName,
		AllowedNodes: inv.AllowedNodes,
		Status:       inv.Status,
		ExpiresAtUtc: inv.ExpiresAtUtc.Format(time.RFC3339),
		QRPayload:    qr,
	}, nil
}

// SubmitGuestKeys accepts client-generated public keys (NEVER private keys) for owner approval (PRD §4.2 item 2, A22).
func (e *MemberEngine) SubmitGuestKeys(ctx context.Context, req apiv1.GuestSubmitKeysRequest) (apiv1.GuestSubmitKeysResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	inv, err := e.repo.GetInviteByCode(ctx, strings.TrimSpace(req.InviteCode))
	if err != nil || inv.Mode == "device_code_v3" || inv.Mode == "web_clash" {
		return apiv1.GuestSubmitKeysResponse{}, ErrInviteInvalid
	}
	if inv.Status != "active" || !now.Before(inv.ExpiresAtUtc) {
		_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      "ev_" + auth.RandomHex(10),
			OwnerID:      inv.OwnerID,
			TimestampUtc: now,
			Category:     "security",
			Severity:     "warning",
			Action:       "guest_invite_rejected",
			Result:       "denied",
			Message:      fmt.Sprintf("拒绝无效或过期邀请提交：%s", inv.InviteID),
		})
		return apiv1.GuestSubmitKeysResponse{}, ErrInviteInvalid
	}

	mem, err := e.repo.GetMember(ctx, inv.OwnerID, inv.MemberID)
	if err != nil {
		return apiv1.GuestSubmitKeysResponse{}, err
	}
	if deadline := mem.RegistrationDeadline(); !deadline.IsZero() && !now.Before(deadline) {
		return apiv1.GuestSubmitKeysResponse{}, ErrInviteInvalid
	}
	if mem.Blacklisted {
		_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      "ev_" + auth.RandomHex(10),
			OwnerID:      inv.OwnerID,
			TimestampUtc: now,
			Category:     "security",
			Severity:     "critical",
			Action:       "blacklisted_member_bind_blocked",
			Result:       "denied",
			Message:      fmt.Sprintf("拦截黑名单成员「%s」尝试重新绑定设备", mem.DisplayName),
		})
		return apiv1.GuestSubmitKeysResponse{}, ErrMemberBlacklisted
	}

	// Enforce device limit (only count active/pending devices)
	existingDevs, _ := e.repo.ListMemberDevices(ctx, inv.OwnerID, mem.MemberID)
	activeDevCount := 0
	for _, d := range existingDevs {
		if d.Status == "active" || d.Status == "pending" || d.Status == "paused" {
			activeDevCount++
		}
	}
	if mem.DeviceLimit > 0 && activeDevCount >= mem.DeviceLimit {
		return apiv1.GuestSubmitKeysResponse{}, ErrDeviceLimitExceeded
	}

	if len(req.NodeKeys) == 0 {
		return apiv1.GuestSubmitKeysResponse{}, errors.New("at least one node public key is required")
	}

	nodeKeyMap := make(map[string]string, len(req.NodeKeys))
	fpMap := make(map[string]string, len(req.NodeKeys))
	seenInReq := make(map[string]bool)

	for _, entry := range req.NodeKeys {
		if !containsStr(inv.AllowedNodes, entry.NodeKey) {
			_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
				EventID:      "ev_" + auth.RandomHex(10),
				OwnerID:      inv.OwnerID,
				TimestampUtc: now,
				Category:     "security",
				Severity:     "warning",
				Action:       "guest_node_scope_violation",
				Result:       "denied",
				Message:      fmt.Sprintf("成员「%s」提交了未获邀请授权的节点 %s", mem.DisplayName, entry.NodeKey),
			})
			return apiv1.GuestSubmitKeysResponse{}, ErrNodeNotAllowed
		}
		fp, err := wireguard.ShortFingerprint(entry.PublicKey)
		if err != nil {
			return apiv1.GuestSubmitKeysResponse{}, err
		}
		// One device per node must use distinct keys; no key reuse across members/revoked grants
		if seenInReq[entry.PublicKey] {
			return apiv1.GuestSubmitKeysResponse{}, ErrDuplicatePublicKey
		}
		seenInReq[entry.PublicKey] = true
		if _, err := e.repo.FindPeerGrantByPublicKey(ctx, inv.OwnerID, entry.PublicKey); err == nil {
			return apiv1.GuestSubmitKeysResponse{}, ErrDuplicatePublicKey
		}
		nodeKeyMap[entry.NodeKey] = entry.PublicKey
		fpMap[entry.NodeKey] = fp
	}

	// Consume invite
	inv.Status = "submitted"
	_ = e.repo.SaveInvite(ctx, inv)

	pollToken := "pt_" + auth.RandomHex(24)
	greq := store.PendingGuestRequest{
		RequestID:    "greq_" + auth.RandomHex(10),
		OwnerID:      inv.OwnerID,
		InviteID:     inv.InviteID,
		MemberID:     inv.MemberID,
		DeviceLabel:  strings.TrimSpace(req.DeviceLabel),
		NodeKeys:     nodeKeyMap,
		Fingerprints: fpMap,
		PollToken:    auth.HashSecret(pollToken),
		Status:       "pending_approval",
		ExpiresAtUtc: now.Add(30 * time.Minute),
		CreatedAt:    now,
	}
	if err := e.repo.SaveGuestRequest(ctx, greq); err != nil {
		return apiv1.GuestSubmitKeysResponse{}, err
	}
	_ = e.notifier.Dispatch(ctx, notify.Message{
		OwnerID:  inv.OwnerID,
		Category: "member",
		Severity: "info",
		Title:    fmt.Sprintf("成员设备待审批：%s - %s", mem.DisplayName, greq.DeviceLabel),
		Body:     fmt.Sprintf("请核对公钥短指纹后在「成员」页面批准：%v", fpMap),
		Action:   "guest_request_submitted",
		Result:   "pending_approval",
	})
	return apiv1.GuestSubmitKeysResponse{
		RequestID:    greq.RequestID,
		Status:       greq.Status,
		Fingerprints: fpMap,
		PollToken:    pollToken,
		ExpiresAtUtc: greq.ExpiresAtUtc.Format(time.RFC3339),
	}, nil
}

// ApproveGuestRequest verifies fingerprint & approves a guest device, allocating unique /32 IPs per node.
func (e *MemberEngine) ApproveGuestRequest(ctx context.Context, ownerID, requestID string) (store.MemberDevice, []apiv1.NonSecretPeerConfig, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	greq, err := e.repo.GetGuestRequest(ctx, requestID)
	if err != nil || greq.OwnerID != ownerID {
		return store.MemberDevice{}, nil, store.ErrNotFound
	}
	if greq.Mode == "web_clash" {
		return store.MemberDevice{}, nil, ErrUpgradeRequired
	}
	if !greq.ReviewPending(now) {
		return store.MemberDevice{}, nil, errors.New("guest request already processed")
	}

	mem, err := e.repo.GetMember(ctx, ownerID, greq.MemberID)
	if err != nil {
		return store.MemberDevice{}, nil, err
	}
	if mem.Blacklisted {
		return store.MemberDevice{}, nil, ErrMemberBlacklisted
	}

	dev := store.MemberDevice{
		DeviceID:  "mdev_" + auth.RandomHex(10),
		OwnerID:   ownerID,
		MemberID:  mem.MemberID,
		Label:     greq.DeviceLabel,
		IsOwner:   mem.IsOwner,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}

	var nonSecretConfigs []apiv1.NonSecretPeerConfig
	var createdGrants []store.PeerGrant

	// Sort nodeKeys for deterministic IP allocation
	var sortedNodes []string
	for nk := range greq.NodeKeys {
		sortedNodes = append(sortedNodes, nk)
	}
	sort.Strings(sortedNodes)

	for _, nk := range sortedNodes {
		pubKey := greq.NodeKeys[nk]
		if _, err := e.repo.FindPeerGrantByPublicKey(ctx, ownerID, pubKey); err == nil {
			return store.MemberDevice{}, nil, ErrDuplicatePublicKey
		}
		nd, err := e.repo.GetNode(ctx, ownerID, nk)
		if err != nil {
			return store.MemberDevice{}, nil, err
		}
		if nd.WGConfig == nil {
			return store.MemberDevice{}, nil, ErrAgentNotInstalled
		}
		tunnelIP, err := e.allocateTunnelIPLocked(ctx, ownerID, nd)
		if err != nil {
			return store.MemberDevice{}, nil, err
		}
		rev := e.bumpNodeRevisionLocked(ctx, ownerID, nk, now)

		grant := store.PeerGrant{
			GrantID:          "gr_" + auth.RandomHex(10),
			OwnerID:          ownerID,
			MemberID:         mem.MemberID,
			DeviceID:         dev.DeviceID,
			NodeKey:          nk,
			PublicKey:        pubKey,
			ShortFingerprint: greq.Fingerprints[nk],
			TunnelIP:         tunnelIP,
			IsOwner:          mem.IsOwner,
			Status:           "active",
			SyncState:        "submitted",
			RequiredRevision: rev,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		createdGrants = append(createdGrants, grant)

		nonSecretConfigs = append(nonSecretConfigs, apiv1.NonSecretPeerConfig{
			NodeKey:             nk,
			NodeAlias:           displayAlias(nd),
			ServerPublicKey:     nd.WGConfig.ServerPublicKey,
			EndpointHost:        nd.PublicIP,
			EndpointPort:        nd.WGConfig.ListenPort,
			AssignedTunnelIP:    tunnelIP,
			DNS:                 nd.WGConfig.DNS,
			MTU:                 nd.WGConfig.MTU,
			AllowedIPs:          nd.WGConfig.DefaultAllowedIPs,
			PersistentKeepalive: nd.WGConfig.PersistentKeepalive,
		})
	}

	if err := e.repo.SaveMemberDevice(ctx, dev); err != nil {
		return store.MemberDevice{}, nil, err
	}
	for _, g := range createdGrants {
		if err := e.repo.SavePeerGrant(ctx, g); err != nil {
			return store.MemberDevice{}, nil, err
		}
	}

	if mem.Status == "pending" || mem.Status == "revoked" {
		mem.Status = "whitelist"
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)
	}
	if inv, err := e.repo.GetInviteByID(ctx, ownerID, greq.InviteID); err == nil {
		inv.Status = "approved"
		_ = e.repo.SaveInvite(ctx, inv)
	}

	greq.Status = "approved"
	greq.ApprovedCfgs = nonSecretConfigs
	_ = e.repo.SaveGuestRequest(ctx, greq)

	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "info",
		Action:       "guest_device_approved",
		Result:       "approved",
		Message:      fmt.Sprintf("已批准成员「%s」设备「%s」接入 %d 台节点", mem.DisplayName, dev.Label, len(createdGrants)),
	})
	return dev, nonSecretConfigs, nil
}

// PollGuestRequest allows the member's device (holding pollToken) to retrieve non-secret parameters once approved.
func (e *MemberEngine) PollGuestRequest(ctx context.Context, requestID, pollToken string) (apiv1.GuestPollResponse, error) {
	greq, err := e.repo.GetGuestRequest(ctx, requestID)
	if err != nil {
		return apiv1.GuestPollResponse{}, store.ErrNotFound
	}
	if greq.PollToken != auth.HashSecret(pollToken) {
		return apiv1.GuestPollResponse{}, auth.ErrUnauthenticated
	}
	if greq.Status == "pending_approval" && e.nowFunc().After(greq.ExpiresAtUtc) {
		greq.Status = "expired"
		_ = e.repo.SaveGuestRequest(ctx, greq)
	}
	resp := apiv1.GuestPollResponse{Status: greq.Status}
	if greq.Status == "approved" {
		resp.NodeConfigs = greq.ApprovedCfgs
	}
	return resp, nil
}

// ExecuteMemberAction handles kick_device, kick_member, pause, unpause, blacklist, unblacklist,
// remove_whitelist, and report_lost_owner_device (PRD §4.1, A16, A17, A20).
func (e *MemberEngine) ExecuteMemberAction(ctx context.Context, ownerID, memberID, actor string, req apiv1.MemberActionRequest) (apiv1.MemberActionResponse, error) {
	if !req.Confirmed {
		return apiv1.MemberActionResponse{}, ErrConfirmRequired
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	mem, err := e.repo.GetMember(ctx, ownerID, memberID)
	if err != nil {
		return apiv1.MemberActionResponse{}, err
	}

	// Owner device protection: normal kick/blacklist/pause/remove_whitelist blocked (PRD §4.1)
	if mem.IsOwner && req.Action != "report_lost_owner_device" {
		return apiv1.MemberActionResponse{}, ErrOwnerProtected
	}
	if req.Action == "delete_member" {
		if len(req.NodeKeys) != 0 || req.DeviceID != "" {
			return apiv1.MemberActionResponse{}, errors.New("删除成员需要确认全部设备和节点")
		}
		rev, err := e.repo.RemoveMember(ctx, store.Removal{
			OwnerID: ownerID, MemberID: memberID, ID: auth.RandomHex(10), Actor: actor,
			Now: now, OnlineSince: now.Add(-AgentOnlineTimeout),
		})
		if err != nil {
			return apiv1.MemberActionResponse{}, err
		}
		impact := fmt.Sprintf("已删除成员「%s」", mem.DisplayName)
		switch rev.OverallStatus {
		case "offline_pending":
			impact += "，离线节点仍可能允许连接，需待节点上线同步"
		case "submitted":
			impact += "，正在同步撤销设备授权"
		}
		return apiv1.MemberActionResponse{RevocationID: rev.RevocationID, OverallStatus: rev.OverallStatus, NodeStatuses: rev.NodeStatuses, ImpactSummary: impact}, nil
	}

	allGrants, err := e.repo.ListPeerGrants(ctx, ownerID)
	if err != nil {
		return apiv1.MemberActionResponse{}, err
	}
	nodeFilter := make(map[string]bool)
	for _, nk := range req.NodeKeys {
		nodeFilter[nk] = true
	}

	affectedNodeKeys := make(map[string]bool)
	var revokedKeys, revokedFps []string

	switch req.Action {
	case "kick_device", "report_lost_owner_device":
		if req.DeviceID == "" {
			return apiv1.MemberActionResponse{}, errors.New("deviceId is required")
		}
		dev, err := e.repo.GetMemberDevice(ctx, ownerID, req.DeviceID)
		if err != nil || dev.MemberID != memberID {
			return apiv1.MemberActionResponse{}, store.ErrNotFound
		}
		anyLeftActive := false
		for _, g := range allGrants {
			if g.DeviceID != dev.DeviceID {
				continue
			}
			if len(nodeFilter) == 0 || nodeFilter[g.NodeKey] {
				if g.Status != "revoked" && g.Status != "blacklisted" {
					g.Status = "revoked"
					g.SyncState = "submitted"
					g.UpdatedAt = now
					_ = e.repo.SavePeerGrant(ctx, g)
					affectedNodeKeys[g.NodeKey] = true
					revokedKeys = append(revokedKeys, g.PublicKey)
					revokedFps = append(revokedFps, g.ShortFingerprint)
				}
			} else if g.Status == "active" {
				anyLeftActive = true
			}
		}
		if !anyLeftActive {
			dev.Status = "revoked"
			dev.UpdatedAt = now
			_ = e.repo.SaveMemberDevice(ctx, dev)
		}

	case "kick_member", "remove_whitelist":
		for _, g := range allGrants {
			if g.MemberID != memberID {
				continue
			}
			if len(nodeFilter) == 0 || nodeFilter[g.NodeKey] {
				if g.Status != "revoked" && g.Status != "blacklisted" {
					g.Status = "revoked"
					g.SyncState = "submitted"
					g.UpdatedAt = now
					_ = e.repo.SavePeerGrant(ctx, g)
					affectedNodeKeys[g.NodeKey] = true
					revokedKeys = append(revokedKeys, g.PublicKey)
					revokedFps = append(revokedFps, g.ShortFingerprint)
				}
			}
		}
		if len(nodeFilter) == 0 {
			devs, _ := e.repo.ListMemberDevices(ctx, ownerID, memberID)
			for _, d := range devs {
				d.Status = "revoked"
				d.UpdatedAt = now
				_ = e.repo.SaveMemberDevice(ctx, d)
			}
			mem.Status = "revoked"
			mem.PermissionVersion++
			mem.UpdatedAt = now
			_ = e.repo.SaveMember(ctx, mem)
			e.revokeMemberInvitesLocked(ctx, ownerID, memberID)
		} else {
			// Remove only selected nodes from allowedNodes; retain other independent grants
			var kept []string
			for _, nk := range mem.AllowedNodes {
				if !nodeFilter[nk] {
					kept = append(kept, nk)
				}
			}
			mem.AllowedNodes = kept
			mem.PermissionVersion++
			mem.UpdatedAt = now
			_ = e.repo.SaveMember(ctx, mem)
		}

	case "blacklist":
		// Global blacklist across ALL nodes: revoke all grants, devices, active invites, retain revoked fingerprints (A17)
		mem.Blacklisted = true
		mem.Status = "blacklisted"
		mem.PermissionVersion++
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)

		devs, _ := e.repo.ListMemberDevices(ctx, ownerID, memberID)
		for _, d := range devs {
			d.Status = "blacklisted"
			d.UpdatedAt = now
			_ = e.repo.SaveMemberDevice(ctx, d)
		}
		for _, g := range allGrants {
			if g.MemberID != memberID {
				continue
			}
			g.Status = "blacklisted"
			g.SyncState = "submitted"
			g.UpdatedAt = now
			_ = e.repo.SavePeerGrant(ctx, g)
			affectedNodeKeys[g.NodeKey] = true
			revokedKeys = append(revokedKeys, g.PublicKey)
			revokedFps = append(revokedFps, g.ShortFingerprint)
		}
		e.revokeMemberInvitesLocked(ctx, ownerID, memberID)

	case "unblacklist":
		// Returns member to unauthorized/revoked state — OLD KEYS NEVER REVIVE! Must re-invite & re-approve (A17)
		mem.Blacklisted = false
		mem.Status = "revoked"
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)
		_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      "ev_" + auth.RandomHex(10),
			OwnerID:      ownerID,
			TimestampUtc: now,
			Category:     "member",
			Severity:     "info",
			Action:       "member_unblacklisted",
			Result:       "unauthorized",
			Message:      fmt.Sprintf("已解除成员「%s」黑名单，状态回到未授权；所有历史旧密钥保持永久作废", mem.DisplayName),
		})
		return apiv1.MemberActionResponse{
			OverallStatus: "applied",
			ImpactSummary: fmt.Sprintf("已解除「%s」黑名单，旧密钥不复活，须重新邀请并审批。", mem.DisplayName),
			NodeStatuses:  map[string]string{},
		}, nil

	case "pause":
		if req.PauseToCycle {
			win, _ := period.WindowAt(period.Spec{ResetDay: maxInt(mem.QuotaResetDay, 1), Timezone: defaultTZ(mem.QuotaTimezone)}, now)
			mem.PausedUntilCycle = true
			mem.PausedPeriodKey = win.PeriodKey
			mem.PausedUntilUtc = win.EndUtc
		} else {
			mins := req.PauseMinutes
			if mins <= 0 {
				mins = 60
			}
			mem.PausedUntilUtc = now.Add(time.Duration(mins) * time.Minute)
			mem.PausedUntilCycle = false
		}
		mem.Status = "paused"
		mem.PermissionVersion++
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)
		for _, g := range allGrants {
			if g.MemberID == memberID && g.Status == "active" {
				g.Status = "paused"
				g.SyncState = "submitted"
				g.UpdatedAt = now
				_ = e.repo.SavePeerGrant(ctx, g)
				affectedNodeKeys[g.NodeKey] = true
				revokedKeys = append(revokedKeys, g.PublicKey)
				revokedFps = append(revokedFps, g.ShortFingerprint)
			}
		}

	case "unpause":
		// Re-evaluate blacklist, expiration, and personal quota before restoring! (PRD §4.1)
		mem.PausedUntilUtc = time.Time{}
		mem.PausedUntilCycle = false
		mem.PausedPeriodKey = ""
		if mem.Blacklisted {
			return apiv1.MemberActionResponse{}, ErrMemberBlacklisted
		}
		if !mem.ExpiresAtUtc.IsZero() && now.After(mem.ExpiresAtUtc) {
			mem.Status = "expired"
			_ = e.repo.SaveMember(ctx, mem)
			return apiv1.MemberActionResponse{OverallStatus: "applied", ImpactSummary: "成员已过有效期，无法恢复"}, nil
		}
		win, _ := period.WindowAt(period.Spec{ResetDay: maxInt(mem.QuotaResetDay, 1), Timezone: defaultTZ(mem.QuotaTimezone)}, now)
		if mem.QuotaLockedPeriod == win.PeriodKey {
			mem.Status = "quota_locked"
			_ = e.repo.SaveMember(ctx, mem)
			return apiv1.MemberActionResponse{OverallStatus: "applied", ImpactSummary: "成员当前处于个人额度锁，恢复暂停前须先调高个人额度"}, nil
		}
		mem.Status = "whitelist"
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)
		for _, g := range allGrants {
			if g.MemberID == memberID && g.Status == "paused" {
				g.Status = "active"
				g.SyncState = "submitted"
				g.UpdatedAt = now
				_ = e.repo.SavePeerGrant(ctx, g)
				affectedNodeKeys[g.NodeKey] = true
			}
		}

	default:
		return apiv1.MemberActionResponse{}, fmt.Errorf("unsupported member action %q", req.Action)
	}

	// Bump ConfigRevision on every affected node & compute online/offline/read-only status (A20, B10)
	nodeRevs := make(map[string]int64)
	nodeStatuses := make(map[string]string)
	anyOffline := false
	anyReadOnly := false
	for nk := range affectedNodeKeys {
		ag, agErr := e.repo.GetNodeAgentByNodeKey(ctx, ownerID, nk)
		if agErr == nil && ag.Mode != "managed" {
			nodeStatuses[nk] = "read_only_blocked"
			anyReadOnly = true
			continue
		}
		rev := e.bumpNodeRevisionLocked(ctx, ownerID, nk, now)
		nodeRevs[nk] = rev
		if agErr != nil || now.Sub(ag.LastHeartbeatAt) > AgentOnlineTimeout {
			nodeStatuses[nk] = "offline_pending"
			anyOffline = true
		} else {
			nodeStatuses[nk] = "submitted"
		}
		// Tag affected grants with RequiredRevision & sync state (reload fresh list so earlier status updates are preserved!)
		freshGrants, _ := e.repo.ListPeerGrantsByNode(ctx, ownerID, nk)
		for _, g := range freshGrants {
			if g.MemberID == memberID && containsStr(revokedKeys, g.PublicKey) {
				g.RequiredRevision = rev
				g.SyncState = nodeStatuses[nk]
				g.UpdatedAt = now
				_ = e.repo.SavePeerGrant(ctx, g)
			}
		}
	}

	overall := "submitted"
	if len(affectedNodeKeys) == 0 {
		overall = "applied"
	} else if anyReadOnly {
		overall = "read_only_blocked"
	} else if anyOffline {
		overall = "offline_pending"
		if len(affectedNodeKeys) > 1 {
			overall = "partial"
		}
	}

	revRec := store.Revocation{
		RevocationID:  "rev_" + auth.RandomHex(10),
		OwnerID:       ownerID,
		MemberID:      memberID,
		DeviceID:      req.DeviceID,
		ActionType:    req.Action,
		PublicKeys:    revokedKeys,
		Fingerprints:  revokedFps,
		NodeRevisions: nodeRevs,
		NodeStatuses:  nodeStatuses,
		OverallStatus: overall,
		Reason:        req.Reason,
		Actor:         actor,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	_ = e.repo.SaveRevocation(ctx, revRec)

	severity := "warning"
	if anyOffline {
		severity = "critical"
	}
	impact := fmt.Sprintf("对成员「%s」执行 %s，影响 %d 台节点，%d 个公钥；状态：%s",
		mem.DisplayName, req.Action, len(affectedNodeKeys), len(revokedKeys), overall)
	if anyOffline {
		impact += "（存在离线节点，无法承诺即时踢出；离线节点恢复联网时将先拉取最新吊销名单，旧授权不会复活）"
	}
	_ = e.notifier.Dispatch(ctx, notify.Message{
		OwnerID:  ownerID,
		Category: "member",
		Severity: severity,
		Title:    fmt.Sprintf("成员处置：%s (%s)", mem.DisplayName, req.Action),
		Body:     impact,
		Action:   "member_" + req.Action,
		Result:   overall,
	})

	return apiv1.MemberActionResponse{
		RevocationID:  revRec.RevocationID,
		OverallStatus: overall,
		ImpactSummary: impact,
		NodeStatuses:  nodeStatuses,
	}, nil
}

// UpdateMemberQuota adjusts a member's personal quota/limit and re-evaluates without lifting unrelated bans (PRD §4.1).
func (e *MemberEngine) UpdateMemberQuota(ctx context.Context, ownerID, memberID string, unlimited bool, limitBytes int64, displayUnit, direction, mode string, deviceLimit int, expiresAt time.Time) (store.Member, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	mem, err := e.repo.GetMember(ctx, ownerID, memberID)
	if err != nil {
		return store.Member{}, err
	}
	mem.QuotaUnlimited = unlimited
	mem.QuotaLimitBytes = limitBytes
	if displayUnit != "" {
		mem.QuotaDisplayUnit = displayUnit
	}
	if direction != "" {
		mem.QuotaDirection = direction
	}
	if mode != "" {
		mem.QuotaMode = mode
	}
	if deviceLimit > 0 {
		mem.DeviceLimit = deviceLimit
	}
	mem.ExpiresAtUtc = expiresAt
	mem.PermissionVersion++
	mem.UpdatedAt = now
	if err := e.repo.SaveMember(ctx, mem); err != nil {
		return store.Member{}, err
	}
	e.evaluateMemberQuotaLocked(ctx, ownerID, mem, now)
	return e.repo.GetMember(ctx, ownerID, memberID)
}

// BuildAgentSync computes the authoritative desired peer list for one node following exact precedence:
// node stopped/locked > member blacklisted / device revoked > expired / paused / personal quota locked > whitelist.
func (e *MemberEngine) BuildAgentSync(ctx context.Context, ag store.NodeAgent) (apiv1.AgentSyncResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	ag.LastHeartbeatAt = now
	ag.UpdatedAt = now
	_ = e.repo.SaveNodeAgent(ctx, ag)

	nd, err := e.repo.GetNode(ctx, ag.OwnerID, ag.NodeKey)
	if err != nil {
		return apiv1.AgentSyncResponse{}, err
	}
	iface := "wg0"
	if nd.WGConfig != nil && nd.WGConfig.InterfaceName != "" {
		iface = nd.WGConfig.InterfaceName
	}

	grants, err := e.repo.ListPeerGrantsByNode(ctx, ag.OwnerID, ag.NodeKey)
	if err != nil {
		return apiv1.AgentSyncResponse{}, err
	}

	var desired []apiv1.AgentDesiredPeer
	var revoked []string

	for _, g := range grants {
		mem, mErr := e.repo.GetMember(ctx, ag.OwnerID, g.MemberID)
		if mErr != nil {
			revoked = append(revoked, g.PublicKey)
			continue
		}
		// Refresh member timers / quota lock before deciding
		mem = e.refreshMemberStatusLocked(ctx, ag.OwnerID, mem, now)

		allowed := false
		if g.Status == "active" && !mem.Blacklisted {
			if mem.IsOwner || g.IsOwner {
				allowed = true
			} else if mem.Status == "whitelist" {
				if mem.ExpiresAtUtc.IsZero() || now.Before(mem.ExpiresAtUtc) {
					allowed = true
				}
			}
		}

		if allowed {
			dp := apiv1.AgentDesiredPeer{
				PublicKey:        g.PublicKey,
				ShortFingerprint: g.ShortFingerprint,
				AllowedIP:        g.TunnelIP,
				IsOwner:          g.IsOwner || mem.IsOwner,
			}
			if !mem.ExpiresAtUtc.IsZero() {
				dp.ExpiresAtUtc = mem.ExpiresAtUtc.Format(time.RFC3339)
			}
			desired = append(desired, dp)
		} else {
			revoked = append(revoked, g.PublicKey)
		}
	}

	return apiv1.AgentSyncResponse{
		ConfigRevision:    ag.ConfigRevision,
		Mode:              ag.Mode,
		InterfaceName:     iface,
		DesiredPeers:      desired,
		RevokedPublicKeys: revoked,
		ServerTimeUtc:     now.Format(time.RFC3339),
	}, nil
}

// HandleAgentAck records verified convergence from a node agent and updates Revocation & PeerGrant sync states (A20, C07).
func (e *MemberEngine) HandleAgentAck(ctx context.Context, ag store.NodeAgent, req apiv1.AgentAckRequest) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	appliedAt := now
	if req.AppliedAtUtc != "" {
		if parsed, err := time.Parse(time.RFC3339, req.AppliedAtUtc); err == nil {
			appliedAt = parsed.UTC()
		}
	}
	ag.LastHeartbeatAt = now
	if req.Status == "applied" && req.ConfigRevision > ag.AppliedRevision {
		ag.AppliedRevision = req.ConfigRevision
	}
	ag.UpdatedAt = now
	_ = e.repo.SaveNodeAgent(ctx, ag)

	// Build map of live-readback verified peers reported by V1.2+ node-agent (C07)
	verifiedLiveMap := make(map[string]string, len(req.VerifiedPresent))
	for _, vp := range req.VerifiedPresent {
		if vp.PublicKey != "" {
			verifiedLiveMap[vp.PublicKey] = strings.TrimSpace(vp.AllowedIP)
		}
	}
	hasLiveReadback := req.Status == "applied" && ag.Mode == "managed" && (req.Mode == "" || req.Mode == "managed") && len(req.VerifiedPresent) > 0

	// Update grants on this node whose required revision has been converged
	grants, _ := e.repo.ListPeerGrantsByNode(ctx, ag.OwnerID, ag.NodeKey)
	for _, g := range grants {
		if g.RequiredRevision <= req.ConfigRevision {
			if req.ConfigRevision < g.AppliedRevision {
				continue
			}
			if req.Status == "applied" {
				g.SyncState = "applied"
				if g.Status == "active" {
					g.VerifiedLive = false
					if hasLiveReadback {
						if liveIP, ok := verifiedLiveMap[g.PublicKey]; ok && liveIP == strings.TrimSpace(g.TunnelIP) {
							g.VerifiedLive = true
							g.AppliedRevision = req.ConfigRevision
							if g.AppliedAtUtc.IsZero() {
								g.AppliedAtUtc = appliedAt
								if g.FromDeviceCode {
									g.AppliedAtUtc = now
								}
							}
						} else {
							g.VerifiedLive = false
						}
					}
					// NOTE: Legacy agents without VerifiedPresent keep VerifiedLive=false so V1.2 web export NEVER guesses readiness!
				} else {
					g.VerifiedLive = false
					if g.FromDeviceCode && g.Status == "revoked" && !containsStr(req.VerifiedAbsent, g.PublicKey) {
						g.SyncState = "offline_pending"
					}
				}
			} else {
				g.SyncState = req.Status
				g.VerifiedLive = false
			}
			g.UpdatedAt = now
			_ = e.repo.SavePeerGrant(ctx, g)
		}
	}

	// Update open revocations targeting this node
	revs, _ := e.repo.ListRevocations(ctx, ag.OwnerID)
	for _, r := range revs {
		reqRev, targeted := r.NodeRevisions[ag.NodeKey]
		if !targeted || req.ConfigRevision < reqRev {
			continue
		}
		if req.Status == "applied" {
			r.NodeStatuses[ag.NodeKey] = "applied"
		} else {
			r.NodeStatuses[ag.NodeKey] = req.Status
		}
		// Compute aggregate status across all target nodes
		allApplied := true
		anyFailed := false
		anyOffline := false
		for _, st := range r.NodeStatuses {
			if st != "applied" {
				allApplied = false
			}
			if st == "failed" {
				anyFailed = true
			}
			if st == "offline_pending" {
				anyOffline = true
			}
		}
		switch {
		case allApplied:
			r.OverallStatus = "applied"
		case anyFailed:
			r.OverallStatus = "failed"
		case anyOffline:
			r.OverallStatus = "partial"
		default:
			r.OverallStatus = "executing"
		}
		r.UpdatedAt = now
		_ = e.repo.SaveRevocation(ctx, r)
	}
	return nil
}

// IngestAgentUsage stores observed peers and exact-once deduplicated peer usage deltas,
// then evaluates personal quotas WITHOUT ever stopping the VM (PRD §4.3, A18, A21).
func (e *MemberEngine) IngestAgentUsage(ctx context.Context, ag store.NodeAgent, req apiv1.AgentUsageReportRequest) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	ag.LastHeartbeatAt = now
	if req.AgentVersion != "" {
		ag.AgentVersion = req.AgentVersion
	}
	ag.UpdatedAt = now
	_ = e.repo.SaveNodeAgent(ctx, ag)

	for _, op := range req.ObservedPeers {
		var hs time.Time
		if op.LastHandshakeUtc != "" {
			hs, _ = time.Parse(time.RFC3339, op.LastHandshakeUtc)
		}
		_, existingGrantErr := e.repo.FindPeerGrantByPublicKey(ctx, ag.OwnerID, op.PublicKey)
		_ = e.repo.UpsertObservedPeer(ctx, store.ObservedPeer{
			OwnerID:          ag.OwnerID,
			NodeKey:          ag.NodeKey,
			PublicKey:        op.PublicKey,
			ShortFingerprint: op.ShortFingerprint,
			AllowedIPs:       op.AllowedIPs,
			LastHandshakeAt:  hs,
			Claimed:          existingGrantErr == nil,
			FirstSeenAt:      now,
			LastSeenAt:       now,
		})
	}

	var recs []store.PeerUsageRecord
	touchedMembers := make(map[string]bool)

	for _, d := range req.Deltas {
		rx, err1 := units.ParseBytesString(d.DeltaRxBytes)
		tx, err2 := units.ParseBytesString(d.DeltaTxBytes)
		if err1 != nil || err2 != nil || rx < 0 || tx < 0 {
			continue
		}
		sampledAt, err := time.Parse(time.RFC3339, d.SampledAtUtc)
		if err != nil {
			sampledAt = now
		}

		grant, err := e.repo.FindPeerGrantByPublicKey(ctx, ag.OwnerID, d.PublicKey)
		if err != nil || grant.NodeKey != ag.NodeKey {
			continue
		}
		if d.LastHandshakeUtc != "" {
			if hs, err := time.Parse(time.RFC3339, d.LastHandshakeUtc); err == nil && hs.After(grant.LastHandshakeAt) {
				grant.LastHandshakeAt = hs
			}
		}
		if d.MultiSourceHint {
			grant.MultiSourceHint = true
			if dev, err := e.repo.GetMemberDevice(ctx, ag.OwnerID, grant.DeviceID); err == nil && !dev.MultiSourceHint {
				dev.MultiSourceHint = true
				_ = e.repo.SaveMemberDevice(ctx, dev)
			}
		}
		grant.UpdatedAt = now
		_ = e.repo.SavePeerGrant(ctx, grant)

		dedupKey := fmt.Sprintf("%s|%s|%s|%d|%d", ag.NodeAgentID, d.IfaceEpoch, d.ShortFingerprint, d.SegmentID, d.Seq)
		recs = append(recs, store.PeerUsageRecord{
			DedupKey:         dedupKey,
			OwnerID:          ag.OwnerID,
			NodeKey:          ag.NodeKey,
			MemberID:         grant.MemberID,
			DeviceID:         grant.DeviceID,
			GrantID:          grant.GrantID,
			PublicKey:        grant.PublicKey,
			ShortFingerprint: grant.ShortFingerprint,
			SampledAtUtc:     sampledAt.UTC(),
			DeltaRxBytes:     rx,
			DeltaTxBytes:     tx,
		})
		touchedMembers[grant.MemberID] = true
	}

	if _, err := e.repo.PutPeerUsageRecords(ctx, recs); err != nil {
		return err
	}

	// Re-evaluate personal quota for each touched member (NEVER stops VM! A18)
	for mid := range touchedMembers {
		if mem, err := e.repo.GetMember(ctx, ag.OwnerID, mid); err == nil {
			e.evaluateMemberQuotaLocked(ctx, ag.OwnerID, mem, now)
		}
	}
	return nil
}

// CleanupRegistrations runs both on the scheduler and when the list is opened.
func (e *MemberEngine) CleanupRegistrations(ctx context.Context, ownerID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	pending, err := e.repo.ListPendingMembers(ctx, ownerID)
	if err != nil {
		return err
	}
	now := e.nowFunc()
	var failures []error
	for _, m := range pending {
		if deadline := m.RegistrationDeadline(); deadline.IsZero() || now.Before(deadline) {
			continue
		}
		_, err := e.repo.RemoveMember(ctx, store.Removal{
			OwnerID: ownerID, MemberID: m.MemberID, ID: auth.RandomHex(10),
			Actor: "system", Now: now, ExpiredOnly: true,
		})
		if err != nil && !errors.Is(err, store.ErrKeepMember) && !errors.Is(err, store.ErrNotFound) {
			failures = append(failures, err)
		}
	}
	return errors.Join(append(failures, e.repo.ExpireDeviceCodes(ctx, ownerID, now))...)
}

// ComputeMemberSummaries builds the full Member tab view sorted by usage or status.
func (e *MemberEngine) ComputeMemberSummaries(ctx context.Context, ownerID string) ([]apiv1.MemberDTO, error) {
	if err := e.CleanupRegistrations(ctx, ownerID); err != nil {
		return nil, err
	}
	now := e.nowFunc()
	members, err := e.repo.ListMembers(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	allGrants, _ := e.repo.ListPeerGrants(ctx, ownerID)
	allDevices, _ := e.repo.ListMemberDevices(ctx, ownerID, "")
	nodes, _ := e.repo.ListNodes(ctx, ownerID)
	agents, _ := e.repo.ListNodeAgents(ctx, ownerID)
	nodeAliasMap := make(map[string]string, len(nodes))
	for _, nd := range nodes {
		nodeAliasMap[nd.NodeKey] = displayAlias(nd)
	}
	nodeAgentOnline := make(map[string]bool, len(agents))
	for _, ag := range agents {
		if now.Sub(ag.LastHeartbeatAt) <= AgentOnlineTimeout {
			nodeAgentOnline[ag.NodeKey] = true
		}
	}

	out := make([]apiv1.MemberDTO, 0)
	for _, mem := range members {
		// Hide consolidated legacy duplicate shells from primary member list (V1.1 §3.2, B01)
		if mem.MigratedIntoID != "" {
			continue
		}
		win, _ := period.WindowAt(period.Spec{ResetDay: maxInt(mem.QuotaResetDay, 1), Timezone: defaultTZ(mem.QuotaTimezone)}, now)
		usageRecs, _ := e.repo.ListPeerUsageRecords(ctx, ownerID, win.StartUtc, win.EndUtc)

		// Include consolidated legacy member IDs deduplicated by DedupKey (never double-counted! B11)
		memberIDSet := map[string]bool{mem.MemberID: true}
		for _, lid := range mem.LegacyMemberIDs {
			memberIDSet[lid] = true
		}
		seenDedup := make(map[string]bool)

		var totalTx, totalRx int64
		devTx := make(map[string]int64)
		devRx := make(map[string]int64)
		devRecentTraffic := make(map[string]bool)
		grantTx := make(map[string]int64)
		grantRx := make(map[string]int64)
		memberRecentTraffic := false

		// Retained by MemberID (and legacy IDs) across device swaps & re-invites (A21, B11!)
		for _, r := range usageRecs {
			if !memberIDSet[r.MemberID] {
				continue
			}
			if seenDedup[r.DedupKey] {
				continue
			}
			seenDedup[r.DedupKey] = true
			totalTx += r.DeltaTxBytes
			totalRx += r.DeltaRxBytes
			devTx[r.DeviceID] += r.DeltaTxBytes
			devRx[r.DeviceID] += r.DeltaRxBytes
			grantTx[r.GrantID] += r.DeltaTxBytes
			grantRx[r.GrantID] += r.DeltaRxBytes
			if (r.DeltaTxBytes > 0 || r.DeltaRxBytes > 0) && now.Sub(r.SampledAtUtc) <= RecentTrafficWindow {
				devRecentTraffic[r.DeviceID] = true
				memberRecentTraffic = true
			}
		}

		usedBytes := totalTx
		if mem.QuotaDirection == "both" {
			usedBytes = totalTx + totalRx
		}

		var lastHS time.Time
		multiHint := false
		memberHasOnlineAgent := false
		activeLogicalDevCount := 0
		var devDTOs []apiv1.MemberDeviceDTO
		for _, d := range allDevices {
			if d.MemberID != mem.MemberID || d.Status == "migrated" {
				continue
			}
			if d.Status == "active" || d.Status == "paused" || d.Status == "quota_locked" {
				activeLogicalDevCount++
			}
			var gDTOs []apiv1.PeerGrantDTO
			var devHS time.Time
			devHasOnlineAgent := false
			for _, g := range allGrants {
				if g.DeviceID != d.DeviceID {
					continue
				}
				if nodeAgentOnline[g.NodeKey] {
					devHasOnlineAgent = true
					memberHasOnlineAgent = true
				}
				if g.LastHandshakeAt.After(devHS) {
					devHS = g.LastHandshakeAt
				}
				if g.LastHandshakeAt.After(lastHS) {
					lastHS = g.LastHandshakeAt
				}
				if g.MultiSourceHint {
					multiHint = true
				}
				gd := apiv1.PeerGrantDTO{
					GrantID:          g.GrantID,
					NodeKey:          g.NodeKey,
					NodeAlias:        nodeAliasMap[g.NodeKey],
					PublicKey:        g.PublicKey,
					ShortFingerprint: g.ShortFingerprint,
					TunnelIP:         g.TunnelIP,
					Status:           g.Status,
					SyncState:        g.SyncState,
					PeriodTxBytes:    units.BytesToDecimalString(grantTx[g.GrantID]),
					PeriodRxBytes:    units.BytesToDecimalString(grantRx[g.GrantID]),
					VerifiedLive:     g.VerifiedLive,
				}
				if !g.AppliedAtUtc.IsZero() {
					gd.AppliedAtUtc = g.AppliedAtUtc.Format(time.RFC3339)
				}
				if !g.LastHandshakeAt.IsZero() {
					gd.LastHandshakeUtc = g.LastHandshakeAt.Format(time.RFC3339)
					if g.VerifiedLive && !g.AppliedAtUtc.IsZero() && g.LastHandshakeAt.After(g.AppliedAtUtc) {
						gd.ConnectedObserved = true
					}
				}
				gDTOs = append(gDTOs, gd)
			}
			dUsed := devTx[d.DeviceID]
			if mem.QuotaDirection == "both" {
				dUsed += devRx[d.DeviceID]
			}
			dd := apiv1.MemberDeviceDTO{
				DeviceID:        d.DeviceID,
				MemberID:        d.MemberID,
				Label:           d.Label,
				IsOwner:         d.IsOwner,
				Status:          d.Status,
				PeriodUsedBytes: units.BytesToDecimalString(dUsed),
				ActivityLabel:   activityLabelV11(devHasOnlineAgent, devRecentTraffic[d.DeviceID], devHS, now),
				MultiSourceHint: d.MultiSourceHint,
				Grants:          gDTOs,
			}
			if d.QuotaLimitBytes > 0 {
				dd.QuotaLimitBytes = units.BytesToDecimalString(d.QuotaLimitBytes)
			}
			if !devHS.IsZero() {
				dd.LastHandshakeAtUtc = devHS.Format(time.RFC3339)
			}
			devDTOs = append(devDTOs, dd)
		}

		dto := apiv1.MemberDTO{
			MemberID:         mem.MemberID,
			DisplayName:      mem.DisplayName,
			IsOwner:          mem.IsOwner,
			Status:           mem.Status,
			AllowedNodes:     mem.AllowedNodes,
			DeviceLimit:      mem.DeviceLimit,
			DeviceCount:      activeLogicalDevCount,
			QuotaUnlimited:   mem.QuotaUnlimited,
			QuotaLimitBytes:  units.BytesToDecimalString(mem.QuotaLimitBytes),
			QuotaDisplayUnit: mem.QuotaDisplayUnit,
			QuotaDirection:   mem.QuotaDirection,
			QuotaMode:        mem.QuotaMode,
			PeriodUsedBytes:  units.BytesToDecimalString(usedBytes),
			PeriodRxBytes:    units.BytesToDecimalString(totalRx),
			PeriodTxBytes:    units.BytesToDecimalString(totalTx),
			ActivityLabel:    activityLabelV11(memberHasOnlineAgent, memberRecentTraffic, lastHS, now),
			MultiSourceHint:  multiHint,
			Devices:          devDTOs,
		}
		if deadline := mem.RegistrationDeadline(); !deadline.IsZero() && now.Before(deadline) {
			dto.RegistrationDeadlineUtc = deadline.Format(time.RFC3339Nano)
		}
		if !mem.ExpiresAtUtc.IsZero() {
			dto.ExpiresAtUtc = mem.ExpiresAtUtc.Format(time.RFC3339)
		}
		if !mem.PausedUntilUtc.IsZero() {
			dto.PausedUntilUtc = mem.PausedUntilUtc.Format(time.RFC3339)
		}
		if !lastHS.IsZero() {
			dto.LastHandshakeAtUtc = lastHS.Format(time.RFC3339)
		}
		out = append(out, dto)
	}
	return out, nil
}

func (e *MemberEngine) evaluateMemberQuotaLocked(ctx context.Context, ownerID string, mem store.Member, now time.Time) {
	if mem.IsOwner || mem.Blacklisted {
		return
	}
	win, err := period.WindowAt(period.Spec{ResetDay: maxInt(mem.QuotaResetDay, 1), Timezone: defaultTZ(mem.QuotaTimezone)}, now)
	if err != nil {
		return
	}
	recs, _ := e.repo.ListPeerUsageRecords(ctx, ownerID, win.StartUtc, win.EndUtc)
	var txSum, rxSum int64
	for _, r := range recs {
		if r.MemberID != mem.MemberID {
			continue
		}
		txSum += r.DeltaTxBytes
		rxSum += r.DeltaRxBytes
	}
	used := txSum
	if mem.QuotaDirection == "both" {
		used = txSum + rxSum
	}

	if mem.QuotaUnlimited || mem.QuotaLimitBytes <= 0 {
		if mem.QuotaLockedPeriod == win.PeriodKey {
			mem.QuotaLockedPeriod = ""
			if mem.Status == "quota_locked" {
				mem.Status = "whitelist"
				e.reactivatePausedGrantsForQuotaLocked(ctx, ownerID, mem.MemberID, now)
			}
			_ = e.repo.SaveMember(ctx, mem)
		}
		return
	}

	if used >= mem.QuotaLimitBytes {
		if mem.QuotaMode == "auto_pause" {
			if mem.QuotaLockedPeriod != win.PeriodKey {
				mem.QuotaLockedPeriod = win.PeriodKey
				mem.PermissionVersion++
				mem.Status = "quota_locked"
				mem.UpdatedAt = now
				_ = e.repo.SaveMember(ctx, mem)

				grants, _ := e.repo.ListPeerGrants(ctx, ownerID)
				nodesBumped := make(map[string]bool)
				for _, g := range grants {
					if g.MemberID == mem.MemberID && g.Status == "active" {
						g.Status = "paused"
						g.SyncState = "submitted"
						g.UpdatedAt = now
						_ = e.repo.SavePeerGrant(ctx, g)
						nodesBumped[g.NodeKey] = true
					}
				}
				for nk := range nodesBumped {
					e.bumpNodeRevisionLocked(ctx, ownerID, nk, now)
				}
				_ = e.notifier.Dispatch(ctx, notify.Message{
					OwnerID:   ownerID,
					Category:  "member",
					Severity:  "warning",
					Title:     fmt.Sprintf("成员达到个人限额已暂停：%s", mem.DisplayName),
					Body:      fmt.Sprintf("成员「%s」本周期用量已达 %s（限额 %s），已仅暂停该成员通行权；服务器与其他成员继续正常运行。", mem.DisplayName, units.FormatDisplay(used, units.Unit(mem.QuotaDisplayUnit)), units.FormatDisplay(mem.QuotaLimitBytes, units.Unit(mem.QuotaDisplayUnit))),
					PeriodKey: win.PeriodKey,
					Bytes:     used,
					Action:    "member_quota_auto_pause",
					Result:    "paused",
				})
			}
		} else if mem.BreachNotifiedKey != win.PeriodKey {
			mem.BreachNotifiedKey = win.PeriodKey
			mem.UpdatedAt = now
			_ = e.repo.SaveMember(ctx, mem)
			_ = e.notifier.Dispatch(ctx, notify.Message{
				OwnerID:   ownerID,
				Category:  "member",
				Severity:  "warning",
				Title:     fmt.Sprintf("成员达到个人限额（仅提醒）：%s", mem.DisplayName),
				Body:      fmt.Sprintf("成员「%s」本周期已用 %s，达到限额 %s（仅提醒模式，继续允许使用）。", mem.DisplayName, units.FormatDisplay(used, units.Unit(mem.QuotaDisplayUnit)), units.FormatDisplay(mem.QuotaLimitBytes, units.Unit(mem.QuotaDisplayUnit))),
				PeriodKey: win.PeriodKey,
				Bytes:     used,
				Action:    "member_quota_alert_only",
				Result:    "notified",
			})
		}
	} else if mem.QuotaLockedPeriod == win.PeriodKey && used < mem.QuotaLimitBytes {
		// Owner increased quota -> re-evaluate and restore ONLY if no other ban/pause/expiry exists
		mem.QuotaLockedPeriod = ""
		if !mem.Blacklisted && mem.PausedUntilUtc.IsZero() && (mem.ExpiresAtUtc.IsZero() || now.Before(mem.ExpiresAtUtc)) {
			mem.Status = "whitelist"
			e.reactivatePausedGrantsForQuotaLocked(ctx, ownerID, mem.MemberID, now)
		}
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)
	}
}

func (e *MemberEngine) refreshMemberStatusLocked(ctx context.Context, ownerID string, mem store.Member, now time.Time) store.Member {
	if mem.Blacklisted {
		return mem
	}
	win, _ := period.WindowAt(period.Spec{ResetDay: maxInt(mem.QuotaResetDay, 1), Timezone: defaultTZ(mem.QuotaTimezone)}, now)
	changed := false

	// Period rollover lifts ONLY previous period's personal quota lock (NEVER lifts blacklist, revoked keys, or unexpired manual pause)
	if mem.QuotaLockedPeriod != "" && mem.QuotaLockedPeriod != win.PeriodKey {
		mem.QuotaLockedPeriod = ""
		if mem.Status == "quota_locked" {
			mem.Status = "whitelist"
			e.reactivatePausedGrantsForQuotaLocked(ctx, ownerID, mem.MemberID, now)
		}
		changed = true
	}

	// Pause expiry check: re-verify blacklist, expiry, and quota before restoring!
	if mem.Status == "paused" && !mem.PausedUntilUtc.IsZero() && !now.Before(mem.PausedUntilUtc) {
		mem.PausedUntilUtc = time.Time{}
		mem.PausedUntilCycle = false
		mem.PausedPeriodKey = ""
		if !mem.ExpiresAtUtc.IsZero() && now.After(mem.ExpiresAtUtc) {
			mem.Status = "expired"
		} else if mem.QuotaLockedPeriod == win.PeriodKey {
			mem.Status = "quota_locked"
		} else {
			mem.Status = "whitelist"
			e.reactivatePausedGrantsForQuotaLocked(ctx, ownerID, mem.MemberID, now)
		}
		changed = true
	}

	// Expiry check
	if mem.Status == "whitelist" && !mem.ExpiresAtUtc.IsZero() && now.After(mem.ExpiresAtUtc) {
		mem.Status = "expired"
		changed = true
	}

	if changed {
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)
	}
	return mem
}

func (e *MemberEngine) reactivatePausedGrantsForQuotaLocked(ctx context.Context, ownerID, memberID string, now time.Time) {
	grants, _ := e.repo.ListPeerGrants(ctx, ownerID)
	bumped := make(map[string]bool)
	for _, g := range grants {
		// ONLY reactivate paused grants — NEVER resurrect revoked or blacklisted keys! (A17)
		if g.MemberID == memberID && g.Status == "paused" {
			g.Status = "active"
			g.SyncState = "submitted"
			g.UpdatedAt = now
			_ = e.repo.SavePeerGrant(ctx, g)
			bumped[g.NodeKey] = true
		}
	}
	for nk := range bumped {
		e.bumpNodeRevisionLocked(ctx, ownerID, nk, now)
	}
}

func (e *MemberEngine) allocateTunnelIPLocked(ctx context.Context, ownerID string, nd store.BoundNode) (string, error) {
	if nd.WGConfig == nil {
		return "", ErrAgentNotInstalled
	}
	var occupied []string
	grants, _ := e.repo.ListPeerGrantsByNode(ctx, ownerID, nd.NodeKey)
	for _, g := range grants {
		if g.Status == "active" || g.Status == "paused" || g.Status == "pending" {
			occupied = append(occupied, g.TunnelIP)
		}
	}
	obs, _ := e.repo.ListObservedPeers(ctx, ownerID, nd.NodeKey)
	for _, op := range obs {
		for _, ip := range strings.Split(op.AllowedIPs, ",") {
			if strings.TrimSpace(ip) != "" {
				occupied = append(occupied, strings.TrimSpace(ip))
			}
		}
	}
	return wireguard.AllocateNextIPv4(nd.WGConfig.TunnelCIDR, nd.WGConfig.ServerTunnelIP, occupied)
}

func (e *MemberEngine) bumpNodeRevisionLocked(ctx context.Context, ownerID, nodeKey string, now time.Time) int64 {
	ag, err := e.repo.GetNodeAgentByNodeKey(ctx, ownerID, nodeKey)
	if err != nil {
		return 0
	}
	ag.ConfigRevision++
	ag.UpdatedAt = now
	_ = e.repo.SaveNodeAgent(ctx, ag)
	return ag.ConfigRevision
}

func (e *MemberEngine) revokeMemberInvitesLocked(ctx context.Context, ownerID, memberID string) {
	invites, _ := e.repo.ListInvites(ctx, ownerID)
	for _, inv := range invites {
		if inv.MemberID == memberID && (inv.Status == "active" || inv.Status == "submitted") {
			inv.Status = "revoked"
			_ = e.repo.SaveInvite(ctx, inv)
		}
	}
}

func activityLabel(hs, now time.Time) string {
	if hs.IsZero() {
		return "未握手"
	}
	diff := now.Sub(hs)
	if diff <= RecentHandshakeThreshold {
		return "最近活动"
	}
	if diff <= IdleHandshakeThreshold {
		return "暂无近期活动"
	}
	return "暂无近期活动"
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func defaultTZ(tz string) string {
	if tz == "" {
		return period.DefaultGCPTimezone
	}
	return tz
}
