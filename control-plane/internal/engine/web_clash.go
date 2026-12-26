package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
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
	ErrWebClashDisabled  = errors.New("当前账户尚未开启网页 Clash 邀请功能")
	ErrUpgradeRequired   = errors.New("该申请需核对八位验证码，请升级机主端 App 至 V1.2 后审批")
	ErrVerifyConfirmReq  = errors.New("请先向同学核对八位验证码并勾选确认后再批准")
	ErrPermissionChanged = errors.New("成员权限在提交申请后已变更，旧核对码已失效，请重新发送邀请")
	ErrDeliveryExpired   = errors.New("网页交付窗口已过期，请联系机主重新签发（已导入设备不受影响）")
	ErrNoReadyNodes      = errors.New("所选节点尚未完成真实回读生效，请继续等待节点就绪")
	ErrRequestConflict   = errors.New("申请状态或授权版本已变化，请刷新后重试")
)

// IsWebClashEnabled checks server default env (MISSLSF_WEB_CLASH_DEFAULT) and per-account override.
func (e *MemberEngine) IsWebClashEnabled(ctx context.Context, ownerID string) bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("MISSLSF_WEB_CLASH_DEFAULT")), "disabled") {
		return false
	}
	acc, err := e.repo.GetAccount(ctx, ownerID)
	if err != nil {
		return true
	}
	return acc.WebClashMode != "disabled"
}

// SetWebClashEnabled toggles web Clash onboarding per account.
// On disable (rollback): immediately stops issuing new tickets and invalidates incomplete web sessions,
// while preserving ALL already-approved devices, grants, quotas, and usage history (PRD §7 threshold 4).
func (e *MemberEngine) SetWebClashEnabled(ctx context.Context, ownerID string, enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	acc, err := e.repo.GetAccount(ctx, ownerID)
	if err != nil {
		return err
	}
	if enabled {
		acc.WebClashMode = "enabled"
	} else {
		acc.WebClashMode = "disabled"
	}
	acc.UpdatedAt = now
	if err := e.repo.UpsertAccount(ctx, acc); err != nil {
		return err
	}
	if !enabled {
		invs, err := e.repo.ListInvites(ctx, ownerID)
		if err != nil {
			return err
		}
		for _, inv := range invs {
			if inv.Mode == "device_code_v3" && inv.Status == "active" {
				if _, err := e.RevokeCode(ctx, ownerID, inv.InviteID); err != nil && !errors.Is(err, ErrConsumed) {
					return err
				}
			}
			if inv.Mode == "web_clash" && (inv.Status == "active" || inv.Status == "submitted") {
				inv.Status = "revoked"
				_ = e.repo.SaveInvite(ctx, inv)
			}
		}
		reqs, _ := e.repo.ListGuestRequests(ctx, ownerID)
		for _, r := range reqs {
			if r.Mode != "web_clash" {
				continue
			}
			if r.Status == "pending_approval" {
				r.Status = "cancelled"
				r.RequestVersion++
				r.CancelReason = "feature_disabled_rollback"
				r.PollToken = ""
				_ = e.repo.SaveGuestRequest(ctx, r)
			} else if r.Status == "approved" || r.Status == "partial_failed" {
				// Close web delivery window ONLY; NEVER revoke already-approved devices or grants!
				r.DeliveryExpiresAtUtc = time.Time{}
				r.RequestVersion++
				_ = e.repo.SaveGuestRequest(ctx, r)
			}
		}
	}
	return nil
}

// CreateWebClashInvite generates a 10-minute single-use browser Clash invite with opaque nodeRefs
// and a high-entropy ticket transported strictly in URL fragment (#ticket).
func (e *MemberEngine) CreateWebClashInvite(ctx context.Context, ownerID, endpoint string, req apiv1.CreateInviteRequest) (apiv1.InviteDTO, error) {
	if !e.IsWebClashEnabled(ctx, ownerID) {
		return apiv1.InviteDTO{}, ErrWebClashDisabled
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	var mem store.Member
	var allowedNodes []string

	if req.MemberID != "" {
		var err error
		mem, err = e.repo.GetMember(ctx, ownerID, req.MemberID)
		if err != nil {
			return apiv1.InviteDTO{}, err
		}
		if mem.IsOwner {
			return apiv1.InviteDTO{}, errors.New("本人设备请使用「添加本人设备」，不可使用访客邀请")
		}
		if mem.Status == "deleted" {
			return apiv1.InviteDTO{}, store.ErrNotFound
		}
		if mem.Blacklisted {
			return apiv1.InviteDTO{}, ErrMemberBlacklisted
		}
		if len(req.AllowedNodes) > 0 {
			allowedNodes = dedupStrings(req.AllowedNodes)
		} else {
			allowedNodes = dedupStrings(mem.AllowedNodes)
		}
		if len(allowedNodes) == 0 {
			return apiv1.InviteDTO{}, errors.New("请至少显式选择一台允许使用的节点")
		}
		for _, nk := range allowedNodes {
			if _, err := e.repo.GetNode(ctx, ownerID, nk); err != nil {
				return apiv1.InviteDTO{}, fmt.Errorf("节点不存在: %s", nk)
			}
		}
		// Keep member permission version initialized
		if mem.PermissionVersion <= 0 {
			mem.PermissionVersion = 1
			_ = e.repo.SaveMember(ctx, mem)
		}
	} else {
		// New guest: MUST explicitly specify allowedNodes (never default to all nodes! PRD §1.1)
		allowedNodes = dedupStrings(req.AllowedNodes)
		if len(allowedNodes) == 0 {
			return apiv1.InviteDTO{}, errors.New("新访客必须显式选择允许节点，禁止默认开放全部节点")
		}
		if strings.TrimSpace(req.DisplayName) == "" {
			return apiv1.InviteDTO{}, errors.New("请填写成员昵称")
		}
		for _, nk := range allowedNodes {
			if _, err := e.repo.GetNode(ctx, ownerID, nk); err != nil {
				return apiv1.InviteDTO{}, fmt.Errorf("节点不存在: %s", nk)
			}
		}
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
			devLimit = 1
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
			AllowedNodes:      allowedNodes,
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

	// Optionally supersede prior unused active invites for this member (PRD §3.1 item 2)
	superseded := 0
	if req.SupersedePrevious {
		existingInvs, _ := e.repo.ListInvites(ctx, ownerID)
		for _, old := range existingInvs {
			if old.MemberID == mem.MemberID && old.Status == "active" {
				old.Status = "revoked"
				_ = e.repo.SaveInvite(ctx, old)
				superseded++
			}
		}
	}

	ttl := req.InviteTTLMinutes
	if ttl <= 0 || ttl > 10 {
		ttl = 10
	}
	expiresAt := now.Add(time.Duration(ttl) * time.Minute)
	if deadline := mem.RegistrationDeadline(); !deadline.IsZero() {
		if !now.Before(deadline) {
			return apiv1.InviteDTO{}, ErrInviteInvalid
		}
		if deadline.Before(expiresAt) {
			expiresAt = deadline
		}
	}
	if !mem.ExpiresAtUtc.IsZero() && mem.ExpiresAtUtc.Before(expiresAt) {
		if !now.Before(mem.ExpiresAtUtc) {
			return apiv1.InviteDTO{}, errors.New("成员使用有效期已过，请先延长有效期")
		}
		expiresAt = mem.ExpiresAtUtc
	}

	ticket, err := randomURLTicket(32)
	if err != nil {
		return apiv1.InviteDTO{}, err
	}
	ticketHash := auth.HashSecret(ticket)

	// Assign opaque nodeRef IDs (n1, n2...) so URLs/preview/logs never reveal GCP project/zone/VM names!
	nodeRefs := make(map[string]string, len(allowedNodes))
	var nodeAliasList []string
	for i, nk := range allowedNodes {
		ref := fmt.Sprintf("n%d", i+1)
		nodeRefs[ref] = nk
		if nd, err := e.repo.GetNode(ctx, ownerID, nk); err == nil {
			nodeAliasList = append(nodeAliasList, displayAlias(nd))
		} else {
			nodeAliasList = append(nodeAliasList, ref)
		}
	}

	inv := store.Invite{
		InviteID:          "inv_" + auth.RandomHex(10),
		InviteCode:        "WCI-" + strings.ToUpper(auth.RandomHex(6)),
		Mode:              "web_clash",
		TicketHash:        ticketHash,
		OwnerID:           ownerID,
		MemberID:          mem.MemberID,
		DisplayName:       mem.DisplayName,
		AllowedNodes:      allowedNodes,
		NodeRefs:          nodeRefs,
		PermissionVersion: maxInt64(mem.PermissionVersion, 1),
		DeviceLimit:       mem.DeviceLimit,
		QuotaUnlimited:    mem.QuotaUnlimited,
		QuotaLimitBytes:   mem.QuotaLimitBytes,
		QuotaDisplayUnit:  mem.QuotaDisplayUnit,
		QuotaDirection:    mem.QuotaDirection,
		QuotaMode:         mem.QuotaMode,
		MemberExpiresUtc:  mem.ExpiresAtUtc,
		Status:            "active",
		ExpiresAtUtc:      expiresAt,
		CreatedAt:         now,
	}
	if err := e.repo.SaveInvite(ctx, inv); err != nil {
		return apiv1.InviteDTO{}, err
	}

	baseURL := strings.TrimRight(endpoint, "/")
	shareURL := baseURL + "/invite#" + ticket
	shareText := fmt.Sprintf(
		"请用准备使用 Clash 的那台设备（电脑用就用电脑打开）在 10 分钟内访问下方链接点「申请使用」，不需要安装任何管理工具；若当前网络打不开请联系我：\n%s",
		shareURL,
	)

	dto := apiv1.InviteDTO{
		InviteID:        inv.InviteID,
		InviteCode:      inv.InviteCode,
		Mode:            "web_clash",
		Endpoint:        baseURL,
		MemberID:        inv.MemberID,
		DisplayName:     inv.DisplayName,
		AllowedNodes:    inv.AllowedNodes,
		Status:          inv.Status,
		ExpiresAtUtc:    inv.ExpiresAtUtc.Format(time.RFC3339),
		QRPayload:       shareURL,
		ShareURL:        shareURL,
		ShareText:       shareText,
		SupersededCount: superseded,
	}
	if !inv.MemberExpiresUtc.IsZero() {
		dto.MemberExpiresUtc = inv.MemberExpiresUtc.Format(time.RFC3339)
	}
	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "info",
		Action:       "web_clash_invite_created",
		Result:       "active",
		Message:      fmt.Sprintf("已为「%s」签发 10 分钟单次 Clash 网页邀请（节点：%s）", inv.DisplayName, strings.Join(nodeAliasList, "、")),
	})
	return dto, nil
}

// CancelInvite revokes an unused active invite immediately (PRD §3.1 item 2).
func (e *MemberEngine) CancelInvite(ctx context.Context, ownerID, inviteID string) error {
	if strings.HasPrefix(inviteID, "dc_") {
		_, err := e.RevokeCode(ctx, ownerID, inviteID)
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	inv, err := e.repo.GetInviteByID(ctx, ownerID, inviteID)
	if err != nil {
		return err
	}
	if inv.Status != "active" {
		return errors.New("该邀请已被使用、过期或取消")
	}
	inv.Status = "revoked"
	return e.repo.SaveInvite(ctx, inv)
}

// PreviewWebClashTicket validates a ticket WITHOUT consuming it and returns sanitized metadata (PRD §5).
func (e *MemberEngine) PreviewWebClashTicket(ctx context.Context, ticket, requestHost string) (apiv1.GuestV2PreviewResponse, error) {
	now := e.nowFunc()
	ticket = strings.TrimSpace(ticket)
	if len(ticket) < 16 {
		return apiv1.GuestV2PreviewResponse{}, store.ErrWebTicketUnavailable
	}
	inv, err := e.repo.GetInviteByTicketHash(ctx, auth.HashSecret(ticket))
	if err != nil || inv.Mode != "web_clash" || inv.Status != "active" || !now.Before(inv.ExpiresAtUtc) {
		return apiv1.GuestV2PreviewResponse{}, store.ErrWebTicketUnavailable
	}
	if !e.IsWebClashEnabled(ctx, inv.OwnerID) {
		return apiv1.GuestV2PreviewResponse{}, store.ErrWebTicketUnavailable
	}
	mem, err := e.repo.GetMember(ctx, inv.OwnerID, inv.MemberID)
	if err != nil || mem.Status == "deleted" || mem.Blacklisted {
		return apiv1.GuestV2PreviewResponse{}, store.ErrWebTicketUnavailable
	}
	if !mem.ExpiresAtUtc.IsZero() && !now.Before(mem.ExpiresAtUtc) {
		return apiv1.GuestV2PreviewResponse{}, store.ErrWebTicketUnavailable
	}
	if deadline := mem.RegistrationDeadline(); !deadline.IsZero() && !now.Before(deadline) {
		return apiv1.GuestV2PreviewResponse{}, store.ErrWebTicketUnavailable
	}
	if inv.PermissionVersion > 0 && mem.PermissionVersion > 0 && mem.PermissionVersion != inv.PermissionVersion {
		return apiv1.GuestV2PreviewResponse{}, store.ErrWebTicketUnavailable
	}

	// Build opaque node list sorted deterministically
	refs := make([]string, 0, len(inv.NodeRefs))
	for ref := range inv.NodeRefs {
		refs = append(refs, ref)
	}
	sort.Strings(refs)

	nodeOpts := make([]apiv1.GuestV2NodeOption, 0, len(refs))
	for _, ref := range refs {
		nk := inv.NodeRefs[ref]
		nd, ndErr := e.repo.GetNode(ctx, inv.OwnerID, nk)
		alias := ref
		st := "ready_for_apply"
		reason := ""
		if ndErr != nil {
			st = "limited"
			reason = "节点暂不可用"
		} else {
			alias = displayAlias(nd)
			if strings.ToUpper(nd.State) != "RUNNING" && nd.State != "" {
				st = "stopped"
				reason = "节点当前未开机"
			} else if ag, agErr := e.repo.GetNodeAgentByNodeKey(ctx, inv.OwnerID, nk); agErr != nil {
				st = "offline"
				reason = "节点管理程序未接入"
			} else if now.Sub(ag.LastHeartbeatAt) > AgentOnlineTimeout {
				st = "offline"
				reason = "节点管理程序当前离线"
			} else if ag.Mode != "managed" {
				st = "read_only"
				reason = "节点当前为只读模式，需机主先开启托管"
			}
		}
		nodeOpts = append(nodeOpts, apiv1.GuestV2NodeOption{
			NodeRef: ref,
			Alias:   alias,
			Status:  st,
			Reason:  reason,
		})
	}

	host := strings.TrimSpace(requestHost)
	if host == "" {
		if acc, err := e.repo.GetAccount(ctx, inv.OwnerID); err == nil {
			if u, pErr := url.Parse(acc.ControlEndpoint); pErr == nil && u.Host != "" {
				host = u.Host
			}
		}
	}

	resp := apiv1.GuestV2PreviewResponse{
		ServiceHost:        host,
		DisplayName:        inv.DisplayName,
		QuotaSummary:       formatMemberQuotaSummary(mem),
		DeviceLimit:        mem.DeviceLimit,
		InviteExpiresAtUtc: inv.ExpiresAtUtc.Format(time.RFC3339),
		ServerTimeUtc:      now.Format(time.RFC3339),
		Nodes:              nodeOpts,
	}
	if !mem.ExpiresAtUtc.IsZero() {
		resp.MemberExpiresUtc = mem.ExpiresAtUtc.Format(time.RFC3339)
	}
	return resp, nil
}

// SubmitWebClashApplication atomically consumes a web_clash ticket across instances (Firestore Tx / memstore lock)
// and issues an owner-unique 8-digit verification code (C02, C03, C04).
func (e *MemberEngine) SubmitWebClashApplication(ctx context.Context, req apiv1.GuestV2ApplicationRequest) (apiv1.GuestV2ApplicationResponse, error) {
	now := e.nowFunc()
	ticket := strings.TrimSpace(req.Ticket)
	if len(ticket) < 16 || strings.TrimSpace(req.ClientRequestID) == "" || len(strings.TrimSpace(req.PollTokenHash)) != 64 {
		return apiv1.GuestV2ApplicationResponse{}, store.ErrWebTicketUnavailable
	}
	ticketHash := auth.HashSecret(ticket)
	inv, err := e.repo.GetInviteByTicketHash(ctx, ticketHash)
	if err != nil || inv.Mode != "web_clash" {
		return apiv1.GuestV2ApplicationResponse{}, store.ErrWebTicketUnavailable
	}
	if !e.IsWebClashEnabled(ctx, inv.OwnerID) {
		return apiv1.GuestV2ApplicationResponse{}, store.ErrWebTicketUnavailable
	}

	if len(req.NodeKeys) == 0 || len(req.NodeKeys) != len(inv.NodeRefs) {
		return apiv1.GuestV2ApplicationResponse{}, errors.New("请为本次邀请中的全部节点分别生成独立公钥")
	}

	resolvedNodeKeys := make(map[string]string, len(req.NodeKeys))
	resolvedNodeRefs := make(map[string]string, len(req.NodeKeys))
	fpMap := make(map[string]string, len(req.NodeKeys))
	seenPub := make(map[string]bool, len(req.NodeKeys))

	for _, entry := range req.NodeKeys {
		nk, ok := inv.NodeRefs[entry.NodeRef]
		if !ok {
			return apiv1.GuestV2ApplicationResponse{}, ErrNodeNotAllowed
		}
		if _, dupRef := resolvedNodeRefs[entry.NodeRef]; dupRef {
			return apiv1.GuestV2ApplicationResponse{}, errors.New("重复的节点公钥项")
		}
		fp, err := wireguard.ShortFingerprint(entry.PublicKey)
		if err != nil {
			return apiv1.GuestV2ApplicationResponse{}, err
		}
		if seenPub[entry.PublicKey] {
			return apiv1.GuestV2ApplicationResponse{}, store.ErrWebDuplicatePubKey
		}
		seenPub[entry.PublicKey] = true
		resolvedNodeKeys[nk] = entry.PublicKey
		resolvedNodeRefs[entry.NodeRef] = nk
		fpMap[nk] = fp
	}

	devLabel := sanitizeDeviceLabel(req.DeviceLabel, req.Platform)
	platform := sanitizePlatform(req.Platform)
	digest := computeWebAppDigest(ticketHash, devLabel, platform, resolvedNodeKeys)

	app, idempHit, err := e.repo.SubmitWebApplication(ctx, store.SubmitWebAppOp{
		TicketHash:      ticketHash,
		NewRequestID:    "wapp_" + auth.RandomHex(10),
		ClientRequestID: strings.TrimSpace(req.ClientRequestID),
		PollTokenHash:   strings.ToLower(strings.TrimSpace(req.PollTokenHash)),
		RequestDigest:   digest,
		DeviceLabel:     devLabel,
		Platform:        platform,
		NodeKeys:        resolvedNodeKeys,
		NodeRefs:        resolvedNodeRefs,
		Fingerprints:    fpMap,
		Now:             now,
	})
	if err != nil {
		return apiv1.GuestV2ApplicationResponse{}, err
	}

	if !idempHit {
		_ = e.notifier.Dispatch(ctx, notify.Message{
			OwnerID:  app.OwnerID,
			Category: "member",
			Severity: "info",
			Title:    fmt.Sprintf("待核对 Clash 接入申请：%s - %s", inv.DisplayName, app.DeviceLabel),
			Body:     "请向同学核对 8 位验证码后在「成员与设备」页审批（为防泄漏，通知正文不展示核对码）。",
			Action:   "web_application_submitted",
			Result:   "pending_approval",
		})
	}

	nodes := e.buildWebNodesProgress(ctx, app, false, now)
	return apiv1.GuestV2ApplicationResponse{
		ApplicationID:      app.RequestID,
		Status:             app.Status,
		VerifyCode:         app.VerifyCode,
		VerifyCodeDisplay:  formatVerifyCode(app.VerifyCode),
		ReviewExpiresAtUtc: app.ExpiresAtUtc.Format(time.RFC3339),
		ServerTimeUtc:      now.Format(time.RFC3339),
		Nodes:              nodes,
	}, nil
}

// ListOwnerGuestRequestsV12 returns enriched pending & active-delivery guest/web requests for the owner UI.
func (e *MemberEngine) ListOwnerGuestRequestsV12(ctx context.Context, ownerID string) ([]apiv1.OwnerGuestRequestDTO, error) {
	now := e.nowFunc()
	reqs, err := e.repo.ListGuestRequests(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	nodes, _ := e.repo.ListNodes(ctx, ownerID)
	aliasMap := make(map[string]string, len(nodes))
	for _, nd := range nodes {
		aliasMap[nd.NodeKey] = displayAlias(nd)
	}
	members, _ := e.repo.ListMembers(ctx, ownerID)
	memMap := make(map[string]store.Member, len(members))
	for _, m := range members {
		memMap[m.MemberID] = m
	}

	out := make([]apiv1.OwnerGuestRequestDTO, 0, len(reqs))
	for _, r := range reqs {
		if r.Mode == "device_code_v3" {
			continue
		}
		st := r.Status
		if st == "pending_approval" && !r.ReviewPending(now) {
			st = "expired"
		}
		mem := memMap[r.MemberID]
		if mem.Status == "deleted" && st != "expired" && st != "rejected" && st != "cancelled" {
			st = "rejected"
		}
		nAliases := make(map[string]string, len(r.NodeKeys))
		for nk := range r.NodeKeys {
			if a := aliasMap[nk]; a != "" {
				nAliases[nk] = a
			} else {
				nAliases[nk] = nk
			}
		}
		mode := r.Mode
		if mode == "" {
			if r.BindingID != "" {
				mode = "device_binding"
			} else {
				mode = "legacy"
			}
		}
		dto := apiv1.OwnerGuestRequestDTO{
			RequestID:         r.RequestID,
			InviteID:          r.InviteID,
			Mode:              mode,
			MemberID:          r.MemberID,
			MemberName:        mem.DisplayName,
			DeviceLabel:       r.DeviceLabel,
			Platform:          r.Platform,
			VerifyCode:        r.VerifyCode,
			VerifyCodeDisplay: formatVerifyCode(r.VerifyCode),
			RequestVersion:    maxInt64(r.RequestVersion, 1),
			PermissionVersion: maxInt64(r.PermissionVersion, 1),
			QuotaSummary:      formatMemberQuotaSummary(mem),
			ApprovedDeviceID:  r.ApprovedDeviceID,
			Fingerprints:      r.Fingerprints,
			NodeAliases:       nAliases,
			Status:            st,
			CreatedAt:         r.CreatedAt.Format(time.RFC3339),
			Nodes:             e.buildWebNodesProgress(ctx, r, true, now),
		}
		if !mem.ExpiresAtUtc.IsZero() {
			dto.MemberExpiresUtc = mem.ExpiresAtUtc.Format(time.RFC3339)
		}
		if !r.ExpiresAtUtc.IsZero() {
			expStr := r.ExpiresAtUtc.Format(time.RFC3339)
			dto.ExpiresAtUtc = expStr
			dto.ReviewExpiresAtUtc = expStr
		}
		if !r.DeliveryExpiresAtUtc.IsZero() {
			dto.DeliveryExpiresAtUtc = r.DeliveryExpiresAtUtc.Format(time.RFC3339)
		}
		out = append(out, dto)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

// ApproveGuestRequestV12 approves a web_clash (or legacy) application with mandatory 8-digit verification
// confirmation, permission-version recheck (C05), device limit guard, and 15-minute delivery window.
func (e *MemberEngine) ApproveGuestRequestV12(ctx context.Context, ownerID, requestID, actor string, req apiv1.ApproveGuestRequestV12) (apiv1.OwnerGuestRequestDTO, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	greq, err := e.repo.GetGuestRequest(ctx, requestID)
	if err != nil || greq.OwnerID != ownerID {
		return apiv1.OwnerGuestRequestDTO{}, store.ErrNotFound
	}

	if greq.Mode == "web_clash" {
		if !req.VerifiedCodeConfirmed {
			return apiv1.OwnerGuestRequestDTO{}, ErrVerifyConfirmReq
		}
		if req.ExpectedRequestVersion > 0 && greq.RequestVersion > 0 && greq.RequestVersion != req.ExpectedRequestVersion {
			return apiv1.OwnerGuestRequestDTO{}, ErrRequestConflict
		}
	}

	// Idempotent replay when already approved
	if greq.Status == "approved" {
		list, _ := e.ListOwnerGuestRequestsV12(ctx, ownerID)
		for _, item := range list {
			if item.RequestID == greq.RequestID {
				return item, nil
			}
		}
	}
	if !greq.ReviewPending(now) {
		if greq.Status == "pending_approval" {
			greq.Status = "expired"
			greq.RequestVersion++
			_ = e.repo.SaveGuestRequest(ctx, greq)
		}
		return apiv1.OwnerGuestRequestDTO{}, store.ErrWebNotPending
	}

	mem, err := e.repo.GetMember(ctx, ownerID, greq.MemberID)
	if err != nil || mem.Status == "deleted" {
		return apiv1.OwnerGuestRequestDTO{}, store.ErrNotFound
	}
	if mem.Blacklisted {
		return apiv1.OwnerGuestRequestDTO{}, ErrMemberBlacklisted
	}
	if !mem.ExpiresAtUtc.IsZero() && !now.Before(mem.ExpiresAtUtc) {
		return apiv1.OwnerGuestRequestDTO{}, errors.New("成员使用期限已到，无法批准")
	}

	// Strict permission-version recheck (C05): if scope/quota/limit/expiry changed after submission, reject old code!
	curPermVer := maxInt64(mem.PermissionVersion, 1)
	if greq.Mode == "web_clash" {
		if (greq.PermissionVersion > 0 && curPermVer != greq.PermissionVersion) ||
			(req.ExpectedPermissionVersion > 0 && curPermVer != req.ExpectedPermissionVersion) {
			return apiv1.OwnerGuestRequestDTO{}, ErrPermissionChanged
		}
		for nk := range greq.NodeKeys {
			if !containsStr(mem.AllowedNodes, nk) {
				return apiv1.OwnerGuestRequestDTO{}, ErrPermissionChanged
			}
		}
	}

	// Enforce device limit inside lock
	existingDevs, _ := e.repo.ListMemberDevices(ctx, ownerID, mem.MemberID)
	activeCount := 0
	for _, d := range existingDevs {
		if d.Status == "active" || d.Status == "pending" || d.Status == "paused" {
			activeCount++
		}
	}
	if mem.DeviceLimit > 0 && activeCount >= mem.DeviceLimit {
		return apiv1.OwnerGuestRequestDTO{}, ErrDeviceLimitExceeded
	}

	dev := store.MemberDevice{
		DeviceID:  "mdev_" + auth.RandomHex(10),
		OwnerID:   ownerID,
		MemberID:  mem.MemberID,
		Label:     greq.DeviceLabel,
		Platform:  greq.Platform,
		IsOwner:   mem.IsOwner,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}

	var sortedNodes []string
	for nk := range greq.NodeKeys {
		sortedNodes = append(sortedNodes, nk)
	}
	sort.Strings(sortedNodes)

	var createdGrants []store.PeerGrant
	for _, nk := range sortedNodes {
		pubKey := greq.NodeKeys[nk]
		if _, err := e.repo.FindPeerGrantByPublicKey(ctx, ownerID, pubKey); err == nil {
			return apiv1.OwnerGuestRequestDTO{}, ErrDuplicatePublicKey
		}
		nd, err := e.repo.GetNode(ctx, ownerID, nk)
		if err != nil {
			return apiv1.OwnerGuestRequestDTO{}, err
		}
		if nd.WGConfig == nil {
			return apiv1.OwnerGuestRequestDTO{}, ErrAgentNotInstalled
		}
		tunnelIP, err := e.allocateTunnelIPLocked(ctx, ownerID, nd)
		if err != nil {
			return apiv1.OwnerGuestRequestDTO{}, err
		}
		rev := e.bumpNodeRevisionLocked(ctx, ownerID, nk, now)

		createdGrants = append(createdGrants, store.PeerGrant{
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
			GrantVersion:     1,
			VerifiedLive:     false, // Strictly false until live wg dump VerifiedPresent ack arrives (C07)!
			CreatedAt:        now,
			UpdatedAt:        now,
		})
	}

	if err := e.repo.SaveMemberDevice(ctx, dev); err != nil {
		return apiv1.OwnerGuestRequestDTO{}, err
	}
	for _, g := range createdGrants {
		if err := e.repo.SavePeerGrant(ctx, g); err != nil {
			return apiv1.OwnerGuestRequestDTO{}, err
		}
	}

	if mem.Status == "pending" || mem.Status == "revoked" {
		mem.Status = "whitelist"
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)
	}
	if greq.InviteID != "" {
		if inv, err := e.repo.GetInviteByID(ctx, ownerID, greq.InviteID); err == nil {
			inv.Status = "approved"
			_ = e.repo.SaveInvite(ctx, inv)
		}
	}

	deliveryExp := now.Add(store.WebDeliveryWindow)
	if !mem.ExpiresAtUtc.IsZero() && mem.ExpiresAtUtc.Before(deliveryExp) {
		deliveryExp = mem.ExpiresAtUtc
	}
	greq.Status = "approved"
	greq.ApprovedDeviceID = dev.DeviceID
	greq.RequestVersion++
	greq.DeliveryExpiresAtUtc = deliveryExp
	if err := e.repo.SaveGuestRequest(ctx, greq); err != nil {
		return apiv1.OwnerGuestRequestDTO{}, err
	}

	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "info",
		Action:       "web_application_approved",
		Result:       "approved_syncing",
		Message:      fmt.Sprintf("已核对并批准「%s」设备「%s」（%d 台节点等待回读生效）", mem.DisplayName, dev.Label, len(createdGrants)),
	})

	list, _ := e.ListOwnerGuestRequestsV12(ctx, ownerID)
	for _, item := range list {
		if item.RequestID == greq.RequestID {
			return item, nil
		}
	}
	return apiv1.OwnerGuestRequestDTO{RequestID: greq.RequestID, Status: greq.Status, ApprovedDeviceID: dev.DeviceID}, nil
}

// RejectGuestRequestV12 rejects a pending web/guest application without blacklisting the member (PRD §3.1, §5).
func (e *MemberEngine) RejectGuestRequestV12(ctx context.Context, ownerID, requestID, actor string, req apiv1.RejectGuestRequestV12) (store.PendingGuestRequest, error) {
	return e.repo.RejectWebApplication(ctx, store.RejectWebAppOp{
		OwnerID:         ownerID,
		RequestID:       requestID,
		ExpectedVersion: req.ExpectedRequestVersion,
		Reason:          strings.TrimSpace(req.Reason),
		Actor:           actor,
		EventID:         "ev_" + auth.RandomHex(10),
		Now:             e.nowFunc(),
	})
}

// RetryWebApplicationNode bumps ConfigRevision on one failed/offline node for an approved web application
// without duplicating the logical device or zeroing usage (C09).
func (e *MemberEngine) RetryWebApplicationNode(ctx context.Context, ownerID, requestID, nodeKey string) (apiv1.OwnerGuestRequestDTO, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	greq, err := e.repo.GetGuestRequest(ctx, requestID)
	if err != nil || greq.OwnerID != ownerID {
		return apiv1.OwnerGuestRequestDTO{}, store.ErrNotFound
	}
	if greq.Status != "approved" || greq.ApprovedDeviceID == "" {
		return apiv1.OwnerGuestRequestDTO{}, errors.New("仅已批准的申请支持重试节点")
	}
	grants, _ := e.repo.ListPeerGrantsByNode(ctx, ownerID, nodeKey)
	found := false
	for _, g := range grants {
		if g.DeviceID == greq.ApprovedDeviceID && g.Status == "active" {
			rev := e.bumpNodeRevisionLocked(ctx, ownerID, nodeKey, now)
			g.RequiredRevision = rev
			g.SyncState = "submitted"
			g.VerifiedLive = false
			g.UpdatedAt = now
			_ = e.repo.SavePeerGrant(ctx, g)
			found = true
			break
		}
	}
	if !found {
		return apiv1.OwnerGuestRequestDTO{}, store.ErrNotFound
	}
	// Extend delivery window slightly if still within member validity so guest can retrieve recovered node
	if !greq.DeliveryExpiresAtUtc.IsZero() && now.Before(greq.DeliveryExpiresAtUtc) {
		nextExp := now.Add(store.WebDeliveryWindow)
		if mem, mErr := e.repo.GetMember(ctx, ownerID, greq.MemberID); mErr == nil && !mem.ExpiresAtUtc.IsZero() && mem.ExpiresAtUtc.Before(nextExp) {
			nextExp = mem.ExpiresAtUtc
		}
		if nextExp.After(greq.DeliveryExpiresAtUtc) {
			greq.DeliveryExpiresAtUtc = nextExp
			_ = e.repo.SaveGuestRequest(ctx, greq)
		}
	}
	list, _ := e.ListOwnerGuestRequestsV12(ctx, ownerID)
	for _, item := range list {
		if item.RequestID == requestID {
			return item, nil
		}
	}
	return apiv1.OwnerGuestRequestDTO{RequestID: requestID, Status: greq.Status}, nil
}

// PollWebClashApplication returns live per-node verification status for the guest browser without returning full config.
func (e *MemberEngine) PollWebClashApplication(ctx context.Context, appID, pollToken string) (apiv1.GuestV2PollResponse, error) {
	now := e.nowFunc()
	greq, err := e.repo.GetGuestRequest(ctx, appID)
	if err != nil || greq.Mode != "web_clash" {
		return apiv1.GuestV2PollResponse{}, store.ErrNotFound
	}
	if pollToken == "" || greq.PollToken == "" || greq.PollToken != auth.HashSecret(pollToken) {
		return apiv1.GuestV2PollResponse{}, auth.ErrUnauthenticated
	}

	mem, memErr := e.repo.GetMember(ctx, greq.OwnerID, greq.MemberID)
	if memErr != nil || mem.Status == "deleted" || mem.Blacklisted {
		return apiv1.GuestV2PollResponse{
			ApplicationID: appID,
			Status:        "revoked",
			DeviceLabel:   greq.DeviceLabel,
			Platform:      greq.Platform,
			ServerTimeUtc: now.Format(time.RFC3339),
			Nodes:         []apiv1.WebNodeProgressDTO{},
			RecoveryHint:  "授权已失效或被撤销，请联系机主。",
		}, nil
	}

	if greq.Status == "pending_approval" && !greq.ReviewPending(now) {
		greq.Status = "expired"
		greq.RequestVersion++
		_ = e.repo.SaveGuestRequest(ctx, greq)
	}

	nodes := e.buildWebNodesProgress(ctx, greq, false, now)
	resp := apiv1.GuestV2PollResponse{
		ApplicationID:     greq.RequestID,
		Status:            greq.Status,
		DeviceLabel:       greq.DeviceLabel,
		Platform:          greq.Platform,
		RequestVersion:    maxInt64(greq.RequestVersion, 1),
		PermissionVersion: maxInt64(greq.PermissionVersion, 1),
		ServerTimeUtc:     now.Format(time.RFC3339),
		Nodes:             nodes,
	}
	if greq.Status == "pending_approval" {
		resp.VerifyCode = greq.VerifyCode
		resp.VerifyCodeDisplay = formatVerifyCode(greq.VerifyCode)
	}
	if !greq.ExpiresAtUtc.IsZero() {
		resp.ReviewExpiresAtUtc = greq.ExpiresAtUtc.Format(time.RFC3339)
	}
	if !greq.DeliveryExpiresAtUtc.IsZero() {
		resp.DeliveryExpiresAtUtc = greq.DeliveryExpiresAtUtc.Format(time.RFC3339)
	}
	if !mem.ExpiresAtUtc.IsZero() {
		resp.MemberExpiresUtc = mem.ExpiresAtUtc.Format(time.RFC3339)
	}

	if greq.Status == "approved" {
		if !e.IsWebClashEnabled(ctx, greq.OwnerID) {
			resp.Status = "delivery_expired"
			resp.RecoveryHint = "机主已暂停网页配置交付，已导入设备不受影响。"
			return resp, nil
		}
		if greq.ApprovedDeviceID != "" {
			if dev, err := e.repo.GetMemberDevice(ctx, greq.OwnerID, greq.ApprovedDeviceID); err != nil || dev.Status == "revoked" || dev.Status == "blacklisted" {
				resp.Status = "revoked"
				resp.RecoveryHint = "该设备授权已被机主撤销，请联系机主重新签发。"
				return resp, nil
			}
		}
		if !mem.ExpiresAtUtc.IsZero() && !now.Before(mem.ExpiresAtUtc) {
			resp.Status = "expired"
			resp.RecoveryHint = "成员使用期限已到，请联系机主续期。"
			return resp, nil
		}
		if mem.Status == "quota_locked" && mem.QuotaMode == "auto_pause" {
			resp.Status = "revoked"
			resp.RecoveryHint = "本周期个人额度已用完且已暂停访问，请等待下个周期重置或联系机主。"
			return resp, nil
		}

		readyCount := 0
		activeTotal := 0
		for _, n := range nodes {
			if n.Status != "revoked" {
				activeTotal++
			}
			if n.Status == "ready" {
				readyCount++
			}
		}

		windowOpen := !greq.DeliveryExpiresAtUtc.IsZero() && now.Before(greq.DeliveryExpiresAtUtc)
		switch {
		case activeTotal == 0:
			resp.Status = "revoked"
			resp.RecoveryHint = "所有节点授权均已撤销。"
		case !windowOpen:
			resp.Status = "delivery_expired"
			resp.RecoveryHint = "15 分钟网页交付窗口已关闭；已导入的 Clash 可继续使用，如需重新导出请联系机主。"
		case readyCount == 0:
			resp.Status = "approved_syncing"
		case readyCount < activeTotal:
			resp.Status = "partial_ready"
			resp.CanPreparePartial = true
		default:
			resp.Status = "ready"
			resp.CanPrepareAll = true
			resp.CanPreparePartial = true
		}
	}
	return resp, nil
}

// PrepareWebClashDelivery re-verifies every security invariant online and returns ONLY live-verified
// non-secret parameters for the selected ready nodes (PRD §4.3 & §5, C07, C08, C09, C12, C16).
func (e *MemberEngine) PrepareWebClashDelivery(ctx context.Context, appID, pollToken string, req apiv1.GuestV2PrepareRequest) (apiv1.GuestV2PrepareResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	greq, err := e.repo.GetGuestRequest(ctx, appID)
	if err != nil || greq.Mode != "web_clash" {
		return apiv1.GuestV2PrepareResponse{}, store.ErrNotFound
	}
	if pollToken == "" || greq.PollToken == "" || greq.PollToken != auth.HashSecret(pollToken) {
		return apiv1.GuestV2PrepareResponse{}, auth.ErrUnauthenticated
	}
	if !e.IsWebClashEnabled(ctx, greq.OwnerID) {
		return apiv1.GuestV2PrepareResponse{}, ErrDeliveryExpired
	}
	if greq.Status != "approved" || greq.ApprovedDeviceID == "" {
		return apiv1.GuestV2PrepareResponse{}, ErrRequestConflict
	}
	if greq.DeliveryExpiresAtUtc.IsZero() || !now.Before(greq.DeliveryExpiresAtUtc) {
		return apiv1.GuestV2PrepareResponse{}, ErrDeliveryExpired
	}
	if req.ExpectedRequestVersion > 0 && greq.RequestVersion != req.ExpectedRequestVersion {
		return apiv1.GuestV2PrepareResponse{}, ErrRequestConflict
	}

	mem, err := e.repo.GetMember(ctx, greq.OwnerID, greq.MemberID)
	if err != nil || mem.Status == "deleted" || mem.Blacklisted {
		return apiv1.GuestV2PrepareResponse{}, auth.ErrDeviceRevoked
	}
	if !mem.ExpiresAtUtc.IsZero() && !now.Before(mem.ExpiresAtUtc) {
		return apiv1.GuestV2PrepareResponse{}, ErrDeliveryExpired
	}
	if mem.Status == "quota_locked" && mem.QuotaMode == "auto_pause" {
		return apiv1.GuestV2PrepareResponse{}, errors.New("本周期额度已用完且已暂停访问")
	}
	if req.ExpectedPermissionVersion > 0 && maxInt64(mem.PermissionVersion, 1) != req.ExpectedPermissionVersion {
		return apiv1.GuestV2PrepareResponse{}, ErrRequestConflict
	}

	dev, err := e.repo.GetMemberDevice(ctx, greq.OwnerID, greq.ApprovedDeviceID)
	if err != nil || dev.Status == "revoked" || dev.Status == "blacklisted" {
		return apiv1.GuestV2PrepareResponse{}, auth.ErrDeviceRevoked
	}

	wantedRefs := make(map[string]bool)
	for _, r := range req.SelectedNodeRefs {
		if strings.TrimSpace(r) != "" {
			wantedRefs[strings.TrimSpace(r)] = true
		}
	}

	refs := make([]string, 0, len(greq.NodeRefs))
	for ref := range greq.NodeRefs {
		refs = append(refs, ref)
	}
	sort.Strings(refs)

	grants, _ := e.repo.ListPeerGrants(ctx, greq.OwnerID)
	grantByNode := make(map[string]store.PeerGrant)
	for _, g := range grants {
		if g.DeviceID == dev.DeviceID {
			grantByNode[g.NodeKey] = g
		}
	}

	var prepared []apiv1.GuestV2PreparedNode
	var regionParts []string
	for _, ref := range refs {
		if len(wantedRefs) > 0 && !wantedRefs[ref] {
			continue
		}
		nk := greq.NodeRefs[ref]
		g, ok := grantByNode[nk]
		if !ok || g.Status != "active" {
			continue
		}
		// STRICT READINESS GATE (C07): MUST be live-verified at >= RequiredRevision on a managed agent!
		if !g.VerifiedLive || g.AppliedRevision < g.RequiredRevision {
			continue
		}
		ag, agErr := e.repo.GetNodeAgentByNodeKey(ctx, greq.OwnerID, nk)
		if agErr != nil || ag.Mode != "managed" {
			continue
		}
		nd, ndErr := e.repo.GetNode(ctx, greq.OwnerID, nk)
		if ndErr != nil || nd.WGConfig == nil || nd.PublicIP == "" || nd.WGConfig.ServerPublicKey == "" {
			continue
		}
		alias := displayAlias(nd)
		regionParts = append(regionParts, sanitizeFilenameSegment(alias))
		prepared = append(prepared, apiv1.GuestV2PreparedNode{
			NodeRef:                 ref,
			NodeAlias:               alias,
			ExpectedClientPublicKey: g.PublicKey,
			ServerPublicKey:         nd.WGConfig.ServerPublicKey,
			EndpointHost:            nd.PublicIP,
			EndpointPort:            nd.WGConfig.ListenPort,
			AssignedTunnelIP:        g.TunnelIP,
			DNS:                     nd.WGConfig.DNS,
			MTU:                     nd.WGConfig.MTU,
			AllowedIPs:              nd.WGConfig.DefaultAllowedIPs,
			PersistentKeepalive:     nd.WGConfig.PersistentKeepalive,
			GrantVersion:            maxInt64(g.GrantVersion, 1),
		})
	}

	if len(prepared) == 0 {
		return apiv1.GuestV2PrepareResponse{}, ErrNoReadyNodes
	}

	greq.ConfigVersion++
	greq.DeliveryRequestedAtUtc = now
	_ = e.repo.SaveGuestRequest(ctx, greq)

	regionTag := strings.Join(regionParts, "-")
	if regionTag == "" {
		regionTag = "vpn"
	}
	if len([]rune(regionTag)) > 24 {
		regionTag = string([]rune(regionTag)[:24])
	}
	shortID := strings.TrimPrefix(greq.RequestID, "wapp_")
	if len(shortID) > 6 {
		shortID = shortID[:6]
	}
	suggestedName := fmt.Sprintf("misslsf-%s-%s-v%d.yaml", regionTag, shortID, greq.ConfigVersion)

	return apiv1.GuestV2PrepareResponse{
		ApplicationID:        greq.RequestID,
		ConfigVersion:        greq.ConfigVersion,
		SuggestedFilename:    suggestedName,
		DeviceLabel:          greq.DeviceLabel,
		DeliveryExpiresAtUtc: greq.DeliveryExpiresAtUtc.Format(time.RFC3339),
		ServerTimeUtc:        now.Format(time.RFC3339),
		Nodes:                prepared,
	}, nil
}

// CancelWebClashApplication lets the guest cancel a still-pending application (never reuses original ticket).
func (e *MemberEngine) CancelWebClashApplication(ctx context.Context, appID, pollToken string) error {
	if pollToken == "" {
		return auth.ErrUnauthenticated
	}
	_, err := e.repo.CancelWebApplication(ctx, store.CancelWebAppOp{
		RequestID:     appID,
		PollTokenHash: auth.HashSecret(pollToken),
		Now:           e.nowFunc(),
	})
	return err
}

// RecordWebClashDeliveryEvent logs a non-authoritative client UI hint (NEVER mutates permissions/connection state!).
func (e *MemberEngine) RecordWebClashDeliveryEvent(ctx context.Context, appID, pollToken string, req apiv1.GuestV2DeliveryEventRequest) error {
	greq, err := e.repo.GetGuestRequest(ctx, appID)
	if err != nil || greq.Mode != "web_clash" {
		return store.ErrNotFound
	}
	if pollToken == "" || greq.PollToken != auth.HashSecret(pollToken) {
		return auth.ErrUnauthenticated
	}
	action := sanitizeASCII(req.Action, 32)
	if action == "" {
		action = "download_triggered"
	}
	tier := sanitizeASCII(req.Tier, 4)
	greq.LastDeliveryEvent = action + ":" + tier
	_ = e.repo.SaveGuestRequest(ctx, greq)
	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      greq.OwnerID,
		TimestampUtc: e.nowFunc(),
		Category:     "member",
		Severity:     "info",
		Action:       "web_delivery_" + action,
		Result:       "recorded",
		Message:      fmt.Sprintf("设备「%s」客户端反馈交付动作：%s（档位 %s，不代表已完成连接）", greq.DeviceLabel, action, tier),
	})
	return nil
}

func (e *MemberEngine) buildWebNodesProgress(ctx context.Context, greq store.PendingGuestRequest, includeNodeKey bool, now time.Time) []apiv1.WebNodeProgressDTO {
	nodes, _ := e.repo.ListNodes(ctx, greq.OwnerID)
	nodeMap := make(map[string]store.BoundNode, len(nodes))
	for _, nd := range nodes {
		nodeMap[nd.NodeKey] = nd
	}

	var grantsByNode map[string]store.PeerGrant
	if greq.ApprovedDeviceID != "" {
		grantsByNode = make(map[string]store.PeerGrant)
		allG, _ := e.repo.ListPeerGrants(ctx, greq.OwnerID)
		for _, g := range allG {
			if g.DeviceID == greq.ApprovedDeviceID {
				grantsByNode[g.NodeKey] = g
			}
		}
	}

	// Order by opaque nodeRef if available, else nodeKey
	type pair struct{ ref, nk string }
	var pairs []pair
	if len(greq.NodeRefs) > 0 {
		for ref, nk := range greq.NodeRefs {
			pairs = append(pairs, pair{ref: ref, nk: nk})
		}
		sort.Slice(pairs, func(i, j int) bool { return pairs[i].ref < pairs[j].ref })
	} else {
		for nk := range greq.NodeKeys {
			pairs = append(pairs, pair{ref: nk, nk: nk})
		}
		sort.Slice(pairs, func(i, j int) bool { return pairs[i].nk < pairs[j].nk })
	}

	out := make([]apiv1.WebNodeProgressDTO, 0, len(pairs))
	for _, p := range pairs {
		alias := p.ref
		if nd, ok := nodeMap[p.nk]; ok {
			alias = displayAlias(nd)
		}
		item := apiv1.WebNodeProgressDTO{
			NodeRef:          p.ref,
			NodeAlias:        alias,
			ShortFingerprint: greq.Fingerprints[p.nk],
			Status:           "pending_approval",
		}
		if includeNodeKey {
			item.NodeKey = p.nk
		}

		if greq.Status == "approved" && grantsByNode != nil {
			g, hasG := grantsByNode[p.nk]
			if !hasG {
				item.Status = "failed"
				item.Reason = "未找到节点授权记录"
				item.CanRetry = true
			} else {
				item.GrantID = g.GrantID
				if !g.AppliedAtUtc.IsZero() {
					item.AppliedAtUtc = g.AppliedAtUtc.Format(time.RFC3339)
				}
				if !g.LastHandshakeAt.IsZero() {
					item.LastHandshakeUtc = g.LastHandshakeAt.Format(time.RFC3339)
					if g.VerifiedLive && !g.AppliedAtUtc.IsZero() && g.LastHandshakeAt.After(g.AppliedAtUtc) {
						item.ConnectedObserved = true
					}
				}
				switch {
				case g.Status == "revoked" || g.Status == "blacklisted":
					item.Status = "revoked"
					item.Reason = "该节点授权已撤销"
				case g.Status == "paused":
					item.Status = "revoked"
					item.Reason = "该节点授权已暂停"
				default:
					ag, agErr := e.repo.GetNodeAgentByNodeKey(ctx, greq.OwnerID, p.nk)
					switch {
					case agErr != nil:
						item.Status = "offline"
						item.Reason = "节点管理程序未接入"
						item.CanRetry = true
					case ag.Mode != "managed":
						item.Status = "read_only"
						item.Reason = "节点当前为只读模式，需机主先启用白名单托管"
					case g.VerifiedLive && g.AppliedRevision >= g.RequiredRevision:
						item.Status = "ready"
					case g.SyncState == "failed":
						item.Status = "failed"
						item.Reason = "节点写入配置失败，机主可点击重试"
						item.CanRetry = true
					case now.Sub(ag.LastHeartbeatAt) > AgentOnlineTimeout:
						item.Status = "offline"
						item.Reason = "节点管理程序当前离线，恢复上线后将自动同步"
						item.CanRetry = true
					case g.SyncState == "applied" && !g.VerifiedLive && g.RequiredRevision <= ag.AppliedRevision:
						// Legacy V1.1 agent acked without live readback VerifiedPresent!
						item.Status = "agent_upgrade_required"
						item.Reason = "节点管理程序版本过旧，缺少实测回读回执，请机主升级节点管理程序"
					default:
						item.Status = "preparing"
						item.Reason = "等待节点回读确认生效"
					}
				}
			}
		} else if greq.Status == "rejected" || greq.Status == "cancelled" || greq.Status == "expired" {
			item.Status = "revoked"
		}
		out = append(out, item)
	}
	return out
}

func randomURLTicket(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func computeWebAppDigest(ticketHash, deviceLabel, platform string, nodeKeys map[string]string) string {
	keys := make([]string, 0, len(nodeKeys))
	for k := range nodeKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(ticketHash)
	b.WriteByte('|')
	b.WriteString(deviceLabel)
	b.WriteByte('|')
	b.WriteString(platform)
	for _, k := range keys {
		b.WriteByte('|')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(nodeKeys[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func formatVerifyCode(code string) string {
	if len(code) == 8 {
		return code[:4] + " " + code[4:]
	}
	return code
}

func formatMemberQuotaSummary(m store.Member) string {
	if m.QuotaUnlimited || m.QuotaLimitBytes <= 0 {
		return "不限量"
	}
	u := units.Unit(m.QuotaDisplayUnit)
	if u == "" {
		u = units.UnitGB
	}
	mode := "超额自动暂停"
	if m.QuotaMode == "alert_only" {
		mode = "仅提醒"
	}
	return fmt.Sprintf("%s / 月（%s）", units.FormatDisplay(m.QuotaLimitBytes, u), mode)
}

func sanitizeDeviceLabel(raw, platform string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r == 0 || r == '/' || r == '\\' || r == '"' || r == '\'' {
			return ' '
		}
		return r
	}, strings.TrimSpace(raw))
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if cleaned == "" {
		switch sanitizePlatform(platform) {
		case "android":
			return "Android 手机"
		case "windows":
			return "Windows 电脑"
		case "macos":
			return "Mac 电脑"
		case "ios":
			return "iPhone / iPad"
		default:
			return "访客设备"
		}
	}
	runes := []rune(cleaned)
	if len(runes) > 40 {
		return string(runes[:40])
	}
	return cleaned
}

func sanitizePlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "android", "windows", "macos", "ios", "linux":
		return strings.ToLower(strings.TrimSpace(p))
	default:
		return "unknown"
	}
}

func sanitizeFilenameSegment(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || (r >= 0x4e00 && r <= 0x9fff) {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "node"
	}
	return b.String()
}

func sanitizeASCII(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= maxLen {
				break
			}
		}
	}
	return b.String()
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
