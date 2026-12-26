package engine

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	api "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/period"
	"github.com/misslsf/misslsf/pkg/units"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

var ErrCode = errors.New("邀请码不可用，请核对或联系机主")
var ErrOwnerIdentity = errors.New("请先在设备归属中确认唯一的本人档案")
var ErrCodeNode = errors.New("请先检查节点绑定和白名单托管状态")
var ErrRevocationPending = errors.New("旧设备正在撤权，请等待节点确认后重发")
var ErrConsumed = errors.New("已兑换，请查看设备并单独撤权")

const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

var codePattern = regexp.MustCompile("^[" + alphabet + "]{12}$")
var requestPattern = regexp.MustCompile("^[0-9a-f]{32}$")
var sessionPattern = regexp.MustCompile("^[0-9a-f]{64}$")

func NormalizeCode(raw string) string {
	v := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "", "\n", "", "\r", "").Replace(strings.TrimSpace(raw)))
	if !codePattern.MatchString(v) || v == "DEMOONLYTEST" {
		return ""
	}
	return v
}

func NewShortCode() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[b[i]&31]
	}
	return string(b[:]), nil
}

func codeNode(x *store.CodeState, key string) (store.BoundNode, store.NodeAgent, error) {
	var n store.BoundNode
	var a store.NodeAgent
	for _, v := range x.Nodes {
		if v.NodeKey == key {
			n = v
		}
	}
	for _, v := range x.Agents {
		if v.NodeKey == key && !v.Revoked {
			if a.NodeAgentID != "" {
				return n, a, ErrCodeNode
			}
			a = v
		}
	}
	if n.WGConfig == nil || n.RebuiltMismatch || n.WGConfig.ServerPublicKey == "" || a.Mode != "managed" {
		return n, a, ErrCodeNode
	}
	return n, a, nil
}

func memberForCode(x *store.CodeState, i store.Invite, now time.Time) (store.Member, error) {
	var m store.Member
	count := 0
	for _, v := range x.Members {
		if v.IsOwner && v.MigratedIntoID == "" && v.Status != "deleted" {
			count++
			if i.Purpose == "self" {
				m = v
			}
		}
		if i.Purpose != "self" && v.MemberID == i.MemberID {
			m = v
		}
	}
	if i.Purpose == "self" && (count != 1 || i.MemberID != "" && m.MemberID != i.MemberID) {
		return m, ErrOwnerIdentity
	}
	if i.Purpose == "new" && i.ApplicationID == "" {
		if m.MemberID != "" {
			return m, ErrCode
		}
		m = store.Member{
			OwnerID:           i.OwnerID,
			MemberID:          i.MemberID,
			DisplayName:       i.DisplayName,
			Status:            "whitelist",
			AllowedNodes:      i.AllowedNodes,
			DeviceLimit:       i.DeviceLimit,
			QuotaUnlimited:    i.QuotaUnlimited,
			QuotaLimitBytes:   i.QuotaLimitBytes,
			QuotaDisplayUnit:  i.QuotaDisplayUnit,
			QuotaDirection:    i.QuotaDirection,
			QuotaMode:         i.QuotaMode,
			QuotaTimezone:     period.DefaultGCPTimezone,
			QuotaResetDay:     1,
			PermissionVersion: 1,
			ExpiresAtUtc:      i.MemberExpiresUtc,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
	}
	if m.MemberID == "" || m.IsOwner != (i.Purpose == "self") || m.Blacklisted || m.MigratedIntoID != "" || m.Status != "whitelist" || !m.ExpiresAtUtc.IsZero() && !now.Before(m.ExpiresAtUtc) {
		return m, ErrCode
	}
	for _, key := range i.AllowedNodes {
		if !m.IsOwner && !slices.Contains(m.AllowedNodes, key) {
			return m, ErrNodeNotAllowed
		}
	}
	return m, nil
}

func validateCode(x *store.CodeState, i store.Invite, now time.Time) (store.Member, []api.GuestV2NodeOption, string, error) {
	m, err := memberForCode(x, i, now)
	if err != nil {
		return m, nil, "", err
	}
	if x.Account.WebClashMode == "disabled" || len(i.AllowedNodes) == 0 || i.Status != "active" || !now.Before(i.ExpiresAtUtc) {
		return m, nil, "", ErrCode
	}
	count := 0
	for _, g := range x.Grants {
		if g.MemberID == m.MemberID && g.FromDeviceCode && g.Status == "revoked" && g.SyncState != "applied" {
			return m, nil, "", ErrRevocationPending
		}
	}
	for _, v := range x.Devices {
		if v.MemberID == m.MemberID && v.Status != "revoked" && v.Status != "blacklisted" {
			count++
		}
	}
	if m.DeviceLimit > 0 && count >= m.DeviceLimit {
		return m, nil, "", store.ErrWebDeviceLimit
	}
	policy := []any{m.MemberID, m.IsOwner, m.PermissionVersion, m.AllowedNodes, m.DeviceLimit, m.QuotaUnlimited, m.QuotaLimitBytes, m.QuotaDirection, m.QuotaMode, m.ExpiresAtUtc.UTC().Unix()}
	var opts []api.GuestV2NodeOption
	for j, k := range i.AllowedNodes {
		n, a, err := codeNode(x, k)
		if err != nil {
			return m, nil, "", err
		}
		policy = append(policy, k, n.InstanceID, n.WGConfig.ServerPublicKey, a.NodeAgentID)
		opts = append(opts, api.GuestV2NodeOption{NodeRef: fmt.Sprintf("n%d", j+1), Alias: displayAlias(n)})
	}
	data, err := json.Marshal(policy)
	if err != nil {
		return m, nil, "", err
	}
	stamp := auth.HashSecret(string(data))
	if i.PolicyStamp != "" && stamp != i.PolicyStamp {
		return m, nil, "", store.ErrWebPermissionChanged
	}
	return m, opts, stamp, nil
}

func codeAudit(x *store.CodeState, id, action string, now time.Time) {
	x.Event = &store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      x.Account.OwnerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "info",
		Action:       action,
		Result:       "ok",
		Message:      "设备邀请 " + id,
	}
}

func (e *MemberEngine) IssueCode(ctx context.Context, owner, hash, tail string, r api.IssueDeviceCode) (store.Invite, error) {
	var result store.Invite
	if !e.IsWebClashEnabled(ctx, owner) {
		return result, ErrWebClashDisabled
	}
	err := e.repo.DeviceTransaction(ctx, store.CodeRead{Owner: owner, ID: r.ReplaceID, CollisionHash: hash}, func(x *store.CodeState) error {
		now := e.nowFunc()
		i := store.Invite{OwnerID: owner, Purpose: r.Purpose, MemberID: r.MemberID, AllowedNodes: dedupStrings(r.AllowedNodes), DeviceNote: strings.TrimSpace(r.DeviceNote)}
		if r.ReplaceID != "" {
			if x.Invite.Mode != api.DeviceCodeV3 || x.Invite.Status != "active" || x.Invite.ApplicationID != "" {
				return ErrConsumed
			}
			i = x.Invite
			x.Invite.Status = "revoked"
			x.SaveInvite = true
		} else {
			switch i.Purpose {
			case "new":
				if i.MemberID != "" || strings.TrimSpace(r.DisplayName) == "" || len([]rune(r.DisplayName)) > 40 {
					return ErrCode
				}
				i.MemberID = "mem_" + auth.RandomHex(10)
				i.DisplayName = strings.TrimSpace(r.DisplayName)
				i.DeviceLimit = 1
				i.QuotaUnlimited = r.QuotaUnlimited
				i.QuotaMode = "auto_pause"
				if r.QuotaMode == "alert_only" {
					i.QuotaMode = r.QuotaMode
				}
				i.QuotaDirection = "server_tx"
				if r.QuotaDirection == "both" {
					i.QuotaDirection = "both"
				}
				i.QuotaDisplayUnit = "GB"
				if r.QuotaDisplayUnit == "GiB" {
					i.QuotaDisplayUnit = "GiB"
				}
				if !i.QuotaUnlimited {
					v, err := units.ParseBytesString(r.QuotaLimitBytes)
					if err != nil || v <= 0 {
						return errors.New("请设置有效的月额度")
					}
					i.QuotaLimitBytes = v
				}
				if r.MemberExpiresUtc != "" {
					dt, err := time.Parse(time.RFC3339, r.MemberExpiresUtc)
					if err != nil || !now.Before(dt) {
						return errors.New("请检查使用期限")
					}
					i.MemberExpiresUtc = dt.UTC()
				}
			case "self":
				if r.MemberID != "" {
					return ErrOwnerIdentity
				}
			case "member":
				if i.MemberID == "" {
					return ErrCode
				}
			default:
				return ErrCode
			}
		}
		i.Mode = api.DeviceCodeV3
		i.InviteID = "dc_" + auth.RandomHex(12)
		i.TicketHash = hash
		i.Tail = tail
		i.Status = "active"
		i.CreatedAt = now
		i.ExpiresAtUtc = now.Add(10 * time.Minute)
		if i.Purpose == "self" {
			i.ExpiresAtUtc = now.Add(5 * time.Minute)
		}
		m, opts, stamp, err := validateCode(x, i, now)
		if err != nil {
			return err
		}
		i.PolicyStamp = stamp
		i.MemberID = m.MemberID
		i.DisplayName = m.DisplayName
		i.DeviceLimit = m.DeviceLimit
		i.PermissionVersion = m.PermissionVersion
		i.MemberExpiresUtc = m.ExpiresAtUtc
		if !m.ExpiresAtUtc.IsZero() && m.ExpiresAtUtc.Before(i.ExpiresAtUtc) {
			i.ExpiresAtUtc = m.ExpiresAtUtc
		}
		i.QuotaLimitBytes = m.QuotaLimitBytes
		i.QuotaUnlimited = m.QuotaUnlimited
		i.QuotaDirection = m.QuotaDirection
		i.QuotaMode = m.QuotaMode
		i.QuotaDisplayUnit = m.QuotaDisplayUnit
		i.NodeRefs = map[string]string{}
		for j, n := range opts {
			i.NodeRefs[n.NodeRef] = i.AllowedNodes[j]
		}
		end := i.ExpiresAtUtc
		i.CodeCleanupUtc = &end
		x.NewInvite = &i
		result = i
		codeAudit(x, i.InviteID, "device_code_issued", now)
		return nil
	})
	return result, err
}

func (e *MemberEngine) RevokeCode(ctx context.Context, owner, id string) (string, error) {
	var device string
	err := e.repo.DeviceTransaction(ctx, store.CodeRead{Owner: owner, ID: id, ControlOnly: true}, func(x *store.CodeState) error {
		if x.Invite.Mode != api.DeviceCodeV3 {
			return ErrCode
		}
		if x.Invite.ApplicationID != "" {
			device = x.Job.ApprovedDeviceID
			return ErrConsumed
		}
		x.Invite.Status = "revoked"
		x.SaveInvite = true
		codeAudit(x, id, "device_code_revoked", e.nowFunc())
		return nil
	})
	return device, err
}

func (e *MemberEngine) PreviewCode(ctx context.Context, i store.Invite) (api.DevicePreview, error) {
	var out api.DevicePreview
	err := e.repo.DeviceTransaction(ctx, store.CodeRead{Owner: i.OwnerID, ID: i.InviteID}, func(x *store.CodeState) error {
		now := e.nowFunc()
		if x.Invite.Mode != api.DeviceCodeV3 || x.Invite.TicketHash != i.TicketHash {
			return ErrCode
		}
		m, opts, _, err := validateCode(x, x.Invite, now)
		if err != nil {
			return err
		}
		out.DisplayName = m.DisplayName
		out.QuotaSummary = formatMemberQuotaSummary(m)
		out.Nodes = opts
		out.InviteExpiresAtUtc = i.ExpiresAtUtc.Format(time.RFC3339)
		out.ServerTimeUtc = now.Format(time.RFC3339)
		if !m.ExpiresAtUtc.IsZero() {
			out.MemberExpiresUtc = m.ExpiresAtUtc.Format(time.RFC3339)
		}
		return nil
	})
	return out, err
}

func (e *MemberEngine) RedeemCode(ctx context.Context, i store.Invite, r api.RedeemDeviceCode, session string, previewFresh bool) (string, error) {
	if !requestPattern.MatchString(r.ClientRequestID) || !sessionPattern.MatchString(session) || len(r.NodeKeys) != len(i.NodeRefs) || len(r.NodeKeys) == 0 {
		return "", ErrCode
	}
	keys := map[string]string{}
	fps := map[string]string{}
	seen := map[string]bool{}
	for _, p := range r.NodeKeys {
		k := i.NodeRefs[p.NodeRef]
		fp, err := wireguard.ShortFingerprint(p.PublicKey)
		raw, _ := wireguard.ValidatePublicKey(p.PublicKey)
		if k == "" || keys[k] != "" || err != nil || base64.StdEncoding.EncodeToString(raw) != p.PublicKey || seen[p.PublicKey] {
			return "", ErrCode
		}
		keys[k] = p.PublicKey
		fps[k] = fp
		seen[p.PublicKey] = true
	}
	platform := sanitizePlatform(r.Platform)
	label := sanitizeDeviceLabel(i.DeviceNote, platform)
	digest := computeWebAppDigest(i.TicketHash, label, platform, keys)
	proof := auth.HashSecret(session)
	var id string
	err := e.repo.DeviceTransaction(ctx, store.CodeRead{Owner: i.OwnerID, ID: i.InviteID, Redeem: true}, func(x *store.CodeState) error {
		now := e.nowFunc()
		inv := &x.Invite
		if inv.Mode != api.DeviceCodeV3 || inv.TicketHash != i.TicketHash || inv.PolicyStamp != i.PolicyStamp || x.Account.WebClashMode == "disabled" {
			return ErrCode
		}
		if inv.ApplicationID != "" {
			j := x.Job
			if inv.Status != "approved" ||
				j.Mode != api.DeviceCodeV3 ||
				j.RequestDigest != digest ||
				j.ClientRequestID != r.ClientRequestID ||
				subtle.ConstantTimeCompare([]byte(proof), []byte(j.PollToken)) != 1 {
				return ErrCode
			}
			if _, _, err := jobState(x, now); err != nil {
				return ErrCode
			}
			id = j.RequestID
			return nil
		}
		if !previewFresh {
			return ErrCode
		}
		m, _, _, err := validateCode(x, *inv, now)
		if err != nil {
			return err
		}
		if inv.Purpose == "new" {
			x.AddMember = &m
		}
		used := map[string][]string{}
		for _, g := range x.Grants {
			if seen[g.PublicKey] {
				return ErrCode
			}
			if g.Status != "revoked" && g.Status != "blacklisted" || g.SyncState != "applied" {
				used[g.NodeKey] = append(used[g.NodeKey], g.TunnelIP)
			}
		}
		for _, p := range x.Observed {
			if seen[p.PublicKey] {
				return ErrCode
			}
			for _, ip := range strings.Split(p.AllowedIPs, ",") {
				used[p.NodeKey] = append(used[p.NodeKey], strings.TrimSpace(ip))
			}
		}
		for _, j := range x.Pending {
			if j.ReviewPending(now) {
				for _, p := range j.NodeKeys {
					if seen[p] {
						return ErrCode
					}
				}
			}
		}
		deviceID := "dev_" + auth.RandomHex(12)
		deviceName := label
		for _, d := range x.Devices {
			if d.Label == label && d.MemberID == m.MemberID {
				deviceName = label + " " + deviceID[4:8]
				break
			}
		}
		x.AddDevice = &store.MemberDevice{
			OwnerID:   i.OwnerID,
			MemberID:  m.MemberID,
			DeviceID:  deviceID,
			Label:     deviceName,
			Platform:  platform,
			IsOwner:   m.IsOwner,
			Status:    "active",
			CreatedAt: now,
			UpdatedAt: now,
		}
		for _, key := range inv.AllowedNodes {
			n, a, err := codeNode(x, key)
			if err != nil {
				return err
			}
			ip, err := wireguard.AllocateNextIPv4(n.WGConfig.TunnelCIDR, n.WGConfig.ServerTunnelIP, used[key])
			if err != nil {
				return err
			}
			a.ConfigRevision++
			a.UpdatedAt = now
			x.UpdateAgents = append(x.UpdateAgents, a)
			x.AddGrants = append(x.AddGrants, store.PeerGrant{
				FromDeviceCode:   true,
				GrantID:          "gr_" + auth.RandomHex(12),
				OwnerID:          i.OwnerID,
				MemberID:         m.MemberID,
				DeviceID:         deviceID,
				NodeKey:          key,
				PublicKey:        keys[key],
				ShortFingerprint: fps[key],
				TunnelIP:         ip,
				IsOwner:          m.IsOwner,
				Status:           "active",
				SyncState:        "submitted",
				RequiredRevision: a.ConfigRevision,
				GrantVersion:     1,
				CreatedAt:        now,
				UpdatedAt:        now,
			})
		}
		id = "job_" + auth.RandomHex(16)
		inv.Status = "approved"
		inv.ApplicationID = id
		cleanup := now.Add(store.WebReviewWindow + store.WebDeliveryWindow)
		inv.CodeCleanupUtc = &cleanup
		x.SaveInvite = true
		x.Job = store.PendingGuestRequest{
			RequestID:         id,
			OwnerID:           i.OwnerID,
			MemberID:          m.MemberID,
			InviteID:          i.InviteID,
			Mode:              api.DeviceCodeV3,
			ForOwner:          m.IsOwner,
			DeviceLabel:       deviceName,
			Platform:          platform,
			ApprovedDeviceID:  deviceID,
			NodeKeys:          keys,
			NodeRefs:          inv.NodeRefs,
			Fingerprints:      fps,
			PollToken:         proof,
			ClientRequestID:   r.ClientRequestID,
			RequestDigest:     digest,
			RequestVersion:    1,
			PermissionVersion: m.PermissionVersion,
			Status:            "approved",
			CreatedAt:         now,
			ExpiresAtUtc:      now.Add(store.WebReviewWindow),
		}
		x.SaveJob = true
		codeAudit(x, inv.InviteID, "device_code_redeemed", now)
		return nil
	})
	return id, err
}
