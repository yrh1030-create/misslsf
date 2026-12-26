package engine

import (
	"context"
	"crypto/subtle"
	"fmt"
	"strings"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	api "github.com/misslsf/misslsf/pkg/api/v1"
)

// jobState runs against one consistent snapshot. It is shared by poll, prepare,
// lost-response recovery and the authenticated status view.
func jobState(x *store.CodeState, now time.Time) (api.GuestV2PollResponse, api.GuestV2PrepareResponse, error) {
	j, i := x.Job, x.Invite
	p := api.GuestV2PollResponse{ApplicationID: j.RequestID, ServerTimeUtc: now.Format(time.RFC3339), Status: "syncing"}
	f := api.GuestV2PrepareResponse{ApplicationID: j.RequestID, ServerTimeUtc: p.ServerTimeUtc}
	m, err := memberForCode(x, i, now)
	if err != nil ||
		x.Account.WebClashMode == "disabled" ||
		i.Status != "approved" ||
		j.Mode != api.DeviceCodeV3 ||
		j.Status != "approved" ||
		j.MemberID != m.MemberID ||
		j.PermissionVersion != m.PermissionVersion ||
		j.InviteID != i.InviteID ||
		j.RequestID != i.ApplicationID {
		return p, f, ErrDeliveryExpired
	}
	active := false
	for _, d := range x.Devices {
		if d.DeviceID == j.ApprovedDeviceID && d.MemberID == j.MemberID && d.Status == "active" {
			active = true
		}
	}
	if !active {
		return p, f, ErrDeliveryExpired
	}
	var first time.Time
	grants := map[string]store.PeerGrant{}
	for _, g := range x.Grants {
		if g.DeviceID == j.ApprovedDeviceID && g.MemberID == m.MemberID && g.PublicKey == j.NodeKeys[g.NodeKey] {
			grants[g.NodeKey] = g
		}
	}
	for idx, k := range i.AllowedNodes {
		ref := fmt.Sprintf("n%d", idx+1)
		g, ok := grants[k]
		if !ok || g.Status != "active" || g.RequiredRevision <= 0 || j.NodeRefs[ref] != k {
			return p, f, ErrDeliveryExpired
		}
		n, a, err := codeNode(x, k)
		row := api.WebNodeProgressDTO{NodeRef: ref, NodeAlias: ref, Status: "preparing", Reason: "等待节点实际回读"}
		if n.NodeKey != "" {
			row.NodeAlias = displayAlias(n)
		}
		if !g.AppliedAtUtc.IsZero() && (first.IsZero() || g.AppliedAtUtc.Before(first)) {
			first = g.AppliedAtUtc
		}
		switch {
		case err != nil:
			row.Status = "unavailable"
			row.Reason = "请机主检查节点与托管权限"
		case g.SyncState == "failed":
			row.Status = "failed"
			row.Reason = "节点同步失败，请联系机主"
		case g.SyncState == "applied" && !g.VerifiedLive && a.AppliedRevision >= g.RequiredRevision:
			row.Status = "agent_upgrade_required"
			row.Reason = "未收到匹配的实际回读，请机主检查或升级节点程序"
		case now.Sub(a.LastHeartbeatAt) > AgentOnlineTimeout || n.PublicIP == "" || n.State != "" && n.State != "RUNNING":
			row.Status = "offline"
			row.Reason = "节点离线，等待重新同步"
		case g.VerifiedLive && !g.AppliedAtUtc.IsZero() && g.AppliedRevision >= g.RequiredRevision && a.AppliedRevision >= g.RequiredRevision:
			row.Status = "ready"
			row.Reason = ""
			row.AppliedAtUtc = g.AppliedAtUtc.Format(time.RFC3339)
			row.ConnectedObserved = g.LastHandshakeAt.After(g.AppliedAtUtc)
			w := n.WGConfig
			f.Nodes = append(f.Nodes, api.GuestV2PreparedNode{
				NodeRef:                 ref,
				NodeAlias:               row.NodeAlias,
				ExpectedClientPublicKey: g.PublicKey,
				ServerPublicKey:         w.ServerPublicKey,
				EndpointHost:            n.PublicIP,
				EndpointPort:            w.ListenPort,
				AssignedTunnelIP:        g.TunnelIP,
				DNS:                     w.DNS,
				MTU:                     w.MTU,
				AllowedIPs:              w.DefaultAllowedIPs,
				PersistentKeepalive:     w.PersistentKeepalive,
				GrantVersion:            g.GrantVersion,
			})
		}
		row.AppliedRevision = g.AppliedRevision
		row.RequiredRevision = g.RequiredRevision
		p.Nodes = append(p.Nodes, row)
	}
	if first.IsZero() {
		if !now.Before(j.ExpiresAtUtc) {
			return p, f, ErrDeliveryExpired
		}
	} else {
		end := first.Add(store.WebDeliveryWindow)
		if !m.ExpiresAtUtc.IsZero() && m.ExpiresAtUtc.Before(end) {
			end = m.ExpiresAtUtc
		}
		if !first.Before(j.ExpiresAtUtc) || !now.Before(end) {
			return p, f, ErrDeliveryExpired
		}
		p.DeliveryExpiresAtUtc = end.Format(time.RFC3339)
		f.DeliveryExpiresAtUtc = p.DeliveryExpiresAtUtc
	}
	if len(f.Nodes) > 0 {
		p.Status = "partial_ready"
		p.CanPreparePartial = true
		if len(f.Nodes) == len(p.Nodes) {
			p.Status = "ready"
			p.CanPrepareAll = true
		}
		f.ConfigVersion = int64(len(f.Nodes))
		f.SuggestedFilename = fmt.Sprintf("misslsf-%d-nodes-%s-v%d.yaml", len(f.Nodes), auth.HashSecret(j.RequestID)[:6], f.ConfigVersion)
	}
	return p, f, nil
}

func (e *MemberEngine) DeviceJob(ctx context.Context, id, session, action string) (api.GuestV2PollResponse, api.GuestV2PrepareResponse, error) {
	var p api.GuestV2PollResponse
	var f api.GuestV2PrepareResponse
	if !sessionPattern.MatchString(session) || !strings.HasPrefix(id, "job_") || len(id) != 36 || !requestPattern.MatchString(id[4:]) {
		return p, f, ErrDeliveryExpired
	}
	j, err := e.repo.GetGuestRequest(ctx, id)
	if err != nil {
		return p, f, err
	}
	proof := auth.HashSecret(session)
	if j.Mode != api.DeviceCodeV3 || subtle.ConstantTimeCompare([]byte(j.PollToken), []byte(proof)) != 1 || !e.IsWebClashEnabled(ctx, j.OwnerID) {
		return p, f, ErrDeliveryExpired
	}
	err = e.repo.DeviceTransaction(ctx, store.CodeRead{Owner: j.OwnerID, ID: j.InviteID}, func(x *store.CodeState) error {
		if x.Job.RequestID != id || x.Job.PollToken != proof {
			return ErrDeliveryExpired
		}
		var check error
		p, f, check = jobState(x, e.nowFunc())
		if check != nil {
			return check
		}
		if action != "" && len(f.Nodes) == 0 {
			return ErrNoReadyNodes
		}
		if action == "download" && x.Job.LastDeliveryEvent != "download" {
			x.Job.LastDeliveryEvent = "download"
			x.Job.DeliveryRequestedAtUtc = e.nowFunc()
			x.SaveJob = true
			codeAudit(x, x.Invite.InviteID, "device_file_requested", e.nowFunc())
		}
		return nil
	})
	return p, f, err
}

func (e *MemberEngine) CodeInfo(ctx context.Context, i store.Invite, base string) api.DeviceCodeDTO {
	v := api.DeviceCodeDTO{
		InviteID:    i.InviteID,
		MemberID:    i.MemberID,
		DisplayName: i.DisplayName,
		Purpose:     i.Purpose,
		Tail:        i.Tail,
		JoinURL:     strings.TrimRight(base, "/") + "/join",
		ExpiresAt:   i.ExpiresAtUtc.Format(time.RFC3339),
		Status:      "waiting",
		Summary: formatMemberQuotaSummary(store.Member{QuotaLimitBytes: i.QuotaLimitBytes,
			QuotaUnlimited:   i.QuotaUnlimited,
			QuotaDisplayUnit: i.QuotaDisplayUnit,
			QuotaMode:        i.QuotaMode}),
	}
	for _, k := range i.AllowedNodes {
		if n, err := e.repo.GetNode(ctx, i.OwnerID, k); err == nil {
			v.Scope = append(v.Scope, displayAlias(n))
		}
	}
	if i.ApplicationID == "" {
		if i.Status != "active" || !e.nowFunc().Before(i.ExpiresAtUtc) {
			v.Status = "expired"
			v.Reason = "邀请码已到期"
			if i.Status == "revoked" {
				v.Reason = "已作废"
			}
		}
		return v
	}
	err := e.repo.DeviceTransaction(ctx, store.CodeRead{Owner: i.OwnerID, ID: i.InviteID}, func(x *store.CodeState) error {
		v.DeviceID = x.Job.ApprovedDeviceID
		p, _, err := jobState(x, e.nowFunc())
		if err != nil {
			v.Status = "expired"
			v.Reason = "领取已结束或授权变更，请查看设备与节点"
			return nil
		}
		v.Status = p.Status
		if x.Job.LastDeliveryEvent == "download" {
			v.Status = "download_requested"
		}
		for _, n := range p.Nodes {
			if n.Reason != "" {
				v.Reason += n.NodeAlias + " · " + n.Reason + " "
			}
			if n.ConnectedObserved {
				v.Status = "connected"
			}
		}
		return nil
	})
	if err != nil {
		v.Status = "unknown"
	}
	return v
}
