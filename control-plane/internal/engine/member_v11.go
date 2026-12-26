package engine

import (
	"context"
	"errors"
	"fmt"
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
	ErrBindingInvalid    = errors.New("device binding code is invalid, expired, revoked, or locked out")
	ErrAgentReadOnly     = errors.New("node agent is currently in observe_only (read-only) mode; enable strict whitelist before enforcing kicks")
	ErrNoMigrationToUndo = errors.New("no migration snapshot available to roll back")
)

const (
	MaxBindingFailedAttempts = 5
	DefaultBindingTTLMinutes = 5
	RecentTrafficWindow      = 15 * time.Minute
)

// EnsureSingleOwnerLocked guarantees exactly one active OWNER Member profile per ownerID (V1.1 §3.1).
func (e *MemberEngine) EnsureSingleOwnerLocked(ctx context.Context, ownerID string, now time.Time) (store.Member, error) {
	members, err := e.repo.ListMembers(ctx, ownerID)
	if err != nil {
		return store.Member{}, err
	}
	for _, m := range members {
		if m.IsOwner && m.MigratedIntoID == "" {
			return m, nil
		}
	}
	owner := store.Member{
		MemberID:         "mem_owner_" + auth.RandomHex(6),
		OwnerID:          ownerID,
		DisplayName:      "机主本人",
		IsOwner:          true,
		Status:           "whitelist",
		AllowedNodes:     []string{},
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
	if err := e.repo.SaveMember(ctx, owner); err != nil {
		return store.Member{}, err
	}
	return owner, nil
}

// GetMigrationInventory performs a read-only inventory of legacy duplicate owner cards,
// existing grants, observed peers, and historical usage (V1.1 §3.2, B01).
func (e *MemberEngine) GetMigrationInventory(ctx context.Context, ownerID string) (apiv1.MigrationInventoryResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	members, _ := e.repo.ListMembers(ctx, ownerID)
	grants, _ := e.repo.ListPeerGrants(ctx, ownerID)
	nodes, _ := e.repo.ListNodes(ctx, ownerID)
	observed, _ := e.repo.ListObservedPeers(ctx, ownerID, "")

	nodeAlias := make(map[string]string, len(nodes))
	for _, nd := range nodes {
		nodeAlias[nd.NodeKey] = displayAlias(nd)
	}

	memByID := make(map[string]store.Member, len(members))
	var ownerIDs []string
	var primaryOwnerID string
	for _, m := range members {
		memByID[m.MemberID] = m
		if m.IsOwner && m.MigratedIntoID == "" {
			ownerIDs = append(ownerIDs, m.MemberID)
			if primaryOwnerID == "" {
				primaryOwnerID = m.MemberID
			}
		}
	}

	// Usage per grant in current period + unassigned bytes
	win, _ := period.WindowAt(period.Spec{ResetDay: 1, Timezone: period.DefaultGCPTimezone}, now)
	usageRecs, usageErr := e.repo.ListPeerUsageRecords(ctx, ownerID, win.StartUtc, win.EndUtc)
	if usageErr != nil {
		return apiv1.MigrationInventoryResponse{}, usageErr
	}
	grantTx := make(map[string]int64)
	grantRx := make(map[string]int64)
	knownGrant := make(map[string]bool, len(grants))
	for _, g := range grants {
		knownGrant[g.GrantID] = true
	}
	var unassigned int64
	for _, r := range usageRecs {
		if knownGrant[r.GrantID] {
			grantTx[r.GrantID] += r.DeltaTxBytes
			grantRx[r.GrantID] += r.DeltaRxBytes
		} else {
			unassigned += r.DeltaTxBytes
		}
	}

	candidates := make([]apiv1.MigrationCandidateGrant, 0)
	unclaimedCount := 0
	for _, g := range grants {
		if g.Status == "revoked" || g.Status == "blacklisted" {
			continue
		}
		m := memByID[g.MemberID]
		needsClaim := len(ownerIDs) > 1 && m.IsOwner
		if needsClaim {
			unclaimedCount++
		}
		cand := apiv1.MigrationCandidateGrant{
			GrantID:          g.GrantID,
			LegacyMemberID:   g.MemberID,
			LegacyMemberName: m.DisplayName,
			LegacyDeviceID:   g.DeviceID,
			NodeKey:          g.NodeKey,
			NodeAlias:        nodeAlias[g.NodeKey],
			PublicKey:        g.PublicKey,
			ShortFingerprint: g.ShortFingerprint,
			TunnelIP:         g.TunnelIP,
			Status:           g.Status,
			PeriodTxBytes:    units.BytesToDecimalString(grantTx[g.GrantID]),
			PeriodRxBytes:    units.BytesToDecimalString(grantRx[g.GrantID]),
			NeedsClaim:       needsClaim,
		}
		if !g.LastHandshakeAt.IsZero() {
			cand.LastHandshakeUtc = g.LastHandshakeAt.Format(time.RFC3339)
		}
		candidates = append(candidates, cand)
	}
	for _, op := range observed {
		if op.Claimed {
			continue
		}
		unclaimedCount++
		cand := apiv1.MigrationCandidateGrant{
			NodeKey:          op.NodeKey,
			NodeAlias:        nodeAlias[op.NodeKey],
			PublicKey:        op.PublicKey,
			ShortFingerprint: op.ShortFingerprint,
			TunnelIP:         strings.Split(strings.TrimSpace(op.AllowedIPs), ",")[0],
			Status:           "unclaimed_observed",
			PeriodTxBytes:    "0",
			PeriodRxBytes:    "0",
			NeedsClaim:       true,
		}
		if !op.LastHandshakeAt.IsZero() {
			cand.LastHandshakeUtc = op.LastHandshakeAt.Format(time.RFC3339)
		}
		candidates = append(candidates, cand)
	}

	var migVer int64
	canRollback := false
	if snap, err := e.repo.GetLatestMigrationSnapshot(ctx, ownerID); err == nil {
		migVer = snap.MigrationVersion
		canRollback = true
	}

	dupCount := 0
	if len(ownerIDs) > 1 {
		dupCount = len(ownerIDs)
	}
	return apiv1.MigrationInventoryResponse{
		OwnerMemberID:        primaryOwnerID,
		DuplicateOwnerCount:  dupCount,
		UnclaimedCount:       unclaimedCount,
		MigrationVersion:     migVer,
		CanRollback:          canRollback,
		Candidates:           candidates,
		UnassignedUsageBytes: units.BytesToDecimalString(unassigned),
	}, nil
}

// PreviewMigration validates a set of ownership assignments without mutating state or WireGuard (V1.1 §3.2).
func (e *MemberEngine) PreviewMigration(ctx context.Context, ownerID string, req apiv1.MigrationPreviewRequest) (apiv1.MigrationPreviewResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if len(req.Assignments) == 0 {
		return apiv1.MigrationPreviewResponse{
			Valid:               false,
			Conflicts:           []apiv1.MigrationConflict{{Reason: "请至少选择一条授权进行认领或归并"}},
			WillModifyWireGuard: false,
		}, nil
	}

	conflicts := make([]apiv1.MigrationConflict, 0)
	devNodeSeen := make(map[string]bool) // targetDeviceKey|nodeKey -> bool
	memberBuckets := make(map[string]bool)
	deviceBuckets := make(map[string]bool)

	for _, a := range req.Assignments {
		var nodeKey string
		if a.GrantID != "" {
			g, err := e.repo.GetPeerGrant(ctx, ownerID, a.GrantID)
			if err != nil {
				conflicts = append(conflicts, apiv1.MigrationConflict{GrantID: a.GrantID, Reason: "授权记录不存在"})
				continue
			}
			if g.Status == "revoked" || g.Status == "blacklisted" {
				conflicts = append(conflicts, apiv1.MigrationConflict{GrantID: a.GrantID, NodeKey: g.NodeKey, Reason: "已吊销或拉黑的旧密钥不可参与归并"})
				continue
			}
			nodeKey = g.NodeKey
		} else if a.PublicKey != "" && a.NodeKey != "" {
			nodeKey = a.NodeKey
		} else {
			conflicts = append(conflicts, apiv1.MigrationConflict{Reason: "缺少 grantId 或 publicKey+nodeKey"})
			continue
		}

		devLabel := strings.TrimSpace(a.TargetDeviceLab)
		if devLabel == "" && a.TargetDeviceID == "" {
			conflicts = append(conflicts, apiv1.MigrationConflict{GrantID: a.GrantID, NodeKey: nodeKey, Reason: "必须指定目标设备名称"})
			continue
		}

		memKey := a.TargetMemberID
		if a.TargetIsOwner {
			memKey = "OWNER"
		} else if memKey == "" {
			memKey = "NEW:" + strings.TrimSpace(a.TargetMemberNew)
		}
		devKey := a.TargetDeviceID
		if devKey == "" {
			devKey = memKey + "|" + devLabel
		}
		pairKey := devKey + "|" + nodeKey
		if devNodeSeen[pairKey] {
			conflicts = append(conflicts, apiv1.MigrationConflict{
				GrantID: a.GrantID,
				NodeKey: nodeKey,
				Reason:  fmt.Sprintf("同一设备「%s」在节点 %s 上存在冲突的多份授权，请拆分到不同设备", devLabel, nodeKey),
			})
			continue
		}
		devNodeSeen[pairKey] = true
		memberBuckets[memKey] = true
		deviceBuckets[devKey] = true
	}

	var curVer int64
	if snap, err := e.repo.GetLatestMigrationSnapshot(ctx, ownerID); err == nil {
		curVer = snap.MigrationVersion
	}

	valid := len(conflicts) == 0
	summary := fmt.Sprintf("预览结果：将整理为 %d 个成员、%d 台逻辑设备、共 %d 份节点授权。仅更新控制面归属映射，绝不改动运行中的 WireGuard 配置，既有设备无需重新导入。",
		len(memberBuckets), len(deviceBuckets), len(req.Assignments))

	return apiv1.MigrationPreviewResponse{
		PreviewVersion:      curVer + 1,
		Valid:               valid,
		ResultMemberCount:   len(memberBuckets),
		ResultDeviceCount:   len(deviceBuckets),
		ResultGrantCount:    len(req.Assignments),
		SummaryText:         summary,
		Conflicts:           conflicts,
		WillModifyWireGuard: false,
	}, nil
}

// ApplyMigration executes idempotent ownership consolidation, storing a restorable snapshot first (B01, B11).
// NEVER modifies live WireGuard config or revives revoked keys.
func (e *MemberEngine) ApplyMigration(ctx context.Context, ownerID string, req apiv1.MigrationApplyRequest) (apiv1.MigrationApplyResponse, error) {
	if !req.Confirmed {
		return apiv1.MigrationApplyResponse{}, ErrConfirmRequired
	}
	prev, err := e.PreviewMigration(ctx, ownerID, apiv1.MigrationPreviewRequest{Assignments: req.Assignments})
	if err != nil {
		return apiv1.MigrationApplyResponse{}, err
	}
	if !prev.Valid {
		return apiv1.MigrationApplyResponse{}, fmt.Errorf("迁移存在冲突：%s", prev.Conflicts[0].Reason)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()

	// Save full pre-migration snapshot for rollback (V1.1 §3.2 item 1 & 6)
	allMembers, err := e.repo.ListMembers(ctx, ownerID)
	if err != nil {
		return apiv1.MigrationApplyResponse{}, err
	}
	allDevices, err := e.repo.ListMemberDevices(ctx, ownerID, "")
	if err != nil {
		return apiv1.MigrationApplyResponse{}, err
	}
	allGrants, err := e.repo.ListPeerGrants(ctx, ownerID)
	if err != nil {
		return apiv1.MigrationApplyResponse{}, err
	}
	var nextVer int64 = 1
	if prevSnap, err := e.repo.GetLatestMigrationSnapshot(ctx, ownerID); err == nil {
		nextVer = prevSnap.MigrationVersion + 1
	} else if !errors.Is(err, store.ErrNotFound) {
		return apiv1.MigrationApplyResponse{}, err
	}
	snap := store.MigrationSnapshot{
		OwnerID:          ownerID,
		MigrationID:      "mig_" + auth.RandomHex(8),
		MigrationVersion: nextVer,
		Members:          allMembers,
		Devices:          allDevices,
		Grants:           allGrants,
		CreatedAt:        now,
	}
	if err := e.repo.SaveMigrationSnapshot(ctx, snap); err != nil {
		return apiv1.MigrationApplyResponse{}, err
	}

	// Ensure single canonical OWNER profile
	ownerMem, err := e.EnsureSingleOwnerLocked(ctx, ownerID, now)
	if err != nil {
		return apiv1.MigrationApplyResponse{}, err
	}

	// Map (memberID|deviceLabel) -> MemberDevice so multiple nodes for "手机" share ONE logical device
	deviceCache := make(map[string]store.MemberDevice)
	for _, d := range allDevices {
		if d.Status == "active" || d.Status == "paused" {
			deviceCache[d.MemberID+"|"+d.Label] = d
		}
	}

	legacyMemberMap := make(map[string]bool)
	for _, oldID := range ownerMem.LegacyMemberIDs {
		legacyMemberMap[oldID] = true
	}

	touchedDevices := make(map[string]bool)
	grantCount := 0

	for _, a := range req.Assignments {
		var targetMem store.Member
		if a.TargetIsOwner {
			targetMem = ownerMem
		} else if a.TargetMemberID != "" {
			targetMem, err = e.repo.GetMember(ctx, ownerID, a.TargetMemberID)
			if err != nil {
				return apiv1.MigrationApplyResponse{}, err
			}
		} else {
			name := strings.TrimSpace(a.TargetMemberNew)
			if name == "" {
				name = "成员"
			}
			targetMem = store.Member{
				MemberID:         "mem_" + auth.RandomHex(10),
				OwnerID:          ownerID,
				DisplayName:      name,
				IsOwner:          false,
				Status:           "whitelist",
				AllowedNodes:     []string{},
				DeviceLimit:      2,
				QuotaUnlimited:   true,
				QuotaDisplayUnit: "GB",
				QuotaDirection:   "server_tx",
				QuotaMode:        "alert_only",
				QuotaTimezone:    period.DefaultGCPTimezone,
				QuotaResetDay:    1,
				CreatedAt:        now,
				UpdatedAt:        now,
			}
			_ = e.repo.SaveMember(ctx, targetMem)
		}

		var targetDev store.MemberDevice
		devLabel := strings.TrimSpace(a.TargetDeviceLab)
		if a.TargetDeviceID != "" {
			targetDev, err = e.repo.GetMemberDevice(ctx, ownerID, a.TargetDeviceID)
			if err != nil {
				return apiv1.MigrationApplyResponse{}, err
			}
		} else if cached, ok := deviceCache[targetMem.MemberID+"|"+devLabel]; ok {
			targetDev = cached
		} else {
			plat := a.Platform
			if plat == "" {
				plat = "unknown"
			}
			targetDev = store.MemberDevice{
				DeviceID:  "mdev_" + auth.RandomHex(10),
				OwnerID:   ownerID,
				MemberID:  targetMem.MemberID,
				Label:     devLabel,
				Platform:  plat,
				IsOwner:   targetMem.IsOwner,
				Status:    "active",
				CreatedAt: now,
				UpdatedAt: now,
			}
			_ = e.repo.SaveMemberDevice(ctx, targetDev)
			deviceCache[targetMem.MemberID+"|"+devLabel] = targetDev
		}

		if a.GrantID != "" {
			g, err := e.repo.GetPeerGrant(ctx, ownerID, a.GrantID)
			if err != nil {
				return apiv1.MigrationApplyResponse{}, err
			}
			oldMemID := g.MemberID
			oldDevID := g.DeviceID
			g.MemberID = targetMem.MemberID
			g.DeviceID = targetDev.DeviceID
			g.IsOwner = targetMem.IsOwner
			g.UpdatedAt = now
			_ = e.repo.SavePeerGrant(ctx, g)

			if oldMemID != "" && oldMemID != targetMem.MemberID {
				if targetMem.MemberID == ownerMem.MemberID {
					legacyMemberMap[oldMemID] = true
				}
				// Mark now-empty legacy shell as migrated if no active grants remain under it
				if oldMem, mErr := e.repo.GetMember(ctx, ownerID, oldMemID); mErr == nil && oldMem.IsOwner {
					oldMem.MigratedIntoID = targetMem.MemberID
					oldMem.UpdatedAt = now
					_ = e.repo.SaveMember(ctx, oldMem)
				}
			}
			if oldDevID != "" && oldDevID != targetDev.DeviceID {
				if oldDev, dErr := e.repo.GetMemberDevice(ctx, ownerID, oldDevID); dErr == nil {
					oldDev.Status = "migrated"
					oldDev.UpdatedAt = now
					_ = e.repo.SaveMemberDevice(ctx, oldDev)
				}
			}
			if !containsStr(targetMem.AllowedNodes, g.NodeKey) {
				targetMem.AllowedNodes = append(targetMem.AllowedNodes, g.NodeKey)
			}
			grantCount++
		} else if a.PublicKey != "" && a.NodeKey != "" {
			fp, err := wireguard.ShortFingerprint(a.PublicKey)
			if err != nil {
				return apiv1.MigrationApplyResponse{}, err
			}
			tunnelIP := ""
			obs, _ := e.repo.ListObservedPeers(ctx, ownerID, a.NodeKey)
			for _, op := range obs {
				if op.PublicKey == a.PublicKey {
					tunnelIP = strings.Split(strings.TrimSpace(op.AllowedIPs), ",")[0]
					op.Claimed = true
					_ = e.repo.UpsertObservedPeer(ctx, op)
					break
				}
			}
			g := store.PeerGrant{
				GrantID:          "gr_" + auth.RandomHex(10),
				OwnerID:          ownerID,
				MemberID:         targetMem.MemberID,
				DeviceID:         targetDev.DeviceID,
				NodeKey:          a.NodeKey,
				PublicKey:        a.PublicKey,
				ShortFingerprint: fp,
				TunnelIP:         tunnelIP,
				IsOwner:          targetMem.IsOwner,
				Status:           "active",
				SyncState:        "applied",
				CreatedAt:        now,
				UpdatedAt:        now,
			}
			_ = e.repo.SavePeerGrant(ctx, g)
			if !containsStr(targetMem.AllowedNodes, g.NodeKey) {
				targetMem.AllowedNodes = append(targetMem.AllowedNodes, g.NodeKey)
			}
			grantCount++
		}

		if targetMem.MemberID == ownerMem.MemberID {
			ownerMem.AllowedNodes = targetMem.AllowedNodes
		} else {
			targetMem.UpdatedAt = now
			_ = e.repo.SaveMember(ctx, targetMem)
		}
		touchedDevices[targetDev.DeviceID] = true
	}

	// Persist consolidated LegacyMemberIDs on the canonical Owner profile
	ownerMem.LegacyMemberIDs = make([]string, 0, len(legacyMemberMap))
	for id := range legacyMemberMap {
		ownerMem.LegacyMemberIDs = append(ownerMem.LegacyMemberIDs, id)
	}
	sort.Strings(ownerMem.LegacyMemberIDs)
	ownerMem.UpdatedAt = now
	_ = e.repo.SaveMember(ctx, ownerMem)

	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "info",
		Action:       "ownership_migration_applied",
		Result:       "succeeded",
		Message:      fmt.Sprintf("归属整理完成（版本 v%d）：%d 台设备、%d 份授权已归档，未改动 WireGuard 运行配置", nextVer, len(touchedDevices), grantCount),
	})

	return apiv1.MigrationApplyResponse{
		MigrationID:      snap.MigrationID,
		MigrationVersion: nextVer,
		OwnerMemberID:    ownerMem.MemberID,
		DeviceCount:      len(touchedDevices),
		GrantCount:       grantCount,
		Message:          fmt.Sprintf("已完成归属整理（%d 台设备 / %d 份授权），原有连接不受影响，支持随时撤销认领。", len(touchedDevices), grantCount),
	}, nil
}

// RollbackMigration restores pre-migration ownership display mapping ONLY.
// Strictly NEVER resurrects any key revoked/blacklisted after migration or unblacklists any member (B11!).
func (e *MemberEngine) RollbackMigration(ctx context.Context, ownerID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	snap, err := e.repo.GetLatestMigrationSnapshot(ctx, ownerID)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNoMigrationToUndo
	}
	if err != nil {
		return err
	}
	now := e.nowFunc()
	return e.repo.RestoreOwnership(ctx, snap.MigrationID, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "warning",
		Action:       "ownership_migration_rolled_back",
		Result:       "succeeded",
		Message:      fmt.Sprintf("已回滚归属映射到迁移前快照 %s（已吊销密钥与黑名单保持有效未复活）", snap.MigrationID),
	})
}

// CreateDeviceBinding generates a 5-minute single-use binding code to add a new owner device (e.g. 雷神笔记本)
// or an additional device to an existing member without granting AdminSession access (V1.1 §3.3, B02, B05).
func (e *MemberEngine) CreateDeviceBinding(ctx context.Context, ownerID, endpoint string, req apiv1.CreateDeviceBindingRequest) (apiv1.DeviceBindingResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	if strings.TrimSpace(req.DeviceLabel) == "" {
		return apiv1.DeviceBindingResponse{}, errors.New("deviceLabel is required")
	}
	if len(req.AllowedNodes) == 0 {
		return apiv1.DeviceBindingResponse{}, errors.New("at least one node must be selected")
	}
	for _, nk := range req.AllowedNodes {
		if _, err := e.repo.GetNode(ctx, ownerID, nk); err != nil {
			return apiv1.DeviceBindingResponse{}, fmt.Errorf("node %s not found", nk)
		}
	}

	var mem store.Member
	var err error
	if req.ForOwner {
		mem, err = e.EnsureSingleOwnerLocked(ctx, ownerID, now)
		if err != nil {
			return apiv1.DeviceBindingResponse{}, err
		}
	} else {
		mem, err = e.repo.GetMember(ctx, ownerID, req.TargetMemberID)
		if err != nil {
			return apiv1.DeviceBindingResponse{}, err
		}
		if mem.Blacklisted {
			return apiv1.DeviceBindingResponse{}, ErrMemberBlacklisted
		}
	}

	// Count active logical devices + pending reserved slots
	if err := e.checkLogicalDeviceLimitLocked(ctx, ownerID, mem, now); err != nil {
		return apiv1.DeviceBindingResponse{}, err
	}

	var devQuota int64
	if req.DeviceQuotaBytes != "" && req.DeviceQuotaBytes != "0" {
		devQuota, err = units.ParseBytesString(req.DeviceQuotaBytes)
		if err != nil {
			return apiv1.DeviceBindingResponse{}, err
		}
	}
	var expMember time.Time
	if req.ExpiresAtUtc != "" {
		expMember, _ = time.Parse(time.RFC3339, req.ExpiresAtUtc)
	}

	ttl := req.BindingTTLMinutes
	if ttl <= 0 {
		ttl = DefaultBindingTTLMinutes
	}
	plat := strings.TrimSpace(req.Platform)
	if plat == "" {
		plat = "windows"
	}

	b := store.DeviceBinding{
		BindingID:        "bnd_" + auth.RandomHex(10),
		BindingCode:      "BND-" + strings.ToUpper(auth.RandomHex(6)),
		OwnerID:          ownerID,
		MemberID:         mem.MemberID,
		ForOwner:         req.ForOwner,
		DeviceLabel:      strings.TrimSpace(req.DeviceLabel),
		Platform:         plat,
		AllowedNodes:     append([]string{}, req.AllowedNodes...),
		DeviceQuotaBytes: devQuota,
		MemberExpiresUtc: expMember,
		Status:           "active",
		ExpiresAtUtc:     now.Add(time.Duration(ttl) * time.Minute),
		CreatedAt:        now,
	}
	if deadline := mem.RegistrationDeadline(); !deadline.IsZero() {
		if !now.Before(deadline) {
			return apiv1.DeviceBindingResponse{}, ErrBindingInvalid
		}
		if deadline.Before(b.ExpiresAtUtc) {
			b.ExpiresAtUtc = deadline
		}
	}
	if err := e.repo.SaveDeviceBinding(ctx, b); err != nil {
		return apiv1.DeviceBindingResponse{}, err
	}

	ep := strings.TrimRight(endpoint, "/")
	qr := fmt.Sprintf(`{"v":2,"type":"device_binding","endpoint":%q,"bindingCode":%q,"deviceLabel":%q,"platform":%q,"nodes":%q}`,
		ep, b.BindingCode, b.DeviceLabel, b.Platform, strings.Join(b.AllowedNodes, ","))
	cli := fmt.Sprintf(`misslsf-keygen.exe --endpoint %s --binding %s --device "%s" --nodes "%s"`,
		ep, b.BindingCode, b.DeviceLabel, strings.Join(b.AllowedNodes, ","))

	return apiv1.DeviceBindingResponse{
		BindingID:    b.BindingID,
		BindingCode:  b.BindingCode,
		Endpoint:     ep,
		MemberID:     b.MemberID,
		ForOwner:     b.ForOwner,
		DeviceLabel:  b.DeviceLabel,
		Platform:     b.Platform,
		AllowedNodes: b.AllowedNodes,
		Status:       b.Status,
		ExpiresAtUtc: b.ExpiresAtUtc.Format(time.RFC3339),
		QRPayload:    qr,
		CLICommand:   cli,
	}, nil
}

// SubmitDeviceBindingKeys accepts locally generated per-node X25519 public keys from a laptop/phone
// holding a 5-minute single-use binding code (B02, B05). Private keys NEVER touch the network.
func (e *MemberEngine) SubmitDeviceBindingKeys(ctx context.Context, req apiv1.GuestSubmitKeysRequest) (apiv1.GuestSubmitKeysResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	code := strings.TrimSpace(req.InviteCode)
	b, err := e.repo.GetDeviceBindingByCode(ctx, code)
	if err != nil {
		return apiv1.GuestSubmitKeysResponse{}, ErrBindingInvalid
	}
	if b.Status != "active" || b.FailedAttempts >= MaxBindingFailedAttempts || now.After(b.ExpiresAtUtc) {
		b.FailedAttempts++
		_ = e.repo.SaveDeviceBinding(ctx, b)
		_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      "ev_" + auth.RandomHex(10),
			OwnerID:      b.OwnerID,
			TimestampUtc: now,
			Category:     "security",
			Severity:     "warning",
			Action:       "device_binding_rejected",
			Result:       "denied",
			Message:      fmt.Sprintf("拒绝无效/已用/过期设备绑定码提交：%s", b.BindingID),
		})
		return apiv1.GuestSubmitKeysResponse{}, ErrBindingInvalid
	}

	mem, err := e.repo.GetMember(ctx, b.OwnerID, b.MemberID)
	if err != nil {
		return apiv1.GuestSubmitKeysResponse{}, err
	}
	if deadline := mem.RegistrationDeadline(); !deadline.IsZero() && !now.Before(deadline) {
		return apiv1.GuestSubmitKeysResponse{}, ErrBindingInvalid
	}
	if mem.Blacklisted {
		return apiv1.GuestSubmitKeysResponse{}, ErrMemberBlacklisted
	}

	if len(req.NodeKeys) == 0 {
		return apiv1.GuestSubmitKeysResponse{}, errors.New("at least one node public key is required")
	}

	nodeKeyMap := make(map[string]string, len(req.NodeKeys))
	fpMap := make(map[string]string, len(req.NodeKeys))
	delivery := make(map[string]apiv1.DeviceNodeDeliveryStatus, len(req.NodeKeys))
	seenInReq := make(map[string]bool)

	for _, entry := range req.NodeKeys {
		if !containsStr(b.AllowedNodes, entry.NodeKey) {
			b.FailedAttempts++
			_ = e.repo.SaveDeviceBinding(ctx, b)
			return apiv1.GuestSubmitKeysResponse{}, ErrNodeNotAllowed
		}
		fp, err := wireguard.ShortFingerprint(entry.PublicKey)
		if err != nil {
			return apiv1.GuestSubmitKeysResponse{}, err
		}
		if seenInReq[entry.PublicKey] {
			return apiv1.GuestSubmitKeysResponse{}, ErrDuplicatePublicKey
		}
		seenInReq[entry.PublicKey] = true
		if _, err := e.repo.FindPeerGrantByPublicKey(ctx, b.OwnerID, entry.PublicKey); err == nil {
			return apiv1.GuestSubmitKeysResponse{}, ErrDuplicatePublicKey
		}
		alias := entry.NodeKey
		if nd, nErr := e.repo.GetNode(ctx, b.OwnerID, entry.NodeKey); nErr == nil {
			alias = displayAlias(nd)
		}
		nodeKeyMap[entry.NodeKey] = entry.PublicKey
		fpMap[entry.NodeKey] = fp
		delivery[entry.NodeKey] = apiv1.DeviceNodeDeliveryStatus{
			NodeKey:          entry.NodeKey,
			NodeAlias:        alias,
			ShortFingerprint: fp,
			Status:           "pending_approval",
		}
	}

	// Consume binding code atomically
	b.Status = "submitted"
	_ = e.repo.SaveDeviceBinding(ctx, b)

	label := strings.TrimSpace(req.DeviceLabel)
	if label == "" {
		label = b.DeviceLabel
	}
	pollToken := "pt_" + auth.RandomHex(24)
	greq := store.PendingGuestRequest{
		RequestID:        "dreq_" + auth.RandomHex(10),
		OwnerID:          b.OwnerID,
		BindingID:        b.BindingID,
		ForOwner:         b.ForOwner,
		MemberID:         b.MemberID,
		DeviceLabel:      label,
		Platform:         b.Platform,
		DeviceQuotaBytes: b.DeviceQuotaBytes,
		NodeKeys:         nodeKeyMap,
		Fingerprints:     fpMap,
		PollToken:        auth.HashSecret(pollToken),
		Status:           "pending_approval",
		NodeDelivery:     delivery,
		ExpiresAtUtc:     now.Add(30 * time.Minute),
		CreatedAt:        now,
	}
	if err := e.repo.SaveGuestRequest(ctx, greq); err != nil {
		return apiv1.GuestSubmitKeysResponse{}, err
	}

	_ = e.notifier.Dispatch(ctx, notify.Message{
		OwnerID:  b.OwnerID,
		Category: "member",
		Severity: "info",
		Title:    fmt.Sprintf("新设备待审批：%s - %s", mem.DisplayName, greq.DeviceLabel),
		Body:     fmt.Sprintf("核对短指纹一致后在「成员」页批准：%v", fpMap),
		Action:   "device_binding_submitted",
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

// ApproveDeviceRequestV11 approves a pending device request idempotently, checking logical device limit
// inside mutex/transaction (B05) and recording per-node partial success/failure cleanly (B07).
func (e *MemberEngine) ApproveDeviceRequestV11(ctx context.Context, ownerID, requestID string) (apiv1.DevicePollV11Response, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	greq, err := e.repo.GetGuestRequest(ctx, requestID)
	if err != nil || greq.OwnerID != ownerID {
		return apiv1.DevicePollV11Response{}, store.ErrNotFound
	}
	if greq.Mode == "web_clash" || greq.Mode == "device_code_v3" {
		return apiv1.DevicePollV11Response{}, ErrUpgradeRequired
	}
	// Idempotent replay: repeated approve clicks NEVER duplicate the device (V1.1 §3.3 item 3)
	if greq.Status == "approved" {
		return e.buildDevicePollLocked(ctx, greq), nil
	}
	if !greq.ReviewPending(now) && greq.Status != "partial_failed" {
		return apiv1.DevicePollV11Response{}, fmt.Errorf("request cannot be approved in status %q", greq.Status)
	}

	mem, err := e.repo.GetMember(ctx, ownerID, greq.MemberID)
	if err != nil {
		return apiv1.DevicePollV11Response{}, err
	}
	if mem.Blacklisted {
		return apiv1.DevicePollV11Response{}, ErrMemberBlacklisted
	}

	// Enforce logical device limit inside mutex for newly created devices (B05 concurrent approval guard!)
	var dev store.MemberDevice
	if greq.ApprovedDeviceID != "" {
		dev, err = e.repo.GetMemberDevice(ctx, ownerID, greq.ApprovedDeviceID)
		if err != nil {
			return apiv1.DevicePollV11Response{}, err
		}
	} else {
		existingDevs, _ := e.repo.ListMemberDevices(ctx, ownerID, mem.MemberID)
		activeCount := 0
		for _, d := range existingDevs {
			if d.Status == "active" || d.Status == "paused" || d.Status == "quota_locked" {
				activeCount++
			}
		}
		if mem.DeviceLimit > 0 && activeCount >= mem.DeviceLimit {
			return apiv1.DevicePollV11Response{}, ErrDeviceLimitExceeded
		}
		dev = store.MemberDevice{
			DeviceID:        "mdev_" + auth.RandomHex(10),
			OwnerID:         ownerID,
			MemberID:        mem.MemberID,
			Label:           greq.DeviceLabel,
			Platform:        greq.Platform,
			IsOwner:         mem.IsOwner || greq.ForOwner,
			Status:          "active",
			QuotaLimitBytes: greq.DeviceQuotaBytes,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
	}

	if greq.NodeDelivery == nil {
		greq.NodeDelivery = make(map[string]apiv1.DeviceNodeDeliveryStatus)
	}

	var sortedNodes []string
	for nk := range greq.NodeKeys {
		sortedNodes = append(sortedNodes, nk)
	}
	sort.Strings(sortedNodes)

	anySuccess := false
	anyFailed := false
	var approvedCfgs []apiv1.NonSecretPeerConfig

	for _, nk := range sortedNodes {
		// Preserve already succeeded nodes untouched (B07!)
		if existingDel, ok := greq.NodeDelivery[nk]; ok && (existingDel.Status == "provisioning" || existingDel.Status == "configured_awaiting_handshake" || existingDel.Status == "recent_handshake") {
			anySuccess = true
			if existingDel.Config != nil {
				approvedCfgs = append(approvedCfgs, *existingDel.Config)
			}
			continue
		}
		del, cfg, pErr := e.provisionSingleNodeGrantLocked(ctx, ownerID, mem, dev, nk, greq.NodeKeys[nk], greq.Fingerprints[nk], now)
		greq.NodeDelivery[nk] = del
		if pErr != nil {
			anyFailed = true
		} else {
			anySuccess = true
			approvedCfgs = append(approvedCfgs, cfg)
			if !containsStr(mem.AllowedNodes, nk) {
				mem.AllowedNodes = append(mem.AllowedNodes, nk)
			}
		}
	}

	if anySuccess {
		_ = e.repo.SaveMemberDevice(ctx, dev)
		greq.ApprovedDeviceID = dev.DeviceID
		if mem.Status == "pending" || mem.Status == "revoked" {
			mem.Status = "whitelist"
		}
		mem.UpdatedAt = now
		_ = e.repo.SaveMember(ctx, mem)
	}

	greq.ApprovedCfgs = approvedCfgs
	switch {
	case anySuccess && !anyFailed:
		greq.Status = "approved"
	case anySuccess && anyFailed:
		greq.Status = "partial_failed"
	default:
		greq.Status = "partial_failed"
	}
	_ = e.repo.SaveGuestRequest(ctx, greq)

	if greq.BindingID != "" {
		if b, bErr := e.repo.GetDeviceBindingByID(ctx, ownerID, greq.BindingID); bErr == nil {
			b.Status = "approved"
			_ = e.repo.SaveDeviceBinding(ctx, b)
		}
	}
	return e.buildDevicePollLocked(ctx, greq), nil
}

// RetryDeviceNode retries ONLY one failed node without touching succeeded nodes or creating a duplicate device (B07).
func (e *MemberEngine) RetryDeviceNode(ctx context.Context, ownerID, requestID, nodeKey string) (apiv1.DevicePollV11Response, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	greq, err := e.repo.GetGuestRequest(ctx, requestID)
	if err != nil || greq.OwnerID != ownerID {
		return apiv1.DevicePollV11Response{}, store.ErrNotFound
	}
	if greq.Mode == "web_clash" || greq.Mode == "device_code_v3" {
		return apiv1.DevicePollV11Response{}, ErrUpgradeRequired
	}
	if greq.Status != "partial_failed" && greq.Status != "approved" {
		return apiv1.DevicePollV11Response{}, errors.New("该申请不可重试")
	}
	pubKey, ok := greq.NodeKeys[nodeKey]
	if !ok {
		return apiv1.DevicePollV11Response{}, ErrNodeNotAllowed
	}
	mem, err := e.repo.GetMember(ctx, ownerID, greq.MemberID)
	if err != nil {
		return apiv1.DevicePollV11Response{}, err
	}

	var dev store.MemberDevice
	if greq.ApprovedDeviceID != "" {
		dev, err = e.repo.GetMemberDevice(ctx, ownerID, greq.ApprovedDeviceID)
		if err != nil {
			return apiv1.DevicePollV11Response{}, err
		}
	} else {
		dev = store.MemberDevice{
			DeviceID:        "mdev_" + auth.RandomHex(10),
			OwnerID:         ownerID,
			MemberID:        mem.MemberID,
			Label:           greq.DeviceLabel,
			Platform:        greq.Platform,
			IsOwner:         mem.IsOwner || greq.ForOwner,
			Status:          "active",
			QuotaLimitBytes: greq.DeviceQuotaBytes,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		_ = e.repo.SaveMemberDevice(ctx, dev)
		greq.ApprovedDeviceID = dev.DeviceID
	}

	del, cfg, pErr := e.provisionSingleNodeGrantLocked(ctx, ownerID, mem, dev, nodeKey, pubKey, greq.Fingerprints[nodeKey], now)
	if greq.NodeDelivery == nil {
		greq.NodeDelivery = make(map[string]apiv1.DeviceNodeDeliveryStatus)
	}
	greq.NodeDelivery[nodeKey] = del
	if pErr == nil {
		// Append new config without altering any existing node configs
		kept := make([]apiv1.NonSecretPeerConfig, 0, len(greq.ApprovedCfgs)+1)
		for _, c := range greq.ApprovedCfgs {
			if c.NodeKey != nodeKey {
				kept = append(kept, c)
			}
		}
		kept = append(kept, cfg)
		greq.ApprovedCfgs = kept
	}

	allOK := true
	for _, d := range greq.NodeDelivery {
		if d.Status == "failed" || d.Status == "pending_approval" {
			allOK = false
			break
		}
	}
	if allOK {
		greq.Status = "approved"
	} else {
		greq.Status = "partial_failed"
	}
	_ = e.repo.SaveGuestRequest(ctx, greq)
	return e.buildDevicePollLocked(ctx, greq), nil
}

// PollDeviceRequestV11 returns per-node delivery status (`pending_approval`, `provisioning`,
// `configured_awaiting_handshake`, `recent_handshake`, `failed`) for the laptop/phone onboarding tool.
func (e *MemberEngine) PollDeviceRequestV11(ctx context.Context, requestID, pollToken string) (apiv1.DevicePollV11Response, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	greq, err := e.repo.GetGuestRequest(ctx, requestID)
	if err != nil {
		return apiv1.DevicePollV11Response{}, store.ErrNotFound
	}
	if greq.PollToken != auth.HashSecret(pollToken) {
		return apiv1.DevicePollV11Response{}, auth.ErrUnauthenticated
	}
	if greq.Status == "pending_approval" && e.nowFunc().After(greq.ExpiresAtUtc) {
		greq.Status = "expired"
		_ = e.repo.SaveGuestRequest(ctx, greq)
	}
	return e.buildDevicePollLocked(ctx, greq), nil
}

func (e *MemberEngine) provisionSingleNodeGrantLocked(
	ctx context.Context,
	ownerID string,
	mem store.Member,
	dev store.MemberDevice,
	nodeKey, pubKey, fp string,
	now time.Time,
) (apiv1.DeviceNodeDeliveryStatus, apiv1.NonSecretPeerConfig, error) {
	nd, err := e.repo.GetNode(ctx, ownerID, nodeKey)
	if err != nil {
		return apiv1.DeviceNodeDeliveryStatus{NodeKey: nodeKey, ShortFingerprint: fp, Status: "failed", ErrorMessage: "节点不存在"}, apiv1.NonSecretPeerConfig{}, err
	}
	alias := displayAlias(nd)
	if nd.WGConfig == nil {
		return apiv1.DeviceNodeDeliveryStatus{NodeKey: nodeKey, NodeAlias: alias, ShortFingerprint: fp, Status: "failed", ErrorMessage: "该节点尚未安装节点管理程序"}, apiv1.NonSecretPeerConfig{}, ErrAgentNotInstalled
	}
	ag, agErr := e.repo.GetNodeAgentByNodeKey(ctx, ownerID, nodeKey)
	if agErr != nil {
		return apiv1.DeviceNodeDeliveryStatus{NodeKey: nodeKey, NodeAlias: alias, ShortFingerprint: fp, Status: "failed", ErrorMessage: "节点管理程序未注册"}, apiv1.NonSecretPeerConfig{}, ErrAgentNotInstalled
	}
	tunnelIP, err := e.allocateTunnelIPLocked(ctx, ownerID, nd)
	if err != nil {
		return apiv1.DeviceNodeDeliveryStatus{NodeKey: nodeKey, NodeAlias: alias, ShortFingerprint: fp, Status: "failed", ErrorMessage: err.Error()}, apiv1.NonSecretPeerConfig{}, err
	}
	rev := e.bumpNodeRevisionLocked(ctx, ownerID, nodeKey, now)

	syncState := "submitted"
	deliveryStatus := "provisioning"
	if now.Sub(ag.LastHeartbeatAt) > AgentOnlineTimeout {
		syncState = "offline_pending"
	}

	grant := store.PeerGrant{
		GrantID:          "gr_" + auth.RandomHex(10),
		OwnerID:          ownerID,
		MemberID:         mem.MemberID,
		DeviceID:         dev.DeviceID,
		NodeKey:          nodeKey,
		PublicKey:        pubKey,
		ShortFingerprint: fp,
		TunnelIP:         tunnelIP,
		IsOwner:          dev.IsOwner,
		Status:           "active",
		SyncState:        syncState,
		RequiredRevision: rev,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := e.repo.SavePeerGrant(ctx, grant); err != nil {
		return apiv1.DeviceNodeDeliveryStatus{NodeKey: nodeKey, NodeAlias: alias, ShortFingerprint: fp, Status: "failed", ErrorMessage: err.Error()}, apiv1.NonSecretPeerConfig{}, err
	}

	cfg := apiv1.NonSecretPeerConfig{
		NodeKey:             nodeKey,
		NodeAlias:           alias,
		ServerPublicKey:     nd.WGConfig.ServerPublicKey,
		EndpointHost:        nd.PublicIP,
		EndpointPort:        nd.WGConfig.ListenPort,
		AssignedTunnelIP:    tunnelIP,
		DNS:                 nd.WGConfig.DNS,
		MTU:                 nd.WGConfig.MTU,
		AllowedIPs:          nd.WGConfig.DefaultAllowedIPs,
		PersistentKeepalive: nd.WGConfig.PersistentKeepalive,
	}
	return apiv1.DeviceNodeDeliveryStatus{
		NodeKey:          nodeKey,
		NodeAlias:        alias,
		GrantID:          grant.GrantID,
		ShortFingerprint: fp,
		Status:           deliveryStatus,
		Config:           &cfg,
	}, cfg, nil
}

func (e *MemberEngine) buildDevicePollLocked(ctx context.Context, greq store.PendingGuestRequest) apiv1.DevicePollV11Response {
	now := e.nowFunc()
	var nodes []apiv1.DeviceNodeDeliveryStatus
	for _, del := range greq.NodeDelivery {
		// Upgrade status dynamically from live PeerGrant convergence + handshake!
		if del.GrantID != "" {
			if g, err := e.repo.GetPeerGrant(ctx, greq.OwnerID, del.GrantID); err == nil {
				if !g.LastHandshakeAt.IsZero() && now.Sub(g.LastHandshakeAt) <= RecentHandshakeThreshold {
					del.Status = "recent_handshake"
				} else if g.SyncState == "applied" {
					del.Status = "configured_awaiting_handshake"
				}
			}
		}
		nodes = append(nodes, del)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].NodeKey < nodes[j].NodeKey })
	return apiv1.DevicePollV11Response{
		RequestID:   greq.RequestID,
		DeviceID:    greq.ApprovedDeviceID,
		DeviceLabel: greq.DeviceLabel,
		Platform:    greq.Platform,
		Status:      greq.Status,
		Nodes:       nodes,
	}
}

// ExecuteGrantAction performs single-grant pause, resume, or revoke affecting ONLY one device on one node (B08, B10).
func (e *MemberEngine) ExecuteGrantAction(ctx context.Context, ownerID, grantID, actor string, req apiv1.GrantActionRequest) (apiv1.MemberActionResponse, error) {
	if !req.Confirmed {
		return apiv1.MemberActionResponse{}, ErrConfirmRequired
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFunc()
	g, err := e.repo.GetPeerGrant(ctx, ownerID, grantID)
	if err != nil {
		return apiv1.MemberActionResponse{}, err
	}

	// Read-only agent guard (V1.1 §3.4 & B10): never claim enforcement succeeded if agent is observe_only!
	ag, agErr := e.repo.GetNodeAgentByNodeKey(ctx, ownerID, g.NodeKey)
	if agErr != nil {
		return apiv1.MemberActionResponse{}, ErrAgentNotInstalled
	}
	if ag.Mode != "managed" {
		return apiv1.MemberActionResponse{}, ErrAgentReadOnly
	}

	switch req.Action {
	case "pause":
		if g.Status == "revoked" || g.Status == "blacklisted" {
			return apiv1.MemberActionResponse{}, errors.New("cannot pause a permanently revoked grant")
		}
		g.Status = "paused"
	case "resume":
		if g.Status != "paused" {
			return apiv1.MemberActionResponse{}, errors.New("only paused grants can be resumed (revoked keys never revive)")
		}
		mem, mErr := e.repo.GetMember(ctx, ownerID, g.MemberID)
		if mErr != nil || mem.Blacklisted {
			return apiv1.MemberActionResponse{}, ErrMemberBlacklisted
		}
		g.Status = "active"
	case "revoke":
		g.Status = "revoked"
	default:
		return apiv1.MemberActionResponse{}, fmt.Errorf("unsupported grant action %q", req.Action)
	}

	rev := e.bumpNodeRevisionLocked(ctx, ownerID, g.NodeKey, now)
	nodeStatus := "submitted"
	if now.Sub(ag.LastHeartbeatAt) > AgentOnlineTimeout {
		nodeStatus = "offline_pending"
	}
	g.RequiredRevision = rev
	g.SyncState = nodeStatus
	g.UpdatedAt = now
	if err := e.repo.SavePeerGrant(ctx, g); err != nil {
		return apiv1.MemberActionResponse{}, err
	}

	revRec := store.Revocation{
		RevocationID:  "rev_" + auth.RandomHex(10),
		OwnerID:       ownerID,
		MemberID:      g.MemberID,
		DeviceID:      g.DeviceID,
		ActionType:    "grant_" + req.Action,
		PublicKeys:    []string{g.PublicKey},
		Fingerprints:  []string{g.ShortFingerprint},
		NodeRevisions: map[string]int64{g.NodeKey: rev},
		NodeStatuses:  map[string]string{g.NodeKey: nodeStatus},
		OverallStatus: nodeStatus,
		Reason:        req.Reason,
		Actor:         actor,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	_ = e.repo.SaveRevocation(ctx, revRec)

	ndAlias := g.NodeKey
	if nd, nErr := e.repo.GetNode(ctx, ownerID, g.NodeKey); nErr == nil {
		ndAlias = displayAlias(nd)
	}
	impact := fmt.Sprintf("仅对节点「%s」的单份授权（指纹 %s）执行 %s，其他节点与其他设备不受影响；当前同步状态：%s",
		ndAlias, g.ShortFingerprint, req.Action, nodeStatus)
	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "member",
		Severity:     "warning",
		NodeAlias:    ndAlias,
		Action:       "grant_" + req.Action,
		Result:       nodeStatus,
		Message:      impact,
	})

	return apiv1.MemberActionResponse{
		RevocationID:  revRec.RevocationID,
		OverallStatus: nodeStatus,
		ImpactSummary: impact,
		NodeStatuses:  map[string]string{g.NodeKey: nodeStatus},
	}, nil
}

// UpdateDevice renames a logical device, updates its platform, or sets a per-device quota (V1.1 §3.4).
func (e *MemberEngine) UpdateDevice(ctx context.Context, ownerID, deviceID string, req apiv1.DeviceUpdateRequest) (store.MemberDevice, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	dev, err := e.repo.GetMemberDevice(ctx, ownerID, deviceID)
	if err != nil {
		return store.MemberDevice{}, err
	}
	if strings.TrimSpace(req.Label) != "" {
		dev.Label = strings.TrimSpace(req.Label)
	}
	if strings.TrimSpace(req.Platform) != "" {
		dev.Platform = strings.TrimSpace(req.Platform)
	}
	if req.DeviceQuotaBytes != "" {
		b, err := units.ParseBytesString(req.DeviceQuotaBytes)
		if err != nil {
			return store.MemberDevice{}, err
		}
		dev.QuotaLimitBytes = b
	}
	dev.UpdatedAt = e.nowFunc()
	if err := e.repo.SaveMemberDevice(ctx, dev); err != nil {
		return store.MemberDevice{}, err
	}
	return dev, nil
}

func (e *MemberEngine) checkLogicalDeviceLimitLocked(ctx context.Context, ownerID string, mem store.Member, now time.Time) error {
	if mem.DeviceLimit <= 0 {
		return nil
	}
	devs, _ := e.repo.ListMemberDevices(ctx, ownerID, mem.MemberID)
	usedSlots := 0
	for _, d := range devs {
		if d.Status == "active" || d.Status == "paused" || d.Status == "quota_locked" {
			usedSlots++
		}
	}
	// Reserve slots for pending unexpired guest/device requests
	reqs, _ := e.repo.ListGuestRequests(ctx, ownerID)
	for _, r := range reqs {
		if r.MemberID == mem.MemberID && r.Status == "pending_approval" && now.Before(r.ExpiresAtUtc) {
			usedSlots++
		}
	}
	if usedSlots >= mem.DeviceLimit {
		return ErrDeviceLimitExceeded
	}
	return nil
}

// activityLabelV11 implements the 5-state activity classification per V1.1 §5.
func activityLabelV11(hasOnlineAgent, hasRecentTraffic bool, lastHandshake, now time.Time) string {
	if !hasOnlineAgent {
		return "数据未知"
	}
	if hasRecentTraffic {
		return "最近有流量"
	}
	if lastHandshake.IsZero() {
		return "从未握手"
	}
	if now.Sub(lastHandshake) <= RecentHandshakeThreshold {
		return "近期握手"
	}
	return "暂无近期活动"
}
