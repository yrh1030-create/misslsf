package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/period"
	"github.com/misslsf/misslsf/pkg/units"
)

func (s *Server) registerV11Routes() {
	// Unified Authenticated Health (Home & Settings share this single source of truth! V1.1 §4.3, B10, B16)
	s.mux.HandleFunc("GET /api/v1/health/unified", s.withDeviceAuth(s.handleUnifiedHealth))

	// Traffic Reconciliation ("Why numbers differ": NIC vs WireGuard vs Cloud Billing, V1.1 §4.2, B13)
	s.mux.HandleFunc("GET /api/v1/reconcile", s.withDeviceAuth(s.handleTrafficReconcile))

	// Migration Inventory, Preview, Apply & Rollback (V1.1 §3.2, B01, B11)
	s.mux.HandleFunc("GET /api/v1/members/migration/inventory", s.withDeviceAuth(s.handleMigrationInventory))
	s.mux.HandleFunc("POST /api/v1/members/migration/preview", s.withDeviceAuth(s.handleMigrationPreview))
	s.mux.HandleFunc("POST /api/v1/members/migration/apply", s.withDeviceAuth(s.handleMigrationApply))
	s.mux.HandleFunc("POST /api/v1/members/migration/rollback", s.withDeviceAuth(s.handleMigrationRollback))

	// Device Onboarding: Add Owner Device / Add Member Device (5-min single-use binding code, B02-B05, B07)
	s.mux.HandleFunc("POST /api/v1/members/device-bindings", s.withDeviceAuth(s.handleCreateDeviceBinding))
	s.mux.HandleFunc("POST /api/v1/members/device-requests/{requestId}/approve", s.withDeviceAuth(s.handleApproveDeviceRequestV11))
	s.mux.HandleFunc("POST /api/v1/members/device-requests/{requestId}/retry-node", s.withDeviceAuth(s.handleRetryDeviceNode))
	s.mux.HandleFunc("POST /guest/v1/submit-binding", s.handleSubmitDeviceBinding)
	s.mux.HandleFunc("GET /guest/v1/bindings/{requestId}", s.handlePollDeviceBinding)

	// Per-Grant & Per-Device Management (V1.1 §3.4, B08)
	s.mux.HandleFunc("POST /api/v1/members/grants/{grantId}/action", s.withDeviceAuth(s.handleGrantAction))
	s.mux.HandleFunc("PATCH /api/v1/members/devices/{deviceId}", s.withDeviceAuth(s.handleUpdateDevice))

	// P1: Node Alias Edit & Manual Credit Expiry Reminder (V1.1 §5)
	s.mux.HandleFunc("PATCH /api/v1/nodes/alias", s.withDeviceAuth(s.handleUpdateNodeAlias))
	s.mux.HandleFunc("GET /api/v1/settings/credit-reminder", s.withDeviceAuth(s.handleGetCreditReminder))
	s.mux.HandleFunc("PUT /api/v1/settings/credit-reminder", s.withDeviceAuth(s.handleUpdateCreditReminder))
}

// handleUnifiedHealth reports granular component health shared by Home & Settings (V1.1 §4.3, B10, B16).
// Never reports "healthy" if scheduler heartbeat is missing/stale or required node capabilities are degraded.
func (s *Server) handleUnifiedHealth(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	now := s.nowFunc()
	acc, err := s.repo.GetAccount(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusNotFound, "ACCOUNT_NOT_FOUND", err.Error())
		return
	}

	ctrl := apiv1.HealthComponentStatus{
		Status:           "healthy",
		Label:            "控制服务在线",
		LastSuccessAtUtc: now.Format(time.RFC3339),
	}

	tickProt, lastTickSuccess, tickReason := evaluateTickProtection(acc, now)
	sched := apiv1.HealthComponentStatus{
		Status:     "unknown",
		Label:      "云端巡检状态未知",
		Reason:     "尚未收到或超过 5 分钟未收到每分钟巡检心跳",
		RepairHint: "请检查 Google Cloud Scheduler 任务 misslsf-minute-tick 是否已启用且 OIDC 鉴权正常",
	}
	if !lastTickSuccess.IsZero() {
		sched.LastSuccessAtUtc = lastTickSuccess.Format(time.RFC3339)
	}
	switch tickProt {
	case "healthy":
		sched.Status = "healthy"
		sched.Label = "每分钟巡检正常"
		sched.Reason = ""
		sched.RepairHint = ""
	case "failed":
		sched.Status = "failed"
		sched.Label = "最近一次巡检存在失败步骤"
		sched.Reason = tickReason
		sched.RepairHint = "系统将自动重试失败步骤；若持续异常请查看云端日志并手动核对节点保护状态"
	default:
		if !lastTickSuccess.IsZero() {
			sched.Status = "degraded"
			sched.Label = "巡检心跳延迟"
			sched.Reason = tickReason
		}
	}

	ncfg, _ := s.repo.GetNotificationSettings(r.Context(), claims.OwnerID)
	notifComp := apiv1.HealthComponentStatus{
		Status: "untested",
		Label:  "未配置外部邮箱通知（仅站内记录）",
	}
	if ncfg.EmailEnabled {
		switch ncfg.LastTestStatus {
		case "smtp_accepted":
			notifComp.Status = "healthy"
			notifComp.Label = "邮件服务已接受（请以收件箱实际送达为准）"
		case "failed":
			notifComp.Status = "degraded"
			notifComp.Label = "邮件发送失败"
			notifComp.Reason = ncfg.LastTestDetail
		default:
			notifComp.Status = "untested"
			notifComp.Label = "已启用 Gmail 邮箱（尚未执行连通测试）"
		}
		if !ncfg.LastTestAt.IsZero() {
			notifComp.LastSuccessAtUtc = ncfg.LastTestAt.Format(time.RFC3339)
		}
	}

	nodes, _ := s.repo.ListNodes(r.Context(), claims.OwnerID)
	nodeHealths := make([]apiv1.NodeCapabilityHealth, 0, len(nodes))
	anyDegraded := sched.Status != "healthy"
	anyAgentReadOnly := false
	anyPowerMissing := false

	for _, nd := range nodes {
		agStatus := "not_installed"
		canKick := false
		var agBeat, version, lastUsage, oldest, uploadErr string
		var queued *int64
		var reason, hint string

		if ag, agErr := s.repo.GetNodeAgentByNodeKey(r.Context(), claims.OwnerID, nd.NodeKey); agErr == nil {
			version = ag.AgentVersion
			if !ag.LastUsageAt.IsZero() {
				lastUsage = ag.LastUsageAt.UTC().Format(time.RFC3339)
			}
			queued, oldest, uploadErr = ag.PendingDeltas, ag.OldestPendingUtc, ag.UploadError
			if !ag.LastHeartbeatAt.IsZero() {
				agBeat = ag.LastHeartbeatAt.Format(time.RFC3339)
			}
			if now.Sub(ag.LastHeartbeatAt) > engine.AgentOnlineTimeout {
				agStatus = "offline"
				reason = "节点管理程序超过 120 秒未上报心跳（离线期间无法实时踢人）"
				anyDegraded = true
			} else if ag.Mode == "observe_only" {
				agStatus = "observe_only"
				reason = "节点管理程序当前为只读认领模式（需认领后启用白名单才具备踢人能力；独立云端 VM 停机不受此影响）"
				hint = "在「成员 → 节点管理程序」认领现有对端后点击「启用白名单」"
				anyAgentReadOnly = true
			} else {
				agStatus = "online"
				canKick = true
			}
		} else {
			reason = "未安装节点管理程序（整机流量监控与 VM 自动停机不受影响）"
		}

		canPower := nd.PowerAuthorized && !nd.IsManagedInstanceGroup && !nd.RebuiltMismatch
		if !canPower {
			anyPowerMissing = true
			if nd.RebuiltMismatch {
				anyDegraded = true
				reason = "同名实例数字 ID 已变化（已重建），控制已暂停"
			} else if nd.IsManagedInstanceGroup {
				reason = "托管实例组 (MIG) 实例默认只读"
			} else if hint == "" {
				hint = fmt.Sprintf("./deploy/gcp-deploy.sh grant-vm --zone %s --instance %s", nd.Zone, nd.Name)
			}
		}

		alias := nd.Alias
		if alias == "" {
			alias = nd.Name
		}
		nh := apiv1.NodeCapabilityHealth{
			AgentVersion: version, LastUsageAtUtc: lastUsage, PendingDeltas: queued, OldestPendingUtc: oldest, UploadError: uploadErr,
			NodeKey:          nd.NodeKey,
			Alias:            alias,
			Zone:             nd.Zone,
			InstanceState:    nd.State,
			AgentStatus:      agStatus,
			CanKickMember:    canKick,
			CanPowerControl:  canPower,
			IsMig:            nd.IsManagedInstanceGroup,
			RebuiltMismatch:  nd.RebuiltMismatch,
			LastAgentBeatUtc: agBeat,
			Reason:           reason,
			RepairHint:       hint,
		}
		if !nd.LastSampleAt.IsZero() {
			nh.LastSampleAtUtc = nd.LastSampleAt.Format(time.RFC3339)
		}
		nodeHealths = append(nodeHealths, nh)
	}

	overallStatus := "healthy"
	protStatus := "healthy"
	protSummary := "控制服务、巡检与节点采集均正常"

	switch {
	case sched.Status == "failed":
		overallStatus = "degraded"
		protStatus = "failed"
		protSummary = "最近一次云端巡检存在失败步骤，保护未完全确认，请展开下方查看详情"
	case sched.Status == "unknown":
		overallStatus = "unknown"
		protStatus = "unknown"
		protSummary = "保护状态未知：尚未验证云端每分钟巡检心跳"
	case anyDegraded:
		overallStatus = "degraded"
		protStatus = "delayed"
		protSummary = "部分能力受限或存在延迟，请展开下方分项查看详情"
	case anyAgentReadOnly || anyPowerMissing:
		overallStatus = "healthy"
		protStatus = "partial"
		var notes []string
		if anyAgentReadOnly {
			notes = append(notes, "部分节点管理程序为只读认领模式（暂不执行踢人）")
		}
		if anyPowerMissing {
			notes = append(notes, "部分节点未授予 VM 启停权限（仅统计/提醒）")
		}
		protSummary = strings.Join(notes, "；")
	}

	caps := []string{}
	if s.members.IsWebClashEnabled(r.Context(), claims.OwnerID) {
		caps = append(caps, "web_clash_v2", apiv1.DeviceCodeV3)
	}

	writeJSON(w, http.StatusOK, apiv1.UnifiedHealthResponse{
		Status:              overallStatus,
		ProtectionStatus:    protStatus,
		ProtectionSummary:   protSummary,
		APIVersion:          apiv1.APIVersionV13,
		MinAppVersion:       apiv1.MinAppVersion,
		ProjectID:           acc.ProjectID,
		Provider:            acc.Provider,
		ServerTimeUtc:       now.Format(time.RFC3339),
		SuggestedRefreshSec: 60,
		ControlService:      ctrl,
		CloudScheduler:      sched,
		NotificationChannel: notifComp,
		Nodes:               nodeHealths,
		Capabilities:        caps,
	})
}

// handleTrafficReconcile explains exact differences between GCE NIC metrics, WireGuard peer counters,
// and Cloud Billing without ever subtracting the two or fabricating "stranger usage" (V1.1 §4.2, B13).
func (s *Server) handleTrafficReconcile(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	now := s.nowFunc()
	todayTZ := strings.TrimSpace(r.URL.Query().Get("todayTimezone"))
	if todayTZ == "" {
		todayTZ = "Asia/Shanghai"
	}
	periodTZ := strings.TrimSpace(r.URL.Query().Get("periodTimezone"))
	if periodTZ == "" {
		periodTZ = period.DefaultGCPTimezone
	}
	nodeFilter := strings.TrimSpace(r.URL.Query().Get("nodeKey"))

	todayLoc, err := time.LoadLocation(todayTZ)
	if err != nil {
		todayLoc = time.UTC
		todayTZ = "UTC"
	}
	periodSpec := period.Spec{ResetDay: 1, Timezone: periodTZ}
	win, err := period.WindowAt(periodSpec, now)
	if err != nil {
		periodSpec.Timezone = period.DefaultGCPTimezone
		periodTZ = period.DefaultGCPTimezone
		win, _ = period.WindowAt(periodSpec, now)
	}

	nowInToday := now.In(todayLoc)
	todayStartUtc := time.Date(nowInToday.Year(), nowInToday.Month(), nowInToday.Day(), 0, 0, 0, 0, todayLoc).UTC()
	todayEndUtc := todayStartUtc.AddDate(0, 0, 1)

	nodes, _ := s.repo.ListNodes(r.Context(), claims.OwnerID)
	var scopeNodes []store.BoundNode
	var scopeNames []string
	for _, nd := range nodes {
		if nodeFilter != "" && nd.NodeKey != nodeFilter {
			continue
		}
		scopeNodes = append(scopeNodes, nd)
		a := nd.Alias
		if a == "" {
			a = nd.Name
		}
		scopeNames = append(scopeNames, a)
	}

	var nicPeriodEg, nicPeriodIg, nicTodayEg, nicTodayIg int64
	var monStart, monLast time.Time
	todaySampleCount := 0

	for _, nd := range scopeNodes {
		eg, ig, _, usageErr := s.sampling.ComputeNodeUsageInWindow(r.Context(), claims.OwnerID, nd.NodeKey, periodSpec, win.PeriodKey)
		if usageErr != nil {
			writeError(w, 503, "METRICS_UNAVAILABLE", "retry")
			return
		}
		nicPeriodEg += eg
		nicPeriodIg += ig

		if !nd.TrackingStartAt.IsZero() && (monStart.IsZero() || nd.TrackingStartAt.Before(monStart)) {
			monStart = nd.TrackingStartAt
		}
		if nd.LastSampleAt.After(monLast) {
			monLast = nd.LastSampleAt
		}

		tSamples, listErr := s.sampling.ListMetricSamplesCached(r.Context(), claims.OwnerID, nd.NodeKey, todayStartUtc, now)
		if listErr != nil {
			writeError(w, 503, "METRICS_UNAVAILABLE", "retry")
			return
		}
		for _, sm := range tSamples {
			todaySampleCount++
			if sm.MetricType == "egress" {
				nicTodayEg += sm.Bytes
			} else if sm.MetricType == "ingress" {
				nicTodayIg += sm.Bytes
			}
		}
	}

	todayStatus := "no_samples"
	if todaySampleCount > 0 {
		if nicTodayEg > 0 || nicTodayIg > 0 {
			todayStatus = "has_data"
		} else {
			todayStatus = "verified_zero"
		}
	}

	// WireGuard server-perspective peer counters
	grants, _ := s.repo.ListPeerGrants(r.Context(), claims.OwnerID)
	knownGrant := make(map[string]bool, len(grants))
	for _, g := range grants {
		knownGrant[g.GrantID] = true
	}
	wgRecs, listErr := s.repo.ListPeerUsageRecords(r.Context(), claims.OwnerID, win.StartUtc, win.EndUtc)
	if listErr != nil {
		writeError(w, 503, "METRICS_UNAVAILABLE", "retry")
		return
	}
	var wgPeriodTx, wgPeriodRx, wgTodayTx, wgTodayRx, unassigned int64
	var wgStart, wgLast time.Time
	for _, r := range wgRecs {
		if nodeFilter != "" && r.NodeKey != nodeFilter {
			continue
		}
		if wgStart.IsZero() || r.SampledAtUtc.Before(wgStart) {
			wgStart = r.SampledAtUtc
		}
		if r.SampledAtUtc.After(wgLast) {
			wgLast = r.SampledAtUtc
		}
		wgPeriodTx += r.DeltaTxBytes
		wgPeriodRx += r.DeltaRxBytes
		if !knownGrant[r.GrantID] {
			unassigned += r.DeltaTxBytes
		}
		if !r.SampledAtUtc.Before(todayStartUtc) && r.SampledAtUtc.Before(todayEndUtc) {
			wgTodayTx += r.DeltaTxBytes
			wgTodayRx += r.DeltaRxBytes
		}
	}

	hasComparable := !monStart.IsZero() && !wgStart.IsZero() && !wgLast.IsZero() && !monLast.IsZero()
	compNotice := "尚无共同统计区间（请确认监控采样与节点管理程序均已开始上报）"
	if hasComparable {
		if wgStart.After(monStart.Add(15 * time.Minute)) {
			compNotice = fmt.Sprintf("成员隧道采集起点（%s）晚于云主机网卡监控起点（%s），本月历史差值来自接入前的已发生流量，严禁直接相减视作“陌生人用量”。",
				wgStart.Format(time.RFC3339), monStart.Format(time.RFC3339))
		} else {
			compNotice = "两者存在共同统计窗口，但网卡统计包含系统更新、DNS/协议封装及非 WireGuard 后台流量，通常会略高于 WireGuard 隧道净流量。"
		}
	}

	diffs := []string{
		"1. 网卡口径 vs 隧道口径：Google Cloud 监控统计整台 VM 网卡（含协议封装开销、系统后台、SSH 及其他服务）；WireGuard 成员统计仅计入隧道内已登记对端的净载荷。",
		"2. 采样起点不同：云监控支持月初回填历史，而节点管理程序仅从安装接入时刻起开始增量累计，接入前的历史流量不会补算到成员名下。",
		"3. 时区口径差异：「今日」默认按手机当地时区（" + todayTZ + "）划分自然日；月度策略周期默认按策略保存的时区（" + periodTZ + "）划分自然月。",
		"4. 计费口径差异：Google Cloud 免费出站按结算账户跨区域与未纳管项目合并计算，最终金额以官方云账单为准。",
	}

	nicResp := apiv1.ReconcileSourceNIC{
		PeriodEgressBytes:  units.BytesToDecimalString(nicPeriodEg),
		PeriodIngressBytes: units.BytesToDecimalString(nicPeriodIg),
		TodayEgressBytes:   units.BytesToDecimalString(nicTodayEg),
		TodayIngressBytes:  units.BytesToDecimalString(nicTodayIg),
		TodayStatus:        todayStatus,
		TodayStartUtc:      todayStartUtc.Format(time.RFC3339),
		TodayEndUtc:        todayEndUtc.Format(time.RFC3339),
		TodayTimezone:      todayTZ,
		PeriodStartUtc:     win.StartUtc.Format(time.RFC3339),
		PeriodEndUtc:       win.EndUtc.Format(time.RFC3339),
		PeriodTimezone:     periodTZ,
		Note:               "整机和共享池策略的唯一依据（按唯一实例 ID 去重汇总，绝不重复叠加成员计数）。",
	}
	if !monStart.IsZero() {
		nicResp.MonitoringStartAtUtc = monStart.Format(time.RFC3339)
	}
	if !monLast.IsZero() {
		nicResp.LastSampleAtUtc = monLast.Format(time.RFC3339)
	}

	wgResp := apiv1.ReconcileSourceWG{
		PeriodTxBytes:          units.BytesToDecimalString(wgPeriodTx),
		PeriodRxBytes:          units.BytesToDecimalString(wgPeriodRx),
		TodayTxBytes:           units.BytesToDecimalString(wgTodayTx),
		TodayRxBytes:           units.BytesToDecimalString(wgTodayRx),
		UnassignedBytes:        units.BytesToDecimalString(unassigned),
		HasComparableWindow:    hasComparable,
		ComparableWindowNotice: compNotice,
		Note:                   "成员及单设备额度依据（服务端视角：发送 Tx = 客户端下载，接收 Rx = 客户端上传）。",
	}
	if !wgStart.IsZero() {
		wgResp.CollectionStartAtUtc = wgStart.Format(time.RFC3339)
	}
	if !wgLast.IsZero() {
		wgResp.LastReportAtUtc = wgLast.Format(time.RFC3339)
	}

	scopeLabel := "全部纳管节点"
	if len(scopeNames) > 0 {
		scopeLabel = strings.Join(scopeNames, " + ")
	}
	writeJSON(w, http.StatusOK, apiv1.TrafficReconcileResponse{
		NodeScopeLabel: scopeLabel,
		NIC:            nicResp,
		WireGuard:      wgResp,
		Billing: apiv1.ReconcileSourceBilling{
			Status:       "unlinked",
			DisplayValue: "未接入（不展示虚构 0 元）",
			Disclaimer:   "云账单导出存在延迟，当前仅提供 Google Cloud 官方费用报告与预算直达入口；停机后磁盘与保留 IP 仍可能计费。",
		},
		Differences: diffs,
	})
}

// --- Migration Handlers ---

func (s *Server) handleMigrationInventory(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	resp, err := s.members.GetMigrationInventory(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INVENTORY_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMigrationPreview(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.MigrationPreviewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.PreviewMigration(r.Context(), claims.OwnerID, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "PREVIEW_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMigrationApply(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.MigrationApplyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.ApplyMigration(r.Context(), claims.OwnerID, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "MIGRATION_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleMigrationRollback(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	if err := s.members.RollbackMigration(r.Context(), claims.OwnerID); err != nil {
		writeError(w, http.StatusBadRequest, "ROLLBACK_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "rolled_back"})
}

// --- V1.1 Device Onboarding Handlers ---

func (s *Server) handleCreateDeviceBinding(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.CreateDeviceBindingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.CreateDeviceBinding(r.Context(), claims.OwnerID, s.publicEndpoint, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BINDING_CREATE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleSubmitDeviceBinding(w http.ResponseWriter, r *http.Request) {
	var req apiv1.GuestSubmitKeysRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.SubmitDeviceBindingKeys(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, engine.ErrBindingInvalid) || errors.Is(err, engine.ErrMemberBlacklisted) || errors.Is(err, engine.ErrNodeNotAllowed) {
			status = http.StatusForbidden
		}
		writeError(w, status, "BINDING_SUBMIT_DENIED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handlePollDeviceBinding(w http.ResponseWriter, r *http.Request) {
	reqID := r.PathValue("requestId")
	token := strings.TrimSpace(r.Header.Get("X-Poll-Token"))
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("pollToken"))
	}
	resp, err := s.members.PollDeviceRequestV11(r.Context(), reqID, token)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, "BINDING_POLL_DENIED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleApproveDeviceRequestV11(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	reqID := r.PathValue("requestId")
	resp, err := s.members.ApproveDeviceRequestV11(r.Context(), claims.OwnerID, reqID)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, engine.ErrDeviceLimitExceeded) {
			status = http.StatusConflict
		}
		writeError(w, status, "APPROVE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRetryDeviceNode(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	reqID := r.PathValue("requestId")
	var req apiv1.RetryDeviceNodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.RetryDeviceNode(r.Context(), claims.OwnerID, reqID, req.NodeKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "RETRY_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- Per-Grant & Per-Device Handlers ---

func (s *Server) handleGrantAction(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	grantID := r.PathValue("grantId")
	var req apiv1.GrantActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.ExecuteGrantAction(r.Context(), claims.OwnerID, grantID, "device:"+claims.DeviceID, req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, engine.ErrAgentReadOnly) {
			status = http.StatusPreconditionFailed
		}
		writeError(w, status, "GRANT_ACTION_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	devID := r.PathValue("deviceId")
	var req apiv1.DeviceUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	dev, err := s.members.UpdateDevice(r.Context(), claims.OwnerID, devID, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "DEVICE_UPDATE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

// --- P1: Node Alias & Manual Credit Reminder ---

func (s *Server) handleUpdateNodeAlias(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.UpdateNodeAliasRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	nd, err := s.repo.GetNode(r.Context(), claims.OwnerID, req.NodeKey)
	if err != nil {
		writeError(w, http.StatusNotFound, "NODE_NOT_FOUND", "节点不存在或无权访问")
		return
	}
	nd.Alias = strings.TrimSpace(req.Alias)
	if req.Group != "" {
		nd.Group = strings.TrimSpace(req.Group)
	}
	nd.UpdatedAt = s.nowFunc()
	if err := s.repo.SaveNode(r.Context(), nd); err != nil {
		writeError(w, http.StatusInternalServerError, "SAVE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"nodeKey": nd.NodeKey, "alias": nd.Alias})
}

func (s *Server) handleGetCreditReminder(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	rem, _ := s.repo.GetCreditReminder(r.Context(), claims.OwnerID)
	dto := apiv1.CreditReminderDTO{
		Enabled:      rem.Enabled,
		Label:        rem.Label,
		AmountText:   rem.AmountText,
		Currency:     rem.Currency,
		ExpiresDate:  rem.ExpiresDate,
		SourceNotice: "手动记录（非云账单自动同步，实际赠金余额请以 Google Cloud 结算控制台为准）",
	}
	if !rem.UpdatedAt.IsZero() {
		dto.UpdatedAtUtc = rem.UpdatedAt.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, dto)
}

func (s *Server) handleUpdateCreditReminder(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.CreditReminderDTO
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	rem := store.CreditReminder{
		OwnerID:     claims.OwnerID,
		Enabled:     req.Enabled,
		Label:       strings.TrimSpace(req.Label),
		AmountText:  strings.TrimSpace(req.AmountText),
		Currency:    strings.TrimSpace(req.Currency),
		ExpiresDate: strings.TrimSpace(req.ExpiresDate),
		UpdatedAt:   s.nowFunc(),
	}
	if rem.Currency == "" {
		rem.Currency = "USD"
	}
	if err := s.repo.SaveCreditReminder(r.Context(), rem); err != nil {
		writeError(w, http.StatusInternalServerError, "SAVE_FAILED", err.Error())
		return
	}
	s.handleGetCreditReminder(w, r, claims)
}

// friendlyRegionAlias generates a human-readable default node alias from GCP zone when user leaves alias blank (V1.1 §5).
func friendlyRegionAlias(zone string, seq int) string {
	prefixMap := map[string]string{
		"asia-northeast1": "东京",
		"asia-northeast2": "大阪",
		"asia-east1":      "台湾",
		"asia-east2":      "香港",
		"asia-southeast1": "新加坡",
		"us-west1":        "俄勒冈",
		"us-west2":        "洛杉矶",
		"us-central1":     "爱荷华",
		"us-east1":        "南卡罗来纳",
		"europe-west1":    "比利时",
		"europe-west2":    "伦敦",
		"europe-west3":    "法兰克福",
	}
	base := zone
	for p, cn := range prefixMap {
		if strings.HasPrefix(zone, p) {
			base = cn
			break
		}
	}
	if seq > 1 {
		return fmt.Sprintf("%s-%d", base, seq)
	}
	return base
}

// recordTestNotificationOutcome persists honest SMTP test status (smtp_accepted vs failed; never claims inbox delivery! B16).
func (s *Server) recordTestNotificationOutcome(r *http.Request, ownerID string, res notify.DeliveryResult) {
	cfg, err := s.repo.GetNotificationSettings(r.Context(), ownerID)
	if err != nil {
		return
	}
	cfg.LastTestAt = s.nowFunc()
	switch {
	case !res.EmailAttempt:
		cfg.LastTestStatus = "request_accepted"
		cfg.LastTestDetail = "站内测试已记录（未开启邮箱）"
	case res.EmailSent:
		cfg.LastTestStatus = "smtp_accepted"
		cfg.LastTestDetail = "SMTP 服务器已受理该邮件，实际送达以收件箱为准"
	default:
		cfg.LastTestStatus = "failed"
		cfg.LastTestDetail = res.EmailError
	}
	_ = s.repo.SaveNotificationSettings(r.Context(), cfg)
}
