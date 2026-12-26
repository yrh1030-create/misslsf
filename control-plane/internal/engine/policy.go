package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/provider"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/period"
	"github.com/misslsf/misslsf/pkg/units"
)

var (
	ErrBlockedByLock   = errors.New("instance is blocked by active quota stop lock")
	ErrManagedGroupRO  = errors.New("managed instance group VM is read-only")
	ErrRebuiltMismatch = errors.New("instance numeric ID changed after rebuild; rebind required")
	ErrInvalidPolicy   = errors.New("invalid policy configuration")
	ErrConfirmRequired = errors.New("explicit user confirmation is required for this high-impact action")
)

var retryBackoffSchedule = []time.Duration{
	30 * time.Second,
	2 * time.Minute,
	5 * time.Minute,
}

const (
	externalStopAntiFlapWindow = 30 * time.Minute
	maxExternalStopsInWindow   = 3
)

// PolicyEngine handles quota policy validation, preview, exact int64 evaluation,
// idempotent power actions, locks, retry backoff, external restart enforcement, and rollover.
type PolicyEngine struct {
	repo     store.Repository
	provider provider.CloudProvider
	sampling *SamplingEngine
	notifier *notify.Dispatcher
	nowFunc  func() time.Time

	nodeMuLock sync.Mutex
	nodeLocks  map[string]*sync.Mutex // Per-instance serial execution (PRD §6.2 item 5)
}

func NewPolicyEngine(repo store.Repository, prov provider.CloudProvider, sampling *SamplingEngine, notifier *notify.Dispatcher) *PolicyEngine {
	return &PolicyEngine{
		repo:      repo,
		provider:  prov,
		sampling:  sampling,
		notifier:  notifier,
		nowFunc:   func() time.Time { return time.Now().UTC() },
		nodeLocks: make(map[string]*sync.Mutex),
	}
}

func (e *PolicyEngine) WithClock(fn func() time.Time) {
	if fn != nil {
		e.nowFunc = fn
	}
}

func (e *PolicyEngine) lockNode(ownerID, nodeKey string) func() {
	k := ownerID + "|" + nodeKey
	e.nodeMuLock.Lock()
	mu, ok := e.nodeLocks[k]
	if !ok {
		mu = &sync.Mutex{}
		e.nodeLocks[k] = mu
	}
	e.nodeMuLock.Unlock()
	mu.Lock()
	return mu.Unlock
}

// ValidateAndNormalizePolicy checks every policy field per PRD §3 and §5.1.
func (e *PolicyEngine) ValidateAndNormalizePolicy(ctx context.Context, ownerID string, req apiv1.PolicyUpsertRequest) (store.Policy, error) {
	if len(req.Members) == 0 {
		return store.Policy{}, fmt.Errorf("%w: 至少选择一台服务器", ErrInvalidPolicy)
	}
	memberSet := make(map[string]bool, len(req.Members))
	var members []string
	for _, nk := range req.Members {
		if _, err := e.repo.GetNode(ctx, ownerID, nk); err != nil {
			return store.Policy{}, fmt.Errorf("%w: 节点 %s 不存在或未授权", ErrInvalidPolicy, nk)
		}
		if !memberSet[nk] {
			memberSet[nk] = true
			members = append(members, nk)
		}
	}

	targets := req.Targets
	if len(targets) == 0 {
		targets = append([]string{}, members...)
	} else {
		tSet := make(map[string]bool)
		var dedup []string
		for _, tk := range targets {
			if !memberSet[tk] {
				return store.Policy{}, fmt.Errorf("%w: 停机目标 %s 必须属于策略成员范围内", ErrInvalidPolicy, tk)
			}
			if !tSet[tk] {
				tSet[tk] = true
				dedup = append(dedup, tk)
			}
		}
		targets = dedup
	}

	dir := req.Direction
	if dir == "" {
		dir = "egress"
	}
	if dir != "egress" && dir != "ingress" && dir != "both" {
		return store.Policy{}, fmt.Errorf("%w: direction 仅支持 egress / ingress / both", ErrInvalidPolicy)
	}

	dispUnit := units.Unit(req.DisplayUnit)
	if dispUnit == "" {
		dispUnit = units.UnitGB
	}
	if !units.ValidUnit(dispUnit) {
		return store.Policy{}, fmt.Errorf("%w: 单位仅支持 GB / GiB / TB", ErrInvalidPolicy)
	}

	mode := req.Mode
	if mode == "" {
		mode = "alert_only"
	}
	if mode != "alert_only" && mode != "auto_stop" {
		return store.Policy{}, fmt.Errorf("%w: mode 仅支持 alert_only / auto_stop", ErrInvalidPolicy)
	}

	var limitBytes, reserveBytes int64
	if !req.Unlimited {
		var err error
		limitBytes, err = units.ParseBytesString(req.LimitBytes)
		if err != nil || limitBytes <= 0 {
			return store.Policy{}, fmt.Errorf("%w: 限额必须为大于 0 的整数（不限量请勾选不限量）", ErrInvalidPolicy)
		}
		if mode == "auto_stop" && req.ReserveBytes != "" {
			reserveBytes, err = units.ParseBytesString(req.ReserveBytes)
			if err != nil || reserveBytes < 0 || reserveBytes >= limitBytes {
				return store.Policy{}, fmt.Errorf("%w: 提前停机余量须满足 0 <= 余量 < 额度", ErrInvalidPolicy)
			}
		}
	} else {
		// Unlimited policies only collect stats; force alert_only
		mode = "alert_only"
		limitBytes = 0
		reserveBytes = 0
	}

	triggerLine := limitBytes - reserveBytes
	if !req.Unlimited && len(req.Alerts) > 0 {
		specs := make([]units.AlertSpec, 0, len(req.Alerts))
		for _, a := range req.Alerts {
			var fb int64
			if a.Type == "bytes" {
				var err error
				fb, err = units.ParseBytesString(a.FixedBytes)
				if err != nil {
					return store.Policy{}, fmt.Errorf("%w: 无效预警字节数", ErrInvalidPolicy)
				}
			}
			specs = append(specs, units.AlertSpec{
				Type:       a.Type,
				Percent:    a.Percent,
				FixedBytes: fb,
			})
		}
		if _, err := units.ResolveAlertThresholds(limitBytes, triggerLine, specs, dispUnit); err != nil {
			return store.Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
		}
	}

	resetDay := req.ResetDay
	if resetDay == 0 {
		resetDay = 1
	}
	tz := req.Timezone
	if tz == "" {
		tz = period.DefaultGCPTimezone
	}
	if _, err := (period.Spec{ResetDay: resetDay, Timezone: tz}).Validate(); err != nil {
		return store.Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		var aliases []string
		for _, nk := range members {
			if nd, err := e.repo.GetNode(ctx, ownerID, nk); err == nil {
				aliases = append(aliases, displayAlias(nd))
			}
		}
		name = strings.Join(aliases, " + ")
		if len(members) > 1 {
			name += " 共享池"
		}
	}

	now := e.nowFunc()
	return store.Policy{
		OwnerID:                   ownerID,
		Name:                      name,
		Members:                   members,
		Targets:                   targets,
		Direction:                 dir,
		Unlimited:                 req.Unlimited,
		LimitBytes:                limitBytes,
		DisplayUnit:               string(dispUnit),
		Mode:                      mode,
		ReserveBytes:              reserveBytes,
		Alerts:                    req.Alerts,
		Timezone:                  tz,
		ResetDay:                  resetDay,
		AutoResume:                req.AutoResume,
		MissingDataProtectEnabled: req.MissingDataProtectEnabled,
		Enabled:                   req.Enabled,
		CreatedAt:                 now,
		UpdatedAt:                 now,
	}, nil
}

// PreviewPolicy generates a plain-Chinese human summary and calculates immediate trigger risk (PRD §3, A13).
func (e *PolicyEngine) PreviewPolicy(ctx context.Context, ownerID, existingPolicyID string, req apiv1.PolicyUpsertRequest) (apiv1.PolicyPreviewResponse, error) {
	p, err := e.ValidateAndNormalizePolicy(ctx, ownerID, req)
	if err != nil {
		return apiv1.PolicyPreviewResponse{}, err
	}
	now := e.nowFunc()
	spec := period.Spec{ResetDay: p.ResetDay, Timezone: p.Timezone}
	win, err := period.WindowAt(spec, now)
	if err != nil {
		return apiv1.PolicyPreviewResponse{}, err
	}

	var memberNames, targetNames, missingPowerNames []string
	var currentUsed int64
	var hasGap bool
	var earliestTracking time.Time

	for _, nk := range p.Members {
		nd, err := e.repo.GetNode(ctx, ownerID, nk)
		if err != nil {
			continue
		}
		memberNames = append(memberNames, displayAlias(nd))
		eg, ig, _, readErr := e.sampling.ComputeNodeUsageInWindow(ctx, ownerID, nk, spec, win.PeriodKey)
		if readErr != nil {
			return apiv1.PolicyPreviewResponse{}, readErr
		}
		currentUsed += selectDirectionBytes(p.Direction, eg, ig)
		if nd.TrackingStartAt.IsZero() || nd.TrackingStartAt.After(win.StartUtc.Add(15*time.Minute)) {
			hasGap = true
		}
		if !nd.TrackingStartAt.IsZero() && (earliestTracking.IsZero() || nd.TrackingStartAt.Before(earliestTracking)) {
			earliestTracking = nd.TrackingStartAt
		}
	}
	for _, tk := range p.Targets {
		if nd, err := e.repo.GetNode(ctx, ownerID, tk); err == nil {
			targetNames = append(targetNames, displayAlias(nd))
			if !nd.PowerAuthorized || nd.IsManagedInstanceGroup {
				missingPowerNames = append(missingPowerNames, displayAlias(nd))
			}
		}
	}

	dirLabel := map[string]string{"egress": "出站", "ingress": "入站", "both": "入站+出站"}[p.Direction]
	unit := units.Unit(p.DisplayUnit)
	triggerLine := p.LimitBytes - p.ReserveBytes

	var humanSummary string
	if p.Unlimited {
		humanSummary = fmt.Sprintf("%s 本月统计%s流量（不限量，仅统计不触发停机）。每月 %d 日按 %s 时区重置。",
			strings.Join(memberNames, "和"), dirLabel, p.ResetDay, p.Timezone)
	} else if p.Mode == "alert_only" {
		humanSummary = fmt.Sprintf("%s 本月合计%s达到 %s 时，只通知我，服务器继续运行。每月 %d 日按 %s 时区重置。",
			strings.Join(memberNames, "和"), dirLabel, units.FormatDisplay(p.LimitBytes, unit), p.ResetDay, p.Timezone)
	} else {
		humanSummary = fmt.Sprintf("%s 本月合计%s达到 %s（额度 %s，提前量 %s）时，将自动停止 %s 并通知我。每月 %d 日按 %s 时区重置。",
			strings.Join(memberNames, "和"), dirLabel,
			units.FormatDisplay(triggerLine, unit),
			units.FormatDisplay(p.LimitBytes, unit),
			units.FormatDisplay(p.ReserveBytes, unit),
			strings.Join(targetNames, "和"), p.ResetDay, p.Timezone)
	}

	willTrigger := !p.Unlimited && p.Mode == "auto_stop" && p.Enabled && currentUsed >= triggerLine
	requiresConfirm := false
	if p.Mode == "auto_stop" && p.Enabled {
		if existingPolicyID == "" || willTrigger {
			requiresConfirm = true
		} else if prev, err := e.repo.GetPolicy(ctx, ownerID, existingPolicyID); err == nil {
			if prev.Mode != "auto_stop" || len(p.Targets) > len(prev.Targets) || triggerLine < (prev.LimitBytes-prev.ReserveBytes) {
				requiresConfirm = true
			}
		}
	}

	var confirmPrompt string
	if requiresConfirm {
		confirmPrompt = fmt.Sprintf("当前已用 %s。额度为 %s，提前量为 %s。累计达到 %s 时将停止 %s，所有连接都会中断。是否启用？",
			units.FormatDisplay(currentUsed, unit),
			units.FormatDisplay(p.LimitBytes, unit),
			units.FormatDisplay(p.ReserveBytes, unit),
			units.FormatDisplay(triggerLine, unit),
			strings.Join(targetNames, "和"))
		if willTrigger {
			confirmPrompt = "【警告：当前用量已超过新触发线，保存后将立即触发停机！】" + confirmPrompt
		}
	}

	batchCount := 1
	if req.ScopeMode == "per_node" && len(p.Members) > 1 {
		batchCount = len(p.Members)
	}

	resp := apiv1.PolicyPreviewResponse{
		HumanSummary:            humanSummary,
		ConfirmationPrompt:      confirmPrompt,
		RequiresConfirmation:    requiresConfirm,
		WillTriggerImmediately:  willTrigger,
		CurrentUsedBytes:        units.BytesToDecimalString(currentUsed),
		TriggerLineBytes:        units.BytesToDecimalString(triggerLine),
		HasHistoryGap:           hasGap,
		MissingPowerNodeNames:   missingPowerNames,
		BatchPoliciesToGenerate: batchCount,
	}
	if !earliestTracking.IsZero() {
		resp.TrackingStartAtUtc = earliestTracking.Format(time.RFC3339)
	}
	if willTrigger {
		resp.ImmediateStopNodeKeys = p.Targets
		resp.ImmediateStopNodeNames = targetNames
	}
	return resp, nil
}

// UpsertPolicy persists a policy (or batch per-node policies), enforcing optimistic version lock
// and immediately re-evaluating if saved enabled (PRD §3, A13).
func (e *PolicyEngine) UpsertPolicy(ctx context.Context, ownerID, policyID string, req apiv1.PolicyUpsertRequest) ([]store.Policy, error) {
	preview, err := e.PreviewPolicy(ctx, ownerID, policyID, req)
	if err != nil {
		return nil, err
	}
	if preview.RequiresConfirmation && !req.ConfirmedRiskAction {
		return nil, ErrConfirmRequired
	}
	if req.Mode == "auto_stop" && req.Enabled && preview.HasHistoryGap && !req.AcceptHistoryGap {
		return nil, fmt.Errorf("%w: 当月存在历史缺口，请先补录用量或确认接受缺口后再开启自动停机", ErrConfirmRequired)
	}

	// Handle "每台独立" batch generation when creating new policies
	if policyID == "" && req.ScopeMode == "per_node" && len(req.Members) > 1 {
		var created []store.Policy
		for _, nk := range req.Members {
			subReq := req
			subReq.ScopeMode = "shared"
			subReq.Members = []string{nk}
			subReq.Targets = []string{nk}
			subReq.Name = ""
			p, err := e.ValidateAndNormalizePolicy(ctx, ownerID, subReq)
			if err != nil {
				return nil, err
			}
			p.PolicyID = "pol_" + auth.RandomHex(10)
			saved, err := e.repo.SavePolicy(ctx, p, 0)
			if err != nil {
				return nil, err
			}
			created = append(created, saved)
		}
		_ = e.EvaluateAccount(ctx, ownerID)
		return created, nil
	}

	p, err := e.ValidateAndNormalizePolicy(ctx, ownerID, req)
	if err != nil {
		return nil, err
	}
	if policyID == "" {
		p.PolicyID = "pol_" + auth.RandomHex(10)
	} else {
		p.PolicyID = policyID
		if existing, err := e.repo.GetPolicy(ctx, ownerID, policyID); err == nil {
			p.CreatedAt = existing.CreatedAt
			p.PausedForPeriodKey = existing.PausedForPeriodKey
			p.ExtraAllowancePeriodKey = existing.ExtraAllowancePeriodKey
			p.ExtraAllowanceBytes = existing.ExtraAllowanceBytes
		}
	}

	saved, err := e.repo.SavePolicy(ctx, p, req.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: e.nowFunc(),
		Category:     "manual",
		Severity:     "info",
		Action:       "policy_saved",
		Result:       "succeeded",
		Message:      fmt.Sprintf("已保存策略「%s」v%d（%s）", saved.Name, saved.Version, saved.Mode),
	})

	// Immediately evaluate so lowering quota below current usage acts right away (A13)
	_ = e.EvaluateAccount(ctx, ownerID)
	return []store.Policy{saved}, nil
}

// OverridePolicy handles "额外增加 X GB" or "本周期暂停此策略" and clears locks if newly under threshold (PRD §6.2 item 6).
func (e *PolicyEngine) OverridePolicy(ctx context.Context, ownerID, policyID string, req apiv1.PolicyOverrideRequest) (store.Policy, error) {
	if !req.Confirmed {
		return store.Policy{}, ErrConfirmRequired
	}
	p, err := e.repo.GetPolicy(ctx, ownerID, policyID)
	if err != nil {
		return store.Policy{}, err
	}
	now := e.nowFunc()
	win, err := period.WindowAt(period.Spec{ResetDay: p.ResetDay, Timezone: p.Timezone}, now)
	if err != nil {
		return store.Policy{}, err
	}

	switch req.Action {
	case "add_quota":
		addBytes, err := units.ParseBytesString(req.AdditionalBytes)
		if err != nil || addBytes <= 0 {
			return store.Policy{}, fmt.Errorf("%w: 增加额度必须大于 0", ErrInvalidPolicy)
		}
		if p.ExtraAllowancePeriodKey != win.PeriodKey {
			p.ExtraAllowancePeriodKey = win.PeriodKey
			p.ExtraAllowanceBytes = addBytes
		} else {
			p.ExtraAllowanceBytes += addBytes
		}
	case "pause_period":
		p.PausedForPeriodKey = win.PeriodKey
	case "resume_period":
		p.PausedForPeriodKey = ""
	default:
		return store.Policy{}, fmt.Errorf("%w: unsupported override action", ErrInvalidPolicy)
	}
	p.UpdatedAt = now
	saved, err := e.repo.SavePolicy(ctx, p, p.Version)
	if err != nil {
		return store.Policy{}, err
	}
	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "manual",
		Severity:     "warning",
		PeriodKey:    win.PeriodKey,
		Action:       "policy_override_" + req.Action,
		Result:       "succeeded",
		Message:      fmt.Sprintf("策略「%s」执行本周期人工覆盖：%s", saved.Name, req.Action),
	})
	// Re-evaluate immediately (unlocks nodes if no longer breached)
	_ = e.EvaluateAccount(ctx, ownerID)
	return saved, nil
}

// AddManualAdjustment records a user backfill range for a policy period (PRD §5.2 item 4).
func (e *PolicyEngine) AddManualAdjustment(ctx context.Context, ownerID, policyID, actor string, req apiv1.ManualAdjustmentRequest) (store.PolicyPeriodState, error) {
	p, err := e.repo.GetPolicy(ctx, ownerID, policyID)
	if err != nil {
		return store.PolicyPeriodState{}, err
	}
	b, err := units.ParseBytesString(req.Bytes)
	if err != nil || b <= 0 {
		return store.PolicyPeriodState{}, fmt.Errorf("%w: 补录字节数必须大于 0", ErrInvalidPolicy)
	}
	startT, err := time.Parse(time.RFC3339, req.CoveredStartUtc)
	if err != nil {
		return store.PolicyPeriodState{}, fmt.Errorf("%w: invalid coveredStartUtc", ErrInvalidPolicy)
	}
	endT, err := time.Parse(time.RFC3339, req.CoveredEndUtc)
	if err != nil || !endT.After(startT) {
		return store.PolicyPeriodState{}, fmt.Errorf("%w: invalid coveredEndUtc", ErrInvalidPolicy)
	}
	now := e.nowFunc()
	win, err := period.WindowAt(period.Spec{ResetDay: p.ResetDay, Timezone: p.Timezone}, now)
	if err != nil {
		return store.PolicyPeriodState{}, err
	}

	st, err := e.repo.GetPolicyPeriod(ctx, ownerID, policyID, win.PeriodKey)
	if err != nil {
		st = store.PolicyPeriodState{
			PolicyID:       policyID,
			OwnerID:        ownerID,
			PeriodKey:      win.PeriodKey,
			PeriodStartUtc: win.StartUtc,
			PeriodEndUtc:   win.EndUtc,
			FiredAlertKeys: make(map[string]bool),
		}
	}
	st.ManualAdjustments = append(st.ManualAdjustments, store.ManualAdjustment{
		ID:              "adj_" + auth.RandomHex(8),
		PolicyID:        policyID,
		PeriodKey:       win.PeriodKey,
		CoveredStartUtc: startT.UTC(),
		CoveredEndUtc:   endT.UTC(),
		Bytes:           b,
		Direction:       req.Direction,
		Source:          "manual_entry",
		Actor:           actor,
		Note:            req.Note,
		CreatedAt:       now,
	})
	if err := e.repo.SavePolicyPeriod(ctx, st); err != nil {
		return store.PolicyPeriodState{}, err
	}
	_ = e.EvaluateAccount(ctx, ownerID)
	return e.repo.GetPolicyPeriod(ctx, ownerID, policyID, win.PeriodKey)
}

// EvaluateAccount runs full policy evaluation, lock enforcement, rollover, and action retries for an owner.
func (e *PolicyEngine) EvaluateAccount(ctx context.Context, ownerID string) error {
	now := e.nowFunc()
	var failures []error

	// 1. Advance retries & verify submitted power actions first.
	// Collect errors without aborting policy evaluation so other nodes remain protected.
	if err := e.processPendingActions(ctx, ownerID); err != nil {
		failures = append(failures, err)
	}

	policies, err := e.repo.ListPolicies(ctx, ownerID)
	if err != nil {
		return errors.Join(append(failures, err)...)
	}

	ctx = context.WithValue(ctx, sampleCacheKey{}, sampleCache{})
	ctx = e.sampling.WithRequestCache(ctx)
	// Track which locks remain valid across all policies
	for _, p := range policies {
		if err := e.evaluateSinglePolicy(ctx, ownerID, p, now); err != nil {
			failures = append(failures, err)
		}
	}

	// 2. External reboot enforcement (PRD §6.2 item 6, A14):
	// If any node is RUNNING while still holding an active lock, re-stop with anti-flap guard,
	// unless an in-flight/pending stop action already exists for that node (prevents duplicate stop on retry).
	nodes, err := e.repo.ListNodes(ctx, ownerID)
	if err != nil {
		return errors.Join(append(failures, err)...)
	}
	activeStopNodes := make(map[string]bool)
	if pending, pErr := e.repo.ListPendingPowerActions(ctx, ownerID); pErr == nil {
		for _, act := range pending {
			if act.Action == "stop" {
				activeStopNodes[act.NodeKey] = true
			}
		}
	}
	for _, nd := range nodes {
		if len(nd.ActiveLocks) == 0 || nd.State != "RUNNING" || nd.RebuiltMismatch || nd.IsManagedInstanceGroup {
			continue
		}
		if activeStopNodes[nd.NodeKey] {
			continue
		}
		if err := e.enforceActiveLockOnRunningNode(ctx, ownerID, nd, now); err != nil {
			failures = append(failures, err)
		}
	}

	// Note: Account tick heartbeat (LastTickSuccessAt / LastCloudTickAt / LastTickError) is managed
	// exclusively by the full tick/sync orchestrator so partial or failed evaluations never mark the tick healthy.
	return errors.Join(failures...)
}

func (e *PolicyEngine) evaluateSinglePolicy(ctx context.Context, ownerID string, p store.Policy, now time.Time) error {
	spec := period.Spec{ResetDay: p.ResetDay, Timezone: p.Timezone}
	win, err := period.WindowAt(spec, now)
	if err != nil {
		return err
	}

	// Check for period rollover: release stale locks from earlier periods and evaluate conditional auto-resume.
	e.handlePeriodRollover(ctx, ownerID, p, win.PeriodKey, now)

	st, err := e.repo.GetPolicyPeriod(ctx, ownerID, p.PolicyID, win.PeriodKey)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err != nil {
		st = store.PolicyPeriodState{
			PolicyID:       p.PolicyID,
			OwnerID:        ownerID,
			PeriodKey:      win.PeriodKey,
			PeriodStartUtc: win.StartUtc,
			PeriodEndUtc:   win.EndUtc,
			FiredAlertKeys: make(map[string]bool),
		}
	}

	// Sum usage across all member nodes for this period window
	var rawUsed int64
	var allSpans []period.IntervalSpan
	var hasMissingGap bool
	var earliestTracking time.Time
	var missingRunning, missingUnresolved bool
	anyDelayed := false
	anyFailed := false
	allStopped := len(p.Targets) > 0

	for _, nk := range p.Members {
		nd, err := e.repo.GetNode(ctx, ownerID, nk)
		if err != nil {
			return err
		}
		eg, ig, spans, err := e.sampling.ComputeNodeUsageInWindow(ctx, ownerID, nk, spec, win.PeriodKey)
		if err != nil {
			return err
		}
		rawUsed += selectDirectionBytes(p.Direction, eg, ig)
		allSpans = append(allSpans, spans...)

		if nd.TrackingStartAt.IsZero() || nd.TrackingStartAt.After(win.StartUtc.Add(15*time.Minute)) {
			hasMissingGap = true
		}
		if !nd.TrackingStartAt.IsZero() && (earliestTracking.IsZero() || nd.TrackingStartAt.Before(earliestTracking)) {
			earliestTracking = nd.TrackingStartAt
		}
		if !nd.MissingDataSince.IsZero() && now.Sub(nd.MissingDataSince) >= MissingProtectThreshold {
			missingUnresolved = true
			if nd.State == "RUNNING" {
				missingRunning = true
			}
		}
		if nd.State == "RUNNING" {
			allStopped = false
			if !nd.MissingDataSince.IsZero() {
				anyDelayed = true
			}
		}
		if nd.RebuiltMismatch {
			anyFailed = true
		}
	}

	// Reconcile manual backfill adjustments against real samples (no double counting)
	manualSpecs := make([]period.ManualAdjustment, 0, len(st.ManualAdjustments))
	for _, m := range st.ManualAdjustments {
		manualSpecs = append(manualSpecs, period.ManualAdjustment{
			ID:              m.ID,
			CoveredStartUtc: m.CoveredStartUtc,
			CoveredEndUtc:   m.CoveredEndUtc,
			Bytes:           m.Bytes,
			Source:          m.Source,
			Actor:           m.Actor,
		})
	}
	recon := period.ReconcileManualOverlap(allSpans, manualSpecs)
	totalUsed := rawUsed + recon.EffectiveManualBytes

	st.UsedBytes = totalUsed
	st.ManualBytes = recon.EffectiveManualBytes
	st.ExcludedManualBytes = recon.ExcludedManualBytes
	st.NeedsReconciliation = recon.NeedsHumanReview
	st.TrackingStartAt = earliestTracking
	st.LastEvaluatedAt = now
	if hasMissingGap {
		if st.ManualBytes > 0 {
			st.CoverageStatus = "partial_backfill"
		} else {
			st.CoverageStatus = "missing_history"
		}
	} else {
		st.CoverageStatus = "complete"
	}

	switch {
	case anyFailed:
		st.HealthStatus = "failed"
	case allStopped && len(p.Targets) > 0:
		st.HealthStatus = "stopped"
	case anyDelayed:
		st.HealthStatus = "delayed"
	default:
		st.HealthStatus = "healthy"
	}

	// Effective limit includes any explicit "额外增加 X GB" override for this period
	effectiveLimit := p.LimitBytes
	if p.ExtraAllowancePeriodKey == win.PeriodKey && p.ExtraAllowanceBytes > 0 {
		effectiveLimit += p.ExtraAllowanceBytes
	}
	triggerLine := effectiveLimit - p.ReserveBytes
	if triggerLine < 0 {
		triggerLine = 0
	}

	// If disabled, unlimited, or paused for this period -> release locks owned by this policy and persist state
	if !p.Enabled || p.Unlimited || p.PausedForPeriodKey == win.PeriodKey {
		st.MissingDataAlerted = false
		e.releaseLocksForPolicy(ctx, ownerID, p.PolicyID, win.PeriodKey, false, now)
		return e.repo.SavePolicyPeriod(ctx, st)
	}

	unit := units.Unit(p.DisplayUnit)

	// Optional missing-data protection (only when explicitly enabled & running instance lacks data >= 15m)
	// A stopped VM cannot supply new samples. Keep protection until the gap
	// clears, the policy changes or this period ends. Alert once per episode.
	missingActive := p.Mode == "auto_stop" && p.MissingDataProtectEnabled && (missingRunning || (st.MissingDataAlerted && missingUnresolved))
	if !missingActive {
		st.MissingDataAlerted = false
	}
	if missingActive && !st.MissingDataAlerted {
		st.MissingDataEpisode++
		st.MissingDataAlerted = true
		_ = e.notifier.Dispatch(ctx, notify.Message{
			OwnerID:   ownerID,
			Category:  "trigger",
			Severity:  "critical",
			Title:     fmt.Sprintf("策略「%s」触发数据缺失保护", p.Name),
			Body:      "运行中节点连续 15 分钟缺失监控采样，按已授权的数据缺失保护策略执行关停。",
			PeriodKey: win.PeriodKey,
			Direction: p.Direction,
			Bytes:     totalUsed,
			Action:    "missing_data_protect_stop",
			Result:    "triggered",
		})
	}
	var stopFailures []error
	if missingActive && totalUsed < triggerLine {
		for _, tk := range p.Targets {
			if err := e.triggerAutoStop(ctx, ownerID, p, win.PeriodKey, tk, totalUsed, "missing_data", max(1, st.MissingDataEpisode), now); err != nil {
				st.HealthStatus = "failed"
				stopFailures = append(stopFailures, err)
			}
		}
	}

	// Evaluate pre-alert thresholds (merge multiple crossed levels into the single highest-priority notification)
	if len(p.Alerts) > 0 && triggerLine > 0 {
		specs := make([]units.AlertSpec, 0, len(p.Alerts))
		for _, a := range p.Alerts {
			var fb int64
			if a.Type == "bytes" {
				fb, _ = units.ParseBytesString(a.FixedBytes)
			}
			specs = append(specs, units.AlertSpec{Type: a.Type, Percent: a.Percent, FixedBytes: fb})
		}
		if resolved, err := units.ResolveAlertThresholds(effectiveLimit, triggerLine, specs, unit); err == nil {
			var highestNew *units.ResolvedAlert
			for i := range resolved {
				ra := resolved[i]
				if totalUsed >= ra.ThresholdBytes && !st.FiredAlertKeys[ra.Key] {
					st.FiredAlertKeys[ra.Key] = true
					c := ra
					highestNew = &c
				}
			}
			if highestNew != nil && totalUsed < triggerLine {
				rem := units.ComputeRemaining(effectiveLimit, totalUsed, unit)
				_ = e.notifier.Dispatch(ctx, notify.Message{
					OwnerID:   ownerID,
					Category:  "alert",
					Severity:  "warning",
					Title:     fmt.Sprintf("流量预警：%s 已达 %s", p.Name, highestNew.Label),
					Body:      fmt.Sprintf("当前周期已用 %s / 额度 %s，精确剩余 %s。", units.FormatDisplay(totalUsed, unit), units.FormatDisplay(effectiveLimit, unit), rem.ExactText),
					PeriodKey: win.PeriodKey,
					Direction: p.Direction,
					Bytes:     totalUsed,
					Action:    "quota_warning",
					Result:    highestNew.Label,
				})
			}
		}
	}

	// Exact int64 threshold comparison (NEVER rounded display value! A03 / A07)
	if p.Mode == "alert_only" {
		// Ensure alert_only never holds a stop lock
		e.releaseLocksForPolicy(ctx, ownerID, p.PolicyID, win.PeriodKey, false, now)
		if totalUsed >= effectiveLimit && !st.BreachNotified {
			st.BreachNotified = true
			_ = e.notifier.Dispatch(ctx, notify.Message{
				OwnerID:   ownerID,
				Category:  "trigger",
				Severity:  "warning",
				Title:     fmt.Sprintf("已达月度额度：%s（仅提醒）", p.Name),
				Body:      fmt.Sprintf("当前周期已用 %s，已达到额度 %s。策略为「仅提醒」，服务器将继续运行。", units.FormatDisplay(totalUsed, unit), units.FormatDisplay(effectiveLimit, unit)),
				PeriodKey: win.PeriodKey,
				Direction: p.Direction,
				Bytes:     totalUsed,
				Action:    "quota_alert_only_breach",
				Result:    "notified",
			})
		}
		return e.repo.SavePolicyPeriod(ctx, st)
	}

	// Mode == "auto_stop"
	if totalUsed >= triggerLine {
		if !st.BreachNotified {
			st.BreachNotified = true
			// Save state first, then lock & stop targets; notification errors never block stopping (PRD §6.2 item 2)
			_ = e.repo.SavePolicyPeriod(ctx, st)
			_ = e.notifier.Dispatch(ctx, notify.Message{
				OwnerID:   ownerID,
				Category:  "trigger",
				Severity:  "critical",
				Title:     fmt.Sprintf("触发自动关停：%s", p.Name),
				Body:      fmt.Sprintf("当前已用 %s，达到触发线 %s（额度 %s，提前量 %s），正在执行关停目标服务器。", units.FormatDisplay(totalUsed, unit), units.FormatDisplay(triggerLine, unit), units.FormatDisplay(effectiveLimit, unit), units.FormatDisplay(p.ReserveBytes, unit)),
				PeriodKey: win.PeriodKey,
				Direction: p.Direction,
				Bytes:     totalUsed,
				Action:    "quota_auto_stop_triggered",
				Result:    "triggered",
			})
		}
		for _, tk := range p.Targets {
			if err := e.triggerAutoStop(ctx, ownerID, p, win.PeriodKey, tk, totalUsed, "quota_auto", 1, now); err != nil {
				st.HealthStatus = "failed"
				stopFailures = append(stopFailures, err)
			}
		}
	} else if !missingActive {
		// Usage is below trigger line (e.g., user increased quota via OverridePolicy) -> release lock
		e.releaseLocksForPolicy(ctx, ownerID, p.PolicyID, win.PeriodKey, false, now)
	}

	if err := e.repo.SavePolicyPeriod(ctx, st); err != nil {
		stopFailures = append(stopFailures, err)
	}
	return errors.Join(stopFailures...)
}

func (e *PolicyEngine) handlePeriodRollover(ctx context.Context, ownerID string, p store.Policy, newPeriodKey string, now time.Time) {
	// Cancel any unsubmitted/retry_wait actions from previous periods
	pending, _ := e.repo.ListPendingPowerActions(ctx, ownerID)
	for _, act := range pending {
		if act.PolicyID == p.PolicyID && act.PeriodKey != "" && act.PeriodKey != newPeriodKey && (act.Status == "pending" || act.Status == "retry_wait") {
			act.Status = "cancelled"
			act.ErrorMessage = "cancelled on period rollover"
			act.UpdatedAt = now
			_ = e.repo.UpdatePowerAction(ctx, act)
		}
	}

	// Release locks belonging to previous periods and conditionally auto-resume
	nodes, _ := e.repo.ListNodes(ctx, ownerID)
	for _, nd := range nodes {
		lock, has := nd.ActiveLocks[p.PolicyID]
		if !has || lock.PeriodKey == newPeriodKey {
			continue
		}
		unlock := e.lockNode(ownerID, nd.NodeKey)
		fresh, err := e.repo.GetNode(ctx, ownerID, nd.NodeKey)
		if err != nil {
			unlock()
			continue
		}
		lock, has = fresh.ActiveLocks[p.PolicyID]
		if !has || lock.PeriodKey == newPeriodKey {
			unlock()
			continue
		}
		delete(fresh.ActiveLocks, p.PolicyID)
		fresh.UpdatedAt = now
		_ = e.repo.SaveNode(ctx, fresh)

		_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      "ev_" + auth.RandomHex(10),
			OwnerID:      ownerID,
			TimestampUtc: now,
			Category:     "rollover",
			Severity:     "info",
			NodeAlias:    displayAlias(fresh),
			PeriodKey:    newPeriodKey,
			Action:       "period_lock_released",
			Result:       "unlocked",
			Message:      fmt.Sprintf("新周期 %s 已解除策略「%s」上周期额度锁", newPeriodKey, p.Name),
		})

		// Auto-resume ONLY if all strict conditions hold (PRD §6.2 item 7, A12)
		canResume := p.AutoResume &&
			lock.StoppedByThisPolicy &&
			len(fresh.ActiveLocks) == 0 &&
			!fresh.ManualHold &&
			!fresh.RebuiltMismatch &&
			!fresh.IsManagedInstanceGroup &&
			fresh.State == "TERMINATED"
		unlock()

		if canResume {
			_, _ = e.executePowerAction(ctx, ownerID, fresh.NodeKey, "start", "period_resume", "system", p.PolicyID, newPeriodKey, p.Version, 0)
		}
	}
}

func (e *PolicyEngine) releaseLocksForPolicy(ctx context.Context, ownerID, policyID, periodKey string, onlyOlder bool, now time.Time) {
	nodes, _ := e.repo.ListNodes(ctx, ownerID)
	for _, nd := range nodes {
		lock, has := nd.ActiveLocks[policyID]
		if !has {
			continue
		}
		if onlyOlder && lock.PeriodKey == periodKey {
			continue
		}
		unlock := e.lockNode(ownerID, nd.NodeKey)
		if fresh, err := e.repo.GetNode(ctx, ownerID, nd.NodeKey); err == nil {
			if _, still := fresh.ActiveLocks[policyID]; still {
				delete(fresh.ActiveLocks, policyID)
				fresh.UpdatedAt = now
				_ = e.repo.SaveNode(ctx, fresh)
			}
		}
		unlock()
	}
}

func (e *PolicyEngine) triggerAutoStop(ctx context.Context, ownerID string, p store.Policy, periodKey, nodeKey string, snapshotBytes int64, trigger string, seq int, now time.Time) error {
	unlock := e.lockNode(ownerID, nodeKey)
	defer unlock()

	nd, err := e.repo.GetNode(ctx, ownerID, nodeKey)
	if err != nil {
		return err
	}
	if nd.RebuiltMismatch {
		return ErrRebuiltMismatch
	}
	if nd.IsManagedInstanceGroup {
		return ErrManagedGroupRO
	}

	// Deterministic idempotency key per (owner, policy, period, instance, trigger, episode)
	actionKey := buildActionKey(ownerID, p.PolicyID, periodKey, nd.InstanceID, trigger, seq)

	// Verify live state before submitting stop (PRD §6.2 item 3 & 4)
	live, gErr := e.provider.GetInstance(ctx, nd.ProjectID, nd.Zone, nd.Name)
	if gErr == nil {
		if live.InstanceID != nd.InstanceID {
			nd.RebuiltMismatch = true
			nd.UpdatedAt = now
			_ = e.repo.SaveNode(ctx, nd)
			return ErrRebuiltMismatch
		}
		nd.State = live.State
		nd.PowerAuthorized = live.PowerAuthorized
		nd.IsManagedInstanceGroup = live.IsManagedInstanceGroup
	}
	if nd.IsManagedInstanceGroup {
		return ErrManagedGroupRO
	}

	// Persist lock BEFORE calling stop API
	if nd.ActiveLocks == nil {
		nd.ActiveLocks = make(map[string]store.InstanceLock)
	}
	existingLock, hadLock := nd.ActiveLocks[p.PolicyID]
	alreadyStopped := nd.State == "TERMINATED"

	if !hadLock || existingLock.PeriodKey != periodKey {
		nd.ActiveLocks[p.PolicyID] = store.InstanceLock{
			PolicyID:            p.PolicyID,
			PolicyName:          p.Name,
			PeriodKey:           periodKey,
			Reason:              trigger,
			PolicyVersion:       p.Version,
			LockedAt:            now,
			StoppedByThisPolicy: !alreadyStopped,
		}
		nd.UpdatedAt = now
		if err := e.repo.SaveNode(ctx, nd); err != nil {
			return err
		}
	}

	act := store.PowerAction{
		EventID:       "ev_" + auth.RandomHex(10),
		ActionKey:     actionKey,
		OwnerID:       ownerID,
		NodeKey:       nd.NodeKey,
		NodeAlias:     displayAlias(nd),
		InstanceID:    nd.InstanceID,
		PolicyID:      p.PolicyID,
		PeriodKey:     periodKey,
		PolicyVersion: p.Version,
		Trigger:       trigger,
		Action:        "stop",
		SnapshotBytes: snapshotBytes,
		Status:        "pending",
		Actor:         "system",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if alreadyStopped {
		act.Status = "already_stopped"
	}

	created, existing, err := e.repo.PutPowerActionIfAbsent(ctx, act)
	if err != nil {
		return err
	}
	if !created {
		if existing.Status == "failed_permission" || existing.Status == "failed_permanent" {
			return errors.New(existing.ErrorMessage)
		}
		return nil
	}
	if alreadyStopped {
		_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      act.EventID,
			OwnerID:      ownerID,
			TimestampUtc: now,
			Category:     "power",
			Severity:     "info",
			NodeAlias:    act.NodeAlias,
			PeriodKey:    periodKey,
			Bytes:        snapshotBytes,
			Action:       "auto_stop_already_stopped",
			Result:       "already_stopped",
			Message:      fmt.Sprintf("节点 %s 触发停机时原已停止，已记为原已停止且不登记自动恢复", act.NodeAlias),
		})
		return nil
	}
	return e.submitOrAdvanceActionLocked(ctx, ownerID, nd, act, now)
}

func (e *PolicyEngine) enforceActiveLockOnRunningNode(ctx context.Context, ownerID string, nd store.BoundNode, now time.Time) error {
	unlock := e.lockNode(ownerID, nd.NodeKey)
	defer unlock()

	fresh, err := e.repo.GetNode(ctx, ownerID, nd.NodeKey)
	if err != nil || len(fresh.ActiveLocks) == 0 || fresh.State != "RUNNING" {
		return nil
	}
	// Verify live provider state before issuing an external-reboot re-stop so a VM already
	// STOPPING or TERMINATED is never sent a duplicate StopInstance call.
	if live, gErr := e.provider.GetInstance(ctx, fresh.ProjectID, fresh.Zone, fresh.Name); gErr == nil {
		if live.InstanceID != "" && fresh.InstanceID != "" && live.InstanceID != fresh.InstanceID {
			fresh.RebuiltMismatch = true
			fresh.UpdatedAt = now
			_ = e.repo.SaveNode(ctx, fresh)
			return ErrRebuiltMismatch
		}
		if live.State == "STOPPING" || live.State == "TERMINATED" {
			fresh.State = live.State
			fresh.UpdatedAt = now
			_ = e.repo.SaveNode(ctx, fresh)
			return nil
		}
	}
	// Anti-flap circuit breaker (A14)
	if !fresh.LastExternalStopAt.IsZero() && now.Sub(fresh.LastExternalStopAt) < externalStopAntiFlapWindow {
		if fresh.ExternalStopCount >= maxExternalStopsInWindow {
			return nil
		}
	} else {
		fresh.ExternalStopCount = 0
	}

	// Pick deterministic blocking policy
	var pids []string
	for pid := range fresh.ActiveLocks {
		pids = append(pids, pid)
	}
	sort.Strings(pids)
	lock := fresh.ActiveLocks[pids[0]]

	fresh.ExternalStopCount++
	fresh.LastExternalStopAt = now
	fresh.UpdatedAt = now
	_ = e.repo.SaveNode(ctx, fresh)

	actKey := buildActionKey(ownerID, lock.PolicyID, lock.PeriodKey, fresh.InstanceID, "lock_enforce", fresh.ExternalStopCount)
	act := store.PowerAction{
		EventID:       "ev_" + auth.RandomHex(10),
		ActionKey:     actKey,
		OwnerID:       ownerID,
		NodeKey:       fresh.NodeKey,
		NodeAlias:     displayAlias(fresh),
		InstanceID:    fresh.InstanceID,
		PolicyID:      lock.PolicyID,
		PeriodKey:     lock.PeriodKey,
		PolicyVersion: lock.PolicyVersion,
		Trigger:       "lock_enforce",
		Action:        "stop",
		Status:        "pending",
		Actor:         "system",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	created, _, err := e.repo.PutPowerActionIfAbsent(ctx, act)
	if err != nil || !created {
		return err
	}
	_ = e.notifier.Dispatch(ctx, notify.Message{
		OwnerID:   ownerID,
		Category:  "power",
		Severity:  "warning",
		Title:     fmt.Sprintf("额度锁期间检测到外部开机：%s", displayAlias(fresh)),
		Body:      fmt.Sprintf("节点 %s 仍处于策略「%s」额度锁定中，已按规则再次执行关停。如需恢复请先增加额度或本周期暂停该策略。", displayAlias(fresh), lock.PolicyName),
		NodeAlias: displayAlias(fresh),
		PeriodKey: lock.PeriodKey,
		Action:    "external_restart_re_stop",
		Result:    "submitted",
	})
	return e.submitOrAdvanceActionLocked(ctx, ownerID, fresh, act, now)
}

// ManualPowerAction executes a user-initiated start or stop with lock checks and IP change detection (A12, A14).
func (e *PolicyEngine) ManualPowerAction(ctx context.Context, ownerID, nodeKey, action, actor string) (store.PowerAction, []string, error) {
	if action != "start" && action != "stop" {
		return store.PowerAction{}, nil, errors.New("action must be start or stop")
	}
	nd, err := e.repo.GetNode(ctx, ownerID, nodeKey)
	if err != nil {
		return store.PowerAction{}, nil, err
	}
	if nd.RebuiltMismatch {
		return store.PowerAction{}, nil, ErrRebuiltMismatch
	}
	if nd.IsManagedInstanceGroup {
		return store.PowerAction{}, nil, ErrManagedGroupRO
	}
	if action == "start" && len(nd.ActiveLocks) > 0 {
		var blocking []string
		for pid := range nd.ActiveLocks {
			blocking = append(blocking, pid)
		}
		sort.Strings(blocking)
		return store.PowerAction{}, blocking, ErrBlockedByLock
	}

	act, err := e.executePowerAction(ctx, ownerID, nodeKey, action, "manual", actor, "", "", 0, 0)
	return act, nil, err
}

func (e *PolicyEngine) executePowerAction(ctx context.Context, ownerID, nodeKey, action, trigger, actor, policyID, periodKey string, policyVer, snapshotBytes int64) (store.PowerAction, error) {
	unlock := e.lockNode(ownerID, nodeKey)
	defer unlock()

	now := e.nowFunc()
	nd, err := e.repo.GetNode(ctx, ownerID, nodeKey)
	if err != nil {
		return store.PowerAction{}, err
	}
	// Verify numeric instance ID hasn't changed before operating
	live, gErr := e.provider.GetInstance(ctx, nd.ProjectID, nd.Zone, nd.Name)
	if gErr == nil {
		if live.InstanceID != nd.InstanceID {
			nd.RebuiltMismatch = true
			nd.UpdatedAt = now
			_ = e.repo.SaveNode(ctx, nd)
			return store.PowerAction{}, ErrRebuiltMismatch
		}
		nd.State = live.State
	}

	if trigger == "manual" && action == "stop" {
		nd.ManualHold = true
		nd.UpdatedAt = now
		_ = e.repo.SaveNode(ctx, nd)
	} else if trigger == "manual" && action == "start" {
		nd.ManualHold = false
		nd.UpdatedAt = now
		_ = e.repo.SaveNode(ctx, nd)
	}

	actKey := fmt.Sprintf("act_%s_%s_%s_%d", trigger, action, nd.InstanceID, now.UnixNano())
	act := store.PowerAction{
		EventID:          "ev_" + auth.RandomHex(10),
		ActionKey:        actKey,
		OwnerID:          ownerID,
		NodeKey:          nd.NodeKey,
		NodeAlias:        displayAlias(nd),
		InstanceID:       nd.InstanceID,
		PolicyID:         policyID,
		PeriodKey:        periodKey,
		PolicyVersion:    policyVer,
		Trigger:          trigger,
		Action:           action,
		SnapshotBytes:    snapshotBytes,
		Status:           "pending",
		Actor:            actor,
		PreviousPublicIP: nd.PublicIP,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	_, _, err = e.repo.PutPowerActionIfAbsent(ctx, act)
	if err != nil {
		return store.PowerAction{}, err
	}
	_ = e.submitOrAdvanceActionLocked(ctx, ownerID, nd, act, now)
	return e.repo.GetPowerAction(ctx, ownerID, actKey)
}

func (e *PolicyEngine) processPendingActions(ctx context.Context, ownerID string) error {
	now := e.nowFunc()
	pending, err := e.repo.ListPendingPowerActions(ctx, ownerID)
	if err != nil {
		return err
	}
	var failures []error
	for _, act := range pending {
		unlock := e.lockNode(ownerID, act.NodeKey)
		nd, gErr := e.repo.GetNode(ctx, ownerID, act.NodeKey)
		if gErr != nil {
			unlock()
			if !errors.Is(gErr, store.ErrNotFound) {
				failures = append(failures, gErr)
			}
			continue
		}
		if act.Status == "retry_wait" && now.Before(act.NextRetryAt) {
			// Check live VM state first even during retry backoff: if the previous request actually
			// reached the provider before a lost response (STOPPING/TERMINATED or STAGING/RUNNING),
			// confirm/advance immediately without sending a duplicate stop/start.
			if live, lErr := e.provider.GetInstance(ctx, nd.ProjectID, nd.Zone, nd.Name); lErr == nil {
				alreadyAccepted := (act.Action == "stop" && (live.State == "TERMINATED" || live.State == "STOPPING")) ||
					(act.Action == "start" && (live.State == "RUNNING" || live.State == "STAGING" || live.State == "PROVISIONING"))
				if alreadyAccepted {
					if aErr := e.submitOrAdvanceActionLocked(ctx, ownerID, nd, act, now); aErr != nil {
						failures = append(failures, aErr)
					}
					unlock()
					continue
				}
			}
			// Action has not yet succeeded and backoff has not elapsed: keep reporting failure so
			// the tick does not falsely display healthy protection while recovery is incomplete.
			failures = append(failures, fmt.Errorf("action %s (%s) waiting retry: %s", act.ActionKey, act.Action, act.ErrorMessage))
			unlock()
			continue
		}
		if aErr := e.submitOrAdvanceActionLocked(ctx, ownerID, nd, act, now); aErr != nil {
			failures = append(failures, aErr)
		}
		unlock()
	}
	return errors.Join(failures...)
}

func (e *PolicyEngine) submitOrAdvanceActionLocked(ctx context.Context, ownerID string, nd store.BoundNode, act store.PowerAction, now time.Time) error {
	// If already submitted, poll operation & final VM state (never claim success before TERMINATED / RUNNING)
	if act.Status == "submitted" || act.Status == "verifying" {
		if act.OperationID != "" {
			op, err := e.provider.GetZoneOperation(ctx, nd.ProjectID, nd.Zone, act.OperationID)
			if err != nil {
				return e.scheduleRetryLocked(ctx, ownerID, act, "OP_POLL_ERROR", err.Error(), now)
			}
			if !op.Done {
				act.Status = "verifying"
				act.UpdatedAt = now
				return e.repo.UpdatePowerAction(ctx, act)
			}
			if op.ErrorCode != "" {
				return e.scheduleRetryLocked(ctx, ownerID, act, op.ErrorCode, op.ErrorMsg, now)
			}
		}
		live, err := e.provider.GetInstance(ctx, nd.ProjectID, nd.Zone, nd.Name)
		if err != nil {
			return e.scheduleRetryLocked(ctx, ownerID, act, "VERIFY_GET_ERROR", err.Error(), now)
		}
		expectedState := "TERMINATED"
		if act.Action == "start" {
			expectedState = "RUNNING"
		}
		if live.State != expectedState {
			act.Status = "verifying"
			act.UpdatedAt = now
			return e.repo.UpdatePowerAction(ctx, act)
		}
		// Confirmed target state!
		prevIP := nd.PublicIP
		nd.State = live.State
		if act.Action == "start" && live.PublicIP != "" {
			if prevIP != "" && prevIP != live.PublicIP {
				nd.PreviousPublicIP = prevIP
				nd.PublicIP = live.PublicIP
				nd.IPChanged = true
				act.PreviousPublicIP = prevIP
				act.NewPublicIP = live.PublicIP
			} else {
				nd.PublicIP = live.PublicIP
				act.NewPublicIP = live.PublicIP
			}
		}
		nd.UpdatedAt = now
		_ = e.repo.SaveNode(ctx, nd)

		act.Status = "succeeded"
		act.UpdatedAt = now
		_ = e.repo.UpdatePowerAction(ctx, act)

		msg := fmt.Sprintf("节点 %s %s 已确认完成（状态：%s）", act.NodeAlias, actionLabel(act.Action), live.State)
		if act.Action == "start" && nd.IPChanged {
			msg += "；检测到公网 IP 已变化，请手动更新 Clash / WireGuard 端点地址"
		}
		_ = e.notifier.Dispatch(ctx, notify.Message{
			OwnerID:   ownerID,
			Category:  "power",
			Severity:  "info",
			Title:     fmt.Sprintf("电源操作完成：%s %s", act.NodeAlias, actionLabel(act.Action)),
			Body:      msg,
			NodeAlias: act.NodeAlias,
			PeriodKey: act.PeriodKey,
			Bytes:     act.SnapshotBytes,
			Action:    act.Trigger + "_" + act.Action,
			Result:    "succeeded",
		})
		return nil
	}

	// Submitting (initial or retry): check live state first to prevent duplicate action after timeout
	if live, err := e.provider.GetInstance(ctx, nd.ProjectID, nd.Zone, nd.Name); err == nil {
		if live.InstanceID != nd.InstanceID {
			act.Status = "failed_permanent"
			act.ErrorCode = "INSTANCE_REBUILT"
			act.ErrorMessage = ErrRebuiltMismatch.Error()
			act.UpdatedAt = now
			_ = e.repo.UpdatePowerAction(ctx, act)
			return ErrRebuiltMismatch
		}
		if act.Action == "stop" && live.State == "TERMINATED" {
			nd.State = "TERMINATED"
			nd.UpdatedAt = now
			_ = e.repo.SaveNode(ctx, nd)
			act.Status = "succeeded"
			act.ErrorCode = ""
			act.ErrorMessage = ""
			act.NextRetryAt = time.Time{}
			act.UpdatedAt = now
			return e.repo.UpdatePowerAction(ctx, act)
		}
		if act.Action == "stop" && live.State == "STOPPING" {
			// Stop was already accepted by the provider (e.g. HTTP timeout after request delivery).
			// Advance to verifying WITHOUT sending a duplicate StopInstance call.
			nd.State = "STOPPING"
			nd.UpdatedAt = now
			_ = e.repo.SaveNode(ctx, nd)
			act.Status = "verifying"
			act.ErrorCode = ""
			act.ErrorMessage = ""
			act.NextRetryAt = time.Time{}
			act.UpdatedAt = now
			return e.repo.UpdatePowerAction(ctx, act)
		}
		if act.Action == "start" && live.State == "RUNNING" {
			nd.State = "RUNNING"
			nd.UpdatedAt = now
			_ = e.repo.SaveNode(ctx, nd)
			act.Status = "succeeded"
			act.ErrorCode = ""
			act.ErrorMessage = ""
			act.NextRetryAt = time.Time{}
			act.UpdatedAt = now
			return e.repo.UpdatePowerAction(ctx, act)
		}
		if act.Action == "start" && (live.State == "STAGING" || live.State == "PROVISIONING") {
			nd.State = live.State
			nd.UpdatedAt = now
			_ = e.repo.SaveNode(ctx, nd)
			act.Status = "verifying"
			act.ErrorCode = ""
			act.ErrorMessage = ""
			act.NextRetryAt = time.Time{}
			act.UpdatedAt = now
			return e.repo.UpdatePowerAction(ctx, act)
		}
	}

	act.Attempts++
	var opID string
	var callErr error
	if act.Action == "stop" {
		opID, callErr = e.provider.StopInstance(ctx, nd.ProjectID, nd.Zone, nd.Name)
	} else {
		opID, callErr = e.provider.StartInstance(ctx, nd.ProjectID, nd.Zone, nd.Name)
	}
	if callErr != nil {
		if pe, isPerm := provider.IsPermissionError(callErr); isPerm {
			act.Status = "failed_permission"
			act.ErrorCode = "PERMISSION_DENIED"
			act.ErrorMessage = fmt.Sprintf("缺少权限 %v；修复命令：%s", pe.MissingPermissions, pe.RepairHint)
			act.UpdatedAt = now
			_ = e.repo.UpdatePowerAction(ctx, act)
			_ = e.notifier.Dispatch(ctx, notify.Message{
				OwnerID:   ownerID,
				Category:  "power",
				Severity:  "critical",
				Title:     fmt.Sprintf("电源操作权限不足：%s", act.NodeAlias),
				Body:      act.ErrorMessage + "。请通过 Cloud Console 手动关停或执行逐台授权脚本。",
				NodeAlias: act.NodeAlias,
				PeriodKey: act.PeriodKey,
				Action:    act.Trigger + "_" + act.Action,
				Result:    "failed_permission",
			})
			return callErr
		}
		return e.scheduleRetryLocked(ctx, ownerID, act, "PROVIDER_ERROR", callErr.Error(), now)
	}

	act.OperationID = opID
	act.Status = "submitted"
	act.UpdatedAt = now
	_ = e.repo.UpdatePowerAction(ctx, act)

	// Immediately run one verification pass in case operation completed synchronously
	return e.submitOrAdvanceActionLocked(ctx, ownerID, nd, act, now)
}

func (e *PolicyEngine) scheduleRetryLocked(ctx context.Context, ownerID string, act store.PowerAction, code, msg string, now time.Time) error {
	act.ErrorCode = code
	act.ErrorMessage = msg
	act.UpdatedAt = now
	if act.Attempts > len(retryBackoffSchedule) {
		act.Status = "failed_permanent"
		_ = e.repo.UpdatePowerAction(ctx, act)
		_ = e.notifier.Dispatch(ctx, notify.Message{
			OwnerID:   ownerID,
			Category:  "retry",
			Severity:  "critical",
			Title:     fmt.Sprintf("停机/开机重试耗尽：%s", act.NodeAlias),
			Body:      fmt.Sprintf("经过 %d 次尝试仍失败（%s: %s）。当前保护未生效，请尽快手动登录 Google Cloud 控制台处理。", act.Attempts, code, msg),
			NodeAlias: act.NodeAlias,
			PeriodKey: act.PeriodKey,
			Action:    act.Trigger + "_" + act.Action,
			Result:    "failed_permanent",
		})
		return errors.New(msg)
	}
	delay := retryBackoffSchedule[act.Attempts-1]
	act.Status = "retry_wait"
	act.NextRetryAt = now.Add(delay)
	_ = e.repo.UpdatePowerAction(ctx, act)
	_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + auth.RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "retry",
		Severity:     "warning",
		NodeAlias:    act.NodeAlias,
		PeriodKey:    act.PeriodKey,
		Action:       act.Trigger + "_" + act.Action + "_retry_scheduled",
		Result:       "retry_wait",
		Message:      fmt.Sprintf("操作失败（%s），将于 %v 后进行第 %d 次重试", msg, delay, act.Attempts+1),
	})
	return errors.New(msg)
}

func buildActionKey(ownerID, policyID, periodKey, instanceID, trigger string, seq int) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%d", ownerID, policyID, periodKey, instanceID, trigger, seq)
	sum := sha256.Sum256([]byte(raw))
	return "ak_" + hex.EncodeToString(sum[:12])
}

func selectDirectionBytes(direction string, egress, ingress int64) int64 {
	switch direction {
	case "ingress":
		return ingress
	case "both":
		return egress + ingress
	default:
		return egress
	}
}

func actionLabel(a string) string {
	if a == "start" {
		return "启动"
	}
	return "停止"
}
