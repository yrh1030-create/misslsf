package engine

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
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

const (
	SlidingRepollWindow     = 15 * time.Minute
	DelayAlertThreshold     = 10 * time.Minute
	MissingProtectThreshold = 15 * time.Minute
	RetentionDays           = 45
	ClosedHourGrace         = 2 * time.Hour
	maxCachedClosedHours    = 16384
)

type closedHourKey struct {
	ownerID  string
	nodeKey  string
	hourUnix int64
}

type gapFlightKey struct {
	ownerID   string
	nodeKey   string
	startUnix int64
	endUnix   int64
	token     string
	gen       uint64
}

type gapFlightCall struct {
	done    chan struct{}
	samples []store.MetricSample
	err     error
}

// MetricCacheStats reports in-process closed-hour cache activity for diagnostics and tests.
type MetricCacheStats struct {
	GapRebuilds        int64
	GapCoalesced       int64
	TokenInvalidations int64
	CachedClosedHours  int
}

// SamplingEngine ingests deduplicated cloud monitoring deltas, backfills history,
// detects missing/delayed metrics, and builds unique-node & trend aggregations.
type SamplingEngine struct {
	repo               store.Repository
	provider           provider.CloudProvider
	notifier           *notify.Dispatcher
	nowFunc            func() time.Time
	cacheMu            sync.RWMutex
	closedHours        map[closedHourKey][]store.MetricSample
	ownerTokens        map[string]string
	ownerTokenInit     map[string]bool
	ownerGen           map[string]uint64
	retiredTokens      map[string]map[string]struct{}
	gapRebuilds        int64
	gapCoalesced       int64
	tokenInvalidations int64
	flightMu           sync.Mutex
	flights            map[gapFlightKey]*gapFlightCall
}

func NewSamplingEngine(repo store.Repository, prov provider.CloudProvider, notifier *notify.Dispatcher) *SamplingEngine {
	return &SamplingEngine{
		repo:           repo,
		provider:       prov,
		notifier:       notifier,
		nowFunc:        func() time.Time { return time.Now().UTC() },
		closedHours:    make(map[closedHourKey][]store.MetricSample),
		ownerTokens:    make(map[string]string),
		ownerTokenInit: make(map[string]bool),
		ownerGen:       make(map[string]uint64),
		retiredTokens:  make(map[string]map[string]struct{}),
		flights:        make(map[gapFlightKey]*gapFlightCall),
	}
}

func (e *SamplingEngine) CacheStats() MetricCacheStats {
	e.cacheMu.RLock()
	defer e.cacheMu.RUnlock()
	return MetricCacheStats{
		GapRebuilds:        e.gapRebuilds,
		GapCoalesced:       e.gapCoalesced,
		TokenInvalidations: e.tokenInvalidations,
		CachedClosedHours:  len(e.closedHours),
	}
}

type requestMetricCacheKey struct{}

type cachedTailRange struct {
	startUtc time.Time
	endUtc   time.Time
	samples  []store.MetricSample
}

type requestMetricCache struct {
	mu           sync.Mutex
	tokens       map[string]string
	tokenLoaded  map[string]bool
	openTails    map[string][]cachedTailRange
	windowSample map[sampleWindow][]store.MetricSample
}

// WithRequestCache attaches a per-request cache to ctx so multi-query handlers
// (e.g. handleDashboard, EvaluateAccount) share the metric_late token read and
// open-tail sample fetches within the same request without stale cross-request state.
func (e *SamplingEngine) WithRequestCache(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(requestMetricCacheKey{}).(*requestMetricCache); ok {
		return ctx
	}
	return context.WithValue(ctx, requestMetricCacheKey{}, &requestMetricCache{
		tokens:       make(map[string]string),
		tokenLoaded:  make(map[string]bool),
		openTails:    make(map[string][]cachedTailRange),
		windowSample: make(map[sampleWindow][]store.MetricSample),
	})
}

func (e *SamplingEngine) WithClock(fn func() time.Time) {
	if fn != nil {
		e.nowFunc = fn
	}
}

// PollAccount refreshes instance state and queries the sliding 15-minute monitoring window.
// Incomplete pages or provider errors NEVER fill zero samples (PRD §5.2 item 3).
func (e *SamplingEngine) PollAccount(ctx context.Context, ownerID string) error {
	now := e.nowFunc()
	nodes, err := e.repo.ListNodes(ctx, ownerID)
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		return nil
	}

	var failures []error
	// Group nodes by project for batch monitoring queries.
	byProject := make(map[string][]store.BoundNode)
	for _, n := range nodes {
		original := n
		// Refresh live instance state, IP, network tier, and detect same-name rebuild (A11).
		live, gErr := e.provider.GetInstance(ctx, n.ProjectID, n.Zone, n.Name)
		if gErr == nil {
			if live.InstanceID != "" && n.InstanceID != "" && live.InstanceID != n.InstanceID {
				if !n.RebuiltMismatch {
					n.RebuiltMismatch = true
					_ = e.notifier.Dispatch(ctx, notify.Message{
						OwnerID:   ownerID,
						Category:  "security",
						Severity:  "critical",
						Title:     "检测到同名实例已重建，已暂停自动控制",
						Body:      fmt.Sprintf("节点 %s (%s) 的实例数字 ID 已从 %s 变更为 %s。为避免误操作新主机，已暂停该节点控制，请重新核对并绑定。", displayAlias(n), n.Zone, n.InstanceID, live.InstanceID),
						NodeAlias: displayAlias(n),
						Action:    "instance_rebuilt_pause",
						Result:    "paused",
					})
				}
			} else {
				prevState := n.State
				n.State = live.State
				n.NetworkTier = live.NetworkTier
				n.IsManagedInstanceGroup = live.IsManagedInstanceGroup
				n.PowerAuthorized = live.PowerAuthorized
				if live.PublicIP != "" && n.PublicIP != "" && live.PublicIP != n.PublicIP {
					n.PreviousPublicIP = n.PublicIP
					n.PublicIP = live.PublicIP
					n.IPChanged = true
				} else if live.PublicIP != "" {
					n.PublicIP = live.PublicIP
				}
				if prevState != "RUNNING" && n.State == "RUNNING" {
					// Reset missing data clock when transitioning to RUNNING
					n.MissingDataSince = time.Time{}
				}
			}
			if !reflect.DeepEqual(n, original) {
				n.UpdatedAt = now
				if err := e.repo.SaveNode(ctx, n); err != nil {
					failures = append(failures, err)
				}
			}
		}
		byProject[n.ProjectID] = append(byProject[n.ProjectID], n)
	}

	windowStart := now.Add(-SlidingRepollWindow)
	for projectID, pNodes := range byProject {
		if err := e.queryAndStoreWindow(ctx, ownerID, projectID, pNodes, windowStart, now, true); err != nil {
			failures = append(failures, err)
			// Do not abort other projects; missing-data tracker will surface delay cleanly.
			_ = e.repo.AppendAuditEvent(ctx, store.AuditEvent{
				EventID:      "ev_" + auth.RandomHex(10),
				OwnerID:      ownerID,
				TimestampUtc: now,
				Category:     "alert",
				Severity:     "warning",
				Action:       "monitoring_poll_error",
				Result:       "failed",
				Message:      fmt.Sprintf("项目 %s 监控拉取失败（未补 0）：%v", projectID, err),
			})
		}
	}
	return errors.Join(failures...)
}

// BackfillCurrentMonth performs day-by-day historical backfill when binding new nodes (PRD §5.2 item 1 & 4).
func (e *SamplingEngine) BackfillCurrentMonth(ctx context.Context, ownerID string, nodes []store.BoundNode, tz string, resetDay int) error {
	now := e.nowFunc()
	if tz == "" {
		tz = period.DefaultGCPTimezone
	}
	if resetDay < 1 || resetDay > 28 {
		resetDay = 1
	}
	win, err := period.WindowAt(period.Spec{ResetDay: resetDay, Timezone: tz}, now)
	if err != nil {
		return err
	}

	byProject := make(map[string][]store.BoundNode)
	for _, n := range nodes {
		byProject[n.ProjectID] = append(byProject[n.ProjectID], n)
	}

	for projectID, pNodes := range byProject {
		cursor := win.StartUtc
		for cursor.Before(now) {
			chunkEnd := cursor.Add(24 * time.Hour)
			if chunkEnd.After(now) {
				chunkEnd = now
			}
			if err := e.queryAndStoreWindow(ctx, ownerID, projectID, pNodes, cursor, chunkEnd, false); err != nil {
				return err
			}
			cursor = chunkEnd
		}
	}
	return nil
}

func (e *SamplingEngine) queryAndStoreWindow(
	ctx context.Context,
	ownerID, projectID string,
	pNodes []store.BoundNode,
	startUtc, endUtc time.Time,
	updateHealth bool,
) error {
	now := e.nowFunc()
	byInstanceID := make(map[string]store.BoundNode, len(pNodes))
	ids := make([]string, 0, len(pNodes))
	for _, n := range pNodes {
		if n.RebuiltMismatch {
			continue
		}
		byInstanceID[n.InstanceID] = n
		ids = append(ids, n.InstanceID)
	}
	if len(ids) == 0 {
		return nil
	}

	rawSamples, paginationComplete, err := e.provider.QueryNetworkBytes(ctx, projectID, ids, startUtc, endUtc)
	if err != nil {
		return err
	}
	if !paginationComplete {
		return fmt.Errorf("incomplete monitoring pagination; skipping partial write")
	}

	toStore := make([]store.MetricSample, 0, len(rawSamples))
	latestByNode := make(map[string]time.Time)
	earliestByNode := make(map[string]time.Time)
	latestRateEgress := make(map[string]float64)
	latestRateIngress := make(map[string]float64)
	latestEgressEnd := make(map[string]time.Time)
	latestIngressEnd := make(map[string]time.Time)

	for _, rs := range rawSamples {
		node, ok := byInstanceID[rs.InstanceID]
		if !ok {
			continue
		}
		if rs.Bytes < 0 || !rs.IntervalEnd.After(rs.IntervalStart) {
			continue
		}
		dedupKey := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d",
			rs.ProjectID, rs.Zone, rs.InstanceID, rs.MetricType, rs.LabelsHash,
			rs.IntervalStart.UTC().Unix(), rs.IntervalEnd.UTC().Unix(),
		)
		toStore = append(toStore, store.MetricSample{
			DedupKey:      dedupKey,
			OwnerID:       ownerID,
			NodeKey:       node.NodeKey,
			MetricType:    rs.MetricType,
			LabelsHash:    rs.LabelsHash,
			IntervalStart: rs.IntervalStart.UTC(),
			IntervalEnd:   rs.IntervalEnd.UTC(),
			Bytes:         rs.Bytes,
		})

		if rs.IntervalEnd.After(latestByNode[node.NodeKey]) {
			latestByNode[node.NodeKey] = rs.IntervalEnd.UTC()
		}
		if prev, ok := earliestByNode[node.NodeKey]; !ok || rs.IntervalStart.Before(prev) {
			earliestByNode[node.NodeKey] = rs.IntervalStart.UTC()
		}

		dur := rs.IntervalEnd.Sub(rs.IntervalStart).Seconds()
		mbps := units.ComputeRateMbps(rs.Bytes, dur)
		if rs.MetricType == "egress" && !rs.IntervalEnd.Before(latestEgressEnd[node.NodeKey]) {
			latestEgressEnd[node.NodeKey] = rs.IntervalEnd
			latestRateEgress[node.NodeKey] = mbps
		} else if rs.MetricType == "ingress" && !rs.IntervalEnd.Before(latestIngressEnd[node.NodeKey]) {
			latestIngressEnd[node.NodeKey] = rs.IntervalEnd
			latestRateIngress[node.NodeKey] = mbps
		}
	}

	inserted, err := e.repo.PutMetricSamples(store.WithMetricWriteNow(ctx, now), toStore)
	if err != nil {
		return err
	}
	if inserted > 0 {
		e.invalidateClosedHours(ownerID, pNodes, toStore, startUtc, endUtc, now)
	}

	for _, n := range pNodes {
		changed := false
		if lt, ok := latestByNode[n.NodeKey]; ok && lt.After(n.LastSampleAt) {
			n.LastSampleAt = lt
			n.MissingDataSince = time.Time{}
			changed = true
		}
		if et, ok := earliestByNode[n.NodeKey]; ok && (n.TrackingStartAt.IsZero() || et.Before(n.TrackingStartAt)) {
			n.TrackingStartAt = et
			changed = true
		}
		if r, ok := latestRateEgress[n.NodeKey]; ok && n.CurrentEgressMbps != r {
			n.CurrentEgressMbps = r
			changed = true
		}
		if r, ok := latestRateIngress[n.NodeKey]; ok && n.CurrentIngressMbps != r {
			n.CurrentIngressMbps = r
			changed = true
		}

		// Missing data delay tracking for RUNNING nodes (stopped nodes are allowed to have no new samples)
		if updateHealth && n.State == "RUNNING" {
			ref := n.LastSampleAt
			if ref.IsZero() {
				ref = n.CreatedAt
			}
			if !ref.IsZero() && now.Sub(ref) >= DelayAlertThreshold {
				if n.MissingDataSince.IsZero() {
					n.MissingDataSince = now
					changed = true
					_ = e.notifier.Dispatch(ctx, notify.Message{
						OwnerID:   ownerID,
						Category:  "alert",
						Severity:  "warning",
						Title:     "监控数据延迟超过 10 分钟",
						Body:      fmt.Sprintf("运行中的节点 %s 已超过 10 分钟未收到新流量采样（默认不因缺数停机，请检查云端监控权限或网络）。", displayAlias(n)),
						NodeAlias: displayAlias(n),
						Action:    "monitoring_data_delayed",
						Result:    "delayed",
					})
				}
			}
		}
		if changed {
			n.UpdatedAt = now
			if err := e.repo.SaveNode(ctx, n); err != nil {
				return err
			}
		}
	}
	return nil
}

// invalidateClosedHours drops any cached closed-hour buckets touched by newly written samples
// or historical backfills so closed-hour caching never serves stale totals.
func (e *SamplingEngine) invalidateClosedHours(ownerID string, nodes []store.BoundNode, written []store.MetricSample, startUtc, endUtc, now time.Time) {
	if len(written) == 0 && (startUtc.IsZero() || endUtc.IsZero()) {
		return
	}
	lateCutoff := now.UTC().Truncate(time.Hour).Add(-ClosedHourGrace + time.Hour)
	touchedClosed := false

	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()
	for _, sm := range written {
		hr := sm.IntervalStart.UTC().Truncate(time.Hour)
		if hr.Before(lateCutoff) {
			touchedClosed = true
		}
		k := closedHourKey{ownerID: sm.OwnerID, nodeKey: sm.NodeKey, hourUnix: hr.Unix()}
		if _, ok := e.closedHours[k]; ok {
			delete(e.closedHours, k)
			touchedClosed = true
		}
	}
	// If a historical window (e.g. BackfillCurrentMonth) was queried, invalidate any cached hours in that span.
	if !startUtc.IsZero() && !endUtc.IsZero() && len(written) > 0 {
		first := startUtc.UTC().Add(-time.Hour).Truncate(time.Hour)
		last := endUtc.UTC().Truncate(time.Hour)
		for _, n := range nodes {
			for h := first; !h.After(last); h = h.Add(time.Hour) {
				k := closedHourKey{ownerID: ownerID, nodeKey: n.NodeKey, hourUnix: h.Unix()}
				if _, ok := e.closedHours[k]; ok {
					delete(e.closedHours, k)
					touchedClosed = true
				}
			}
		}
	}
	if touchedClosed {
		// Prevent any in-flight closed-gap rebuild that started before this write from re-populating stale data.
		e.ownerGen[ownerID]++
	}
}

// PruneClosedHoursBefore removes expired closed-hour cache entries older than cutoffUtc.
func (e *SamplingEngine) PruneClosedHoursBefore(cutoffUtc time.Time) {
	cut := cutoffUtc.UTC().Truncate(time.Hour).Unix()
	e.cacheMu.Lock()
	defer e.cacheMu.Unlock()
	for k := range e.closedHours {
		if k.hourUnix < cut {
			delete(e.closedHours, k)
		}
	}
}

func sampleDedupKey(sm store.MetricSample) string {
	if sm.DedupKey != "" {
		return sm.DedupKey
	}
	return fmt.Sprintf("%s|%s|%s|%d|%d|%d", sm.NodeKey, sm.MetricType, sm.LabelsHash, sm.IntervalStart.UTC().Unix(), sm.IntervalEnd.UTC().Unix(), sm.Bytes)
}

type hourRange struct {
	start time.Time
	end   time.Time
}

func (e *SamplingEngine) getMetricLateToken(ctx context.Context, ownerID string) (string, error) {
	if rc, ok := ctx.Value(requestMetricCacheKey{}).(*requestMetricCache); ok && rc != nil {
		rc.mu.Lock()
		if rc.tokenLoaded[ownerID] {
			tok := rc.tokens[ownerID]
			rc.mu.Unlock()
			return tok, nil
		}
		rc.mu.Unlock()
		tok, err := e.repo.GetMetricLateToken(ctx, ownerID)
		if err != nil {
			return "", err
		}
		rc.mu.Lock()
		rc.tokens[ownerID] = tok
		rc.tokenLoaded[ownerID] = true
		rc.mu.Unlock()
		return tok, nil
	}
	return e.repo.GetMetricLateToken(ctx, ownerID)
}

func (e *SamplingEngine) listOpenTail(ctx context.Context, ownerID, nodeKey string, startUtc, endUtc time.Time) ([]store.MetricSample, error) {
	if rc, ok := ctx.Value(requestMetricCacheKey{}).(*requestMetricCache); ok && rc != nil {
		rk := ownerID + "|" + nodeKey
		rc.mu.Lock()
		for _, entry := range rc.openTails[rk] {
			if !entry.startUtc.After(startUtc) && !entry.endUtc.Before(endUtc) {
				cp := make([]store.MetricSample, len(entry.samples))
				copy(cp, entry.samples)
				rc.mu.Unlock()
				return cp, nil
			}
		}
		rc.mu.Unlock()

		tail, err := e.repo.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
		if err != nil {
			return nil, err
		}
		cp := make([]store.MetricSample, len(tail))
		copy(cp, tail)
		rc.mu.Lock()
		rc.openTails[rk] = append(rc.openTails[rk], cachedTailRange{
			startUtc: startUtc,
			endUtc:   endUtc,
			samples:  cp,
		})
		rc.mu.Unlock()
		return tail, nil
	}
	return e.repo.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
}

// collectClosedHoursLocked assumes caller holds e.cacheMu (at least RLock).
func (e *SamplingEngine) collectClosedHoursLocked(ownerID, nodeKey string, firstBucket, lastClosed time.Time) ([]store.MetricSample, []hourRange) {
	var cached []store.MetricSample
	var gaps []hourRange
	for h := firstBucket; !h.After(lastClosed); h = h.Add(time.Hour) {
		list, ok := e.closedHours[closedHourKey{ownerID: ownerID, nodeKey: nodeKey, hourUnix: h.Unix()}]
		if ok {
			cached = append(cached, list...)
			continue
		}
		if len(gaps) > 0 && gaps[len(gaps)-1].end.Add(time.Hour).Equal(h) {
			gaps[len(gaps)-1].end = h
		} else {
			gaps = append(gaps, hourRange{start: h, end: h})
		}
	}
	return cached, gaps
}

func (e *SamplingEngine) retireOwnerTokenLocked(ownerID, oldTok string) {
	retired := e.retiredTokens[ownerID]
	if retired == nil || len(retired) >= 64 {
		retired = make(map[string]struct{})
		e.retiredTokens[ownerID] = retired
	}
	retired[oldTok] = struct{}{}
}

func (e *SamplingEngine) clearOwnerClosedHoursLocked(ownerID string) {
	for k := range e.closedHours {
		if k.ownerID == ownerID {
			delete(e.closedHours, k)
		}
	}
}

// syncOwnerTokenAndPlanGaps ALWAYS reads usage_meta/metric_late BEFORE reading closed-hour data,
// invalidates the owner's closed-hour cache on token rotation, and prevents a delayed goroutine
// holding an older token from reverting a newer token.
func (e *SamplingEngine) syncOwnerTokenAndPlanGaps(
	ctx context.Context,
	ownerID, nodeKey string,
	firstBucket, lastClosed time.Time,
) (token string, gen uint64, cached []store.MetricSample, gaps []hourRange, err error) {
	token, err = e.getMetricLateToken(ctx, ownerID)
	if err != nil {
		return "", 0, nil, nil, err
	}

	for attempt := 0; attempt < 4; attempt++ {
		e.cacheMu.RLock()
		if e.ownerTokenInit[ownerID] && e.ownerTokens[ownerID] == token {
			gen = e.ownerGen[ownerID]
			cached, gaps = e.collectClosedHoursLocked(ownerID, nodeKey, firstBucket, lastClosed)
			e.cacheMu.RUnlock()
			return token, gen, cached, gaps, nil
		}
		wasInit := e.ownerTokenInit[ownerID]
		e.cacheMu.RUnlock()

		// If the owner already had a cached token that differs from ours, confirm the live DB token
		// outside the lock so a slow goroutine with an old token never overwrites a newer token.
		if wasInit {
			liveTok, liveErr := e.repo.GetMetricLateToken(ctx, ownerID)
			if liveErr != nil {
				return "", 0, nil, nil, liveErr
			}
			token = liveTok
			if rc, ok := ctx.Value(requestMetricCacheKey{}).(*requestMetricCache); ok && rc != nil {
				rc.mu.Lock()
				rc.tokens[ownerID] = liveTok
				rc.tokenLoaded[ownerID] = true
				rc.mu.Unlock()
			}
		}

		e.cacheMu.Lock()
		if !e.ownerTokenInit[ownerID] {
			e.ownerTokens[ownerID] = token
			e.ownerTokenInit[ownerID] = true
			e.ownerGen[ownerID]++
		} else if e.ownerTokens[ownerID] != token {
			if _, alreadyRetired := e.retiredTokens[ownerID][token]; alreadyRetired {
				e.cacheMu.Unlock()
				liveTok, liveErr := e.repo.GetMetricLateToken(ctx, ownerID)
				if liveErr != nil {
					return "", 0, nil, nil, liveErr
				}
				token = liveTok
				continue
			}
			e.retireOwnerTokenLocked(ownerID, e.ownerTokens[ownerID])
			e.clearOwnerClosedHoursLocked(ownerID)
			e.ownerTokens[ownerID] = token
			e.ownerGen[ownerID]++
			e.tokenInvalidations++
		}
		gen = e.ownerGen[ownerID]
		cached, gaps = e.collectClosedHoursLocked(ownerID, nodeKey, firstBucket, lastClosed)
		e.cacheMu.Unlock()
		return token, gen, cached, gaps, nil
	}

	// Fallback under extreme token churn: bypass cache cleanly by returning entire span as uncached gap.
	return token, 0, nil, []hourRange{{start: firstBucket, end: lastClosed}}, nil
}

// fetchClosedGap loads one contiguous missing closed-hour interval [gStart, gEnd] (inclusive),
// coalescing concurrent rebuilds on the same (ownerID, nodeKey, gap, token, gen) via singleflight.
// On repo error, nothing is written to the cache.
func (e *SamplingEngine) fetchClosedGap(
	ctx context.Context,
	ownerID, nodeKey string,
	gStart, gEnd time.Time,
	token string,
	gen uint64,
	now time.Time,
) ([]store.MetricSample, error) {
	fk := gapFlightKey{
		ownerID:   ownerID,
		nodeKey:   nodeKey,
		startUnix: gStart.Unix(),
		endUnix:   gEnd.Unix(),
		token:     token,
		gen:       gen,
	}

	for attempt := 0; attempt < 2; attempt++ {
		e.flightMu.Lock()
		if existing, ok := e.flights[fk]; ok {
			e.flightMu.Unlock()
			select {
			case <-existing.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if existing.err != nil {
				if errors.Is(existing.err, context.Canceled) && ctx.Err() == nil && attempt == 0 {
					continue
				}
				return nil, existing.err
			}
			e.cacheMu.Lock()
			e.gapCoalesced++
			e.cacheMu.Unlock()
			cp := make([]store.MetricSample, len(existing.samples))
			copy(cp, existing.samples)
			return cp, nil
		}

		call := &gapFlightCall{done: make(chan struct{})}
		e.flights[fk] = call
		e.flightMu.Unlock()

		raw, err := e.repo.ListMetricSamples(ctx, ownerID, nodeKey, gStart, gEnd.Add(time.Hour))
		var gapSamples []store.MetricSample
		if err == nil {
			byHour := make(map[int64][]store.MetricSample)
			for _, sm := range raw {
				hr := sm.IntervalStart.UTC().Truncate(time.Hour)
				if !hr.Before(gStart) && !hr.After(gEnd) {
					byHour[hr.Unix()] = append(byHour[hr.Unix()], sm)
					gapSamples = append(gapSamples, sm)
				}
			}

			// Populate cache ONLY if the owner's token & generation have not moved since we read the token.
			// This guarantees old data is NEVER stamped under a newer metric_late token.
			if gen > 0 {
				e.cacheMu.Lock()
				if e.ownerTokenInit[ownerID] && e.ownerTokens[ownerID] == token && e.ownerGen[ownerID] == gen {
					if len(e.closedHours) > maxCachedClosedHours {
						cut := now.AddDate(0, 0, -RetentionDays).Truncate(time.Hour).Unix()
						for k := range e.closedHours {
							if k.hourUnix < cut {
								delete(e.closedHours, k)
							}
						}
						if len(e.closedHours) > maxCachedClosedHours {
							e.closedHours = make(map[closedHourKey][]store.MetricSample)
						}
					}
					for h := gStart; !h.After(gEnd); h = h.Add(time.Hour) {
						hu := h.Unix()
						if list, ok := byHour[hu]; ok {
							cp := make([]store.MetricSample, len(list))
							copy(cp, list)
							e.closedHours[closedHourKey{ownerID: ownerID, nodeKey: nodeKey, hourUnix: hu}] = cp
						} else {
							e.closedHours[closedHourKey{ownerID: ownerID, nodeKey: nodeKey, hourUnix: hu}] = []store.MetricSample{}
						}
					}
					e.gapRebuilds++
				}
				e.cacheMu.Unlock()
			}
		}

		call.samples = gapSamples
		call.err = err
		close(call.done)

		e.flightMu.Lock()
		if e.flights[fk] == call {
			delete(e.flights, fk)
		}
		e.flightMu.Unlock()

		if err != nil {
			return nil, err
		}
		cp := make([]store.MetricSample, len(gapSamples))
		copy(cp, gapSamples)
		return cp, nil
	}
	return nil, ctx.Err()
}

// ListMetricSamplesCached serves immutable historical hours (< now - ClosedHourGrace) from
// in-process memory while querying the repository ONLY for contiguous missing closed gaps and
// the recent open hours (~2-3 buckets). Multi-instance late writes are invalidated via usage_meta/metric_late.
func (e *SamplingEngine) ListMetricSamplesCached(
	ctx context.Context,
	ownerID, nodeKey string,
	startUtc, endUtc time.Time,
) ([]store.MetricSample, error) {
	if nodeKey == "" || startUtc.IsZero() || endUtc.IsZero() || !endUtc.After(startUtc) {
		return e.repo.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
	}

	now := e.nowFunc().UTC()
	sealedBefore := now.Truncate(time.Hour).Add(-ClosedHourGrace)
	// Align closed range to full UTC hours starting 1h before startUtc so boundary-crossing samples are always complete.
	firstBucket := startUtc.UTC().Add(-time.Hour).Truncate(time.Hour)
	lastClosed := endUtc.UTC().Add(-time.Nanosecond).Truncate(time.Hour)
	if !lastClosed.Before(sealedBefore) {
		lastClosed = sealedBefore.Add(-time.Hour)
	}
	// Cap cacheable span to RetentionDays+2 to avoid unbounded empty-hour fills on extreme queries.
	minCacheable := now.AddDate(0, 0, -(RetentionDays + 2)).Truncate(time.Hour)
	if firstBucket.Before(minCacheable) {
		return e.repo.ListMetricSamples(ctx, ownerID, nodeKey, startUtc, endUtc)
	}
	if firstBucket.After(lastClosed) {
		// Purely open-hour window: still reuse request-scoped open tail if present.
		tail, err := e.listOpenTail(ctx, ownerID, nodeKey, startUtc, endUtc)
		if err != nil {
			return nil, err
		}
		return filterDedupSortSamples(tail, startUtc, endUtc), nil
	}

	token, gen, cached, gaps, err := e.syncOwnerTokenAndPlanGaps(ctx, ownerID, nodeKey, firstBucket, lastClosed)
	if err != nil {
		return nil, err
	}

	combined := make([]store.MetricSample, 0, len(cached))
	combined = append(combined, cached...)

	for _, g := range gaps {
		gapSamples, gErr := e.fetchClosedGap(ctx, ownerID, nodeKey, g.start, g.end, token, gen, now)
		if gErr != nil {
			return nil, gErr
		}
		combined = append(combined, gapSamples...)
	}

	openStart := lastClosed.Add(time.Hour)
	if openStart.Before(endUtc) {
		qStart := openStart
		if qStart.Before(startUtc) {
			qStart = startUtc
		}
		tail, err := e.listOpenTail(ctx, ownerID, nodeKey, qStart, endUtc)
		if err != nil {
			return nil, err
		}
		combined = append(combined, tail...)
	}
	return filterDedupSortSamples(combined, startUtc, endUtc), nil
}

func filterDedupSortSamples(in []store.MetricSample, startUtc, endUtc time.Time) []store.MetricSample {
	seen := make(map[string]struct{}, len(in))
	out := make([]store.MetricSample, 0, len(in))
	for _, sm := range in {
		if !sm.IntervalStart.Before(endUtc) || !sm.IntervalEnd.After(startUtc) {
			continue
		}
		k := sampleDedupKey(sm)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, sm)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].IntervalStart.Equal(out[j].IntervalStart) {
			return out[i].IntervalStart.Before(out[j].IntervalStart)
		}
		return sampleDedupKey(out[i]) < sampleDedupKey(out[j])
	})
	return out
}

type sampleCacheKey struct{}
type sampleWindow struct {
	owner, node string
	from, to    time.Time
}
type sampleCache map[sampleWindow][]store.MetricSample

// ComputeNodeUsageInWindow calculates exact byte sums for a single node inside a period window,
// splitting any boundary-crossing samples with byte conservation (PRD §5.2 item 2).
func (e *SamplingEngine) ComputeNodeUsageInWindow(
	ctx context.Context,
	ownerID, nodeKey string,
	spec period.Spec,
	targetPeriodKey string,
) (egressBytes, ingressBytes int64, spans []period.IntervalSpan, err error) {
	loc, err := spec.Validate()
	if err != nil {
		return 0, 0, nil, err
	}
	anchor, err := time.ParseInLocation("2006-01-02", targetPeriodKey, loc)
	if err != nil {
		return 0, 0, nil, err
	}
	win, err := period.WindowAt(spec, anchor)
	if err != nil || win.PeriodKey != targetPeriodKey {
		return 0, 0, nil, fmt.Errorf("invalid sample window %s", targetPeriodKey)
	}
	cache, _ := ctx.Value(sampleCacheKey{}).(sampleCache)
	rc, _ := ctx.Value(requestMetricCacheKey{}).(*requestMetricCache)
	key := sampleWindow{ownerID, nodeKey, win.StartUtc, win.EndUtc}
	var allSamples []store.MetricSample
	var ok bool
	if cache != nil {
		allSamples, ok = cache[key]
	}
	if !ok && rc != nil {
		rc.mu.Lock()
		allSamples, ok = rc.windowSample[key]
		rc.mu.Unlock()
	}
	if !ok {
		allSamples, err = e.ListMetricSamplesCached(ctx, ownerID, nodeKey, win.StartUtc, win.EndUtc)
		if err != nil {
			return 0, 0, nil, err
		}
		if cache != nil {
			cache[key] = allSamples
		}
		if rc != nil {
			rc.mu.Lock()
			rc.windowSample[key] = allSamples
			rc.mu.Unlock()
		}
	}
	for _, sm := range allSamples {
		allocs, sErr := period.SplitInterval(spec, sm.IntervalStart, sm.IntervalEnd, sm.Bytes)
		if sErr != nil {
			return 0, 0, nil, sErr
		}
		for _, al := range allocs {
			if al.Window.PeriodKey != targetPeriodKey {
				continue
			}
			if sm.MetricType == "egress" {
				egressBytes += al.Bytes
			} else if sm.MetricType == "ingress" {
				ingressBytes += al.Bytes
			}
			spans = append(spans, period.IntervalSpan{
				StartUtc: sm.IntervalStart,
				EndUtc:   sm.IntervalEnd,
				Bytes:    al.Bytes,
			})
		}
	}
	return egressBytes, ingressBytes, spans, nil
}

// BuildTrends aggregates node traffic into hour, day, or month buckets with separate Mbps and GB data.
// When nodeKey == "", it loads currently bound nodes and queries each node through ListMetricSamplesCached
// so aggregate dashboard trends reuse the closed-hour cache (unbound historical nodes are excluded).
func (e *SamplingEngine) BuildTrends(ctx context.Context, ownerID, nodeKey, granularity, timezone string) (apiv1.NodeTrendsResponse, error) {
	if nodeKey == "" {
		nodes, err := e.repo.ListNodes(ctx, ownerID)
		if err != nil {
			return apiv1.NodeTrendsResponse{}, err
		}
		return e.BuildTrendsForNodes(ctx, ownerID, nodes, "", granularity, timezone)
	}
	return e.BuildTrendsForNodes(ctx, ownerID, nil, nodeKey, granularity, timezone)
}

// BuildTrendsForNodes aggregates traffic for either a single nodeKey or a caller-provided slice
// of currently bound nodes (avoiding duplicate ListNodes reads in handleDashboard).
func (e *SamplingEngine) BuildTrendsForNodes(ctx context.Context, ownerID string, nodes []store.BoundNode, nodeKey, granularity, timezone string) (apiv1.NodeTrendsResponse, error) {
	now := e.nowFunc()
	if timezone == "" {
		timezone = period.DefaultGCPTimezone
	}
	loc, err := time.LoadLocation(timezone)
	if err != nil {
		loc = time.UTC
	}

	var startUtc time.Time
	switch granularity {
	case "hour":
		startUtc = now.Add(-24 * time.Hour)
	case "month":
		startUtc = now.AddDate(0, -6, 0)
	default:
		granularity = "day"
		startUtc = now.AddDate(0, 0, -30)
	}

	var samples []store.MetricSample
	if nodeKey != "" {
		samples, err = e.ListMetricSamplesCached(ctx, ownerID, nodeKey, startUtc, now)
		if err != nil {
			return apiv1.NodeTrendsResponse{}, err
		}
	} else {
		seenNodes := make(map[string]struct{}, len(nodes))
		for _, nd := range nodes {
			if nd.NodeKey == "" {
				continue
			}
			if _, dup := seenNodes[nd.NodeKey]; dup {
				continue
			}
			seenNodes[nd.NodeKey] = struct{}{}
			ns, nErr := e.ListMetricSamplesCached(ctx, ownerID, nd.NodeKey, startUtc, now)
			if nErr != nil {
				return apiv1.NodeTrendsResponse{}, nErr
			}
			samples = append(samples, ns...)
		}
		samples = filterDedupSortSamples(samples, startUtc, now)
	}

	type bucketAgg struct {
		start   time.Time
		end     time.Time
		egress  int64
		ingress int64
	}
	buckets := make(map[string]*bucketAgg)
	for _, sm := range samples {
		tLocal := sm.IntervalStart.In(loc)
		var bStart, bEnd time.Time
		switch granularity {
		case "hour":
			bStart = time.Date(tLocal.Year(), tLocal.Month(), tLocal.Day(), tLocal.Hour(), 0, 0, 0, loc)
			bEnd = bStart.Add(time.Hour)
		case "month":
			bStart = time.Date(tLocal.Year(), tLocal.Month(), 1, 0, 0, 0, 0, loc)
			bEnd = bStart.AddDate(0, 1, 0)
		default:
			bStart = time.Date(tLocal.Year(), tLocal.Month(), tLocal.Day(), 0, 0, 0, 0, loc)
			bEnd = bStart.AddDate(0, 0, 1)
		}
		k := bStart.UTC().Format(time.RFC3339)
		agg, ok := buckets[k]
		if !ok {
			agg = &bucketAgg{start: bStart.UTC(), end: bEnd.UTC()}
			buckets[k] = agg
		}
		if sm.MetricType == "egress" {
			agg.egress += sm.Bytes
		} else if sm.MetricType == "ingress" {
			agg.ingress += sm.Bytes
		}
	}

	points := make([]apiv1.TrendPoint, 0, len(buckets))
	for _, agg := range buckets {
		durSec := agg.end.Sub(agg.start).Seconds()
		points = append(points, apiv1.TrendPoint{
			BucketStartUtc: agg.start.Format(time.RFC3339),
			BucketEndUtc:   agg.end.Format(time.RFC3339),
			EgressBytes:    units.BytesToDecimalString(agg.egress),
			IngressBytes:   units.BytesToDecimalString(agg.ingress),
			EgressMbps:     units.ComputeRateMbps(agg.egress, durSec),
			IngressMbps:    units.ComputeRateMbps(agg.ingress, durSec),
		})
	}
	sort.Slice(points, func(i, j int) bool { return points[i].BucketStartUtc < points[j].BucketStartUtc })

	return apiv1.NodeTrendsResponse{
		NodeKey:     nodeKey,
		Granularity: granularity,
		Points:      points,
	}, nil
}

func displayAlias(n store.BoundNode) string {
	if n.Alias != "" {
		return n.Alias
	}
	return n.Name
}
