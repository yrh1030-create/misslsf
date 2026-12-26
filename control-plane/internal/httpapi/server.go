package httpapi

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/notify"
	"github.com/misslsf/misslsf/control-plane/internal/provider"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/period"
	"github.com/misslsf/misslsf/pkg/units"
)

type Server struct {
	repo           store.Repository
	provider       provider.CloudProvider
	authSvc        *auth.Service
	sampling       *engine.SamplingEngine
	policies       *engine.PolicyEngine
	members        *engine.MemberEngine
	notifier       *notify.Dispatcher
	defaultOwnerID string
	defaultProject string
	publicEndpoint string
	nowFunc        func() time.Time
	guestLimiter   *fixedWindowLimiter
	mux            *http.ServeMux
}

func NewServer(
	repo store.Repository,
	prov provider.CloudProvider,
	authSvc *auth.Service,
	sampling *engine.SamplingEngine,
	policies *engine.PolicyEngine,
	members *engine.MemberEngine,
	notifier *notify.Dispatcher,
	defaultOwnerID, defaultProject, publicEndpoint string,
) *Server {
	s := &Server{
		repo:           repo,
		provider:       prov,
		authSvc:        authSvc,
		sampling:       sampling,
		policies:       policies,
		members:        members,
		notifier:       notifier,
		defaultOwnerID: defaultOwnerID,
		defaultProject: defaultProject,
		publicEndpoint: strings.TrimRight(publicEndpoint, "/"),
		nowFunc:        func() time.Time { return time.Now().UTC() },
		guestLimiter:   newFixedWindowLimiter(),
		mux:            http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) WithClock(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

// Handler bounds every request body before any handler decodes it.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
		}
		s.mux.ServeHTTP(w, r)
	})
}

const (
	// One byte above the agent limit so withAgentAuth can still answer 413 itself.
	maxRequestBytes       = 2<<20 + 1
	maxPublicRequestBytes = 16 << 10
)

// limitPublic protects unauthenticated endpoints. Limits are per instance and minute,
// each scope having its own buckets so guests cannot starve pairing or token refresh.
func (s *Server) limitPublic(scope string, perIP, total int, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		now := s.nowFunc()
		if !s.guestLimiter.Allow("public:"+scope+":ip:"+clientIPFromRequest(r), perIP, time.Minute, now) ||
			!s.guestLimiter.Allow("public:"+scope+":total", total, time.Minute, now) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后重试")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxPublicRequestBytes)
		next(w, r)
	}
}

func (s *Server) registerRoutes() {
	// Public health check (contains zero secrets or PII; /api/v1/health avoids GFE /healthz reservation)
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealthz)

	// Device Auth (unauthenticated pairing & token refresh)
	s.mux.HandleFunc("POST /api/v1/auth/pair", s.limitPublic("pair", 20, 200, s.handlePairDevice))
	s.mux.HandleFunc("POST /api/v1/auth/refresh", s.limitPublic("refresh", 60, 600, s.handleRefreshToken))

	// Authenticated Mobile Management Routes (/api/v1/*)
	s.mux.HandleFunc("POST /api/v1/auth/pairing-sessions", s.withDeviceAuth(s.handleCreatePairingSession))
	s.mux.HandleFunc("GET /api/v1/auth/devices", s.withDeviceAuth(s.handleListDevices))
	s.mux.HandleFunc("POST /api/v1/auth/devices/{deviceId}/revoke", s.withDeviceAuth(s.handleRevokeDevice))

	s.mux.HandleFunc("GET /api/v1/dashboard", s.withDeviceAuth(s.handleDashboard))
	s.mux.HandleFunc("POST /api/v1/sync", s.withDeviceAuth(s.handleManualSync))
	s.mux.HandleFunc("GET /api/v1/nodes/discover", s.withDeviceAuth(s.handleDiscoverNodes))
	s.mux.HandleFunc("POST /api/v1/nodes/bind", s.withDeviceAuth(s.handleBindNodes))
	s.mux.HandleFunc("GET /api/v1/nodes", s.withDeviceAuth(s.handleListNodes))
	s.mux.HandleFunc("GET /api/v1/nodes/detail", s.withDeviceAuth(s.handleNodeDetail))
	s.mux.HandleFunc("GET /api/v1/nodes/trends", s.withDeviceAuth(s.handleNodeTrends))
	s.mux.HandleFunc("POST /api/v1/nodes/power", s.withDeviceAuth(s.handleNodePower))
	s.mux.HandleFunc("POST /api/v1/nodes/ack-ip-change", s.withDeviceAuth(s.handleAckIPChange))

	s.mux.HandleFunc("GET /api/v1/policies", s.withDeviceAuth(s.handleListPolicies))
	s.mux.HandleFunc("POST /api/v1/policies/preview", s.withDeviceAuth(s.handlePreviewPolicy))
	s.mux.HandleFunc("POST /api/v1/policies", s.withDeviceAuth(s.handleCreatePolicy))
	s.mux.HandleFunc("PUT /api/v1/policies/{policyId}", s.withDeviceAuth(s.handleUpdatePolicy))
	s.mux.HandleFunc("POST /api/v1/policies/{policyId}/override", s.withDeviceAuth(s.handleOverridePolicy))
	s.mux.HandleFunc("POST /api/v1/policies/{policyId}/adjustments", s.withDeviceAuth(s.handleAddAdjustment))

	// Section 4: Members, Invites, Observed Peers & Node Agent Bootstrap
	s.mux.HandleFunc("GET /api/v1/members", s.withDeviceAuth(s.handleListMembers))
	s.mux.HandleFunc("POST /api/v1/members/invites", s.withDeviceAuth(s.handleCreateInvite))
	s.mux.HandleFunc("GET /api/v1/members/guest-requests", s.withDeviceAuth(s.handleListGuestRequests))
	s.mux.HandleFunc("POST /api/v1/members/guest-requests/{requestId}/approve", s.withDeviceAuth(s.handleApproveGuestRequest))
	s.mux.HandleFunc("POST /api/v1/members/{memberId}/action", s.withDeviceAuth(s.handleMemberAction))
	s.mux.HandleFunc("PUT /api/v1/members/{memberId}/quota", s.withDeviceAuth(s.handleUpdateMemberQuota))
	s.mux.HandleFunc("GET /api/v1/members/observed-peers", s.withDeviceAuth(s.handleListObservedPeers))
	s.mux.HandleFunc("POST /api/v1/members/observed-peers/claim", s.withDeviceAuth(s.handleClaimObservedPeer))
	s.mux.HandleFunc("POST /api/v1/members/agents/bootstrap", s.withDeviceAuth(s.handleNodeAgentBootstrap))
	s.mux.HandleFunc("POST /api/v1/members/agents/enable-whitelist", s.withDeviceAuth(s.handleEnableWhitelist))

	// Events, Lightweight Alerts Summary, Sanitized CSV, Notifications (Gmail SMTP), Billing Links & Unbind
	s.mux.HandleFunc("GET /api/v1/alerts/summary", s.withDeviceAuth(s.handleAlertsSummary))
	s.mux.HandleFunc("GET /api/v1/events", s.withDeviceAuth(s.handleListEvents))
	s.mux.HandleFunc("POST /api/v1/events/read", s.withDeviceAuth(s.handleMarkEventsRead))
	s.mux.HandleFunc("GET /api/v1/events/export.csv", s.withDeviceAuth(s.handleExportCSV))
	s.mux.HandleFunc("GET /api/v1/settings/notifications", s.withDeviceAuth(s.handleGetNotifications))
	s.mux.HandleFunc("PUT /api/v1/settings/notifications", s.withDeviceAuth(s.handleUpdateNotifications))
	s.mux.HandleFunc("POST /api/v1/settings/notifications/test", s.withDeviceAuth(s.handleTestNotification))
	s.mux.HandleFunc("GET /api/v1/billing/links", s.withDeviceAuth(s.handleBillingLinks))
	s.mux.HandleFunc("POST /api/v1/actions/{actionKey}/retry", s.withDeviceAuth(s.handleRetryAction))

	// Unauthenticated Guest Invite Endpoints (zero admin privileges)
	s.mux.HandleFunc("POST /guest/v1/submit-keys", s.limitPublic("guest-submit", 20, 200, s.handleGuestSubmitKeys))
	s.mux.HandleFunc("GET /guest/v1/requests/{requestId}", s.limitPublic("guest-poll", 120, 1200, s.handleGuestPoll))

	// Node Agent Endpoints (/agent/v1/*)
	s.mux.HandleFunc("POST /agent/v1/register", s.limitPublic("agent-register", 20, 200, s.handleAgentRegister))
	s.mux.HandleFunc("GET /agent/v1/sync", s.withAgentAuth(s.handleAgentSync))
	s.mux.HandleFunc("POST /agent/v1/ack", s.withAgentAuth(s.handleAgentAck))
	s.mux.HandleFunc("POST /agent/v1/usage", s.withAgentAuth(s.handleAgentUsage))

	// Cloud Scheduler OIDC Endpoint (/internal/v1/*)
	s.mux.HandleFunc("POST /internal/v1/cron/tick", s.withSchedulerAuth(s.handleCronTick))
	s.mux.HandleFunc("POST /internal/v1/pairing-session", s.withSchedulerAuth(s.handleInternalCreatePairing))

	// V1.1 & V1.2 Incremental Routes
	s.registerV11Routes()
	s.registerV12Routes()
}

// --- Auth Middlewares ---

type authedHandler func(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims)
type agentHandler func(w http.ResponseWriter, r *http.Request, ag store.NodeAgent, body []byte)

func (s *Server) withDeviceAuth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, _, err := s.authSvc.AuthenticateDevice(r.Context(), r.Header.Get("Authorization"))
		if err != nil {
			code := "UNAUTHENTICATED"
			if errors.Is(err, auth.ErrDeviceRevoked) {
				code = "DEVICE_REVOKED"
			} else if errors.Is(err, auth.ErrTokenExpired) {
				code = "TOKEN_EXPIRED"
			}
			writeError(w, http.StatusUnauthorized, code, err.Error())
			return
		}
		// The generic replay cache must never store plaintext device codes.
		if r.Pattern == "POST /api/v3/device-codes" {
			next(w, r, claims)
			return
		}
		if idem := strings.TrimSpace(r.Header.Get("Idempotency-Key")); idem != "" && r.Method != http.MethodGet {
			cacheKey := fmt.Sprintf("%s|%s|%s|%s", claims.OwnerID, r.Method, r.URL.Path, idem)
			if rec, err := s.repo.GetIdempotency(r.Context(), cacheKey); err == nil {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Idempotency-Replay", "true")
				w.WriteHeader(rec.StatusCode)
				_, _ = w.Write(rec.Body)
				return
			}
			rw := &captureWriter{ResponseWriter: w, status: http.StatusOK}
			next(rw, r, claims)
			if rw.status >= 200 && rw.status < 300 {
				_ = s.repo.SaveIdempotency(r.Context(), store.IdempotencyRecord{
					Key:        cacheKey,
					StatusCode: rw.status,
					Body:       rw.buf.Bytes(),
					CreatedAt:  s.nowFunc(),
				})
			}
			return
		}
		next(w, r, claims)
	}
}

func (s *Server) withAgentAuth(next agentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, (2<<20)+1))
		if len(body) > 2<<20 {
			writeError(w, 413, "BODY_TOO_LARGE", "request exceeds 2 MiB")
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "BAD_BODY", "failed to read body")
			return
		}
		ag, err := s.authSvc.AuthenticateNodeAgent(r.Context(), r, body)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "AGENT_UNAUTHENTICATED", err.Error())
			return
		}
		next(w, r, ag, body)
	}
}

func (s *Server) withSchedulerAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.authSvc.AuthenticateScheduler(r.Context(), r.Header.Get("Authorization")); err != nil {
			writeError(w, http.StatusUnauthorized, "SCHEDULER_UNAUTHENTICATED", err.Error())
			return
		}
		next(w, r)
	}
}

// --- Handlers ---

// evaluateTickProtection computes scheduler health strictly from the latest full tick success
// and latest tick error. Never returns "healthy" when a failed tick has not yet recovered.
func evaluateTickProtection(acc store.Account, now time.Time) (status string, lastSuccess time.Time, reason string) {
	lastSuccess = acc.LastTickSuccessAt
	if lastSuccess.IsZero() {
		lastSuccess = acc.LastCloudTickAt
	}
	if strings.TrimSpace(acc.LastTickError) != "" {
		return "failed", lastSuccess, acc.LastTickError
	}
	if lastSuccess.IsZero() {
		return "unknown", time.Time{}, "尚未收到每分钟巡检完整成功记录"
	}
	if now.Sub(lastSuccess) > 5*time.Minute {
		return "unknown", lastSuccess, "超过 5 分钟未收到每分钟巡检完整成功心跳"
	}
	return "healthy", lastSuccess, ""
}

func (s *Server) recordAccountTickOutcome(ctx context.Context, ownerID string, now time.Time, failedSteps, errs []string) error {
	acc, err := s.repo.GetAccount(ctx, ownerID)
	if err != nil {
		return err
	}
	acc.LastTickAttemptAt = now
	acc.UpdatedAt = now
	if len(failedSteps) == 0 && len(errs) == 0 {
		acc.LastTickSuccessAt = now
		acc.LastCloudTickAt = now
		acc.LastTickError = ""
		acc.LastTickFailedSteps = nil
	} else {
		acc.LastTickError = strings.Join(errs, "; ")
		acc.LastTickFailedSteps = append([]string(nil), failedSteps...)
	}
	return s.repo.UpsertAccount(ctx, acc)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	now := s.nowFunc()
	status := "unknown"
	var lastTick string
	if acc, err := s.repo.GetAccount(r.Context(), s.defaultOwnerID); err == nil {
		prot, lastSuccess, _ := evaluateTickProtection(acc, now)
		status = prot
		if !lastSuccess.IsZero() {
			lastTick = lastSuccess.Format(time.RFC3339)
		}
	}
	var capabilities []string
	if s.members.IsWebClashEnabled(r.Context(), s.defaultOwnerID) {
		capabilities = []string{"web_clash_v2", apiv1.DeviceCodeV3}
	}
	writeJSON(w, http.StatusOK, apiv1.HealthResponse{
		Capabilities:     capabilities,
		Status:           "ok",
		APIVersion:       apiv1.APIVersionV13,
		MinAppVersion:    apiv1.MinAppVersion,
		ProjectID:        s.defaultProject,
		Provider:         s.provider.ProviderName(),
		LastTickAtUtc:    lastTick,
		ProtectionStatus: status,
		ServerTimeUtc:    now.Format(time.RFC3339),
	})
}

func (s *Server) handleInternalCreatePairing(w http.ResponseWriter, r *http.Request) {
	ownerID := s.defaultOwnerID
	proj := s.defaultProject
	if q := strings.TrimSpace(r.URL.Query().Get("ownerId")); q != "" {
		ownerID = q
	}
	if q := strings.TrimSpace(r.URL.Query().Get("projectId")); q != "" {
		proj = q
	}
	now := s.nowFunc()
	if _, err := s.repo.GetAccount(r.Context(), ownerID); err != nil {
		_ = s.repo.UpsertAccount(r.Context(), store.Account{
			OwnerID:         ownerID,
			ConnectionID:    "conn_" + auth.RandomHex(8),
			Provider:        s.provider.ProviderName(),
			ProjectID:       proj,
			ControlEndpoint: s.publicEndpoint,
			CreatedAt:       now,
			UpdatedAt:       now,
		})
	}
	sess, err := s.authSvc.CreatePairingSession(r.Context(), ownerID, proj, s.publicEndpoint)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "PAIRING_CREATE_FAILED", err.Error())
		return
	}
	qr := fmt.Sprintf(`{"v":1,"type":"pair","endpoint":%q,"projectId":%q,"code":%q}`,
		sess.Endpoint, sess.ProjectID, sess.Code)
	writeJSON(w, http.StatusOK, apiv1.PairingSessionCreateResponse{
		PairingCode: sess.Code,
		Endpoint:    sess.Endpoint,
		ProjectID:   sess.ProjectID,
		ExpiresAt:   sess.ExpiresAt.Format(time.RFC3339),
		QRPayload:   qr,
	})
}

func (s *Server) handleCreatePairingSession(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	acc, err := s.repo.GetAccount(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusNotFound, "ACCOUNT_NOT_FOUND", "account not found")
		return
	}
	sess, err := s.authSvc.CreatePairingSession(r.Context(), acc.OwnerID, acc.ProjectID, s.publicEndpoint)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "PAIRING_CREATE_FAILED", err.Error())
		return
	}
	qr := fmt.Sprintf(`{"v":1,"type":"pair","endpoint":%q,"projectId":%q,"code":%q}`,
		sess.Endpoint, sess.ProjectID, sess.Code)
	writeJSON(w, http.StatusOK, apiv1.PairingSessionCreateResponse{
		PairingCode: sess.Code,
		Endpoint:    sess.Endpoint,
		ProjectID:   sess.ProjectID,
		ExpiresAt:   sess.ExpiresAt.Format(time.RFC3339),
		QRPayload:   qr,
	})
}

func (s *Server) handlePairDevice(w http.ResponseWriter, r *http.Request) {
	var req apiv1.PairDeviceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	dev, access, refresh, exp, err := s.authSvc.CompletePairing(r.Context(), req.PairingCode, req.DeviceName, req.DevicePublicKey, req.Platform)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "PAIRING_INVALID", "配对码无效、已使用或已过期")
		return
	}
	acc, _ := s.repo.GetAccount(r.Context(), dev.OwnerID)
	writeJSON(w, http.StatusOK, apiv1.PairDeviceResponse{
		ConnectionID:   acc.ConnectionID,
		OwnerID:        dev.OwnerID,
		DeviceID:       dev.DeviceID,
		ProjectID:      acc.ProjectID,
		Provider:       acc.Provider,
		AccessToken:    access,
		RefreshToken:   refresh,
		ExpiresAtUtc:   exp.Format(time.RFC3339),
		Permissions:    dev.Permissions,
		ControlVersion: apiv1.APIVersion,
	})
}

func (s *Server) handleRefreshToken(w http.ResponseWriter, r *http.Request) {
	var req apiv1.RefreshTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	access, refresh, exp, err := s.authSvc.RefreshTokens(r.Context(), req.DeviceID, req.RefreshToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "REFRESH_DENIED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, apiv1.RefreshTokenResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresAtUtc: exp.Format(time.RFC3339),
	})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	devs, err := s.repo.ListDevices(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STORE_ERROR", err.Error())
		return
	}
	out := make([]apiv1.DeviceSummary, 0, len(devs))
	for _, d := range devs {
		out = append(out, apiv1.DeviceSummary{
			DeviceID:   d.DeviceID,
			DeviceName: d.DeviceName,
			Platform:   d.Platform,
			PairedAt:   d.PairedAt.Format(time.RFC3339),
			LastSeenAt: d.LastSeenAt.Format(time.RFC3339),
			Revoked:    d.Revoked,
			IsCurrent:  d.DeviceID == claims.DeviceID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	targetID := r.PathValue("deviceId")
	err := s.authSvc.RevokeDevice(r.Context(), claims.OwnerID, targetID, claims.DeviceID)
	if err != nil {
		if errors.Is(err, auth.ErrForbidden) {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "禁止操作其他账户的设备")
			return
		}
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleDiscoverNodes(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	acc, err := s.repo.GetAccount(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusNotFound, "ACCOUNT_NOT_FOUND", err.Error())
		return
	}
	instances, err := s.provider.ListInstances(r.Context(), acc.ProjectID)
	if err != nil {
		if pe, ok := provider.IsPermissionError(err); ok {
			writeJSON(w, http.StatusForbidden, apiv1.ErrorResponse{
				Code:               "CLOUD_PERMISSION_DENIED",
				Message:            pe.Error(),
				MissingPermissions: pe.MissingPermissions,
				RepairHint:         pe.RepairHint,
			})
			return
		}
		writeError(w, http.StatusBadGateway, "PROVIDER_ERROR", err.Error())
		return
	}
	bound, _ := s.repo.ListNodes(r.Context(), claims.OwnerID)
	boundSet := make(map[string]bool, len(bound))
	for _, b := range bound {
		boundSet[b.NodeKey] = true
	}
	out := make([]apiv1.DiscoveredInstance, 0, len(instances))
	for _, inst := range instances {
		nk := fmt.Sprintf("%s/%s/%s", inst.ProjectID, inst.Zone, inst.Name)
		out = append(out, apiv1.DiscoveredInstance{
			ProjectID:              inst.ProjectID,
			Zone:                   inst.Zone,
			InstanceID:             inst.InstanceID,
			Name:                   inst.Name,
			State:                  inst.State,
			NetworkTier:            inst.NetworkTier,
			PublicIP:               inst.PublicIP,
			IsManagedInstanceGroup: inst.IsManagedInstanceGroup,
			AlreadyBound:           boundSet[nk],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"instances": out})
}

func (s *Server) handleBindNodes(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.BindNodesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	acc, err := s.repo.GetAccount(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusNotFound, "ACCOUNT_NOT_FOUND", err.Error())
		return
	}
	now := s.nowFunc()
	var newlyBound []store.BoundNode
	// Generate friendly region alias if user left alias blank or identical to raw ugly instance name (V1.1 §5)
	existingNodes, _ := s.repo.ListNodes(r.Context(), claims.OwnerID)
	zoneCounts := make(map[string]int)
	for _, ex := range existingNodes {
		zoneCounts[ex.Zone]++
	}
	for _, item := range req.Nodes {
		// Enforce project boundary: prevent cross-account project tampering (A01)
		if item.ProjectID != acc.ProjectID {
			_ = s.repo.AppendAuditEvent(r.Context(), store.AuditEvent{
				EventID:      "ev_" + auth.RandomHex(10),
				OwnerID:      claims.OwnerID,
				TimestampUtc: now,
				Category:     "security",
				Severity:     "critical",
				Action:       "cross_project_bind_blocked",
				Result:       "denied",
				Message:      fmt.Sprintf("拦截越权绑定未授权项目 %s 的实例", item.ProjectID),
			})
			writeError(w, http.StatusForbidden, "PROJECT_UNAUTHORIZED", "无权绑定非本账户授权项目的实例")
			return
		}
		live, err := s.provider.GetInstance(r.Context(), item.ProjectID, item.Zone, item.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INSTANCE_LOOKUP_FAILED", err.Error())
			return
		}
		nk := fmt.Sprintf("%s/%s/%s", live.ProjectID, live.Zone, live.Name)
		zoneCounts[live.Zone]++
		alias := strings.TrimSpace(item.Alias)
		if alias == "" {
			alias = friendlyRegionAlias(live.Zone, zoneCounts[live.Zone])
		}
		nd := store.BoundNode{
			NodeKey:                nk,
			OwnerID:                claims.OwnerID,
			ConnectionID:           acc.ConnectionID,
			ProjectID:              live.ProjectID,
			Zone:                   live.Zone,
			InstanceID:             live.InstanceID,
			Name:                   live.Name,
			Alias:                  alias,
			Group:                  strings.TrimSpace(item.Group),
			State:                  live.State,
			NetworkTier:            live.NetworkTier,
			PublicIP:               live.PublicIP,
			IsManagedInstanceGroup: live.IsManagedInstanceGroup,
			PowerAuthorized:        live.PowerAuthorized,
			ActiveLocks:            make(map[string]store.InstanceLock),
			CreatedAt:              now,
			UpdatedAt:              now,
		}
		if err := s.repo.SaveNode(r.Context(), nd); err != nil {
			writeError(w, http.StatusInternalServerError, "SAVE_NODE_FAILED", err.Error())
			return
		}
		newlyBound = append(newlyBound, nd)
	}
	// Backfill available history for current natural month (PRD §2.1 item 5)
	_ = s.sampling.BackfillCurrentMonth(r.Context(), claims.OwnerID, newlyBound, period.DefaultGCPTimezone, 1)
	writeJSON(w, http.StatusOK, map[string]any{"boundCount": len(newlyBound)})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	now := s.nowFunc()
	acc, err := s.repo.GetAccount(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusNotFound, "ACCOUNT_NOT_FOUND", err.Error())
		return
	}
	tz := r.URL.Query().Get("timezone")
	if tz == "" {
		tz = period.DefaultGCPTimezone
	}
	spec := period.Spec{ResetDay: 1, Timezone: tz}
	win, err := period.WindowAt(spec, now)
	if err != nil {
		spec.Timezone = period.DefaultGCPTimezone
		win, _ = period.WindowAt(spec, now)
	}

	nodes, err := s.repo.ListNodes(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "NODES_UNAVAILABLE", "节点列表查询失败，请稍后重试")
		return
	}
	policies, err := s.repo.ListPolicies(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "POLICIES_UNAVAILABLE", "策略列表查询失败，请稍后重试")
		return
	}
	unread, err := s.repo.CountUnreadAuditEvents(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "ALERTS_UNAVAILABLE", err.Error())
		return
	}

	// Unique-instance aggregation (PRD §3: never double-count across overlapping policies!)
	var uniqueEg, uniqueIg, todayEg, todayIg int64
	var lastSample time.Time
	hasPremiumOrUnknown := false
	loc, _ := time.LoadLocation(spec.Timezone)
	todayLocal := now.In(loc)
	todayStartUtc := time.Date(todayLocal.Year(), todayLocal.Month(), todayLocal.Day(), 0, 0, 0, 0, loc).UTC()

	reqCtx := s.sampling.WithRequestCache(r.Context())

	nodeDTOs := make([]apiv1.NodeSummary, 0, len(nodes))
	for _, nd := range nodes {
		if nd.NetworkTier != "STANDARD" {
			hasPremiumOrUnknown = true
		}
		eg, ig, _, usageErr := s.sampling.ComputeNodeUsageInWindow(reqCtx, claims.OwnerID, nd.NodeKey, spec, win.PeriodKey)
		if usageErr != nil {
			writeError(w, 503, "METRICS_UNAVAILABLE", "retry")
			return
		}
		uniqueEg += eg
		uniqueIg += ig

		todaySamples, listErr := s.sampling.ListMetricSamplesCached(reqCtx, claims.OwnerID, nd.NodeKey, todayStartUtc, now)
		if listErr != nil {
			writeError(w, 503, "METRICS_UNAVAILABLE", "retry")
			return
		}
		var nTodayEg, nTodayIg int64
		for _, sm := range todaySamples {
			if sm.MetricType == "egress" {
				nTodayEg += sm.Bytes
			} else if sm.MetricType == "ingress" {
				nTodayIg += sm.Bytes
			}
		}
		todayEg += nTodayEg
		todayIg += nTodayIg
		if nd.LastSampleAt.After(lastSample) {
			lastSample = nd.LastSampleAt
		}
		nodeDTOs = append(nodeDTOs, s.toNodeSummary(reqCtx, nd, eg, ig, nTodayEg, nTodayIg, now))
	}

	policyDTOs := make([]apiv1.PolicyDTO, 0, len(policies))
	for _, p := range policies {
		policyDTOs = append(policyDTOs, s.toPolicyDTO(reqCtx, claims.OwnerID, p, now))
	}

	// Protection status strictly from last full tick success & latest tick error (v1.3.4 §6 item 5)
	protStatus, lastTickSuccess, _ := evaluateTickProtection(acc, now)
	if protStatus == "healthy" {
		for _, nd := range nodeDTOs {
			if nd.HealthStatus == "failed" {
				protStatus = "failed"
				break
			}
			if nd.HealthStatus == "delayed" {
				protStatus = "delayed"
			}
		}
	}

	// Aggregate daily chart across unique bound nodes (reusing loaded nodes & request cache)
	dailyTrends, trendErr := s.sampling.BuildTrendsForNodes(reqCtx, claims.OwnerID, nodes, "", "day", spec.Timezone)
	if trendErr != nil {
		writeError(w, http.StatusServiceUnavailable, "METRICS_UNAVAILABLE", "retry")
		return
	}

	resp := apiv1.DashboardResponse{
		ProjectID:           acc.ProjectID,
		ProtectionStatus:    protStatus,
		SyncedAtUtc:         now.Format(time.RFC3339),
		UniqueEgressBytes:   units.BytesToDecimalString(uniqueEg),
		UniqueIngressBytes:  units.BytesToDecimalString(uniqueIg),
		TodayUniqueEgress:   units.BytesToDecimalString(todayEg),
		TodayUniqueIngress:  units.BytesToDecimalString(todayIg),
		BillingDisclaimer:   "服务器监控值，最终计费以 Google Cloud 账单为准（不含账单未纳管项目及平台赠金核销口径）",
		ShowFreeTierWarning: hasPremiumOrUnknown,
		DailySeries:         dailyTrends.Points,
		Nodes:               nodeDTOs,
		Policies:            policyDTOs,
		UnreadAlertCount:    unread,
	}
	if hasPremiumOrUnknown {
		resp.FreeTierWarningText = "检测到 Premium 或未知网络层节点，或跨项目结算范围未接入账单：不保证在标准层免费额度内。"
	}
	if !lastTickSuccess.IsZero() {
		resp.LastCloudTickAtUtc = lastTickSuccess.Format(time.RFC3339)
	}
	if !lastSample.IsZero() {
		resp.LastCloudSampleAtUtc = lastSample.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleManualSync(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	now := s.nowFunc()
	// Short-circuit within 30s ONLY when the latest tick had ZERO errors and completed successfully.
	// Never skip a failed tick using LastTickAttemptAt (v1.3.4 GPT supplement #3).
	if acc, err := s.repo.GetAccount(r.Context(), claims.OwnerID); err == nil {
		lastSuccess := acc.LastTickSuccessAt
		if lastSuccess.IsZero() {
			lastSuccess = acc.LastCloudTickAt
		}
		if strings.TrimSpace(acc.LastTickError) == "" && !lastSuccess.IsZero() && now.Sub(lastSuccess) < 30*time.Second {
			s.handleDashboard(w, r, claims)
			return
		}
	}

	var failedSteps []string
	var syncErrors []string
	if err := s.sampling.PollAccount(r.Context(), claims.OwnerID); err != nil {
		failedSteps = append(failedSteps, "sampling")
		syncErrors = append(syncErrors, fmt.Sprintf("sampling: %v", err))
	}
	if err := s.policies.EvaluateAccount(r.Context(), claims.OwnerID); err != nil {
		failedSteps = append(failedSteps, "policies")
		syncErrors = append(syncErrors, fmt.Sprintf("policies: %v", err))
	}
	if err := s.members.DrainQuotas(r.Context(), claims.OwnerID); err != nil {
		failedSteps = append(failedSteps, "quotas")
		syncErrors = append(syncErrors, fmt.Sprintf("quotas: %v", err))
	}
	_ = s.recordAccountTickOutcome(r.Context(), claims.OwnerID, now, failedSteps, syncErrors)
	s.handleDashboard(w, r, claims)
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	now := s.nowFunc()
	nodes, _ := s.repo.ListNodes(r.Context(), claims.OwnerID)
	spec := period.Spec{ResetDay: 1, Timezone: period.DefaultGCPTimezone}
	win, _ := period.WindowAt(spec, now)
	out := make([]apiv1.NodeSummary, 0, len(nodes))
	for _, nd := range nodes {
		eg, ig, _, usageErr := s.sampling.ComputeNodeUsageInWindow(r.Context(), claims.OwnerID, nd.NodeKey, spec, win.PeriodKey)
		if usageErr != nil {
			writeError(w, 503, "METRICS_UNAVAILABLE", "retry")
			return
		}
		out = append(out, s.toNodeSummary(r.Context(), nd, eg, ig, 0, 0, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (s *Server) handleNodeDetail(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	nodeKey := r.URL.Query().Get("nodeKey")
	nd, err := s.repo.GetNode(r.Context(), claims.OwnerID, nodeKey)
	if err != nil {
		writeError(w, http.StatusNotFound, "NODE_NOT_FOUND", "节点不存在或无权访问")
		return
	}
	now := s.nowFunc()
	spec := period.Spec{ResetDay: 1, Timezone: period.DefaultGCPTimezone}
	win, _ := period.WindowAt(spec, now)
	eg, ig, _, usageErr := s.sampling.ComputeNodeUsageInWindow(r.Context(), claims.OwnerID, nd.NodeKey, spec, win.PeriodKey)
	if usageErr != nil {
		writeError(w, 503, "METRICS_UNAVAILABLE", "retry")
		return
	}
	actions, _ := s.repo.ListPowerActions(r.Context(), claims.OwnerID, 30)
	nodeActs := make([]apiv1.ActionRecord, 0)
	for _, a := range actions {
		if a.NodeKey == nd.NodeKey {
			nodeActs = append(nodeActs, toActionDTO(a))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node":          s.toNodeSummary(r.Context(), nd, eg, ig, 0, 0, now),
		"recentActions": nodeActs,
	})
}

func (s *Server) handleNodeTrends(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	nodeKey := r.URL.Query().Get("nodeKey")
	if _, err := s.repo.GetNode(r.Context(), claims.OwnerID, nodeKey); err != nil {
		writeError(w, http.StatusNotFound, "NODE_NOT_FOUND", "节点不存在或无权访问")
		return
	}
	gran := r.URL.Query().Get("granularity")
	tz := r.URL.Query().Get("timezone")
	resp, err := s.sampling.BuildTrends(r.Context(), claims.OwnerID, nodeKey, gran, tz)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TRENDS_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleNodePower(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	nodeKey := r.URL.Query().Get("nodeKey")
	var req apiv1.PowerActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	act, blocking, err := s.policies.ManualPowerAction(r.Context(), claims.OwnerID, nodeKey, req.Action, "device:"+claims.DeviceID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusForbidden, "NODE_FORBIDDEN", "节点不存在或不属于当前账户")
		case errors.Is(err, engine.ErrBlockedByLock):
			writeJSON(w, http.StatusConflict, apiv1.ErrorResponse{
				Code:              "QUOTA_LOCK_ACTIVE",
				Message:           "该节点当前处于额度停机锁，无法直接开机。请先对相关策略「额外增加额度」或「本周期暂停此策略」。",
				BlockingPolicyIDs: blocking,
			})
		case errors.Is(err, engine.ErrManagedGroupRO):
			writeError(w, http.StatusForbidden, "MIG_READ_ONLY", "受托管实例组/自动扩缩容控制的节点默认只读，禁止远程电源控制")
		case errors.Is(err, engine.ErrRebuiltMismatch):
			writeError(w, http.StatusConflict, "INSTANCE_REBUILT", "同名实例数字 ID 已变更，请先核对并重新绑定")
		default:
			if pe, ok := provider.IsPermissionError(err); ok {
				writeJSON(w, http.StatusForbidden, apiv1.ErrorResponse{
					Code:               "POWER_PERMISSION_DENIED",
					Message:            pe.Error(),
					MissingPermissions: pe.MissingPermissions,
					RepairHint:         pe.RepairHint,
				})
				return
			}
			writeError(w, http.StatusBadGateway, "POWER_ACTION_FAILED", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, toActionDTO(act))
}

func (s *Server) handleAckIPChange(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	nodeKey := r.URL.Query().Get("nodeKey")
	nd, err := s.repo.GetNode(r.Context(), claims.OwnerID, nodeKey)
	if err != nil {
		writeError(w, http.StatusNotFound, "NODE_NOT_FOUND", err.Error())
		return
	}
	nd.IPChanged = false
	nd.UpdatedAt = s.nowFunc()
	_ = s.repo.SaveNode(r.Context(), nd)
	writeJSON(w, http.StatusOK, map[string]string{"status": "acknowledged"})
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	now := s.nowFunc()
	policies, _ := s.repo.ListPolicies(r.Context(), claims.OwnerID)
	out := make([]apiv1.PolicyDTO, 0, len(policies))
	for _, p := range policies {
		out = append(out, s.toPolicyDTO(r.Context(), claims.OwnerID, p, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": out})
}

func (s *Server) handlePreviewPolicy(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.PolicyUpsertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	existingID := r.URL.Query().Get("policyId")
	prev, err := s.policies.PreviewPolicy(r.Context(), claims.OwnerID, existingID, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_POLICY", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, prev)
}

func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.PolicyUpsertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	saved, err := s.policies.UpsertPolicy(r.Context(), claims.OwnerID, "", req)
	if err != nil {
		status := http.StatusBadRequest
		code := "POLICY_ERROR"
		if errors.Is(err, engine.ErrConfirmRequired) {
			status = http.StatusPreconditionRequired
			code = "CONFIRMATION_REQUIRED"
		}
		writeError(w, status, code, err.Error())
		return
	}
	now := s.nowFunc()
	out := make([]apiv1.PolicyDTO, 0, len(saved))
	for _, p := range saved {
		out = append(out, s.toPolicyDTO(r.Context(), claims.OwnerID, p, now))
	}
	writeJSON(w, http.StatusCreated, map[string]any{"policies": out})
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	policyID := r.PathValue("policyId")
	var req apiv1.PolicyUpsertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	saved, err := s.policies.UpsertPolicy(r.Context(), claims.OwnerID, policyID, req)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrVersionConflict):
			writeError(w, http.StatusConflict, "VERSION_CONFLICT", "策略已被其他设备修改，请刷新后重新编辑")
		case errors.Is(err, engine.ErrConfirmRequired):
			writeError(w, http.StatusPreconditionRequired, "CONFIRMATION_REQUIRED", err.Error())
		default:
			writeError(w, http.StatusBadRequest, "POLICY_ERROR", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, s.toPolicyDTO(r.Context(), claims.OwnerID, saved[0], s.nowFunc()))
}

func (s *Server) handleOverridePolicy(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	policyID := r.PathValue("policyId")
	var req apiv1.PolicyOverrideRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	saved, err := s.policies.OverridePolicy(r.Context(), claims.OwnerID, policyID, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "OVERRIDE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.toPolicyDTO(r.Context(), claims.OwnerID, saved, s.nowFunc()))
}

func (s *Server) handleAddAdjustment(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	policyID := r.PathValue("policyId")
	var req apiv1.ManualAdjustmentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	st, err := s.policies.AddManualAdjustment(r.Context(), claims.OwnerID, policyID, "device:"+claims.DeviceID, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ADJUSTMENT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"periodKey":           st.PeriodKey,
		"usedBytes":           units.BytesToDecimalString(st.UsedBytes),
		"manualBytes":         units.BytesToDecimalString(st.ManualBytes),
		"needsReconciliation": st.NeedsReconciliation,
	})
}

// --- Section 4 Member Handlers ---

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	list, err := s.members.ComputeMemberSummaries(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "MEMBERS_FAILED", err.Error())
		return
	}
	if list == nil {
		list = make([]apiv1.MemberDTO, 0)
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": list})
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.CreateInviteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	var (
		inv apiv1.InviteDTO
		err error
	)
	if req.Mode == "web_clash" {
		inv, err = s.members.CreateWebClashInvite(r.Context(), claims.OwnerID, s.publicEndpoint, req)
	} else {
		inv, err = s.members.CreateInvite(r.Context(), claims.OwnerID, s.publicEndpoint, req)
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, engine.ErrWebClashDisabled) {
			status = http.StatusForbidden
		}
		writeError(w, status, "INVITE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, inv)
}

func (s *Server) handleListGuestRequests(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	list, err := s.members.ListOwnerGuestRequestsV12(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "REQUESTS_FAILED", err.Error())
		return
	}
	if list == nil {
		list = make([]apiv1.OwnerGuestRequestDTO, 0)
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": list})
}

func (s *Server) handleApproveGuestRequest(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	reqID := r.PathValue("requestId")
	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	trimmed := strings.TrimSpace(string(bodyBytes))

	// Check if target request is a V1.2 web_clash request: legacy callers MUST NOT bypass 8-digit verification! (C19)
	if existing, err := s.repo.GetGuestRequest(r.Context(), reqID); err == nil && existing.OwnerID == claims.OwnerID && existing.Mode == "web_clash" {
		var v12Req apiv1.ApproveGuestRequestV12
		if trimmed == "" || trimmed == "{}" {
			writeError(w, http.StatusUpgradeRequired, "UPGRADE_REQUIRED", engine.ErrUpgradeRequired.Error())
			return
		}
		if err := json.Unmarshal(bodyBytes, &v12Req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "审批参数格式无效")
			return
		}
		if !v12Req.VerifiedCodeConfirmed {
			writeError(w, http.StatusPreconditionRequired, "VERIFY_CONFIRM_REQUIRED", engine.ErrVerifyConfirmReq.Error())
			return
		}
		res, err := s.members.ApproveGuestRequestV12(r.Context(), claims.OwnerID, reqID, "device:"+claims.DeviceID, v12Req)
		if err != nil {
			s.writeApproveError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}

	dev, cfgs, err := s.members.ApproveGuestRequest(r.Context(), claims.OwnerID, reqID)
	if err != nil {
		s.writeApproveError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": dev, "nodeConfigs": cfgs})
}

func (s *Server) handleMemberAction(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	memberID := r.PathValue("memberId")
	var req apiv1.MemberActionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	res, err := s.members.ExecuteMemberAction(r.Context(), claims.OwnerID, memberID, "device:"+claims.DeviceID, req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, engine.ErrOwnerProtected) {
			status = http.StatusForbidden
		}
		writeError(w, status, "MEMBER_ACTION_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUpdateMemberQuota(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	memberID := r.PathValue("memberId")
	var req struct {
		QuotaUnlimited   bool   `json:"quotaUnlimited"`
		QuotaLimitBytes  string `json:"quotaLimitBytes"`
		QuotaDisplayUnit string `json:"quotaDisplayUnit"`
		QuotaDirection   string `json:"quotaDirection"`
		QuotaMode        string `json:"quotaMode"`
		DeviceLimit      int    `json:"deviceLimit"`
		ExpiresAtUtc     string `json:"expiresAtUtc"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	var limitBytes int64
	if !req.QuotaUnlimited && req.QuotaLimitBytes != "" {
		var err error
		limitBytes, err = units.ParseBytesString(req.QuotaLimitBytes)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_BYTES", err.Error())
			return
		}
	}
	var exp time.Time
	if req.ExpiresAtUtc != "" {
		exp, _ = time.Parse(time.RFC3339, req.ExpiresAtUtc)
	}
	mem, err := s.members.UpdateMemberQuota(r.Context(), claims.OwnerID, memberID, req.QuotaUnlimited, limitBytes, req.QuotaDisplayUnit, req.QuotaDirection, req.QuotaMode, req.DeviceLimit, exp)
	if err != nil {
		writeError(w, http.StatusBadRequest, "QUOTA_UPDATE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, mem)
}

func (s *Server) handleListObservedPeers(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	nodeKey := r.URL.Query().Get("nodeKey")
	list, _ := s.repo.ListObservedPeers(r.Context(), claims.OwnerID, nodeKey)
	if list == nil {
		list = make([]store.ObservedPeer, 0)
	}
	writeJSON(w, http.StatusOK, map[string]any{"observedPeers": list})
}

func (s *Server) handleClaimObservedPeer(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.ClaimObservedPeerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	grant, err := s.members.ClaimObservedPeer(r.Context(), claims.OwnerID, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "CLAIM_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, grant)
}

func (s *Server) handleNodeAgentBootstrap(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.NodeAgentBootstrapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.CreateNodeBootstrap(r.Context(), claims.OwnerID, s.publicEndpoint, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BOOTSTRAP_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleEnableWhitelist(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req struct {
		NodeKey   string `json:"nodeKey"`
		Confirmed bool   `json:"confirmed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	ag, err := s.members.EnableStrictWhitelist(r.Context(), claims.OwnerID, req.NodeKey, req.Confirmed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ENABLE_WHITELIST_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ag)
}

// --- Guest Handlers ---

func (s *Server) handleGuestSubmitKeys(w http.ResponseWriter, r *http.Request) {
	var req apiv1.GuestSubmitKeysRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.SubmitGuestKeys(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, engine.ErrInviteInvalid) || errors.Is(err, engine.ErrMemberBlacklisted) || errors.Is(err, engine.ErrNodeNotAllowed) {
			status = http.StatusForbidden
		}
		writeError(w, status, "GUEST_SUBMIT_DENIED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleGuestPoll(w http.ResponseWriter, r *http.Request) {
	reqID := r.PathValue("requestId")
	token := strings.TrimSpace(r.Header.Get("X-Poll-Token"))
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("pollToken"))
	}
	resp, err := s.members.PollGuestRequest(r.Context(), reqID, token)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, "GUEST_POLL_DENIED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- Node Agent Handlers ---

func (s *Server) handleAgentRegister(w http.ResponseWriter, r *http.Request) {
	var req apiv1.AgentRegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	resp, err := s.members.RegisterNodeAgent(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "AGENT_REGISTER_DENIED", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAgentSync(w http.ResponseWriter, r *http.Request, ag store.NodeAgent, _ []byte) {
	now := s.nowFunc()
	prevFailure := ag.UploadError
	if raw := r.Header.Get("X-Misslsf-Queue"); raw != "" && len(raw) <= 160 {
		var stats apiv1.QueueStats
		if json.Unmarshal([]byte(raw), &stats) == nil && stats.Pending >= 0 {
			ag.QueueAt = now
			ag.PendingDeltas = &stats.Pending
			ag.UploadError = stats.Failure
			ag.OldestPendingUtc = stats.Oldest
		}
	}
	// Lightweight revision check to minimize bandwidth & Firestore churn on 10s polls
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" {
		expected := fmt.Sprintf(`"rev-%d"`, ag.ConfigRevision)
		if inm == expected {
			if now.Sub(ag.LastHeartbeatAt) >= time.Minute || ag.UploadError != prevFailure {
				ag.LastHeartbeatAt = now
				if err := s.repo.SaveNodeAgent(r.Context(), ag); err != nil {
					writeError(w, 503, "HEARTBEAT_FAILED", "retry")
					return
				}
			}
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	resp, err := s.members.BuildAgentSync(r.Context(), ag)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "SYNC_FAILED", err.Error())
		return
	}
	w.Header().Set("ETag", fmt.Sprintf(`"rev-%d"`, resp.ConfigRevision))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAgentAck(w http.ResponseWriter, r *http.Request, ag store.NodeAgent, body []byte) {
	var req apiv1.AgentAckRequest
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if err := s.members.HandleAgentAck(r.Context(), ag, req); err != nil {
		writeError(w, http.StatusInternalServerError, "ACK_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAgentUsage(w http.ResponseWriter, r *http.Request, ag store.NodeAgent, body []byte) {
	var req apiv1.AgentUsageReportRequest
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	if err := s.members.IngestAgentUsage(r.Context(), ag, req); err != nil {
		writeError(w, http.StatusInternalServerError, "USAGE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- Audit, Notifications (Gmail First-Class), Billing & Cron ---

func toAuditEventDTO(ev store.AuditEvent) apiv1.AuditEventDTO {
	dto := apiv1.AuditEventDTO{
		EventID:      ev.EventID,
		TimestampUtc: ev.TimestampUtc.Format(time.RFC3339),
		Category:     ev.Category,
		Severity:     ev.Severity,
		NodeAlias:    ev.NodeAlias,
		PeriodKey:    ev.PeriodKey,
		Direction:    ev.Direction,
		Action:       ev.Action,
		Result:       ev.Result,
		Message:      ev.Message,
		Read:         ev.Read,
	}
	if ev.Bytes > 0 {
		dto.Bytes = units.BytesToDecimalString(ev.Bytes)
	}
	return dto
}

func (s *Server) handleAlertsSummary(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	now := s.nowFunc()
	unread, err := s.repo.CountUnreadAuditEvents(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "ALERTS_UNAVAILABLE", err.Error())
		return
	}
	resp := apiv1.AlertsSummaryResponse{
		UnreadCount:   unread,
		ServerTimeUtc: now.Format(time.RFC3339),
	}
	if unread > 0 {
		latest, err := s.repo.GetLatestUnreadAuditEvent(r.Context(), claims.OwnerID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "ALERTS_UNAVAILABLE", err.Error())
			return
		}
		if latest != nil {
			dto := toAuditEventDTO(*latest)
			resp.LatestUnread = &dto
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		if v, err := strconv.Atoi(q); err == nil && v > 0 && v <= 500 {
			limit = v
		}
	}
	evs, err := s.repo.ListAuditEvents(r.Context(), claims.OwnerID, limit)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "EVENTS_UNAVAILABLE", err.Error())
		return
	}
	out := make([]apiv1.AuditEventDTO, 0, len(evs))
	for _, ev := range evs {
		out = append(out, toAuditEventDTO(ev))
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}

func (s *Server) handleMarkEventsRead(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	_ = s.repo.MarkAuditEventsRead(r.Context(), claims.OwnerID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	// Sanitized CSV export (PRD §3: time, node alias, period, direction, bytes, action, result; no tokens/keys/IPs)
	evs, _ := s.repo.ListAuditEvents(r.Context(), claims.OwnerID, 1000)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="misslsf-audit-sanitized.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"timestamp_utc", "node_alias", "period", "direction", "bytes", "action", "result"})
	for _, ev := range evs {
		bStr := ""
		if ev.Bytes > 0 {
			bStr = units.BytesToDecimalString(ev.Bytes)
		}
		_ = cw.Write([]string{
			ev.TimestampUtc.Format(time.RFC3339),
			ev.NodeAlias,
			ev.PeriodKey,
			ev.Direction,
			bStr,
			ev.Action,
			ev.Result,
		})
	}
	cw.Flush()
}

func (s *Server) handleGetNotifications(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	cfg, _ := s.repo.GetNotificationSettings(r.Context(), claims.OwnerID)
	writeJSON(w, http.StatusOK, apiv1.NotificationSettingsDTO{
		EmailEnabled:   cfg.EmailEnabled,
		EmailProvider:  cfg.EmailProvider,
		SMTPHost:       cfg.SMTPHost,
		SMTPPort:       cfg.SMTPPort,
		SMTPUsername:   cfg.SMTPUsername,
		RecipientEmail: cfg.RecipientEmail,
		HasSMTPPass:    cfg.SMTPPassword != "",
		WebhookEnabled: cfg.WebhookEnabled,
		WebhookType:    cfg.WebhookType,
		WebhookURL:     cfg.WebhookURL,
	})
}

func (s *Server) handleUpdateNotifications(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.UpdateNotificationSettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	existing, _ := s.repo.GetNotificationSettings(r.Context(), claims.OwnerID)
	host := strings.TrimSpace(req.SMTPHost)
	port := req.SMTPPort
	prov := req.EmailProvider
	if prov == "" || prov == "gmail" {
		prov = "gmail"
		if host == "" {
			host = "smtp.gmail.com"
		}
		if port == 0 {
			port = 587
		}
	}
	pass := existing.SMTPPassword
	if req.SMTPPassword != "" {
		pass = req.SMTPPassword
	}
	whTok := existing.WebhookToken
	if req.WebhookToken != "" {
		whTok = req.WebhookToken
	}

	updated := store.NotificationSettings{
		OwnerID:        claims.OwnerID,
		EmailEnabled:   req.EmailEnabled,
		EmailProvider:  prov,
		SMTPHost:       host,
		SMTPPort:       port,
		SMTPUsername:   strings.TrimSpace(req.SMTPUsername),
		SMTPPassword:   pass,
		RecipientEmail: strings.TrimSpace(req.RecipientEmail),
		WebhookEnabled: req.WebhookEnabled,
		WebhookType:    req.WebhookType,
		WebhookURL:     strings.TrimSpace(req.WebhookURL),
		WebhookToken:   whTok,
		UpdatedAt:      s.nowFunc(),
	}
	if err := s.repo.SaveNotificationSettings(r.Context(), updated); err != nil {
		writeError(w, http.StatusInternalServerError, "SAVE_FAILED", err.Error())
		return
	}
	s.handleGetNotifications(w, r, claims)
}

func (s *Server) handleTestNotification(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	res := s.notifier.Dispatch(r.Context(), notify.Message{
		OwnerID:  claims.OwnerID,
		Category: "alert",
		Severity: "info",
		Title:    "通知通道测试（SMTP 受理验证）",
		Body:     "这是一条来自您自托管 misslsf 控制服务的测试邮件。收到此邮件说明 Gmail SMTP 通道正常；未收到请检查垃圾箱或应用专用密码。",
		Action:   "notification_test",
		Result:   "smtp_submitted",
	})
	s.recordTestNotificationOutcome(r, claims.OwnerID, res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBillingLinks(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	acc, err := s.repo.GetAccount(r.Context(), claims.OwnerID)
	if err != nil {
		writeError(w, http.StatusNotFound, "ACCOUNT_NOT_FOUND", err.Error())
		return
	}
	p := acc.ProjectID
	writeJSON(w, http.StatusOK, apiv1.BillingLinksResponse{
		ProjectID:         p,
		CostReportURL:     fmt.Sprintf("https://console.cloud.google.com/billing/reports?project=%s", p),
		BudgetsURL:        fmt.Sprintf("https://console.cloud.google.com/billing/budgets?project=%s", p),
		CreditsURL:        fmt.Sprintf("https://console.cloud.google.com/billing/credits?project=%s", p),
		Disclaimer:        "未接入云账单导出权限时不展示虚构的 0 元金额。停机后仍可能收取磁盘、静态保留 IP 及控制服务费用；云预算告警仅作辅助，不能代替停机保护。",
		BillingDataLinked: false,
	})
}

func (s *Server) handleRetryAction(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	actionKey := r.PathValue("actionKey")
	act, err := s.repo.GetPowerAction(r.Context(), claims.OwnerID, actionKey)
	if err != nil {
		writeError(w, http.StatusNotFound, "ACTION_NOT_FOUND", err.Error())
		return
	}
	act.Status = "pending"
	act.Attempts = 0
	act.NextRetryAt = time.Time{}
	act.UpdatedAt = s.nowFunc()
	_ = s.repo.UpdatePowerAction(r.Context(), act)
	_ = s.policies.EvaluateAccount(r.Context(), claims.OwnerID)
	updated, _ := s.repo.GetPowerAction(r.Context(), claims.OwnerID, actionKey)
	writeJSON(w, http.StatusOK, toActionDTO(updated))
}

// tickLease tracks per-account cron tick claim, lease, per-step completion, and failure state.
// Exported field names (especially Minute) preserve Firestore backward compatibility with v1.3.3 docs.
type tickLease struct {
	Minute         time.Time
	Status         string // "running" | "completed" | "failed"
	StartedAt      time.Time
	LeaseUntil     time.Time
	CompletedAt    time.Time
	CompletedSteps []string
	FailedSteps    []string
	LastError      string
}

const tickLeaseDuration = 55 * time.Second

func (s *Server) handleCronTick(w http.ResponseWriter, r *http.Request) {
	accounts, err := s.repo.ListAccounts(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "LIST_ACCOUNTS_FAILED", err.Error())
		return
	}
	now := s.nowFunc()
	processed := 0
	var tickErrors []string
	minute := now.UTC().Truncate(time.Minute)
	if at, err := time.Parse(time.RFC3339, r.Header.Get("X-CloudScheduler-ScheduleTime")); err == nil && !at.After(now.Add(time.Minute)) {
		minute = at.UTC().Truncate(time.Minute)
	}
	for _, acc := range accounts {
		claimed := false
		prevCompleted := make(map[string]bool)
		err := s.repo.UsageTransaction(r.Context(), acc.OwnerID, func(tx store.UsageTx) error {
			claimed = false
			prevCompleted = make(map[string]bool)
			var prev tickLease
			exists, err := tx.Read("maintenance", "tick", &prev)
			if err != nil {
				return err
			}
			if exists && minute.Before(prev.Minute) {
				return nil
			}
			if exists && minute.Equal(prev.Minute) {
				// Already fully completed (or legacy doc without Status) -> idempotent skip.
				if prev.Status == "completed" || prev.Status == "" {
					return nil
				}
				// Another instance is actively running this minute with a valid lease -> skip.
				if prev.Status == "running" && now.Before(prev.LeaseUntil) {
					return nil
				}
				// Previous attempt failed (or crashed/expired lease) -> allow safe same-minute retry!
				for _, step := range prev.CompletedSteps {
					prevCompleted[step] = true
				}
			}
			next := tickLease{
				Minute:         minute,
				Status:         "running",
				StartedAt:      now,
				LeaseUntil:     now.Add(tickLeaseDuration),
				CompletedSteps: prev.CompletedSteps,
			}
			if !exists || minute.After(prev.Minute) {
				next.CompletedSteps = nil
			}
			tx.Put("maintenance", "tick", next)
			claimed = true
			return nil
		})
		if err != nil {
			log.Printf("tick claim failed: %v", err)
			tickErrors = append(tickErrors, fmt.Sprintf("claim(%s): %v", acc.OwnerID, err))
			continue
		}
		if !claimed {
			continue
		}

		steps := []struct {
			name string
			fn   func(context.Context, string) error
		}{
			{"sampling", s.sampling.PollAccount},
			{"policies", s.policies.EvaluateAccount},
			{"quotas", s.members.DrainQuotas},
			{"registration cleanup", s.members.CleanupRegistrations},
		}

		var acctFailedSteps []string
		var acctErrors []string
		samplingRanThisAttempt := false

		for _, op := range steps {
			if prevCompleted[op.name] {
				// If sampling was retried during this attempt, always re-evaluate policies so newly
				// fetched usage bytes are checked against quota stop thresholds immediately.
				if !(op.name == "policies" && samplingRanThisAttempt) {
					continue
				}
			}
			if op.name == "sampling" {
				samplingRanThisAttempt = true
			}
			if err := op.fn(r.Context(), acc.OwnerID); err != nil {
				log.Printf("tick %s failed: %v", op.name, err)
				acctFailedSteps = append(acctFailedSteps, op.name)
				acctErrors = append(acctErrors, fmt.Sprintf("%s: %v", op.name, err))
				tickErrors = append(tickErrors, fmt.Sprintf("%s: %v", op.name, err))
				delete(prevCompleted, op.name)
			} else {
				prevCompleted[op.name] = true
			}
		}

		// Record completed vs failed state in maintenance/tick so same-minute retry knows what to re-run.
		completedList := make([]string, 0, len(prevCompleted))
		for _, op := range steps {
			if prevCompleted[op.name] {
				completedList = append(completedList, op.name)
			}
		}
		finalStatus := "completed"
		finalCompletedAt := now
		finalErr := ""
		if len(acctFailedSteps) > 0 {
			finalStatus = "failed"
			finalCompletedAt = time.Time{}
			finalErr = strings.Join(acctErrors, "; ")
		}
		if err := s.repo.UsageTransaction(r.Context(), acc.OwnerID, func(tx store.UsageTx) error {
			var cur tickLease
			if exists, err := tx.Read("maintenance", "tick", &cur); err != nil {
				return err
			} else if exists && cur.Minute.After(minute) {
				// Newer minute already claimed; do not overwrite it.
				return nil
			}
			cur.Minute = minute
			cur.Status = finalStatus
			cur.CompletedAt = finalCompletedAt
			cur.LeaseUntil = time.Time{}
			cur.CompletedSteps = completedList
			cur.FailedSteps = acctFailedSteps
			cur.LastError = finalErr
			tx.Put("maintenance", "tick", cur)
			return nil
		}); err != nil {
			log.Printf("tick finalize lease failed: %v", err)
			acctFailedSteps = append(acctFailedSteps, "finalize")
			acctErrors = append(acctErrors, fmt.Sprintf("finalize: %v", err))
			tickErrors = append(tickErrors, fmt.Sprintf("finalize(%s): %v", acc.OwnerID, err))
		}

		if err := s.recordAccountTickOutcome(r.Context(), acc.OwnerID, now, acctFailedSteps, acctErrors); err != nil {
			log.Printf("tick account status update failed: %v", err)
			tickErrors = append(tickErrors, fmt.Sprintf("account(%s): %v", acc.OwnerID, err))
		}
		processed++
	}
	// Daily retention cleanup once per day at 03:00 UTC
	if processed > 0 && now.Hour() == 3 && now.Minute() == 0 {
		cutoff := now.AddDate(0, 0, -engine.RetentionDays)
		s.sampling.PruneClosedHoursBefore(cutoff)
		if _, err := s.repo.PruneMetricSamplesBefore(r.Context(), cutoff); err != nil {
			log.Printf("metric cleanup failed: %v", err)
			tickErrors = append(tickErrors, fmt.Sprintf("metric cleanup: %v", err))
		}
	}
	if len(tickErrors) > 0 {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"status":    "degraded",
			"processed": processed,
			"failed":    len(tickErrors),
			"errors":    tickErrors,
			"tickAtUtc": now.Format(time.RFC3339),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"processed": processed,
		"tickAtUtc": now.Format(time.RFC3339),
	})
}

// --- DTO Helpers ---

func (s *Server) toNodeSummary(ctx context.Context, nd store.BoundNode, eg, ig, todayEg, todayIg int64, now time.Time) apiv1.NodeSummary {
	health := "healthy"
	if nd.RebuiltMismatch {
		health = "failed"
	} else if nd.State == "TERMINATED" {
		health = "stopped"
	} else if !nd.MissingDataSince.IsZero() {
		health = "delayed"
	}

	var locks []apiv1.ActiveLock
	for _, lk := range nd.ActiveLocks {
		locks = append(locks, apiv1.ActiveLock{
			PolicyID:            lk.PolicyID,
			PolicyName:          lk.PolicyName,
			PeriodKey:           lk.PeriodKey,
			Reason:              lk.Reason,
			LockedAtUtc:         lk.LockedAt.Format(time.RFC3339),
			StoppedByThisPolicy: lk.StoppedByThisPolicy,
		})
	}

	agentStatus := "not_installed"
	if ag, err := s.repo.GetNodeAgentByNodeKey(ctx, nd.OwnerID, nd.NodeKey); err == nil {
		if now.Sub(ag.LastHeartbeatAt) > engine.AgentOnlineTimeout {
			agentStatus = "offline"
		} else if ag.Mode == "observe_only" {
			agentStatus = "observe_only"
		} else {
			agentStatus = "online"
		}
	}

	alias := nd.Alias
	if alias == "" {
		alias = nd.Name
	}
	dto := apiv1.NodeSummary{
		NodeKey:                nd.NodeKey,
		ConnectionID:           nd.ConnectionID,
		ProjectID:              nd.ProjectID,
		Zone:                   nd.Zone,
		InstanceID:             nd.InstanceID,
		Name:                   nd.Name,
		Alias:                  alias,
		Group:                  nd.Group,
		State:                  nd.State,
		NetworkTier:            nd.NetworkTier,
		PublicIP:               nd.PublicIP,
		PreviousPublicIP:       nd.PreviousPublicIP,
		IPChanged:              nd.IPChanged,
		IsManagedInstanceGroup: nd.IsManagedInstanceGroup,
		PowerAuthorized:        nd.PowerAuthorized,
		RebuiltMismatch:        nd.RebuiltMismatch,
		HealthStatus:           health,
		PeriodEgressBytes:      units.BytesToDecimalString(eg),
		PeriodIngressBytes:     units.BytesToDecimalString(ig),
		TodayEgressBytes:       units.BytesToDecimalString(todayEg),
		TodayIngressBytes:      units.BytesToDecimalString(todayIg),
		CurrentEgressMbps:      nd.CurrentEgressMbps,
		CurrentIngressMbps:     nd.CurrentIngressMbps,
		ActiveLocks:            locks,
		AgentStatus:            agentStatus,
	}
	if !nd.LastSampleAt.IsZero() {
		dto.LastSampleAtUtc = nd.LastSampleAt.Format(time.RFC3339)
	}
	if !nd.TrackingStartAt.IsZero() {
		dto.TrackingStartAtUtc = nd.TrackingStartAt.Format(time.RFC3339)
	}
	return dto
}

func (s *Server) toPolicyDTO(ctx context.Context, ownerID string, p store.Policy, now time.Time) apiv1.PolicyDTO {
	win, _ := period.WindowAt(period.Spec{ResetDay: p.ResetDay, Timezone: p.Timezone}, now)
	effectiveLimit := p.LimitBytes
	if p.ExtraAllowancePeriodKey == win.PeriodKey && p.ExtraAllowanceBytes > 0 {
		effectiveLimit += p.ExtraAllowanceBytes
	}
	triggerLine := effectiveLimit - p.ReserveBytes
	if triggerLine < 0 {
		triggerLine = 0
	}

	dto := apiv1.PolicyDTO{
		PolicyID:                  p.PolicyID,
		Version:                   p.Version,
		Name:                      p.Name,
		Members:                   p.Members,
		Targets:                   p.Targets,
		Direction:                 p.Direction,
		Unlimited:                 p.Unlimited,
		LimitBytes:                units.BytesToDecimalString(p.LimitBytes),
		DisplayUnit:               p.DisplayUnit,
		Mode:                      p.Mode,
		ReserveBytes:              units.BytesToDecimalString(p.ReserveBytes),
		TriggerLineBytes:          units.BytesToDecimalString(triggerLine),
		Alerts:                    p.Alerts,
		Timezone:                  p.Timezone,
		ResetDay:                  p.ResetDay,
		AutoResume:                p.AutoResume,
		MissingDataProtectEnabled: p.MissingDataProtectEnabled,
		Enabled:                   p.Enabled,
		PausedForPeriodKey:        p.PausedForPeriodKey,
		UpdatedAtUtc:              p.UpdatedAt.Format(time.RFC3339),
	}
	if p.ExtraAllowancePeriodKey == win.PeriodKey && p.ExtraAllowanceBytes > 0 {
		dto.ExtraAllowanceBytes = units.BytesToDecimalString(p.ExtraAllowanceBytes)
	}

	if st, err := s.repo.GetPolicyPeriod(ctx, ownerID, p.PolicyID, win.PeriodKey); err == nil {
		rem := units.ComputeRemaining(effectiveLimit, st.UsedBytes, units.Unit(p.DisplayUnit))
		pct := 0.0
		if effectiveLimit > 0 {
			pct = (float64(st.UsedBytes) * 100.0) / float64(effectiveLimit)
		}
		pd := &apiv1.PolicyPeriodDTO{
			PeriodKey:           st.PeriodKey,
			PeriodStartUtc:      st.PeriodStartUtc.Format(time.RFC3339),
			PeriodEndUtc:        st.PeriodEndUtc.Format(time.RFC3339),
			UsedBytes:           units.BytesToDecimalString(st.UsedBytes),
			ManualBytes:         units.BytesToDecimalString(st.ManualBytes),
			EffectiveLimitBytes: units.BytesToDecimalString(effectiveLimit),
			RemainingBytes:      units.BytesToDecimalString(rem.RemainingBytes),
			ExceededBytes:       units.BytesToDecimalString(rem.ExceededBytes),
			ExactRemainingText:  rem.ExactText,
			ProgressPercent:     pct,
			CoverageStatus:      st.CoverageStatus,
			NeedsReconciliation: st.NeedsReconciliation,
			HealthStatus:        st.HealthStatus,
		}
		if !st.TrackingStartAt.IsZero() {
			pd.TrackingStartAtUtc = st.TrackingStartAt.Format(time.RFC3339)
		}
		if !st.LastEvaluatedAt.IsZero() {
			pd.LastEvaluatedAtUtc = st.LastEvaluatedAt.Format(time.RFC3339)
		}
		// Advisory reserve estimate based on sum of member current rates * 360s (6 min monitoring+stop lag)
		var peakMbps float64
		for _, nk := range p.Members {
			if nd, err := s.repo.GetNode(ctx, ownerID, nk); err == nil {
				peakMbps += nd.CurrentEgressMbps
			}
		}
		if peakMbps > 0 {
			pd.SuggestedReserveByte = units.BytesToDecimalString(units.EstimateSuggestedReserveBytes(peakMbps, 360))
		}
		dto.Period = pd
	}
	return dto
}

func toActionDTO(a store.PowerAction) apiv1.ActionRecord {
	rec := apiv1.ActionRecord{
		EventID:          a.EventID,
		ActionKey:        a.ActionKey,
		NodeKey:          a.NodeKey,
		NodeAlias:        a.NodeAlias,
		InstanceID:       a.InstanceID,
		PolicyID:         a.PolicyID,
		Trigger:          a.Trigger,
		Action:           a.Action,
		OperationID:      a.OperationID,
		Status:           a.Status,
		Attempts:         a.Attempts,
		Actor:            a.Actor,
		CreatedAtUtc:     a.CreatedAt.Format(time.RFC3339),
		UpdatedAtUtc:     a.UpdatedAt.Format(time.RFC3339),
		ErrorCode:        a.ErrorCode,
		ErrorMessage:     a.ErrorMessage,
		PreviousPublicIP: a.PreviousPublicIP,
		NewPublicIP:      a.NewPublicIP,
	}
	if !a.NextRetryAt.IsZero() {
		rec.NextRetryAtUtc = a.NextRetryAt.Format(time.RFC3339)
	}
	return rec
}

type captureWriter struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (c *captureWriter) WriteHeader(code int) {
	c.status = code
	c.ResponseWriter.WriteHeader(code)
}

func (c *captureWriter) Write(b []byte) (int, error) {
	c.buf.Write(b)
	return c.ResponseWriter.Write(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var (
	reInternalURL = regexp.MustCompile(`https?://console\.(firebase|cloud)\.google\.com\S*`)
	reProjectPath = regexp.MustCompile(`projects/[a-zA-Z0-9._-]+/(databases|locations|zones|instances|secrets)[^\s",]*`)
	reInternalRPC = regexp.MustCompile(`(?i)(rpc error:|code\s*=\s*(FailedPrecondition|PermissionDenied|Unavailable|DeadlineExceeded|Internal|InvalidArgument|NotFound)|googleapi:|firestore\.googleapis\.com|compute\.googleapis\.com|monitoring\.googleapis\.com)`)
)

// sanitizeUserError ensures raw backend RPC errors, project IDs, and internal database/console URLs
// are NEVER leaked to end users, while preserving full technical details in server logs.
func sanitizeUserError(status int, code, rawMsg string) (int, string, string) {
	lower := strings.ToLower(rawMsg)
	if strings.Contains(lower, "requires an index") ||
		(strings.Contains(lower, "failedprecondition") && strings.Contains(lower, "index")) {
		return http.StatusServiceUnavailable, "DB_INDEX_REQUIRED",
			"云端数据库复合索引正在构建或尚未就绪，请在 Cloud Shell 运行 ./deploy/gcp-deploy.sh fix-indexes（或 update）完成增量修复后重试。"
	}
	if reInternalURL.MatchString(rawMsg) || reProjectPath.MatchString(rawMsg) || reInternalRPC.MatchString(rawMsg) {
		switch {
		case strings.Contains(lower, "permissiondenied") || strings.Contains(lower, "permission_denied") || strings.Contains(lower, "403"):
			return status, code, "云端服务权限不足或尚未生效，请检查最小权限配置后重试。"
		case strings.Contains(lower, "deadlineexceeded") || strings.Contains(lower, "timeout"):
			return http.StatusGatewayTimeout, "UPSTREAM_TIMEOUT", "云端查询超时，请稍后重试。"
		case strings.Contains(lower, "unavailable") || strings.Contains(lower, "connection refused"):
			return http.StatusServiceUnavailable, "UPSTREAM_UNAVAILABLE", "云端依赖服务暂时不可用，请稍后重试。"
		default:
			return status, code, "云端服务查询失败，请稍后重试；若持续出现请运行部署脚本自检（./deploy/gcp-deploy.sh doctor）。"
		}
	}
	return status, code, rawMsg
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	sanitizedStatus, sanitizedCode, sanitizedMsg := sanitizeUserError(status, code, msg)
	if sanitizedMsg != msg || status >= 500 {
		log.Printf("[httpapi] error status=%d->%d code=%s->%s raw=%s", status, sanitizedStatus, code, sanitizedCode, msg)
	}
	writeJSON(w, sanitizedStatus, apiv1.ErrorResponse{
		Code:    sanitizedCode,
		Message: sanitizedMsg,
	})
}
