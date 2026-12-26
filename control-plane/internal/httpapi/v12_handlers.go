package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/webguest"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

type fixedWindowLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
}

type rateBucket struct {
	windowStart time.Time
	count       int
}

func newFixedWindowLimiter() *fixedWindowLimiter {
	return &fixedWindowLimiter{buckets: make(map[string]*rateBucket)}
}

func (l *fixedWindowLimiter) Allow(key string, limit int, window time.Duration, now time.Time) bool {
	if key == "" || limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 4096 {
		// Periodic sweep to keep memory strictly bounded
		for k, b := range l.buckets {
			if now.Sub(b.windowStart) > window*2 {
				delete(l.buckets, k)
			}
		}
	}
	b, ok := l.buckets[key]
	if !ok || now.Sub(b.windowStart) >= window {
		l.buckets[key] = &rateBucket{windowStart: now, count: 1}
		return true
	}
	if b.count >= limit {
		return false
	}
	b.count++
	return true
}

func (l *fixedWindowLimiter) blocked(key string, limit int, window time.Duration, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	return b != nil && now.Sub(b.windowStart) < window && b.count >= limit
}

// clientIPFromRequest returns the address appended by Cloud Run's front end, which is
// always the LAST X-Forwarded-For entry. Earlier entries are supplied by the caller and
// must never be trusted for rate limiting. Placing another proxy in front of Cloud Run
// would require choosing a different trusted position.
func clientIPFromRequest(r *http.Request) string {
	if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
		parts := strings.Split(values[len(values)-1], ",")
		if ip, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
			ip = ip.Unmap()
			if ip.Is6() {
				// One IPv6 customer usually controls a whole /64.
				if p, err := ip.WithZone("").Prefix(64); err == nil {
					return p.String()
				}
			}
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func setNoStoreGuestHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func hasForbiddenQueryToken(r *http.Request) bool {
	q := r.URL.Query()
	for _, k := range []string{"pollToken", "token", "ticket", "verifyCode", "code"} {
		if q.Has(k) {
			return true
		}
	}
	return false
}

func (s *Server) registerV12Routes() {
	s.registerV13Routes()
	// Embedded zero-dependency guest Clash web app (/invite)
	webguest.RegisterRoutes(s.mux)

	// Owner V1.2 management endpoints (strictly authenticated with paired admin device JWT)
	s.mux.HandleFunc("POST /api/v1/members/invites/{inviteId}/cancel", s.withDeviceAuth(s.handleCancelInvite))
	s.mux.HandleFunc("GET /api/v2/guest-requests", s.withDeviceAuth(s.handleListGuestRequests))
	s.mux.HandleFunc("POST /api/v2/guest-requests/{requestId}/approve", s.withDeviceAuth(s.handleApproveGuestRequestV12))
	s.mux.HandleFunc("POST /api/v2/guest-requests/{requestId}/reject", s.withDeviceAuth(s.handleRejectGuestRequestV12))
	s.mux.HandleFunc("POST /api/v2/guest-requests/{requestId}/retry-node", s.withDeviceAuth(s.handleRetryWebApplicationNode))
	s.mux.HandleFunc("PUT /api/v1/settings/web-clash", s.withDeviceAuth(s.handleToggleWebClash))

	// Guest V2 endpoints (zero admin privileges; header-only X-Poll-Token; rate-limited; no-store)
	s.mux.HandleFunc("POST /guest/v2/preview", s.handleGuestV2Preview)
	s.mux.HandleFunc("POST /guest/v2/applications", s.handleGuestV2SubmitApplication)
	s.mux.HandleFunc("GET /guest/v2/applications/{applicationId}", s.handleGuestV2Poll)
	s.mux.HandleFunc("POST /guest/v2/applications/{applicationId}/prepare", s.handleGuestV2Prepare)
	s.mux.HandleFunc("POST /guest/v2/applications/{applicationId}/cancel", s.handleGuestV2Cancel)
	s.mux.HandleFunc("POST /guest/v2/applications/{applicationId}/delivery-event", s.handleGuestV2DeliveryEvent)
}

func (s *Server) handleCancelInvite(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	inviteID := r.PathValue("inviteId")
	if err := s.members.CancelInvite(r.Context(), claims.OwnerID, inviteID); err != nil {
		writeError(w, http.StatusBadRequest, "INVITE_CANCEL_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleToggleWebClash(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	var req apiv1.WebClashToggleRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "请求体格式无效")
		return
	}
	if err := s.members.SetWebClashEnabled(r.Context(), claims.OwnerID, req.Enabled); err != nil {
		writeError(w, http.StatusInternalServerError, "TOGGLE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": s.members.IsWebClashEnabled(r.Context(), claims.OwnerID)})
}

func (s *Server) handleApproveGuestRequestV12(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	reqID := r.PathValue("requestId")
	var req apiv1.ApproveGuestRequestV12
	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if len(strings.TrimSpace(string(bodyBytes))) > 0 {
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "审批参数格式无效")
			return
		}
	}
	res, err := s.members.ApproveGuestRequestV12(r.Context(), claims.OwnerID, reqID, "device:"+claims.DeviceID, req)
	if err != nil {
		s.writeApproveError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) writeApproveError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "申请不存在或成员已删除")
	case errors.Is(err, engine.ErrUpgradeRequired):
		writeError(w, http.StatusUpgradeRequired, "UPGRADE_REQUIRED", err.Error())
	case errors.Is(err, engine.ErrVerifyConfirmReq):
		writeError(w, http.StatusPreconditionRequired, "VERIFY_CONFIRM_REQUIRED", err.Error())
	case errors.Is(err, engine.ErrPermissionChanged):
		writeError(w, http.StatusConflict, "PERMISSION_CHANGED", err.Error())
	case errors.Is(err, engine.ErrRequestConflict):
		writeError(w, http.StatusConflict, "REQUEST_CONFLICT", err.Error())
	case errors.Is(err, engine.ErrDeviceLimitExceeded):
		writeError(w, http.StatusConflict, "DEVICE_LIMIT_EXCEEDED", "设备名额已满，请先撤销旧设备后再批准")
	case errors.Is(err, engine.ErrMemberBlacklisted):
		writeError(w, http.StatusForbidden, "MEMBER_BLACKLISTED", "该成员已在黑名单中")
	default:
		writeError(w, http.StatusBadRequest, "APPROVE_FAILED", err.Error())
	}
}

func (s *Server) handleRejectGuestRequestV12(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	reqID := r.PathValue("requestId")
	var req apiv1.RejectGuestRequestV12
	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if len(strings.TrimSpace(string(bodyBytes))) > 0 {
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "拒绝参数格式无效")
			return
		}
	}
	updated, err := s.members.RejectGuestRequestV12(r.Context(), claims.OwnerID, reqID, "device:"+claims.DeviceID, req)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "REQUEST_NOT_FOUND", "申请不存在")
		case errors.Is(err, store.ErrWebAlreadyApproved):
			writeError(w, http.StatusConflict, "ALREADY_APPROVED", err.Error())
		case errors.Is(err, store.ErrVersionConflict):
			writeError(w, http.StatusConflict, "VERSION_CONFLICT", "申请状态已更新，请刷新后重试")
		default:
			writeError(w, http.StatusBadRequest, "REJECT_FAILED", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"requestId":      updated.RequestID,
		"status":         updated.Status,
		"requestVersion": updated.RequestVersion,
	})
}

func (s *Server) handleRetryWebApplicationNode(w http.ResponseWriter, r *http.Request, claims auth.DeviceClaims) {
	reqID := r.PathValue("requestId")
	var req apiv1.RetryDeviceNodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "请求参数格式无效")
		return
	}
	res, err := s.members.RetryWebApplicationNode(r.Context(), claims.OwnerID, reqID, req.NodeKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "RETRY_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- Guest V2 Public / Session Handlers ---

func (s *Server) checkGuestRateLimit(w http.ResponseWriter, r *http.Request, scopeKey string, perIP, perKey int) bool {
	now := s.nowFunc()
	ip := clientIPFromRequest(r)
	if !s.guestLimiter.Allow("ip:"+ip, perIP, time.Minute, now) ||
		(scopeKey != "" && !s.guestLimiter.Allow("key:"+scopeKey, perKey, time.Minute, now)) {
		w.Header().Set("Retry-After", "6")
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "请求过于频繁，请稍后自动重试")
		return false
	}
	return true
}

func (s *Server) handleGuestV2Preview(w http.ResponseWriter, r *http.Request) {
	setNoStoreGuestHeaders(w)
	if hasForbiddenQueryToken(r) {
		writeError(w, http.StatusBadRequest, "FORBIDDEN_QUERY_SECRET", "禁止在网址参数中传递票据")
		return
	}
	var req apiv1.GuestV2PreviewRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "邀请参数无效")
		return
	}
	ticketScope := ""
	if t := strings.TrimSpace(req.Ticket); t != "" {
		ticketScope = "pv:" + auth.HashSecret(t)[:16]
	}
	if !s.checkGuestRateLimit(w, r, ticketScope, 60, 30) {
		return
	}
	resp, err := s.members.PreviewWebClashTicket(r.Context(), req.Ticket, r.Host)
	if err != nil {
		// Unified error hides whether member/ticket ever existed (PRD §5)
		writeError(w, http.StatusNotFound, "INVITE_UNAVAILABLE", store.ErrWebTicketUnavailable.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGuestV2SubmitApplication(w http.ResponseWriter, r *http.Request) {
	setNoStoreGuestHeaders(w)
	if hasForbiddenQueryToken(r) {
		writeError(w, http.StatusBadRequest, "FORBIDDEN_QUERY_SECRET", "禁止在网址参数中传递票据")
		return
	}
	var req apiv1.GuestV2ApplicationRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_JSON", "申请内容无效")
		return
	}
	ticketScope := ""
	if t := strings.TrimSpace(req.Ticket); t != "" {
		ticketScope = "sub:" + auth.HashSecret(t)[:16]
	}
	if !s.checkGuestRateLimit(w, r, ticketScope, 30, 15) {
		return
	}
	resp, err := s.members.SubmitWebClashApplication(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrWebTicketUnavailable):
			writeError(w, http.StatusForbidden, "INVITE_UNAVAILABLE", store.ErrWebTicketUnavailable.Error())
		case errors.Is(err, store.ErrWebDeviceLimit):
			writeError(w, http.StatusConflict, "DEVICE_LIMIT_EXCEEDED", err.Error())
		case errors.Is(err, store.ErrWebPermissionChanged):
			writeError(w, http.StatusConflict, "PERMISSION_CHANGED", err.Error())
		case errors.Is(err, store.ErrWebDuplicatePubKey):
			writeError(w, http.StatusConflict, "DUPLICATE_PUBLIC_KEY", err.Error())
		default:
			writeError(w, http.StatusBadRequest, "APPLICATION_DENIED", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleGuestV2Poll(w http.ResponseWriter, r *http.Request) {
	setNoStoreGuestHeaders(w)
	if hasForbiddenQueryToken(r) {
		writeError(w, http.StatusBadRequest, "FORBIDDEN_QUERY_SECRET", "禁止在网址参数中传递会话令牌")
		return
	}
	appID := r.PathValue("applicationId")
	pollToken := strings.TrimSpace(r.Header.Get("X-Poll-Token"))
	if pollToken == "" {
		writeError(w, http.StatusUnauthorized, "POLL_TOKEN_REQUIRED", "缺少会话凭据")
		return
	}
	if !s.checkGuestRateLimit(w, r, "poll:"+appID, 120, 60) {
		return
	}
	resp, err := s.members.PollWebClashApplication(r.Context(), appID, pollToken)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "APPLICATION_NOT_FOUND", "申请记录不存在或已失效")
			return
		}
		writeError(w, http.StatusUnauthorized, "POLL_DENIED", "会话凭据无效")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGuestV2Prepare(w http.ResponseWriter, r *http.Request) {
	setNoStoreGuestHeaders(w)
	if hasForbiddenQueryToken(r) {
		writeError(w, http.StatusBadRequest, "FORBIDDEN_QUERY_SECRET", "禁止在网址参数中传递会话令牌")
		return
	}
	appID := r.PathValue("applicationId")
	pollToken := strings.TrimSpace(r.Header.Get("X-Poll-Token"))
	if pollToken == "" {
		writeError(w, http.StatusUnauthorized, "POLL_TOKEN_REQUIRED", "缺少会话凭据")
		return
	}
	if !s.checkGuestRateLimit(w, r, "prep:"+appID, 60, 20) {
		return
	}
	var req apiv1.GuestV2PrepareRequest
	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 32<<10))
	if len(strings.TrimSpace(string(bodyBytes))) > 0 {
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "请求参数格式无效")
			return
		}
	}
	resp, err := s.members.PrepareWebClashDelivery(r.Context(), appID, pollToken, req)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "APPLICATION_NOT_FOUND", "申请记录不存在")
		case errors.Is(err, auth.ErrUnauthenticated):
			writeError(w, http.StatusUnauthorized, "POLL_DENIED", "会话凭据无效")
		case errors.Is(err, auth.ErrDeviceRevoked):
			writeError(w, http.StatusForbidden, "DEVICE_REVOKED", "该设备授权已撤销或失效，请联系机主")
		case errors.Is(err, engine.ErrDeliveryExpired):
			writeError(w, http.StatusGone, "DELIVERY_EXPIRED", err.Error())
		case errors.Is(err, engine.ErrRequestConflict):
			writeError(w, http.StatusConflict, "STATE_CONFLICT", err.Error())
		case errors.Is(err, engine.ErrNoReadyNodes):
			writeError(w, http.StatusConflict, "NODES_NOT_READY", err.Error())
		default:
			writeError(w, http.StatusBadRequest, "PREPARE_FAILED", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGuestV2Cancel(w http.ResponseWriter, r *http.Request) {
	setNoStoreGuestHeaders(w)
	if hasForbiddenQueryToken(r) {
		writeError(w, http.StatusBadRequest, "FORBIDDEN_QUERY_SECRET", "禁止在网址参数中传递会话令牌")
		return
	}
	appID := r.PathValue("applicationId")
	pollToken := strings.TrimSpace(r.Header.Get("X-Poll-Token"))
	if pollToken == "" {
		writeError(w, http.StatusUnauthorized, "POLL_TOKEN_REQUIRED", "缺少会话凭据")
		return
	}
	if err := s.members.CancelWebClashApplication(r.Context(), appID, pollToken); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "APPLICATION_NOT_FOUND", "申请不存在")
		case errors.Is(err, auth.ErrUnauthenticated), errors.Is(err, store.ErrUnauthorized):
			writeError(w, http.StatusUnauthorized, "POLL_DENIED", "会话凭据无效")
		default:
			writeError(w, http.StatusConflict, "CANCEL_DENIED", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cancelled"})
}

func (s *Server) handleGuestV2DeliveryEvent(w http.ResponseWriter, r *http.Request) {
	setNoStoreGuestHeaders(w)
	if hasForbiddenQueryToken(r) {
		writeError(w, http.StatusBadRequest, "FORBIDDEN_QUERY_SECRET", "禁止在网址参数中传递会话令牌")
		return
	}
	appID := r.PathValue("applicationId")
	pollToken := strings.TrimSpace(r.Header.Get("X-Poll-Token"))
	if pollToken == "" {
		writeError(w, http.StatusUnauthorized, "POLL_TOKEN_REQUIRED", "缺少会话凭据")
		return
	}
	var req apiv1.GuestV2DeliveryEventRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req)
	if err := s.members.RecordWebClashDeliveryEvent(r.Context(), appID, pollToken, req); err != nil {
		writeError(w, http.StatusUnauthorized, "EVENT_DENIED", "会话凭据无效")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}
