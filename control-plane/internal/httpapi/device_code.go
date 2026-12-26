package httpapi

import (
	"crypto/hmac"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/engine"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	api "github.com/misslsf/misslsf/pkg/api/v1"
)

func (s *Server) registerV13Routes() {
	for _, path := range []string{"POST /api/v3/device-codes", "GET /api/v3/device-codes", "GET /api/v3/device-codes/{id}", "POST /api/v3/device-codes/{id}/revoke"} {
		s.mux.HandleFunc(path, s.withDeviceAuth(s.manageCode))
	}
	for _, path := range []string{"POST /join/v3/preview", "POST /join/v3/redeem", "GET /join/v3/jobs/{id}", "POST /join/v3/jobs/{id}/prepare", "POST /join/v3/jobs/{id}/events"} {
		s.mux.HandleFunc(path, s.join)
	}
}

func readCode(w http.ResponseWriter, r *http.Request, out any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	d.DisallowUnknownFields()
	return d.Decode(out) == nil && d.Decode(new(any)) == io.EOF
}

func (s *Server) manageCode(w http.ResponseWriter, r *http.Request, c auth.DeviceClaims) {
	setNoStoreGuestHeaders(w)
	ctx := r.Context()
	id := r.PathValue("id")
	if id != "" && (!strings.HasPrefix(id, "dc_") || strings.Contains(id, "/")) {
		writeError(w, 400, "INVALID", "邀请编号无效")
		return
	}
	if r.Method == "GET" {
		if id != "" {
			i, err := s.repo.GetInviteByID(ctx, c.OwnerID, id)
			if err != nil || i.Mode != api.DeviceCodeV3 {
				writeError(w, 404, "UNKNOWN", "未找到邀请")
				return
			}
			writeJSON(w, 200, s.members.CodeInfo(ctx, i, s.publicEndpoint))
			return
		}
		all, err := s.repo.ListInvites(ctx, c.OwnerID)
		if err != nil {
			writeError(w, 503, "UNAVAILABLE", "读取失败")
			return
		}
		rows := []api.DeviceCodeDTO{}
		for _, i := range all {
			if i.Mode == api.DeviceCodeV3 && s.nowFunc().Sub(i.CreatedAt) < time.Hour {
				rows = append(rows, s.members.CodeInfo(ctx, i, s.publicEndpoint))
			}
		}
		writeJSON(w, 200, map[string]any{"items": rows})
		return
	}
	if id != "" {
		dev, err := s.members.RevokeCode(ctx, c.OwnerID, id)
		if errors.Is(err, engine.ErrConsumed) {
			writeJSON(w, 409, map[string]string{"deviceId": dev, "message": err.Error()})
			return
		}
		if err != nil {
			writeError(w, 400, "UNKNOWN", "作废失败，请刷新状态")
			return
		}
		writeJSON(w, 200, map[string]string{"status": "revoked"})
		return
	}
	var req api.IssueDeviceCode
	if !readCode(w, r, &req) || strings.Contains(req.ReplaceID, "/") || !strings.HasPrefix(s.publicEndpoint, "https://") {
		writeError(w, 400, "INVALID", "请检查发码参数与 HTTPS 地址")
		return
	}
	raw, err := engine.NewShortCode()
	if err != nil {
		writeError(w, 503, "UNAVAILABLE", "暂时无法发码")
		return
	}
	i, err := s.members.IssueCode(ctx, c.OwnerID, s.authSvc.DeviceMAC("code", raw), raw[8:], req)
	if err != nil {
		msg := "请核对成员状态、额度、节点与使用期限"
		switch err {
		case engine.ErrRevocationPending, engine.ErrOwnerIdentity, engine.ErrCodeNode, engine.ErrConsumed, store.ErrWebDeviceLimit, store.ErrWebPermissionChanged, engine.ErrWebClashDisabled:
			msg = err.Error()
		}
		writeError(w, 409, "ISSUE_FAILED", msg)
		return
	}
	out := s.members.CodeInfo(ctx, i, s.publicEndpoint)
	out.Code = raw[:4] + "-" + raw[4:8] + "-" + raw[8:]
	writeJSON(w, 200, out)
}

func (s *Server) join(w http.ResponseWriter, r *http.Request) {
	setNoStoreGuestHeaders(w)
	ctx := r.Context()
	now := s.nowFunc()
	id := r.PathValue("id")
	phase := strings.TrimPrefix(r.URL.Path, "/join/v3/")
	limit := 20
	if id != "" {
		phase = "progress"
		limit = 120
	}
	ip := clientIPFromRequest(r)
	throttle := func() { w.Header().Set("Retry-After", "60"); writeError(w, 429, "WAIT", "请稍后重试") }
	allow := func(key string, n int) bool { return s.guestLimiter.Allow("v3:"+phase+":"+key, n, time.Minute, now) }
	if !allow("ip:"+ip, limit) || !allow("service", limit*30) {
		throttle()
		return
	}
	if id == "" && s.guestLimiter.blocked("v3:"+phase+":failure:"+ip, 8, time.Minute, now) {
		throttle()
		return
	}
	session := r.Header.Get("X-Join-Session")
	fail := func() {
		if !allow("failure:"+ip, 8) {
			throttle()
			return
		}
		writeError(w, 400, "INVALID", engine.ErrCode.Error())
	}
	if r.URL.RawQuery != "" || len(session) != 64 || strings.ContainsAny(session, " \r\n") || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		fail()
		return
	}
	if id != "" {
		action := ""
		if r.Method == "POST" {
			var empty struct{}
			if !readCode(w, r, &empty) {
				fail()
				return
			}
			action = "prepare"
			if strings.HasSuffix(r.URL.Path, "/events") {
				action = "download"
			}
		}
		p, f, err := s.members.DeviceJob(ctx, id, session, action)
		switch {
		case errors.Is(err, engine.ErrNoReadyNodes):
			writeError(w, 409, "WAIT", "请等待节点回读")
		case errors.Is(err, engine.ErrDeliveryExpired) || errors.Is(err, store.ErrNotFound):
			writeError(w, 410, "CLOSED", "领取已结束，请联系机主")
		case err != nil:
			writeError(w, 503, "RETRY", "请稍后重试")
		case action == "prepare":
			writeJSON(w, 200, f)
		case action == "download":
			w.WriteHeader(204)
		default:
			writeJSON(w, 200, p)
		}
		return
	}
	var req api.RedeemDeviceCode
	if !readCode(w, r, &req) {
		fail()
		return
	}
	raw := engine.NormalizeCode(req.Code)
	if raw == "" {
		fail()
		return
	}
	digest := s.authSvc.DeviceMAC("code", raw)
	i, err := s.repo.GetInviteByTicketHash(ctx, digest)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, 503, "RETRY", "请稍后重试")
		return
	}
	if err != nil || i.Mode != api.DeviceCodeV3 || !s.members.IsWebClashEnabled(ctx, i.OwnerID) {
		fail()
		return
	}
	if !allow("owner:"+i.OwnerID, limit*10) {
		throttle()
		return
	}
	proof := func(until string) string { return s.authSvc.DeviceMAC("preview", digest+"|"+session+"|"+until) }
	if phase == "preview" {
		out, err := s.members.PreviewCode(ctx, i)
		if err != nil {
			fail()
			return
		}
		until := strconv.FormatInt(now.Add(90*time.Second).Unix(), 10)
		out.Preview = until + "." + proof(until)
		writeJSON(w, 200, out)
		return
	}
	until, mac, ok := strings.Cut(req.Preview, ".")
	t, err := strconv.ParseInt(until, 10, 64)
	if !ok || err != nil || !hmac.Equal([]byte(mac), []byte(proof(until))) {
		fail()
		return
	}
	job, err := s.members.RedeemCode(ctx, i, req, session, now.Unix() < t)
	if err != nil {
		if errors.Is(err, engine.ErrRevocationPending) ||
			errors.Is(err, engine.ErrCode) ||
			errors.Is(err, engine.ErrOwnerIdentity) ||
			errors.Is(err, engine.ErrCodeNode) ||
			errors.Is(err, store.ErrWebPermissionChanged) ||
			errors.Is(err, store.ErrWebDeviceLimit) ||
			errors.Is(err, engine.ErrNodeNotAllowed) {
			fail()
		} else {
			writeError(w, 503, "RETRY", "请稍后重试")
		}
		return
	}
	writeJSON(w, 200, map[string]string{"jobId": job})
}
