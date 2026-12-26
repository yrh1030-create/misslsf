package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
	"google.golang.org/api/idtoken"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrDeviceRevoked   = errors.New("device credentials have been revoked")
	ErrTokenExpired    = errors.New("token expired")
	ErrForbidden       = errors.New("forbidden")
)

const (
	AccessTokenTTL  = 1 * time.Hour
	RefreshGraceTTL = 60 * time.Second
	JWTClockSkewSec = 30
	PairingCodeTTL  = 5 * time.Minute
	AgentClockSkew  = 5 * time.Minute
)

// DeviceClaims represents verified mobile client identity bound to a single owner tenancy.
type DeviceClaims struct {
	OwnerID   string `json:"oid"`
	DeviceID  string `json:"did"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	TokenType string `json:"typ"` // "access"
}

// OIDCVerifier validates Cloud Scheduler Google-signed OIDC ID tokens.
type OIDCVerifier interface {
	Verify(ctx context.Context, rawToken, expectedAudience, expectedEmail string) error
}

type GoogleOIDCVerifier struct{}

func (GoogleOIDCVerifier) Verify(ctx context.Context, rawToken, expectedAudience, expectedEmail string) error {
	payload, err := idtoken.Validate(ctx, rawToken, expectedAudience)
	if err != nil {
		return fmt.Errorf("invalid OIDC token: %w", err)
	}
	email, _ := payload.Claims["email"].(string)
	verified, _ := payload.Claims["email_verified"].(bool)
	if !verified || (expectedEmail != "" && !strings.EqualFold(email, expectedEmail)) {
		return fmt.Errorf("OIDC email %q unauthorized", email)
	}
	return nil
}

// Service manages device pairing, short-lived JWTs, revocable refresh tokens,
// Ed25519 Node Agent request signing, and Cloud Scheduler OIDC verification.
type Service struct {
	repo              store.Repository
	signingKey        []byte
	schedulerAudience string
	schedulerEmail    string
	oidcVerifier      OIDCVerifier
	nowFunc           func() time.Time
}

func NewService(repo store.Repository, signingKey []byte, schedulerAudience, schedulerEmail string) *Service {
	key := make([]byte, len(signingKey))
	copy(key, signingKey)
	if len(key) < 32 {
		sum := sha256.Sum256(key)
		key = sum[:]
	}
	return &Service{
		repo:              repo,
		signingKey:        key,
		schedulerAudience: schedulerAudience,
		schedulerEmail:    schedulerEmail,
		oidcVerifier:      GoogleOIDCVerifier{},
		nowFunc:           func() time.Time { return time.Now().UTC() },
	}
}

func (s *Service) WithClock(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

func (s *Service) WithOIDCVerifier(v OIDCVerifier) {
	if v != nil {
		s.oidcVerifier = v
	}
}

// RandomHex generates n random bytes encoded as lowercase hex.
func RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// HashSecret hashes a refresh token or credential for storage (never store plaintext).
func HashSecret(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// CreatePairingSession creates a 5-minute single-use pairing code without exposing any cloud key.
func (s *Service) CreatePairingSession(ctx context.Context, ownerID, projectID, endpoint string) (store.PairingSession, error) {
	now := s.nowFunc()
	// 256-bit random token formatted cleanly for QR and manual fallback
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return store.PairingSession{}, err
	}
	code := strings.ToUpper(base64.RawURLEncoding.EncodeToString(raw))
	sess := store.PairingSession{
		Code:      code,
		OwnerID:   ownerID,
		ProjectID: projectID,
		Endpoint:  strings.TrimRight(endpoint, "/"),
		ExpiresAt: now.Add(PairingCodeTTL),
		CreatedAt: now,
	}
	if err := s.repo.SavePairingSession(ctx, sess); err != nil {
		return store.PairingSession{}, err
	}
	return sess, nil
}

// CompletePairing consumes a one-time pairing code and registers a revocable mobile device.
func (s *Service) CompletePairing(ctx context.Context, code, deviceName, devicePublicKey, platform string) (store.PairedDevice, string, string, time.Time, error) {
	now := s.nowFunc()
	code = strings.TrimSpace(code)
	if code == "" || strings.TrimSpace(deviceName) == "" {
		return store.PairedDevice{}, "", "", time.Time{}, ErrUnauthenticated
	}

	sess, err := s.repo.ConsumePairingSession(ctx, code, now)
	if err != nil {
		_ = s.repo.IncrementPairingFailure(ctx, code)
		return store.PairedDevice{}, "", "", time.Time{}, ErrUnauthenticated
	}

	devID := "dev_" + RandomHex(12)
	refreshRaw := "rt_" + RandomHex(32)
	if platform == "" {
		platform = "android"
	}
	dev := store.PairedDevice{
		DeviceID:         devID,
		OwnerID:          sess.OwnerID,
		DeviceName:       strings.TrimSpace(deviceName),
		DevicePublicKey:  strings.TrimSpace(devicePublicKey),
		Platform:         platform,
		RefreshTokenHash: HashSecret(refreshRaw),
		Permissions:      []string{"metrics:read", "policy:write", "power:operate", "member:manage"},
		Revoked:          false,
		PairedAt:         now,
		LastSeenAt:       now,
	}
	if err := s.repo.SaveDevice(ctx, dev); err != nil {
		return store.PairedDevice{}, "", "", time.Time{}, err
	}
	_ = s.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + RandomHex(10),
		OwnerID:      sess.OwnerID,
		TimestampUtc: now,
		Category:     "auth",
		Severity:     "info",
		Action:       "device_paired",
		Result:       "succeeded",
		Message:      fmt.Sprintf("新设备已配对：%s (%s)", dev.DeviceName, dev.Platform),
	})

	access, exp, err := s.signAccessToken(sess.OwnerID, devID, now)
	if err != nil {
		return store.PairedDevice{}, "", "", time.Time{}, err
	}
	return dev, access, refreshRaw, exp, nil
}

// RefreshTokens rotates the refresh token and issues a fresh access token.
// A 60-second grace window on PreviousRefreshTokenHash prevents accidental lockouts
// from concurrent mobile requests or dropped responses, while revoked devices are rejected immediately.
func (s *Service) RefreshTokens(ctx context.Context, deviceID, refreshToken string) (string, string, time.Time, error) {
	now := s.nowFunc()
	presentedHash := HashSecret(refreshToken)
	newRefresh := "rt_" + RandomHex(32)
	newHash := HashSecret(newRefresh)
	// Validate and rotate in one transaction so a concurrent revocation always wins.
	dev, err := s.repo.UpdateDevice(ctx, deviceID, func(d *store.PairedDevice) error {
		if d.Revoked {
			return ErrDeviceRevoked
		}
		matchesCurrent := hmac.Equal([]byte(d.RefreshTokenHash), []byte(presentedHash))
		matchesGrace := d.PreviousRefreshTokenHash != "" &&
			now.Before(d.PreviousRefreshGraceUntil) &&
			hmac.Equal([]byte(d.PreviousRefreshTokenHash), []byte(presentedHash))
		if !matchesCurrent && !matchesGrace {
			return ErrUnauthenticated
		}
		if matchesCurrent {
			d.PreviousRefreshTokenHash = d.RefreshTokenHash
			d.PreviousRefreshGraceUntil = now.Add(RefreshGraceTTL)
		}
		d.RefreshTokenHash = newHash
		d.LastSeenAt = now
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return "", "", time.Time{}, ErrUnauthenticated
	}
	if err != nil {
		return "", "", time.Time{}, err
	}
	access, exp, err := s.signAccessToken(dev.OwnerID, dev.DeviceID, now)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return access, newRefresh, exp, nil
}

// RevokeDevice permanently invalidates a paired mobile device immediately.
func (s *Service) RevokeDevice(ctx context.Context, ownerID, targetDeviceID, actorDeviceID string) error {
	now := s.nowFunc()
	dev, err := s.repo.UpdateDevice(ctx, targetDeviceID, func(d *store.PairedDevice) error {
		if d.OwnerID != ownerID {
			return ErrForbidden
		}
		d.Revoked = true
		d.RevokedAt = now
		d.RefreshTokenHash = ""
		d.PreviousRefreshTokenHash = ""
		d.PreviousRefreshGraceUntil = time.Time{}
		return nil
	})
	if errors.Is(err, ErrForbidden) {
		_ = s.repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      "ev_" + RandomHex(10),
			OwnerID:      ownerID,
			TimestampUtc: now,
			Category:     "security",
			Severity:     "critical",
			Action:       "cross_account_device_revoke_blocked",
			Result:       "denied",
			Message:      "拦截跨账户撤销设备请求",
		})
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	_ = s.repo.AppendAuditEvent(ctx, store.AuditEvent{
		EventID:      "ev_" + RandomHex(10),
		OwnerID:      ownerID,
		TimestampUtc: now,
		Category:     "auth",
		Severity:     "warning",
		Action:       "device_revoked",
		Result:       "succeeded",
		Message:      fmt.Sprintf("设备已撤销访问权限：%s (操作设备 %s)", dev.DeviceName, actorDeviceID),
	})
	return nil
}

// AuthenticateDevice validates the Bearer JWT AND verifies the device is not revoked in store.
// OwnerID is strictly derived from the verified Device record, never from client input.
func (s *Service) AuthenticateDevice(ctx context.Context, authHeader string) (DeviceClaims, store.PairedDevice, error) {
	raw, ok := extractBearer(authHeader)
	if !ok {
		return DeviceClaims{}, store.PairedDevice{}, ErrUnauthenticated
	}
	claims, err := s.verifyAccessToken(raw, s.nowFunc())
	if err != nil {
		return DeviceClaims{}, store.PairedDevice{}, err
	}
	dev, err := s.repo.GetDevice(ctx, claims.DeviceID)
	if err != nil {
		return DeviceClaims{}, store.PairedDevice{}, ErrUnauthenticated
	}
	if dev.Revoked || dev.OwnerID != claims.OwnerID {
		return DeviceClaims{}, store.PairedDevice{}, ErrDeviceRevoked
	}
	return claims, dev, nil
}

// AuthenticateNodeAgent verifies Ed25519 signed requests from a Debian node-agent.
// Signed payload: METHOD + "\n" + PATH + "\n" + TIMESTAMP_UNIX + "\n" + SHA256_HEX(BODY).
func (s *Service) AuthenticateNodeAgent(ctx context.Context, r *http.Request, rawBody []byte) (store.NodeAgent, error) {
	agentID := strings.TrimSpace(r.Header.Get("X-Misslsf-Agent-Id"))
	tsStr := strings.TrimSpace(r.Header.Get("X-Misslsf-Timestamp"))
	sigB64 := strings.TrimSpace(r.Header.Get("X-Misslsf-Signature"))
	if agentID == "" || tsStr == "" || sigB64 == "" {
		return store.NodeAgent{}, ErrUnauthenticated
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return store.NodeAgent{}, ErrUnauthenticated
	}
	now := s.nowFunc()
	reqTime := time.Unix(ts, 0).UTC()
	if diff := now.Sub(reqTime); diff > AgentClockSkew || diff < -AgentClockSkew {
		return store.NodeAgent{}, ErrTokenExpired
	}

	ag, err := s.repo.GetNodeAgent(ctx, agentID)
	if err != nil || ag.Revoked {
		return store.NodeAgent{}, ErrUnauthenticated
	}
	pubRaw, err := base64.StdEncoding.DecodeString(ag.AgentPublicKey)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return store.NodeAgent{}, ErrUnauthenticated
	}
	sigRaw, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sigRaw) != ed25519.SignatureSize {
		return store.NodeAgent{}, ErrUnauthenticated
	}

	payload := BuildAgentSigningPayload(r.Method, r.URL.Path, tsStr, rawBody)
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), payload, sigRaw) {
		return store.NodeAgent{}, ErrUnauthenticated
	}
	return ag, nil
}

// DeviceMAC separates short-lived device invitations from administrator tokens.
func (s *Service) DeviceMAC(purpose, value string) string {
	mac := hmac.New(sha256.New, s.signingKey)
	mac.Write([]byte("misslsf/device/v3/" + purpose + "\x00" + value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func BuildAgentSigningPayload(method, path, timestampUnix string, body []byte) []byte {
	bodyHash := sha256.Sum256(body)
	return []byte(fmt.Sprintf("%s\n%s\n%s\n%s",
		strings.ToUpper(method),
		path,
		timestampUnix,
		hex.EncodeToString(bodyHash[:]),
	))
}

// AuthenticateScheduler validates Google OIDC ID tokens on /internal/v1/* endpoints.
func (s *Service) AuthenticateScheduler(ctx context.Context, authHeader string) error {
	raw, ok := extractBearer(authHeader)
	if !ok {
		return ErrUnauthenticated
	}
	return s.oidcVerifier.Verify(ctx, raw, s.schedulerAudience, s.schedulerEmail)
}

func extractBearer(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", false
	}
	return strings.TrimSpace(parts[1]), true
}

func (s *Service) signAccessToken(ownerID, deviceID string, now time.Time) (string, time.Time, error) {
	exp := now.Add(AccessTokenTTL)
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims := DeviceClaims{
		OwnerID:   ownerID,
		DeviceID:  deviceID,
		IssuedAt:  now.Unix(),
		ExpiresAt: exp.Unix(),
		TokenType: "access",
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, err
	}
	pld := base64.RawURLEncoding.EncodeToString(cb)
	signingInput := hdr + "." + pld
	mac := hmac.New(sha256.New, s.signingKey)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, exp, nil
}

func (s *Service) verifyAccessToken(raw string, now time.Time) (DeviceClaims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return DeviceClaims{}, ErrUnauthenticated
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, s.signingKey)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(expectedSig, gotSig) {
		return DeviceClaims{}, ErrUnauthenticated
	}
	cb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return DeviceClaims{}, ErrUnauthenticated
	}
	var claims DeviceClaims
	if err := json.Unmarshal(cb, &claims); err != nil {
		return DeviceClaims{}, ErrUnauthenticated
	}
	if claims.TokenType != "access" || claims.OwnerID == "" || claims.DeviceID == "" {
		return DeviceClaims{}, ErrUnauthenticated
	}
	if now.Unix() >= claims.ExpiresAt+JWTClockSkewSec {
		return DeviceClaims{}, ErrTokenExpired
	}
	return claims, nil
}
