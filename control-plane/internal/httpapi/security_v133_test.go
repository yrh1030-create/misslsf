package httpapi_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
)

func TestRevocationSurvivesConcurrentRefresh(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 200; i++ {
		repo := memstore.New()
		svc := auth.NewService(repo, []byte("test-signing-key-32-bytes-long!!"), "aud", "")
		if err := repo.SaveDevice(ctx, store.PairedDevice{DeviceID: "d", OwnerID: "o", RefreshTokenHash: auth.HashSecret("rt")}); err != nil {
			t.Fatal(err)
		}
		start, done := make(chan struct{}), make(chan error, 1)
		go func() {
			<-start
			_, _, _, err := svc.RefreshTokens(ctx, "d", "rt")
			done <- err
		}()
		close(start)
		if err := svc.RevokeDevice(ctx, "o", "d", "admin"); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil && !errors.Is(err, auth.ErrDeviceRevoked) {
			t.Fatal(err)
		}
		if dev, _ := repo.GetDevice(ctx, "d"); !dev.Revoked || dev.RefreshTokenHash != "" {
			t.Fatal("revocation was overwritten")
		}
	}
}

func TestRevokeChecksOwnerInTransaction(t *testing.T) {
	ctx := context.Background()
	repo := memstore.New()
	svc := auth.NewService(repo, []byte("test-signing-key-32-bytes-long!!"), "aud", "")
	_ = repo.SaveDevice(ctx, store.PairedDevice{DeviceID: "d", OwnerID: "o"})
	if err := svc.RevokeDevice(ctx, "other", "d", "x"); !errors.Is(err, auth.ErrForbidden) {
		t.Fatal(err)
	}
	if err := svc.RevokeDevice(ctx, "o", "missing", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if dev, _ := repo.GetDevice(ctx, "d"); dev.Revoked {
		t.Fatal("foreign device revoked")
	}
}

func post(h http.Handler, path, forwarded, body string) int {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("X-Forwarded-For", forwarded)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestForgedForwardedForCannotBypassLimit(t *testing.T) {
	h := newHarness(t, "owner133", "proj")
	const path = "/api/v1/auth/pair"
	for i := 0; i < 20; i++ {
		if code := post(h.srv.Handler(), path, fmt.Sprintf("198.51.100.%d, 203.0.113.9", i), `{}`); code != http.StatusUnauthorized {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code := post(h.srv.Handler(), path, "192.0.2.77, 203.0.113.9", `{}`); code != http.StatusTooManyRequests {
		t.Fatalf("forged header bypassed limit: %d", code)
	}
	if code := post(h.srv.Handler(), path, "203.0.113.10", `{}`); code != http.StatusUnauthorized {
		t.Fatalf("another client was limited: %d", code)
	}
	if code := post(h.srv.Handler(), "/api/v1/auth/refresh", "203.0.113.9", `{}`); code != http.StatusUnauthorized {
		t.Fatalf("scopes share a bucket: %d", code)
	}
	// Addresses within one IPv6 /64 count as one client.
	for i := 0; i < 21; i++ {
		code := post(h.srv.Handler(), path, fmt.Sprintf("2001:db8::%x", i+1), `{}`)
		if (i == 20) != (code == http.StatusTooManyRequests) {
			t.Fatalf("ipv6 request %d: %d", i, code)
		}
	}
}

func TestPublicBodyLimit(t *testing.T) {
	h := newHarness(t, "owner133", "proj")
	body := `{"pairingCode":"` + strings.Repeat("a", 17<<10) + `"}`
	if code := post(h.srv.Handler(), "/api/v1/auth/pair", "203.0.113.9", body); code != http.StatusBadRequest {
		t.Fatalf("oversized body: %d", code)
	}
}
