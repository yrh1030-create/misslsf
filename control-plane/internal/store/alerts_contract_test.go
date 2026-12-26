package store_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/firestore"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
)

func TestAlertsSummaryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) { alertsSummaryContract(t, memstore.New()) })
	t.Run("firestore", func(t *testing.T) {
		if !strings.HasPrefix(os.Getenv("FIRESTORE_EMULATOR_HOST"), "127.0.0.1:") {
			t.Skip("requires loopback emulator")
		}
		repo, err := firestore.New(context.Background(), "demo-misslsf", "")
		if err != nil {
			t.Fatal(err)
		}
		defer repo.Close()
		alertsSummaryContract(t, repo)
	})
}

func alertsSummaryContract(t *testing.T, repo store.Repository) {
	ctx := context.Background()
	ownerA := "alerts_" + auth.RandomHex(6)
	ownerB := "alerts_" + auth.RandomHex(6)
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	// Empty account -> 0 unread, nil latest
	cnt, err := repo.CountUnreadAuditEvents(ctx, ownerA)
	if err != nil || cnt != 0 {
		t.Fatalf("empty count: got %d err=%v", cnt, err)
	}
	latest, err := repo.GetLatestUnreadAuditEvent(ctx, ownerA)
	if err != nil || latest != nil {
		t.Fatalf("empty latest: got %+v err=%v", latest, err)
	}

	// Insert 105 unread + 3 read for ownerA, and 2 unread for ownerB (tenant isolation)
	for i := 0; i < 105; i++ {
		if err := repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      fmt.Sprintf("ev_u_%03d", i),
			OwnerID:      ownerA,
			TimestampUtc: base.Add(time.Duration(i) * time.Second),
			Category:     "alert",
			Severity:     "warning",
			Action:       "quota_alert",
			Result:       "notified",
			Message:      fmt.Sprintf("unread #%d", i),
			Read:         false,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if err := repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      fmt.Sprintf("ev_r_%03d", i),
			OwnerID:      ownerA,
			TimestampUtc: base.Add(time.Duration(200+i) * time.Second), // newer than unread, but Read=true!
			Category:     "alert",
			Severity:     "info",
			Action:       "read_event",
			Result:       "ok",
			Message:      "already read",
			Read:         true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := repo.AppendAuditEvent(ctx, store.AuditEvent{
			EventID:      fmt.Sprintf("ev_b_%03d", i),
			OwnerID:      ownerB,
			TimestampUtc: base.Add(time.Duration(500+i) * time.Second),
			Category:     "alert",
			Severity:     "warning",
			Action:       "other_owner",
			Result:       "ok",
			Message:      "owner B alert",
			Read:         false,
		}); err != nil {
			t.Fatal(err)
		}
	}

	cnt, err = repo.CountUnreadAuditEvents(ctx, ownerA)
	if err != nil || cnt != 105 {
		t.Fatalf("expected 105 unread for ownerA, got %d err=%v", cnt, err)
	}
	latest, err = repo.GetLatestUnreadAuditEvent(ctx, ownerA)
	if err != nil || latest == nil || latest.EventID != "ev_u_104" {
		t.Fatalf("expected latest unread ev_u_104 (ignoring newer read events & ownerB), got %+v err=%v", latest, err)
	}

	// Mark read -> count becomes 0, latest becomes nil, ownerB untouched
	if err := repo.MarkAuditEventsRead(ctx, ownerA); err != nil {
		t.Fatal(err)
	}
	cnt, err = repo.CountUnreadAuditEvents(ctx, ownerA)
	if err != nil || cnt != 0 {
		t.Fatalf("expected 0 after mark read, got %d err=%v", cnt, err)
	}
	latest, err = repo.GetLatestUnreadAuditEvent(ctx, ownerA)
	if err != nil || latest != nil {
		t.Fatalf("expected nil latest after mark read, got %+v err=%v", latest, err)
	}
	cntB, err := repo.CountUnreadAuditEvents(ctx, ownerB)
	if err != nil || cntB != 2 {
		t.Fatalf("expected ownerB unaffected (2), got %d err=%v", cntB, err)
	}
}
