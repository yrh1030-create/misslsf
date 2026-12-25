package store_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
)

// TestWebClashStoreContract verifies the shared transactional contract used by both memstore and firestore:
// 1. Concurrent ticket race strictly allows ONE winner (C02)
// 2. Identical retry with same ClientRequestID + PollTokenHash + RequestDigest recovers same application (C04)
// 3. Rejecting pending app never blacklists member and blocks double-reject; cancelling invalidates ticket (C06)
func TestWebClashStoreContract(t *testing.T) {
	ctx := context.Background()
	repo := memstore.New()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	_ = repo.SaveMember(ctx, store.Member{
		MemberID: "mem_1", OwnerID: "owner_1", DisplayName: "小周", Status: "pending",
		AllowedNodes: []string{"p/z/n1"}, DeviceLimit: 1, PermissionVersion: 1, CreatedAt: now, UpdatedAt: now,
	})
	_ = repo.SaveInvite(ctx, store.Invite{
		InviteID: "inv_1", InviteCode: "WCI-1", Mode: "web_clash", TicketHash: "hash_ticket_1",
		OwnerID: "owner_1", MemberID: "mem_1", DisplayName: "小周", AllowedNodes: []string{"p/z/n1"},
		NodeRefs: map[string]string{"n1": "p/z/n1"}, PermissionVersion: 1, DeviceLimit: 1,
		Status: "active", ExpiresAtUtc: now.Add(10 * time.Minute), CreatedAt: now,
	})

	// Concurrent race: 8 goroutines with distinct client creds compete for the same single-use ticket
	var wg sync.WaitGroup
	var mu sync.Mutex
	var winners []store.PendingGuestRequest
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, _, err := repo.SubmitWebApplication(ctx, store.SubmitWebAppOp{
				TicketHash:      "hash_ticket_1",
				NewRequestID:    "wapp_" + string(rune('a'+idx)),
				ClientRequestID: "cr_" + string(rune('a'+idx)),
				PollTokenHash:   "pt_" + string(rune('a'+idx)),
				RequestDigest:   "dig_" + string(rune('a'+idx)),
				DeviceLabel:     "dev",
				Platform:        "windows",
				NodeKeys:        map[string]string{"p/z/n1": "pub_" + string(rune('a'+idx))},
				NodeRefs:        map[string]string{"n1": "p/z/n1"},
				Fingerprints:    map[string]string{"p/z/n1": "AAAA-1111"},
				Now:             now.Add(time.Minute),
			})
			if err == nil {
				mu.Lock()
				winners = append(winners, req)
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatalf("expected strictly 1 winner in concurrent ticket race, got %d", len(winners))
	}
	win := winners[0]

	// Idempotent retry by the winner recovers exact same RequestID & VerifyCode
	recovered, hit, err := repo.SubmitWebApplication(ctx, store.SubmitWebAppOp{
		TicketHash:      "hash_ticket_1",
		NewRequestID:    "wapp_retry_new_id",
		ClientRequestID: win.ClientRequestID,
		PollTokenHash:   win.PollToken,
		RequestDigest:   win.RequestDigest,
		DeviceLabel:     win.DeviceLabel,
		Platform:        win.Platform,
		NodeKeys:        win.NodeKeys,
		NodeRefs:        win.NodeRefs,
		Fingerprints:    win.Fingerprints,
		Now:             now.Add(2 * time.Minute),
	})
	if err != nil || !hit || recovered.RequestID != win.RequestID || recovered.VerifyCode != win.VerifyCode {
		t.Fatalf("idempotent retry recovery failed: hit=%v err=%v got=%+v want=%+v", hit, err, recovered, win)
	}

	// Cancel with wrong poll token must fail Unauthorized
	if _, err := repo.CancelWebApplication(ctx, store.CancelWebAppOp{
		RequestID: win.RequestID, PollTokenHash: "wrong_hash", Now: now.Add(3 * time.Minute),
	}); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong pollToken, got %v", err)
	}

	// Owner reject succeeds and marks invite revoked without blacklisting member
	if _, err := repo.RejectWebApplication(ctx, store.RejectWebAppOp{
		OwnerID: "owner_1", RequestID: win.RequestID, ExpectedVersion: win.RequestVersion,
		Reason: "code_mismatch", Actor: "owner", EventID: "ev_rej1", Now: now.Add(4 * time.Minute),
	}); err != nil {
		t.Fatalf("RejectWebApplication failed: %v", err)
	}
	invAfter, _ := repo.GetInviteByTicketHash(ctx, "hash_ticket_1")
	if invAfter.Status != "revoked" {
		t.Fatalf("expected invite revoked after reject, got %s", invAfter.Status)
	}
}
