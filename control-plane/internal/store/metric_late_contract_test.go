package store_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/misslsf/misslsf/control-plane/internal/auth"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"github.com/misslsf/misslsf/control-plane/internal/store/firestore"
	"github.com/misslsf/misslsf/control-plane/internal/store/memstore"
)

func TestMetricLateTokenContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) { metricLateTokenContract(t, memstore.New()) })
	t.Run("firestore", func(t *testing.T) {
		if !strings.HasPrefix(os.Getenv("FIRESTORE_EMULATOR_HOST"), "127.0.0.1:") {
			t.Skip("requires loopback emulator")
		}
		repo, err := firestore.New(context.Background(), "demo-misslsf", "")
		if err != nil {
			t.Fatal(err)
		}
		defer repo.Close()
		metricLateTokenContract(t, repo)
	})
}

func metricLateTokenContract(t *testing.T, repo store.Repository) {
	ctx := context.Background()
	ownerA := "mlateA_" + auth.RandomHex(6)
	ownerB := "mlateB_" + auth.RandomHex(6)
	nodeKey := "proj-x/asia-northeast1-b/tokyo"
	now := time.Date(2026, 12, 30, 12, 30, 0, 0, time.UTC)
	writeCtx := store.WithMetricWriteNow(ctx, now)

	// 1. Initially absent -> empty string, no error.
	tok0, err := repo.GetMetricLateToken(ctx, ownerA)
	if err != nil || tok0 != "" {
		t.Fatalf("initial token: want empty, nil; got %q, %v", tok0, err)
	}

	// 2. Open-hour write (11:15 and 12:15 >= cutoff 11:00) MUST NOT create/rotate metric_late.
	openSamples := []store.MetricSample{
		{
			DedupKey:      "open-1115",
			OwnerID:       ownerA,
			NodeKey:       nodeKey,
			MetricType:    "egress",
			IntervalStart: time.Date(2026, 12, 30, 11, 15, 0, 0, time.UTC),
			IntervalEnd:   time.Date(2026, 12, 30, 11, 16, 0, 0, time.UTC),
			Bytes:         111,
		},
		{
			DedupKey:      "open-1215",
			OwnerID:       ownerA,
			NodeKey:       nodeKey,
			MetricType:    "egress",
			IntervalStart: time.Date(2026, 12, 30, 12, 15, 0, 0, time.UTC),
			IntervalEnd:   time.Date(2026, 12, 30, 12, 16, 0, 0, time.UTC),
			Bytes:         222,
		},
	}
	ins, err := repo.PutMetricSamples(writeCtx, openSamples)
	if err != nil || ins != 2 {
		t.Fatalf("open write: ins=%d err=%v", ins, err)
	}
	tokAfterOpen, err := repo.GetMetricLateToken(ctx, ownerA)
	if err != nil || tokAfterOpen != "" {
		t.Fatalf("open-hour write must not rotate metric_late; got %q err=%v", tokAfterOpen, err)
	}

	// 3. Safety-margin late write (10:15 < cutoff 11:00, even though reader grace is 10:00!) MUST rotate metric_late.
	marginLate := []store.MetricSample{
		{
			DedupKey:      "late-1015",
			OwnerID:       ownerA,
			NodeKey:       nodeKey,
			MetricType:    "egress",
			IntervalStart: time.Date(2026, 12, 30, 10, 15, 0, 0, time.UTC),
			IntervalEnd:   time.Date(2026, 12, 30, 10, 16, 0, 0, time.UTC),
			Bytes:         333,
		},
	}
	ins, err = repo.PutMetricSamples(writeCtx, marginLate)
	if err != nil || ins != 1 {
		t.Fatalf("margin-late write: ins=%d err=%v", ins, err)
	}
	tok1, err := repo.GetMetricLateToken(ctx, ownerA)
	if err != nil || tok1 == "" {
		t.Fatalf("expected non-empty token after safety-margin late write, got %q err=%v", tok1, err)
	}

	// 4. Duplicate write of the SAME late sample (inserted == 0) MUST NOT rotate metric_late.
	ins, err = repo.PutMetricSamples(writeCtx, marginLate)
	if err != nil || ins != 0 {
		t.Fatalf("duplicate late write: want ins=0, got %d err=%v", ins, err)
	}
	tokDup, err := repo.GetMetricLateToken(ctx, ownerA)
	if err != nil || tokDup != tok1 {
		t.Fatalf("duplicate late write rotated token unexpectedly: %q -> %q", tok1, tokDup)
	}

	// 5. New historical late sample (Dec 5) MUST rotate token to a distinct value, without affecting ownerB.
	histLate := []store.MetricSample{
		{
			DedupKey:      "late-dec5",
			OwnerID:       ownerA,
			NodeKey:       nodeKey,
			MetricType:    "egress",
			IntervalStart: time.Date(2026, 12, 5, 6, 10, 0, 0, time.UTC),
			IntervalEnd:   time.Date(2026, 12, 5, 6, 11, 0, 0, time.UTC),
			Bytes:         777,
		},
	}
	ins, err = repo.PutMetricSamples(writeCtx, histLate)
	if err != nil || ins != 1 {
		t.Fatalf("historical late write: ins=%d err=%v", ins, err)
	}
	tok2, err := repo.GetMetricLateToken(ctx, ownerA)
	if err != nil || tok2 == "" || tok2 == tok1 {
		t.Fatalf("expected rotated token != %q, got %q err=%v", tok1, tok2, err)
	}
	tokB, err := repo.GetMetricLateToken(ctx, ownerB)
	if err != nil || tokB != "" {
		t.Fatalf("ownerB token must remain empty, got %q err=%v", tokB, err)
	}

	// 6. Verify exact-hour ListMetricSamples boundary does not drop samples in [10:00, 11:00)
	got, err := repo.ListMetricSamples(ctx, ownerA, nodeKey, time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC), time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("ListMetricSamples exact hour: %v", err)
	}
	if len(got) != 1 || got[0].DedupKey != "late-1015" || got[0].Bytes != 333 {
		t.Fatalf("expected [late-1015], got %+v", got)
	}
}
