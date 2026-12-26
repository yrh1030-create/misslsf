package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/misslsf/misslsf/node-agent/internal/reconciler"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

type fakeSyncClient struct {
	serverRev   int64
	lastETag    string
	pollCalls   int
	acks        []apiv1.AgentAckRequest
}

func (f *fakeSyncClient) PollSync(_ context.Context, _ ...apiv1.QueueStats) (apiv1.AgentSyncResponse, bool, error) {
	f.pollCalls++
	etag := fmt.Sprintf(`"rev-%d"`, f.serverRev)
	if f.lastETag == etag {
		return apiv1.AgentSyncResponse{}, false, nil
	}
	f.lastETag = etag
	return apiv1.AgentSyncResponse{ConfigRevision: f.serverRev, Mode: "managed"}, true, nil
}

func (f *fakeSyncClient) ResetETag() { f.lastETag = "" }

func (f *fakeSyncClient) SendAck(_ context.Context, req apiv1.AgentAckRequest) error {
	f.acks = append(f.acks, req)
	return nil
}

type fakeApplier struct {
	failRev map[int64]error
	calls   []int64
}

func (f *fakeApplier) ApplySync(resp apiv1.AgentSyncResponse) (reconciler.ApplyResult, error) {
	f.calls = append(f.calls, resp.ConfigRevision)
	if err := f.failRev[resp.ConfigRevision]; err != nil {
		return reconciler.ApplyResult{}, err
	}
	return reconciler.ApplyResult{}, nil
}

func TestSyncBackoffSameRevisionAndUrgentRevokeBypass(t *testing.T) {
	cli := &fakeSyncClient{serverRev: 4}
	app := &fakeApplier{failRev: map[int64]error{4: errors.New("read-only file system")}}
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

	r := newSyncRunner(cli, app, nil, nil)
	r.now = func() time.Time { return now }

	// Step 1 at t=0: rev 4 fails -> attempt 1, next retry after 10s
	r.step(context.Background())
	if len(app.calls) != 1 || len(cli.acks) != 1 || cli.acks[0].Status != "failed" {
		t.Fatalf("expected 1 failed apply+ack, got calls=%v acks=%v", app.calls, cli.acks)
	}

	// Step at t=+5s (before 10s backoff): must stay 304 and NOT call ApplySync or SendAck
	now = now.Add(5 * time.Second)
	r.step(context.Background())
	if len(app.calls) != 1 || len(cli.acks) != 1 {
		t.Fatalf("expected backoff suppression at +5s, got calls=%v acks=%v", app.calls, cli.acks)
	}

	// Step at t=+10s: attempt 2 fails -> next retry after 30s
	now = now.Add(5 * time.Second)
	r.step(context.Background())
	if len(app.calls) != 2 || r.failStreak != 2 {
		t.Fatalf("expected attempt 2 at +10s, got calls=%v streak=%d", app.calls, r.failStreak)
	}

	// Poll every 10s for 20s (+10s, +20s after attempt 2): must NOT retry rev 4!
	for i := 0; i < 2; i++ {
		now = now.Add(10 * time.Second)
		r.step(context.Background())
	}
	if len(app.calls) != 2 {
		t.Fatalf("expected no retry during 30s backoff, got calls=%v", app.calls)
	}

	// Escalate up to 15m cap (attempts 3..6)
	for _, wait := range []time.Duration{10 * time.Second, 1 * time.Minute, 2 * time.Minute, 5 * time.Minute} {
		now = now.Add(wait)
		r.step(context.Background())
	}
	if r.failStreak != 6 || r.nextRetryAt.Sub(now) != 15*time.Minute {
		t.Fatalf("expected 15m backoff cap at streak 6, got streak=%d wait=%s", r.failStreak, r.nextRetryAt.Sub(now))
	}
	callsBeforeUrgent := len(app.calls)

	// Poll 10s later while server is STILL at rev 4 -> must stay silent (304)
	now = now.Add(10 * time.Second)
	r.step(context.Background())
	if len(app.calls) != callsBeforeUrgent {
		t.Fatalf("expected silent 304 during 15m backoff, got %d calls", len(app.calls))
	}

	// URGENT REVOKE: server advances to rev 5 while rev 4 is still in 15m backoff!
	// On the VERY NEXT 10s poll, rev 5 MUST execute immediately without waiting 15m!
	cli.serverRev = 5
	now = now.Add(10 * time.Second)
	r.step(context.Background())
	if len(app.calls) != callsBeforeUrgent+1 || app.calls[len(app.calls)-1] != 5 {
		t.Fatalf("urgent rev 5 failed to bypass rev 4 backoff: calls=%v", app.calls)
	}
	lastAck := cli.acks[len(cli.acks)-1]
	if lastAck.ConfigRevision != 5 || lastAck.Status != "applied" {
		t.Fatalf("expected applied ack for rev 5, got %+v", lastAck)
	}
	if r.failedRev != 0 || r.failStreak != 0 {
		t.Fatalf("expected backoff state reset after success, got failedRev=%d streak=%d", r.failedRev, r.failStreak)
	}
}
