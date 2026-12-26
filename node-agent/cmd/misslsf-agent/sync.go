package main

import (
	"context"
	"log"
	"time"

	"github.com/misslsf/misslsf/node-agent/internal/reconciler"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

type syncClient interface {
	PollSync(ctx context.Context, stats ...apiv1.QueueStats) (apiv1.AgentSyncResponse, bool, error)
	ResetETag()
	SendAck(ctx context.Context, req apiv1.AgentAckRequest) error
}

type syncApplier interface {
	ApplySync(resp apiv1.AgentSyncResponse) (reconciler.ApplyResult, error)
}

var syncBackoffSchedule = []time.Duration{
	10 * time.Second,
	30 * time.Second,
	1 * time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
}

func syncBackoffDelay(streak int) time.Duration {
	if streak <= 1 {
		return syncBackoffSchedule[0]
	}
	idx := streak - 1
	if idx >= len(syncBackoffSchedule) {
		idx = len(syncBackoffSchedule) - 1
	}
	return syncBackoffSchedule[idx]
}

// syncRunner polls desired config every 10s while applying bounded exponential backoff
// ONLY to repeated failures of the same config revision. Any newer revision (e.g., an
// urgent kick/revoke) mismatches the cached ETag and executes immediately on the next 10s poll.
type syncRunner struct {
	cli         syncClient
	rec         syncApplier
	triggerUp   func()
	statsFn     func() []apiv1.QueueStats
	now         func() time.Time
	failedRev   int64
	failStreak  int
	nextRetryAt time.Time
}

func newSyncRunner(cli syncClient, rec syncApplier, triggerUp func(), statsFn func() []apiv1.QueueStats) *syncRunner {
	return &syncRunner{
		cli:       cli,
		rec:       rec,
		triggerUp: triggerUp,
		statsFn:   statsFn,
		now:       func() time.Time { return time.Now().UTC() },
	}
}

func (s *syncRunner) step(ctx context.Context) {
	now := s.now()
	if s.failedRev > 0 && !now.Before(s.nextRetryAt) {
		// Retry the previously failed revision once its backoff window elapses.
		s.cli.ResetETag()
	}
	var stats []apiv1.QueueStats
	if s.statsFn != nil {
		stats = s.statsFn()
	}
	syncResp, changed, err := s.cli.PollSync(ctx, stats...)
	if err != nil {
		log.Printf("[WARN] sync poll error: %v", err)
		return
	}
	if !changed {
		return
	}
	applyRes, applyErr := s.rec.ApplySync(syncResp)
	ack := apiv1.AgentAckRequest{
		ConfigRevision:  syncResp.ConfigRevision,
		AppliedAtUtc:    now.Format(time.RFC3339),
		Mode:            syncResp.Mode,
		VerifiedPresent: applyRes.VerifiedPresent,
		VerifiedAbsent:  applyRes.VerifiedAbsent,
		Status:          "applied",
	}
	if applyErr != nil {
		ack.Status = "failed"
		ack.ErrorMessage = applyErr.Error()
		if syncResp.ConfigRevision == s.failedRev {
			s.failStreak++
		} else {
			s.failedRev = syncResp.ConfigRevision
			s.failStreak = 1
		}
		delay := syncBackoffDelay(s.failStreak)
		s.nextRetryAt = now.Add(delay)
		// Keep ETag intact during backoff so unchanged revisions get cheap 304s while any
		// newer urgent revision (kick/revoke) immediately misses ETag and runs within 10s.
		log.Printf("[ERROR] apply revision %d failed (attempt %d, retry after %s): %v",
			syncResp.ConfigRevision, s.failStreak, delay, applyErr)
	} else {
		s.failedRev = 0
		s.failStreak = 0
		s.nextRetryAt = time.Time{}
	}
	if s.triggerUp != nil {
		s.triggerUp()
	}
	if err := s.cli.SendAck(ctx, ack); err != nil {
		log.Printf("[WARN] ack failed: %v", err)
	}
}
