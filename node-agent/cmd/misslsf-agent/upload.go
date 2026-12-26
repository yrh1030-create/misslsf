package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/misslsf/misslsf/node-agent/internal/client"
	api "github.com/misslsf/misslsf/pkg/api/v1"
	"log"
	"math/rand/v2"
	"sync"
	"time"
)

const retryKey = "usage-retry-v1"

type queue interface {
	PeekPendingDeltas(int) ([]int64, []api.AgentPeerDelta, error)
	DeletePendingDeltas([]int64) error
	GetCachedState(string) (string, error)
	SetCachedState(string, string) error
	QueueStats() (api.QueueStats, error)
}
type sender interface {
	SendUsage(context.Context, api.AgentUsageReportRequest) error
}
type retryState struct {
	Attempts, Limit int
	Next            time.Time
	Failure         string
}
type uploader struct {
	q       queue
	send    sender
	dir     string
	wake    chan struct{}
	mu      sync.Mutex
	obs     []api.AgentObservedPeer
	failure string
	// Owned exclusively by run. No mutex is held during network I/O.
	state retryState
	now   func() time.Time
}

func newUploader(q queue, s sender, dir string) *uploader {
	return &uploader{q: q, send: s, dir: dir, wake: make(chan struct{}, 1), now: time.Now}
}
func (u *uploader) observe(obs []api.AgentObservedPeer) { u.mu.Lock(); u.obs = obs; u.mu.Unlock() }
func (u *uploader) trigger() {
	select {
	case u.wake <- struct{}{}:
	default:
	}
}
func (u *uploader) stats() []api.QueueStats {
	st, err := u.q.QueueStats()
	if err != nil {
		return nil
	}
	u.mu.Lock()
	st.Failure = u.failure
	u.mu.Unlock()
	return []api.QueueStats{st}
}
func (u *uploader) load() error {
	v, err := u.q.GetCachedState(retryKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal([]byte(v), &u.state); err != nil {
		return err
	}
	u.mu.Lock()
	u.failure = u.state.Failure
	u.mu.Unlock()
	return nil
}
func (u *uploader) save() error {
	u.mu.Lock()
	u.failure = u.state.Failure
	u.mu.Unlock()
	b, _ := json.Marshal(u.state)
	return u.q.SetCachedState(retryKey, string(b))
}
func (u *uploader) deferRetry(err error, n int, reason string) {
	st := &u.state
	st.Attempts++
	delay := time.Minute << min(st.Attempts-1, 4)
	delay = min(15*time.Minute, delay+rand.N(10*time.Second))
	now := u.now()
	st.Next = now.Add(delay)
	var e *client.UploadError
	if errors.As(err, &e) {
		reason = e.Error()
		switch e.Status {
		case 401, 403:
			log.Print("[ERROR] agent authentication failed; verify registration and clock")
			st.Next = now.Add(15 * time.Minute)
		case 413:
			if n > 1 {
				st.Limit = n / 2
			}
		}
		if e.RetryAfter.After(st.Next) {
			st.Next = e.RetryAfter
		}
	}
	st.Failure = reason
	log.Printf("[WARN] usage upload failed (%s), queue retained until %s", reason, st.Next.UTC().Format(time.RFC3339))
}
func (u *uploader) step(ctx context.Context) error {
	if u.now().Before(u.state.Next) {
		return nil
	}
	stats, err := u.q.QueueStats()
	if err != nil {
		u.deferRetry(err, 0, "SQLite read")
		return u.save()
	}
	cap := u.state.Limit
	if cap <= 0 {
		cap = 200
	}
	limit := cap
	if u.state.Attempts > 0 || stats.Pending > 200 {
		limit = min(limit, 32)
	}
	ids, deltas, err := u.q.PeekPendingDeltas(limit)
	if err != nil {
		u.deferRetry(err, 0, "SQLite read")
		return u.save()
	}
	u.mu.Lock()
	obs := u.obs
	u.mu.Unlock()
	if len(deltas) == 0 && len(obs) == 0 && u.state.Attempts == 0 {
		return nil
	}
	if stats.Pending > int64(len(ids)) {
		log.Printf("queue=%d oldest=%s freeMiB=%d", stats.Pending, stats.Oldest, freeMiB(u.dir))
	}
	// Report the unsent tail of the queue, corrected on sync if deletion fails.
	stats.Pending -= int64(len(ids))
	if stats.Pending <= 0 {
		stats.Pending = 0
		stats.Oldest = ""
	}
	err = u.send.SendUsage(ctx, api.AgentUsageReportRequest{Queue: &stats, AgentVersion: agentVersion, ReportedAtUtc: u.now().UTC().Format(time.RFC3339), ObservedPeers: obs, Deltas: deltas})
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		u.deferRetry(err, len(ids), "network/ack")
		return u.save()
	}
	if err = u.q.DeletePendingDeltas(ids); err != nil {
		u.deferRetry(err, len(ids), "SQLite delete")
		return u.save()
	}
	prior := u.state
	u.state = retryState{Limit: prior.Limit}
	if stats.Pending > 0 {
		u.state.Next = u.now().Add(10 * time.Second)
	}
	if prior != (retryState{}) || u.state != (retryState{}) {
		return u.save()
	}
	return nil
}
func (u *uploader) run(ctx context.Context) {
	for {
		if err := u.load(); err == nil {
			break
		}
		log.Print("[ERROR] cannot read retry state; preserving SQLite queue")
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
	for {
		var timer <-chan time.Time
		if !u.state.Next.IsZero() {
			timer = time.After(max(0, time.Until(u.state.Next)))
		}
		select {
		case <-ctx.Done():
			return
		case <-u.wake:
		case <-timer:
		}
		if ctx.Err() != nil {
			return
		}
		if err := u.step(ctx); err != nil {
			log.Print("[ERROR] failed to persist upload backoff; retaining in-memory deadline")
		}
		// Avoid a busy loop when an expired retry has nothing left to send.
		if !u.state.Next.IsZero() && !u.now().Before(u.state.Next) {
			u.state.Next = time.Time{}
		}
	}
}
