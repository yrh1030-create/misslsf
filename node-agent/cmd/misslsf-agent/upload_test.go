package main

import (
	"context"
	"errors"
	"github.com/misslsf/misslsf/node-agent/internal/client"
	"github.com/misslsf/misslsf/node-agent/internal/collector"
	"github.com/misslsf/misslsf/node-agent/internal/wghelper"
	api "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/wireguard"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type fakeSender func(context.Context, api.AgentUsageReportRequest) error

func (s fakeSender) SendUsage(ctx context.Context, r api.AgentUsageReportRequest) error {
	return s(ctx, r)
}

type badDelete struct{ queue }

func (b badDelete) DeletePendingDeltas([]int64) error { return errors.New("disk fault") }

func TestTwoHourQueueRecovery(t *testing.T) {
	db := filepath.Join(t.TempDir(), "queue.db")
	q, err := collector.Open(db, "epoch1")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(err)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	q.WithClock(clock)
	_, pub, err := wireguard.GenerateKeypair()
	must(err)
	sample := func(i int) {
		_, err := q.RecordSnapshot(wghelper.ServerDump{Peers: []wghelper.PeerDump{{PublicKey: pub, TransferTx: 1000 + int64(i)}}}, "")
		must(err)
	}
	calls := 0
	fail := fakeSender(func(_ context.Context, r api.AgentUsageReportRequest) error {
		calls++
		if calls == 1 {
			return &client.UploadError{Status: 429, RetryAfter: now.Add(4 * time.Minute)}
		}
		if calls%2 == 0 {
			return context.DeadlineExceeded
		}
		return &client.UploadError{Status: 500}
	})
	u := newUploader(q, fail, t.TempDir())
	u.now = clock
	ctx := context.Background()
	for i := 0; i <= 480; i++ {
		sample(i)
		if i%4 == 0 {
			must(u.step(ctx))
		}
		if i == 4 {
			if u.state.Next.Before(now.Add(4 * time.Minute)) {
				t.Fatal("ignored Retry-After")
			}
			must(q.Close())
			q, err = collector.Open(db, "epoch2")
			must(err)
			q.WithClock(clock)
			u = newUploader(q, fail, t.TempDir())
			u.now = clock
			must(u.load())
			must(u.step(ctx))
			if calls != 1 {
				t.Fatal("restart bypassed deadline")
			}
		}
		now = now.Add(15 * time.Second)
	}
	defer q.Close()
	if calls >= 16 {
		t.Fatal("excess retries", calls)
	}
	stats, err := q.QueueStats()
	must(err)
	if stats.Pending != 480 {
		t.Fatal("lost data", stats)
	}
	now = u.state.Next
	seen := map[int64]bool{}
	u.send = fakeSender(func(_ context.Context, r api.AgentUsageReportRequest) error {
		for _, d := range r.Deltas {
			if d.DeltaTxBytes != "1" {
				t.Fatal("restart billed cumulative", d)
			}
			seen[d.Seq] = true
		}
		return nil
	})
	u.q = badDelete{q}
	must(u.step(ctx))
	stats, err = q.QueueStats()
	must(err)
	if stats.Pending != 480 || u.state.Failure != "SQLite delete" {
		t.Fatal("lost unconfirmed deletion")
	}
	u.q = q
	for i := 0; i < 20 && stats.Pending > 0; i++ {
		now = u.state.Next
		must(u.step(ctx))
		next, err := q.QueueStats()
		must(err)
		if next.Pending >= stats.Pending {
			t.Fatal("no recovery")
		}
		stats = next
	}
	if stats.Pending != 0 || len(seen) != 480 {
		t.Fatal(stats.Pending, len(seen))
	}
	t.Logf("120 virtual minutes, failed calls=%d unique=%d pending=%d", calls, len(seen), stats.Pending)
}
func TestSlowSingleWorker(t *testing.T) {
	q, err := collector.Open(filepath.Join(t.TempDir(), "q.db"), "ep")
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	entered, done := make(chan struct{}), make(chan struct{})
	u := newUploader(q, fakeSender(func(c context.Context, r api.AgentUsageReportRequest) error {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-c.Done()
		return c.Err()
	}), t.TempDir())
	u.observe([]api.AgentObservedPeer{{PublicKey: "sample"}})
	go func() { defer close(done); u.run(ctx) }()
	u.trigger()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("worker stalled")
	}
	for i := 0; i < 200; i++ {
		u.trigger()
		u.observe(nil)
	}
	if len(u.stats()) != 1 || calls.Load() != 1 || len(u.wake) != 1 {
		t.Fatal("blocked or concurrent")
	}
	cancel()
	<-done
}
func TestOnly413Splits(t *testing.T) {
	u := newUploader(nil, nil, "")
	u.deferRetry(&client.UploadError{Status: 500}, 200, "")
	if u.state.Limit != 0 {
		t.Fatal("split 500")
	}
	u.deferRetry(&client.UploadError{Status: 413}, 200, "")
	if u.state.Limit != 100 {
		t.Fatal("did not split 413")
	}
}
