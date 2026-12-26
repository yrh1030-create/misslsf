package firestore

import (
	cf "cloud.google.com/go/firestore"
	"context"
	"github.com/misslsf/misslsf/control-plane/internal/store"
	"google.golang.org/api/iterator"
	"time"
)

type usageTx struct {
	s      *Store
	owner  string
	tx     *cf.Transaction
	writes map[[2]string]any
}

func (t *usageTx) ref(c, k string) *cf.DocumentRef {
	if c == "node_agents" {
		return t.s.client.Collection(c).Doc(k)
	}
	return t.s.ownerSub(t.owner, c).Doc(k)
}
func (t *usageTx) Read(c, k string, out any) (bool, error) {
	snap, err := t.tx.Get(t.ref(c, k))
	if isNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if c == "node_agents" && snap.Data()["OwnerID"] != t.owner {
		return false, store.ErrUnauthorized
	}
	return true, snap.DataTo(out)
}
func (t *usageTx) Put(c, k string, v any) { t.writes[[2]string{c, k}] = v }
func (t *usageTx) Grant(node, pub string) (store.PeerGrant, bool, error) {
	var g store.PeerGrant
	q := t.s.ownerSub(t.owner, "peer_grants").Where("PublicKey", "==", pub).Where("NodeKey", "==", node).Limit(1)
	docs, err := t.tx.Documents(q).GetAll()
	if err != nil || len(docs) == 0 {
		return g, false, err
	}
	err = docs[0].DataTo(&g)
	return g, true, err
}
func (s *Store) UsageTransaction(ctx context.Context, owner string, fn func(store.UsageTx) error) error {
	return s.client.RunTransaction(ctx, func(_ context.Context, tx *cf.Transaction) error {
		u := &usageTx{s, owner, tx, map[[2]string]any{}}
		if err := fn(u); err != nil {
			return err
		}
		for k, v := range u.writes {
			ref := u.ref(k[0], k[1])
			var err error
			if v == nil {
				err = tx.Delete(ref)
			} else {
				err = tx.Set(ref, v)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *Store) PendingQuotas(ctx context.Context, owner string) ([]store.QuotaJob, error) {
	docs, err := s.ownerSub(owner, store.Jobs).Documents(ctx).GetAll()
	if err != nil {
		return nil, err
	}
	out := make([]store.QuotaJob, len(docs))
	for i, d := range docs {
		if err := d.DataTo(&out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) ListPeerUsageRecords(ctx context.Context, owner string, start, end time.Time) ([]store.PeerUsageRecord, error) {
	seen := map[string]bool{}
	var out []store.PeerUsageRecord
	for _, src := range []struct {
		c, f string
		unit time.Duration
	}{{store.Legacy, "bucketDay", 24 * time.Hour}, {store.Hourly, "bucketHour", time.Hour}} {
		q := s.ownerSub(owner, src.c).Query
		if !start.IsZero() {
			q = q.Where(src.f, ">=", start.UTC().Truncate(src.unit))
		}
		if !end.IsZero() {
			q = q.Where(src.f, "<", end.UTC())
		}
		it := q.Documents(ctx)
		err := func() error {
			defer it.Stop()
			for {
				d, err := it.Next()
				if err == iterator.Done {
					return nil
				}
				if err != nil {
					return err
				}
				var doc store.UsageBucket
				if err := d.DataTo(&doc); err != nil {
					return err
				}
				for _, r := range doc.Records {
					if seen[r.DedupKey] || (!start.IsZero() && r.SampledAtUtc.Before(start)) || (!end.IsZero() && !r.SampledAtUtc.Before(end)) {
						continue
					}
					seen[r.DedupKey] = true
					out = append(out, r)
				}
			}
		}()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
