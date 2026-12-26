package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/misslsf/misslsf/pkg/period"
	"math"
	"time"
)

// All keys are relative to the authenticated account. No external side effects
// inside a retryable callback. The adapters buffer writes until reads finish.
type UsageTx interface {
	Read(collection, id string, into any) (bool, error)
	Put(collection, id string, doc any)
	Grant(node, pub string) (PeerGrant, bool, error)
}
type UsageRepository interface {
	UsageTransaction(context.Context, string, func(UsageTx) error) error
	PendingQuotas(context.Context, string) ([]QuotaJob, error)
}

const (
	Legacy = "peer_usage_buckets"
	Hourly = "peer_usage_hours"
	Pages  = "peer_usage_keys"
	Jobs   = "peer_quota_jobs"
	Totals = "peer_usage_totals"
	Issues = "peer_usage_issues"
)

type UsageBucket struct {
	OwnerID    string                     `firestore:"ownerId"`
	BucketDay  time.Time                  `firestore:"bucketDay"`
	BucketHour time.Time                  `firestore:"bucketHour,omitempty"`
	NodeKey    string                     `firestore:"nodeKey,omitempty"`
	Shard      int                        `firestore:"shard,omitempty"`
	Records    map[string]PeerUsageRecord `firestore:"records"`
}
type UsageKeyPage struct {
	Digest string
	Values map[string]BytePair `firestore:"values"`
}
type BytePair struct{ Rx, Tx int64 }
type UsageTotal struct {
	MemberID, NodeKey, PeriodKey, Timezone string
	Start, End                             time.Time
	Bytes                                  BytePair
}
type QuotaJob struct{ MemberID, Token string }
type UsageItem struct {
	Key, Page         string
	At, Handshake     time.Time
	Bytes             BytePair
	Multi             bool
	Invalid, Evidence string
}
type UsageBatch struct {
	Node, Pub string
	Items     []UsageItem
	Seen      *ObservedPeer
	Now       time.Time
	Latest    time.Time
	Multi     bool
	Hourly    bool
}
type Issue struct {
	Node, Reason, Key, Evidence string
	At                          time.Time
	Original, Incoming          BytePair
}

func UsageHash(v string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(v)))[:32] }
func usageDigest(v any) string  { b, _ := json.Marshal(v); return UsageHash(string(b)) }
func (x *BytePair) add(v BytePair) error {
	if x.Rx > math.MaxInt64-v.Rx || x.Tx > math.MaxInt64-v.Tx {
		return fmt.Errorf("usage sum overflow")
	}
	x.Rx += v.Rx
	x.Tx += v.Tx
	return nil
}

// Overestimate the Firestore field/path overhead including the hashed map key.
func EstimateRecord(r PeerUsageRecord) int { b, _ := json.Marshal(r); return len(b) + 256 }
func EstimateBucket(b UsageBucket) int {
	n := 1024 + len(b.NodeKey) + len(b.OwnerID)
	for _, r := range b.Records {
		n += EstimateRecord(r)
	}
	return n
}
func MergeObservation(prev, op ObservedPeer) (ObservedPeer, bool) {
	if prev.PublicKey == "" {
		return op, true
	}
	op.FirstSeenAt = prev.FirstSeenAt
	op.Claimed = op.Claimed || prev.Claimed
	if op.LastHandshakeAt.Before(prev.LastHandshakeAt) {
		op.LastHandshakeAt = prev.LastHandshakeAt
	}
	if op.LastSeenAt.Before(prev.LastSeenAt) {
		op.LastSeenAt = prev.LastSeenAt
	}
	changed := op.Claimed != prev.Claimed || op.AllowedIPs != prev.AllowedIPs || op.ShortFingerprint != prev.ShortFingerprint ||
		op.LastHandshakeAt.IsZero() != prev.LastHandshakeAt.IsZero() || op.LastSeenAt.Sub(prev.LastSeenAt) >= 30*time.Minute
	return op, changed
}

type UsageResult struct {
	Grant              *PeerGrant
	Job                *QuotaJob
	Inserted, Isolated int
}
type bucketBuffer struct {
	doc   UsageBucket
	size  int
	dirty bool
}

func CommitUsage(tx UsageTx, owner string, b UsageBatch, cached *PeerGrant) (UsageResult, error) {
	var result UsageResult
	// Digest omits transport time and observed peers. A hit skips all business writes.
	digest := usageDigest([]any{b.Node, b.Pub, b.Items})
	pages := map[string]*UsageKeyPage{}
	days := map[string]*bucketBuffer{}
	hours := map[string]*bucketBuffer{}
	totals := map[string]*UsageTotal{}
	dirtyPages := map[string]bool{}
	load := func(coll, id string, init UsageBucket) (*bucketBuffer, error) {
		_, err := tx.Read(coll, id, &init)
		if err != nil {
			return nil, err
		}
		if init.Records == nil {
			init.Records = make(map[string]PeerUsageRecord)
		}
		size := 0
		if coll != Legacy || !b.Hourly {
			size = EstimateBucket(init)
		}
		return &bucketBuffer{doc: init, size: size}, nil
	}
	isolate := func(d UsageItem, reason string, old BytePair) error {
		key := usageDigest([]any{b.Node, b.Pub, d, reason})
		var prev Issue
		ok, err := tx.Read(Issues, key, &prev)
		if err != nil {
			return err
		}
		if !ok {
			tx.Put(Issues, key, Issue{b.Node, reason, UsageHash(d.Key), d.Evidence, b.Now, old, d.Bytes})
			result.Isolated++
		}
		return nil
	}
	var fresh []UsageItem
	for i, d := range b.Items {
		if d.Invalid != "" {
			if err := isolate(d, d.Invalid, BytePair{}); err != nil {
				return result, err
			}
			continue
		}
		page := pages[d.Page]
		if page == nil {
			page = &UsageKeyPage{}
			if _, err := tx.Read(Pages, d.Page, page); err != nil {
				return result, err
			}
			if i == 0 && page.Digest == digest {
				return result, nil
			}
			if page.Values == nil {
				page.Values = map[string]BytePair{}
			}
			pages[d.Page] = page
		}
		key := UsageHash(d.Key)
		old, ok := page.Values[key]
		if !ok {
			day := d.At.Format("20060102")
			if days[day] == nil {
				buf, err := load(Legacy, day, UsageBucket{OwnerID: owner, BucketDay: d.At.Truncate(24 * time.Hour)})
				if err != nil {
					return result, err
				}
				days[day] = buf
			}
			if r, exists := days[day].doc.Records[key]; exists {
				old = BytePair{r.DeltaRxBytes, r.DeltaTxBytes}
				ok = true
			}
		}
		if ok {
			if old != d.Bytes {
				if err := isolate(d, "conflicting_bytes", old); err != nil {
					return result, err
				}
			}
			continue
		}
		page.Values[key] = d.Bytes
		dirtyPages[d.Page] = true
		fresh = append(fresh, d)
	}
	if len(fresh) == 0 && len(b.Items) > 0 {
		return result, nil
	}
	var grant PeerGrant
	var found bool
	if cached != nil {
		grant = *cached
		found = true
	} else {
		var err error
		grant, found, err = tx.Grant(b.Node, b.Pub)
		if err != nil {
			return result, err
		}
	}
	if b.Seen != nil {
		id := UsageHash(b.Node + "|" + b.Pub)
		var prev ObservedPeer
		if _, err := tx.Read("observed_peers", id, &prev); err != nil {
			return result, err
		}
		op := *b.Seen
		op.Claimed = found
		if merged, changed := MergeObservation(prev, op); changed {
			tx.Put("observed_peers", id, merged)
		}
	}
	if !found {
		for _, d := range fresh {
			if err := isolate(d, "no_node_grant", BytePair{}); err != nil {
				return result, err
			}
		}
		return result, nil
	}
	result.Grant = &grant
	if len(fresh) == 0 {
		return result, nil
	}
	var mem Member
	exists, err := tx.Read("members", grant.MemberID, &mem)
	if err != nil {
		return result, err
	}
	if !exists {
		for _, d := range fresh {
			if err := isolate(d, "member_missing", BytePair{}); err != nil {
				return result, err
			}
		}
		return result, nil
	}
	spec := period.Spec{ResetDay: max(1, mem.QuotaResetDay), Timezone: mem.QuotaTimezone}
	for _, d := range fresh {
		rec := PeerUsageRecord{DedupKey: d.Key, OwnerID: owner, NodeKey: b.Node, MemberID: grant.MemberID, GrantID: grant.GrantID, DeviceID: grant.DeviceID, PublicKey: b.Pub, ShortFingerprint: grant.ShortFingerprint, SampledAtUtc: d.At, DeltaRxBytes: d.Bytes.Rx, DeltaTxBytes: d.Bytes.Tx}
		key := UsageHash(d.Key)
		buf := days[d.At.Format("20060102")]
		size := EstimateRecord(rec)
		if b.Hourly {
			hr := d.At.Truncate(time.Hour)
			for n := 0; ; n++ {
				id := fmt.Sprintf("%s_%s_%06d", UsageHash(b.Node), hr.Format("2006010215"), n)
				buf = hours[id]
				if buf == nil {
					buf, err = load(Hourly, id, UsageBucket{OwnerID: owner, NodeKey: b.Node, BucketHour: hr, Shard: n})
					if err != nil {
						return result, err
					}
					hours[id] = buf
				}
				if _, exists := buf.doc.Records[key]; exists {
					return result, fmt.Errorf("usage ledger missing for existing record")
				}
				if len(buf.doc.Records) < 250 && buf.size+size <= 512<<10 {
					break
				}
				if len(buf.doc.Records) == 0 {
					return result, fmt.Errorf("single record above bucket limit")
				}
			}
		} else if buf.size+size > 960<<10 {
			return result, fmt.Errorf("legacy usage day near limit: finish dual-read rollout before hourly writes")
		}
		buf.doc.Records[key] = rec
		buf.size += size
		buf.dirty = true
		win, err := period.WindowAt(spec, d.At)
		if err != nil {
			return result, err
		}
		id := usageDigest([]any{b.Node, grant.MemberID, win.StartUtc, win.EndUtc})
		t := totals[id]
		if t == nil {
			t = &UsageTotal{MemberID: grant.MemberID, NodeKey: b.Node, PeriodKey: win.PeriodKey, Timezone: win.Timezone, Start: win.StartUtc, End: win.EndUtc}
			if _, err := tx.Read(Totals, id, t); err != nil {
				return result, err
			}
			totals[id] = t
		}
		if err := t.Bytes.add(d.Bytes); err != nil {
			return result, err
		}
	}
	if cached == nil {
		old := grant
		for _, d := range fresh {
			if d.Handshake.After(grant.LastHandshakeAt) {
				grant.LastHandshakeAt = d.Handshake
			}
			grant.MultiSourceHint = grant.MultiSourceHint || d.Multi
		}
		if b.Latest.After(grant.LastHandshakeAt) {
			grant.LastHandshakeAt = b.Latest
		}
		grant.MultiSourceHint = grant.MultiSourceHint || b.Multi
		if !old.MultiSourceHint && grant.MultiSourceHint {
			var device MemberDevice
			ok, err := tx.Read("member_devices", grant.DeviceID, &device)
			if err != nil {
				return result, err
			}
			if ok && !device.MultiSourceHint {
				device.MultiSourceHint = true
				tx.Put("member_devices", grant.DeviceID, device)
			}
		}
		if grant.LastHandshakeAt.After(old.LastHandshakeAt) || grant.MultiSourceHint != old.MultiSourceHint {
			grant.UpdatedAt = b.Now
			tx.Put("peer_grants", grant.GrantID, grant)
		}
	}
	for id, v := range days {
		if v.dirty {
			tx.Put(Legacy, id, v.doc)
		}
	}
	for id, v := range hours {
		if v.dirty {
			tx.Put(Hourly, id, v.doc)
		}
	}
	for id, v := range totals {
		tx.Put(Totals, id, *v)
	}
	for id := range dirtyPages {
		pages[id].Digest = digest
		tx.Put(Pages, id, *pages[id])
	}
	if !mem.IsOwner && !mem.QuotaUnlimited && mem.QuotaLimitBytes > 0 {
		job := QuotaJob{grant.MemberID, digest}
		tx.Put(Jobs, grant.MemberID, job)
		result.Job = &job
	}
	result.Inserted = len(fresh)
	return result, nil
}
