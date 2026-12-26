package collector

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/misslsf/misslsf/node-agent/internal/wghelper"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/units"
	"github.com/misslsf/misslsf/pkg/wireguard"
	_ "modernc.org/sqlite"
)

const (
	multiSourceWindow      = 10 * time.Minute
	multiSourceMinDistinct = 4
)

// Store persists peer counter baselines, offline unsent usage deltas, and cached desired peers in SQLite.
type Store struct {
	db         *sql.DB
	mu         sync.Mutex
	ifaceEpoch string
	saltDay    string
	dailySalt  []byte
	// In-memory rolling 10-min salted endpoint hashes per peer (NEVER persisted, real IP never stored)
	endpointHist map[string][]saltedHit
	nowFunc      func() time.Time
}

type saltedHit struct {
	hash string
	at   time.Time
}

func Open(dbPath, ifaceEpoch string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	schema := `
	PRAGMA journal_mode=WAL;
	CREATE TABLE IF NOT EXISTS peer_baselines (
		public_key TEXT PRIMARY KEY,
		fingerprint TEXT NOT NULL,
		iface_epoch TEXT NOT NULL,
		segment_id INTEGER NOT NULL,
		seq INTEGER NOT NULL,
		last_rx INTEGER NOT NULL,
		last_tx INTEGER NOT NULL,
		tracking_start_utc TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS pending_deltas (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		iface_epoch TEXT NOT NULL,
		public_key TEXT NOT NULL,
		fingerprint TEXT NOT NULL,
		segment_id INTEGER NOT NULL,
		seq INTEGER NOT NULL,
		sampled_at_utc TEXT NOT NULL,
		delta_rx INTEGER NOT NULL,
		delta_tx INTEGER NOT NULL,
		last_handshake_utc TEXT,
		multi_source_hint INTEGER NOT NULL DEFAULT 0,
		is_final_before_revoke INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS cached_state (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init agent sqlite schema: %w", err)
	}
	if ifaceEpoch == "" {
		ifaceEpoch = fmt.Sprintf("ep_%d", time.Now().UTC().Unix())
	}
	s := &Store{
		db:           db,
		ifaceEpoch:   ifaceEpoch,
		endpointHist: make(map[string][]saltedHit),
		nowFunc:      func() time.Time { return time.Now().UTC() },
	}
	s.rotateSaltLocked(s.nowFunc())
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) WithClock(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

func (s *Store) SetCachedState(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO cached_state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v)
	return err
}

func (s *Store) GetCachedState(k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v string
	err := s.db.QueryRow(`SELECT value FROM cached_state WHERE key = ?`, k).Scan(&v)
	return v, err
}

// RecordSnapshot ingests one 15-second WireGuard dump, computing strictly non-negative deltas,
// opening a new segment on counter regression or interface epoch change, and buffering in SQLite.
func (s *Store) RecordSnapshot(dump wghelper.ServerDump, finalForPubKey string) ([]apiv1.AgentObservedPeer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.nowFunc()
	s.rotateSaltLocked(now)
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var observed []apiv1.AgentObservedPeer
	for _, p := range dump.Peers {
		fp, err := wireguard.ShortFingerprint(p.PublicKey)
		if err != nil {
			continue
		}
		var hsStr string
		if !p.LatestHandshake.IsZero() {
			hsStr = p.LatestHandshake.UTC().Format(time.RFC3339)
		}
		observed = append(observed, apiv1.AgentObservedPeer{
			PublicKey:        p.PublicKey,
			ShortFingerprint: fp,
			AllowedIPs:       p.AllowedIPs,
			LastHandshakeUtc: hsStr,
		})

		isFinal := finalForPubKey != "" && p.PublicKey == finalForPubKey
		if finalForPubKey != "" && !isFinal {
			continue
		}

		multiHint := s.checkMultiSourceLocked(p.PublicKey, p.Endpoint, now)

		var prevEpoch string
		var segID, seq, lastRx, lastTx int64
		row := tx.QueryRow(`SELECT iface_epoch, segment_id, seq, last_rx, last_tx FROM peer_baselines WHERE public_key = ?`, p.PublicKey)
		scanErr := row.Scan(&prevEpoch, &segID, &seq, &lastRx, &lastTx)

		if scanErr == sql.ErrNoRows {
			// First observation establishes baseline — never fabricate historical deltas (PRD §4.4)
			_, err = tx.Exec(`INSERT INTO peer_baselines(public_key, fingerprint, iface_epoch, segment_id, seq, last_rx, last_tx, tracking_start_utc) VALUES(?,?,?,?,?,?,?,?)`,
				p.PublicKey, fp, s.ifaceEpoch, 1, 0, p.TransferRx, p.TransferTx, now.Format(time.RFC3339))
			if err != nil {
				return nil, err
			}
			continue
		} else if scanErr != nil {
			return nil, scanErr
		}

		var deltaRx, deltaTx int64
		// A process restart alone does not reset kernel counters.
		if p.TransferRx < lastRx || p.TransferTx < lastTx {
			// Kernel counter regression -> start new segment, take current value as new delta (never negative!)
			segID++
			seq = 1
			deltaRx = max64(0, p.TransferRx)
			deltaTx = max64(0, p.TransferTx)
		} else {
			seq++
			deltaRx = p.TransferRx - lastRx
			deltaTx = p.TransferTx - lastTx
		}

		_, err = tx.Exec(`UPDATE peer_baselines SET iface_epoch=?, segment_id=?, seq=?, last_rx=?, last_tx=? WHERE public_key=?`,
			s.ifaceEpoch, segID, seq, p.TransferRx, p.TransferTx, p.PublicKey)
		if err != nil {
			return nil, err
		}

		if deltaRx > 0 || deltaTx > 0 || multiHint || isFinal {
			hintInt := 0
			if multiHint {
				hintInt = 1
			}
			finalInt := 0
			if isFinal {
				finalInt = 1
			}
			_, err = tx.Exec(`INSERT INTO pending_deltas(iface_epoch, public_key, fingerprint, segment_id, seq, sampled_at_utc, delta_rx, delta_tx, last_handshake_utc, multi_source_hint, is_final_before_revoke) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
				s.ifaceEpoch, p.PublicKey, fp, segID, seq, now.Format(time.RFC3339), deltaRx, deltaTx, hsStr, hintInt, finalInt)
			if err != nil {
				return nil, err
			}
		}
	}
	return observed, tx.Commit()
}

// PeekPendingDeltas returns up to limit buffered deltas awaiting control-plane upload.
func (s *Store) PeekPendingDeltas(limit int) ([]int64, []apiv1.AgentPeerDelta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT id, iface_epoch, public_key, fingerprint, segment_id, seq, sampled_at_utc, delta_rx, delta_tx, last_handshake_utc, multi_source_hint, is_final_before_revoke FROM pending_deltas ORDER BY id ASC LIMIT ?`, limit)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var ids []int64
	var out []apiv1.AgentPeerDelta
	for rows.Next() {
		var id, segID, seq, rx, tx int64
		var ep, pk, fp, sampledAt string
		var hs sql.NullString
		var hint, final int
		if err := rows.Scan(&id, &ep, &pk, &fp, &segID, &seq, &sampledAt, &rx, &tx, &hs, &hint, &final); err != nil {
			return nil, nil, err
		}
		ids = append(ids, id)
		out = append(out, apiv1.AgentPeerDelta{
			IfaceEpoch:       ep,
			PublicKey:        pk,
			ShortFingerprint: fp,
			SegmentID:        segID,
			Seq:              seq,
			SampledAtUtc:     sampledAt,
			DeltaRxBytes:     units.BytesToDecimalString(rx),
			DeltaTxBytes:     units.BytesToDecimalString(tx),
			LastHandshakeUtc: hs.String,
			MultiSourceHint:  hint == 1,
			IsFinalBeforeRev: final == 1,
		})
	}
	return ids, out, rows.Err()
}

// DeletePendingDeltas removes deltas confirmed received by the control plane.
func (s *Store) DeletePendingDeltas(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`DELETE FROM pending_deltas WHERE id = ?`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, id := range ids {
		if _, err := stmt.Exec(id); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) rotateSaltLocked(now time.Time) {
	day := now.UTC().Format("2006-01-02")
	if s.saltDay != day || len(s.dailySalt) == 0 {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		s.dailySalt = b
		s.saltDay = day
		s.endpointHist = make(map[string][]saltedHit)
	}
}

// checkMultiSourceLocked hashes source IP with a daily ephemeral salt and detects >= 4 distinct
// source IPs in 10 minutes as a non-blocking risk hint (PRD §4.3 — NEVER stores real IP or auto-bans).
func (s *Store) checkMultiSourceLocked(pubKey, endpoint string, now time.Time) bool {
	if endpoint == "" {
		return false
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	mac := hmac.New(sha256.New, s.dailySalt)
	mac.Write([]byte(host))
	h := hex.EncodeToString(mac.Sum(nil)[:8])

	cutoff := now.Add(-multiSourceWindow)
	prev := s.endpointHist[pubKey]
	var kept []saltedHit
	distinct := make(map[string]bool)
	for _, item := range prev {
		if item.at.After(cutoff) {
			kept = append(kept, item)
			distinct[item.hash] = true
		}
	}
	kept = append(kept, saltedHit{hash: h, at: now})
	distinct[h] = true
	s.endpointHist[pubKey] = kept
	return len(distinct) >= multiSourceMinDistinct
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// QueueStats does not expose public keys or addresses.
func (s *Store) QueueStats() (apiv1.QueueStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var v apiv1.QueueStats
	err := s.db.QueryRow("SELECT count(*),coalesce(min(sampled_at_utc),'') FROM pending_deltas").Scan(&v.Pending, &v.Oldest)
	return v, err
}
