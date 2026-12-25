package reconciler

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/misslsf/misslsf/node-agent/internal/collector"
	"github.com/misslsf/misslsf/node-agent/internal/wghelper"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

// HelperClient abstracts calling the restricted misslsf-wg-helper binary (or mock in tests).
type HelperClient interface {
	Dump(iface string) (wghelper.ServerDump, error)
	SetPeer(iface, pubKey, allowedIP string) error
	RemovePeer(iface, pubKey string) error
	SyncConfig(iface string, revision int64, peers []wghelper.ManagedPeerConf) error
}

const (
	cacheKeySyncSnapshot = "last_sync_snapshot"
)

// Reconciler applies desired WireGuard peer states safely:
// - Never clears existing peers in observe_only mode
// - Persists revocations BEFORE mutating runtime wg0
// - Captures final transfer counter right before peer removal
// - Enforces fail-closed for guests on host boot while keeping verified owner tunnels up
type Reconciler struct {
	iface   string
	helper  HelperClient
	store   *collector.Store
	nowFunc func() time.Time
}

func New(iface string, helper HelperClient, st *collector.Store) *Reconciler {
	return &Reconciler{
		iface:   iface,
		helper:  helper,
		store:   st,
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

func (r *Reconciler) WithClock(fn func() time.Time) {
	if fn != nil {
		r.nowFunc = fn
	}
}

// BootEnforceFailClosed runs at VM startup before control-plane connectivity is confirmed (PRD §4.4).
// In managed mode, it removes all non-owner guest peers immediately and preserves ONLY verified owner peers
// until fresh authorization is pulled from the control plane.
func (r *Reconciler) BootEnforceFailClosed() error {
	raw, err := r.store.GetCachedState(cacheKeySyncSnapshot)
	if err != nil || raw == "" {
		return nil // Fresh install / observe_only: never wipe existing config!
	}
	var cached apiv1.AgentSyncResponse
	if err := json.Unmarshal([]byte(raw), &cached); err != nil {
		return err
	}
	if cached.Mode != "managed" {
		return nil
	}

	ownerKeys := make(map[string]wghelper.ManagedPeerConf)
	for _, dp := range cached.DesiredPeers {
		if dp.IsOwner {
			ownerKeys[dp.PublicKey] = wghelper.ManagedPeerConf{
				PublicKey:  dp.PublicKey,
				AllowedIP:  dp.AllowedIP,
				CommentTag: "owner:" + dp.ShortFingerprint,
			}
		}
	}

	dump, err := r.helper.Dump(r.iface)
	if err != nil {
		return err
	}
	for _, p := range dump.Peers {
		if _, keep := ownerKeys[p.PublicKey]; !keep {
			_ = r.helper.RemovePeer(r.iface, p.PublicKey)
		}
	}
	var ownerList []wghelper.ManagedPeerConf
	for _, oc := range ownerKeys {
		ownerList = append(ownerList, oc)
	}
	return r.helper.SyncConfig(r.iface, cached.ConfigRevision, ownerList)
}

// ApplyResult reports post-apply kernel read-back verification so the control plane
// never guesses node readiness from online heartbeats (V1.2 §4.3, C07).
type ApplyResult struct {
	VerifiedPresent []apiv1.AgentVerifiedPeer
	VerifiedAbsent  []string
}

// ApplySync reconciles live WireGuard peers and persistent wg0.conf with an authoritative control-plane snapshot.
func (r *Reconciler) ApplySync(resp apiv1.AgentSyncResponse) (ApplyResult, error) {
	var res ApplyResult
	// 1. Persist snapshot & revocations to local SQLite FIRST before mutating runtime interface (PRD §4.4)
	raw, _ := json.Marshal(resp)
	if err := r.store.SetCachedState(cacheKeySyncSnapshot, string(raw)); err != nil {
		return res, fmt.Errorf("persist sync snapshot: %w", err)
	}

	// Never mutate peers while in observe_only mode (PRD §4.2 item 5)
	if resp.Mode != "managed" {
		return res, nil
	}

	now := r.nowFunc()
	dump, err := r.helper.Dump(r.iface)
	if err != nil {
		return res, err
	}

	liveByKey := make(map[string]wghelper.PeerDump, len(dump.Peers))
	for _, p := range dump.Peers {
		liveByKey[p.PublicKey] = p
	}

	desiredByKey := make(map[string]apiv1.AgentDesiredPeer, len(resp.DesiredPeers))
	var activeConfs []wghelper.ManagedPeerConf
	for _, dp := range resp.DesiredPeers {
		if dp.ExpiresAtUtc != "" {
			if exp, pErr := time.Parse(time.RFC3339, dp.ExpiresAtUtc); pErr == nil && !now.Before(exp) {
				continue // Locally expired
			}
		}
		desiredByKey[dp.PublicKey] = dp
		role := "member"
		if dp.IsOwner {
			role = "owner"
		}
		activeConfs = append(activeConfs, wghelper.ManagedPeerConf{
			PublicKey:  dp.PublicKey,
			AllowedIP:  dp.AllowedIP,
			CommentTag: role + ":" + dp.ShortFingerprint,
		})
	}

	// 2. Remove every live peer not in desiredByKey (strict whitelist) — capture final counter first!
	for pubKey := range liveByKey {
		if _, ok := desiredByKey[pubKey]; ok {
			continue
		}
		// Best-effort final counter read before removing peer so no bytes are lost
		_, _ = r.store.RecordSnapshot(dump, pubKey)
		if remErr := r.helper.RemovePeer(r.iface, pubKey); remErr != nil {
			return res, remErr
		}
		res.VerifiedAbsent = append(res.VerifiedAbsent, pubKey)
	}

	// 3. Add or update only missing/changed desired peers (never restart the whole tunnel!)
	for pubKey, dp := range desiredByKey {
		live, exists := liveByKey[pubKey]
		if !exists || live.AllowedIPs != dp.AllowedIP {
			if setErr := r.helper.SetPeer(r.iface, dp.PublicKey, dp.AllowedIP); setErr != nil {
				return res, setErr
			}
		}
	}

	// 4. Atomically sync persistent wg0.conf so reboot/wg-quick never resurrects revoked peers
	if syncErr := r.helper.SyncConfig(r.iface, resp.ConfigRevision, activeConfs); syncErr != nil {
		return res, syncErr
	}

	// 5. V1.2 Live Read-Back Verification (PRD §4.3, C07):
	// Re-dump live WireGuard runtime state and confirm each active peer & revoked absence on kernel.
	postDump, err := r.helper.Dump(r.iface)
	if err != nil {
		return res, fmt.Errorf("post-apply live readback dump failed: %w", err)
	}
	postByKey := make(map[string]wghelper.PeerDump, len(postDump.Peers))
	for _, p := range postDump.Peers {
		postByKey[p.PublicKey] = p
	}
	absentSeen := make(map[string]bool, len(res.VerifiedAbsent))
	for _, k := range res.VerifiedAbsent {
		absentSeen[k] = true
	}
	for _, rk := range resp.RevokedPublicKeys {
		if _, stillLive := postByKey[rk]; !stillLive && !absentSeen[rk] {
			res.VerifiedAbsent = append(res.VerifiedAbsent, rk)
			absentSeen[rk] = true
		}
	}
	for pubKey, dp := range desiredByKey {
		live, ok := postByKey[pubKey]
		if !ok || live.AllowedIPs != dp.AllowedIP {
			return res, fmt.Errorf("live readback mismatch for peer %s (expected %s, live=%v)", dp.ShortFingerprint, dp.AllowedIP, ok)
		}
		res.VerifiedPresent = append(res.VerifiedPresent, apiv1.AgentVerifiedPeer{
			PublicKey: pubKey,
			AllowedIP: live.AllowedIPs,
		})
	}
	return res, nil
}

// EnforceLocalExpirations disconnects expired guest peers even when disconnected from the control plane.
func (r *Reconciler) EnforceLocalExpirations() error {
	raw, err := r.store.GetCachedState(cacheKeySyncSnapshot)
	if err != nil || raw == "" {
		return nil
	}
	var cached apiv1.AgentSyncResponse
	if err := json.Unmarshal([]byte(raw), &cached); err != nil || cached.Mode != "managed" {
		return nil
	}
	now := r.nowFunc()
	dump, err := r.helper.Dump(r.iface)
	if err != nil {
		return err
	}
	liveSet := make(map[string]bool, len(dump.Peers))
	for _, p := range dump.Peers {
		liveSet[p.PublicKey] = true
	}

	var remainingConfs []wghelper.ManagedPeerConf
	removedAny := false
	for _, dp := range cached.DesiredPeers {
		if !dp.IsOwner && dp.ExpiresAtUtc != "" {
			if exp, pErr := time.Parse(time.RFC3339, dp.ExpiresAtUtc); pErr == nil && !now.Before(exp) {
				if liveSet[dp.PublicKey] {
					_, _ = r.store.RecordSnapshot(dump, dp.PublicKey)
					_ = r.helper.RemovePeer(r.iface, dp.PublicKey)
					removedAny = true
				}
				continue
			}
		}
		remainingConfs = append(remainingConfs, wghelper.ManagedPeerConf{
			PublicKey:  dp.PublicKey,
			AllowedIP:  dp.AllowedIP,
			CommentTag: dp.ShortFingerprint,
		})
	}
	if removedAny {
		return r.helper.SyncConfig(r.iface, cached.ConfigRevision, remainingConfs)
	}
	return nil
}
