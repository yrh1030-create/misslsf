package reconciler_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/misslsf/misslsf/node-agent/internal/collector"
	"github.com/misslsf/misslsf/node-agent/internal/reconciler"
	"github.com/misslsf/misslsf/node-agent/internal/wghelper"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

type fakeHelper struct {
	serverPub string
	peers     map[string]wghelper.PeerDump
	lastConf  []wghelper.ManagedPeerConf
	syncCalls int
}

func (f *fakeHelper) Dump(_ string) (wghelper.ServerDump, error) {
	out := wghelper.ServerDump{ServerPublicKey: f.serverPub, ListenPort: 51820}
	for _, p := range f.peers {
		out.Peers = append(out.Peers, p)
	}
	return out, nil
}

func (f *fakeHelper) SetPeer(_, pubKey, allowedIP string) error {
	p := f.peers[pubKey]
	p.PublicKey = pubKey
	p.AllowedIPs = allowedIP
	f.peers[pubKey] = p
	return nil
}

func (f *fakeHelper) RemovePeer(_, pubKey string) error {
	delete(f.peers, pubKey)
	return nil
}

func (f *fakeHelper) SyncConfig(_ string, _ int64, peers []wghelper.ManagedPeerConf) error {
	f.syncCalls++
	f.lastConf = peers
	return nil
}

func TestServerPrivateKeyStrippedFromDump(t *testing.T) {
	sPriv, sPub, _ := wireguard.GenerateKeypair()
	_, pPub, _ := wireguard.GenerateKeypair()
	raw := fmt.Sprintf("%s\t%s\t51820\toff\n%s\t(none)\t203.0.113.5:41234\t10.66.66.2/32\t1766620800\t1200\t3400\t25\n", sPriv, sPub, pPub)

	dump, err := wghelper.ParseWGDumpStripped(raw)
	if err != nil {
		t.Fatalf("ParseWGDumpStripped failed: %v", err)
	}
	if dump.ServerPublicKey != sPub || len(dump.Peers) != 1 || dump.Peers[0].TransferTx != 3400 {
		t.Fatalf("unexpected parsed dump: %+v", dump)
	}
	// Ensure private key never appears anywhere in parsed output
	if strings.Contains(fmt.Sprintf("%+v", dump), sPriv) {
		t.Fatalf("SECURITY FAILURE: server private key leaked into dump struct!")
	}
}

func TestConfigMergePreservesInterfaceVerbatim(t *testing.T) {
	_, p1, _ := wireguard.GenerateKeypair()
	existing := "[Interface]\nPrivateKey = SUPER_SECRET_LOCAL_ONLY\nAddress = 10.66.66.1/24\nListenPort = 51820\n\n[Peer]\nPublicKey = OLD_REVOKED\nAllowedIPs = 10.66.66.9/32\n"
	merged, err := wghelper.MergeConfPreservingInterface(existing, 7, []wghelper.ManagedPeerConf{
		{PublicKey: p1, AllowedIP: "10.66.66.2/32", CommentTag: "owner:ABCD-1234"},
	})
	if err != nil {
		t.Fatalf("merge failed: %v", err)
	}
	if !strings.Contains(merged, "PrivateKey = SUPER_SECRET_LOCAL_ONLY") {
		t.Fatalf("lost [Interface] section")
	}
	if strings.Contains(merged, "OLD_REVOKED") || !strings.Contains(merged, p1) {
		t.Fatalf("revoked peer not replaced properly:\n%s", merged)
	}
}

func TestCollectorCounterResetAndSaltedMultiSourceHint(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent.db")
	st, err := collector.Open(dbPath, "ep1")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	_, sPub, _ := wireguard.GenerateKeypair()
	_, peerPub, _ := wireguard.GenerateKeypair()

	// 1st snapshot -> baseline (no fabricated history delta)
	_, _ = st.RecordSnapshot(wghelper.ServerDump{
		ServerPublicKey: sPub,
		Peers:           []wghelper.PeerDump{{PublicKey: peerPub, Endpoint: "198.51.100.1:1000", TransferRx: 500, TransferTx: 1000}},
	}, "")
	_, d0, _ := st.PeekPendingDeltas(10)
	if len(d0) != 0 {
		t.Fatalf("baseline should emit 0 deltas, got %d", len(d0))
	}

	// 2nd snapshot -> normal +200/+300
	_, _ = st.RecordSnapshot(wghelper.ServerDump{
		ServerPublicKey: sPub,
		Peers:           []wghelper.PeerDump{{PublicKey: peerPub, Endpoint: "198.51.100.2:1000", TransferRx: 700, TransferTx: 1300}},
	}, "")
	// 3rd snapshot -> counter regression after wg restart (rx=100 < 700, tx=250 < 1300) -> opens segment 2, non-negative!
	_, _ = st.RecordSnapshot(wghelper.ServerDump{
		ServerPublicKey: sPub,
		Peers:           []wghelper.PeerDump{{PublicKey: peerPub, Endpoint: "198.51.100.3:1000", TransferRx: 100, TransferTx: 250}},
	}, "")
	// 4th distinct endpoint IP within 10 min -> triggers privacy-preserving MultiSourceHint
	_, _ = st.RecordSnapshot(wghelper.ServerDump{
		ServerPublicKey: sPub,
		Peers:           []wghelper.PeerDump{{PublicKey: peerPub, Endpoint: "198.51.100.4:1000", TransferRx: 150, TransferTx: 300}},
	}, "")

	_, deltas, err := st.PeekPendingDeltas(10)
	if err != nil || len(deltas) != 3 {
		t.Fatalf("expected 3 deltas, got %d (err=%v)", len(deltas), err)
	}
	if deltas[0].DeltaTxBytes != "300" || deltas[1].SegmentID != 2 || deltas[1].DeltaTxBytes != "250" {
		t.Fatalf("unexpected counter regression handling: %+v", deltas)
	}
	if !deltas[2].MultiSourceHint {
		t.Fatalf("expected MultiSourceHint=true on 4 distinct source IPs in 10 minutes")
	}
}

func TestBootFailClosedPreservesOwnerBlocksGuests(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent.db")
	st, err := collector.Open(dbPath, "ep1")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	_, sPub, _ := wireguard.GenerateKeypair()
	_, ownerPub, _ := wireguard.GenerateKeypair()
	_, guestPub, _ := wireguard.GenerateKeypair()
	ownerFP, _ := wireguard.ShortFingerprint(ownerPub)
	guestFP, _ := wireguard.ShortFingerprint(guestPub)

	fh := &fakeHelper{
		serverPub: sPub,
		peers: map[string]wghelper.PeerDump{
			ownerPub: {PublicKey: ownerPub, AllowedIPs: "10.66.66.2/32", TransferTx: 100},
			guestPub: {PublicKey: guestPub, AllowedIPs: "10.66.66.3/32", TransferTx: 500},
		},
	}
	rec := reconciler.New("wg0", fh, st)

	// Managed mode sync caches both owner & guest and verifies live readback
	res, err := rec.ApplySync(apiv1.AgentSyncResponse{
		ConfigRevision: 2,
		Mode:           "managed",
		InterfaceName:  "wg0",
		DesiredPeers: []apiv1.AgentDesiredPeer{
			{PublicKey: ownerPub, ShortFingerprint: ownerFP, AllowedIP: "10.66.66.2/32", IsOwner: true},
			{PublicKey: guestPub, ShortFingerprint: guestFP, AllowedIP: "10.66.66.3/32", IsOwner: false, ExpiresAtUtc: time.Now().Add(time.Hour).Format(time.RFC3339)},
		},
	})
	if err != nil {
		t.Fatalf("ApplySync failed: %v", err)
	}
	if len(res.VerifiedPresent) != 2 {
		t.Fatalf("expected 2 live-readback VerifiedPresent peers, got %d", len(res.VerifiedPresent))
	}

	// Simulate VM reboot before control plane sync succeeds: BootEnforceFailClosed MUST keep owner & remove guest!
	if err := rec.BootEnforceFailClosed(); err != nil {
		t.Fatalf("BootEnforceFailClosed failed: %v", err)
	}
	if _, hasOwner := fh.peers[ownerPub]; !hasOwner {
		t.Fatalf("boot fail-closed locked out owner!")
	}
	if _, hasGuest := fh.peers[guestPub]; hasGuest {
		t.Fatalf("boot fail-closed failed to block unverified guest!")
	}
}

func TestApplySyncRejectsFailedLiveReadback(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent.db")
	st, err := collector.Open(dbPath, "ep1")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	_, sPub, _ := wireguard.GenerateKeypair()
	_, guestPub, _ := wireguard.GenerateKeypair()
	guestFP, _ := wireguard.ShortFingerprint(guestPub)

	// Helper whose SetPeer silently drops the write so post-apply Dump misses the peer
	fh := &silentDropHelper{serverPub: sPub}
	rec := reconciler.New("wg0", fh, st)
	_, err = rec.ApplySync(apiv1.AgentSyncResponse{
		ConfigRevision: 3,
		Mode:           "managed",
		InterfaceName:  "wg0",
		DesiredPeers: []apiv1.AgentDesiredPeer{
			{PublicKey: guestPub, ShortFingerprint: guestFP, AllowedIP: "10.66.66.5/32"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "readback mismatch") {
		t.Fatalf("expected readback mismatch error when kernel peer missing, got: %v", err)
	}
}

type silentDropHelper struct{ serverPub string }

func (f *silentDropHelper) Dump(_ string) (wghelper.ServerDump, error) {
	return wghelper.ServerDump{ServerPublicKey: f.serverPub, ListenPort: 51820}, nil
}
func (f *silentDropHelper) SetPeer(_, _, _ string) error                       { return nil }
func (f *silentDropHelper) RemovePeer(_, _ string) error                       { return nil }
func (f *silentDropHelper) SyncConfig(_ string, _ int64, _ []wghelper.ManagedPeerConf) error {
	return nil
}
