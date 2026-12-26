package wghelper

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/misslsf/misslsf/pkg/wireguard"
)

var validIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,15}$`)

var (
	ErrInvalidInterface = errors.New("invalid WireGuard interface name")
	ErrPeerStillPresent = errors.New("peer remained present after removal verification")
)

// PeerDump is one sanitized peer line from `wg show <iface> dump`.
type PeerDump struct {
	PublicKey       string
	Endpoint        string // Used strictly locally for salted anomaly hashing, never uploaded
	AllowedIPs      string
	LatestHandshake time.Time
	TransferRx      int64 // Bytes received by server from peer
	TransferTx      int64 // Bytes transmitted by server to peer (default member usage)
}

// ServerDump is the sanitized interface snapshot with server PrivateKey strictly stripped.
type ServerDump struct {
	ServerPublicKey string
	ListenPort      int
	Peers           []PeerDump
}

// ManagedPeerConf describes one desired peer entry for persistent wg0.conf synchronization.
type ManagedPeerConf struct {
	PublicKey  string `json:"publicKey"`
	AllowedIP  string `json:"allowedIp"`
	CommentTag string `json:"commentTag,omitempty"`
}

func ValidateInterface(iface string) error {
	if !validIfaceRe.MatchString(iface) {
		return fmt.Errorf("%w: %q", ErrInvalidInterface, iface)
	}
	return nil
}

// ParseWGDumpStripped parses `wg show <iface> dump` output and IMMEDIATELY discards column 0
// of the interface line (server PrivateKey) so it never escapes the restricted helper (PRD §4.4).
func ParseWGDumpStripped(raw string) (ServerDump, error) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return ServerDump{}, errors.New("empty wg dump output")
	}

	// Interface line format: private-key \t public-key \t listen-port \t fwmark
	ifaceCols := strings.Split(strings.TrimRight(lines[0], "\r"), "\t")
	if len(ifaceCols) < 3 {
		return ServerDump{}, errors.New("malformed wg dump interface line")
	}
	// Intentionally ignore ifaceCols[0] (server private key)!
	pubKey := strings.TrimSpace(ifaceCols[1])
	if _, err := wireguard.ValidatePublicKey(pubKey); err != nil {
		return ServerDump{}, fmt.Errorf("invalid server public key in dump: %w", err)
	}
	port, _ := strconv.Atoi(strings.TrimSpace(ifaceCols[2]))

	out := ServerDump{
		ServerPublicKey: pubKey,
		ListenPort:      port,
	}

	// Peer line format: public-key \t preshared-key \t endpoint \t allowed-ips \t latest-handshake \t transfer-rx \t transfer-tx \t persistent-keepalive
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 7 {
			continue
		}
		pPub := strings.TrimSpace(cols[0])
		if _, err := wireguard.ValidatePublicKey(pPub); err != nil {
			continue
		}
		ep := strings.TrimSpace(cols[2])
		if ep == "(none)" {
			ep = ""
		}
		allowed := strings.TrimSpace(cols[3])
		hsUnix, _ := strconv.ParseInt(strings.TrimSpace(cols[4]), 10, 64)
		rx, _ := strconv.ParseInt(strings.TrimSpace(cols[5]), 10, 64)
		tx, _ := strconv.ParseInt(strings.TrimSpace(cols[6]), 10, 64)
		var hs time.Time
		if hsUnix > 0 {
			hs = time.Unix(hsUnix, 0).UTC()
		}
		out.Peers = append(out.Peers, PeerDump{
			PublicKey:       pPub,
			Endpoint:        ep,
			AllowedIPs:      allowed,
			LatestHandshake: hs,
			TransferRx:      rx,
			TransferTx:      tx,
		})
	}
	return out, nil
}

// MergeConfPreservingInterface preserves the existing [Interface] section verbatim
// (never logging or uploading PrivateKey) and replaces [Peer] blocks atomically.
func MergeConfPreservingInterface(existingConf string, revision int64, peers []ManagedPeerConf) (string, error) {
	// Extract everything before the first [Peer] header
	lines := strings.Split(existingConf, "\n")
	var ifaceLines []string
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.EqualFold(trimmed, "[Peer]") {
			break
		}
		if strings.HasPrefix(trimmed, managedMarker) {
			continue
		}
		ifaceLines = append(ifaceLines, ln)
	}
	ifaceSection := strings.TrimRight(strings.Join(ifaceLines, "\n"), "\r\n")
	if !strings.Contains(ifaceSection, "[Interface]") {
		return "", errors.New("existing wg config missing [Interface] section; aborting to avoid data loss")
	}

	sorted := make([]ManagedPeerConf, len(peers))
	copy(sorted, peers)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].PublicKey < sorted[j].PublicKey })

	var b strings.Builder
	b.WriteString(ifaceSection)
	b.WriteString(fmt.Sprintf("\n\n# misslsf-managed-revision: %d\n", revision))
	for _, p := range sorted {
		if _, err := wireguard.ValidatePublicKey(p.PublicKey); err != nil {
			return "", fmt.Errorf("invalid peer public key: %w", err)
		}
		if strings.ContainsAny(p.AllowedIP, "\r\n\x00 ") || p.AllowedIP == "" {
			return "", fmt.Errorf("invalid peer allowed IP: %q", p.AllowedIP)
		}
		b.WriteString("\n[Peer]\n")
		if p.CommentTag != "" {
			clean := strings.NewReplacer("\r", "", "\n", "").Replace(p.CommentTag)
			b.WriteString("# " + clean + "\n")
		}
		b.WriteString("PublicKey = " + p.PublicKey + "\n")
		b.WriteString("AllowedIPs = " + p.AllowedIP + "\n")
	}
	return b.String(), nil
}

// Privileged paths are compiled in. Accepting them as arguments would let the
// low-privilege agent user make root write outside the WireGuard directory.
const (
	ConfDir = "/etc/wireguard"
	// Inside the root-only WireGuard directory, never below the agent-owned state directory.
	BackupDir = "/etc/wireguard/misslsf-backups"
	// InterfaceLockFile is written by the root installer and pins the helper to one interface.
	InterfaceLockFile = "/etc/misslsf-agent/interface"

	managedMarker = "# misslsf-managed-revision:"
)

// CheckInterfaceLock rejects any interface other than the one selected at install time.
// A missing file (installations before 1.3.3) keeps the previous behaviour.
func CheckInterfaceLock(lockFile, iface string) error {
	raw, err := os.ReadFile(lockFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(raw)) != iface {
		return fmt.Errorf("%w: %q is not the managed interface", ErrInvalidInterface, iface)
	}
	return nil
}

// validateHostRoutes accepts only single-host prefixes, also inside comma-separated lists.
func validateHostRoutes(allowed string) error {
	for _, part := range strings.Split(allowed, ",") {
		p, err := netip.ParsePrefix(part)
		if err != nil || !p.IsSingleIP() {
			return fmt.Errorf("refusing non-host allowedIP %q", allowed)
		}
	}
	return nil
}

// backupOriginal stores the config as it was before misslsf managed it, exactly once.
// O_EXCL never follows a symlink at the final path component.
func backupOriginal(backupDir, name string, content []byte) error {
	if strings.Contains(string(content), managedMarker) {
		return nil
	}
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(backupDir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("backup path %s is not a directory", backupDir)
	}
	path := filepath.Join(backupDir, name+".pre-misslsf.bak")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		if info, statErr := os.Lstat(path); statErr != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("backup path %s is not a regular file", path)
		}
		return nil
	}
	if err != nil {
		return err
	}
	_, writeErr := f.Write(content)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// AtomicWriteConfig writes updated WireGuard config with 0600 permissions via temp file + rename,
// creating a one-time pre-misslsf backup if none exists yet.
func AtomicWriteConfig(confPath, backupDir string, revision int64, peers []ManagedPeerConf) error {
	info, err := os.Lstat(confPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", confPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular config %s", confPath)
	}
	existingBytes, err := os.ReadFile(confPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", confPath, err)
	}
	merged, err := MergeConfPreservingInterface(string(existingBytes), revision, peers)
	if err != nil {
		return err
	}
	if err := backupOriginal(backupDir, filepath.Base(confPath), existingBytes); err != nil {
		return fmt.Errorf("backup original config: %w", err)
	}

	dir := filepath.Dir(confPath)
	tmpFile, err := os.CreateTemp(dir, ".misslsf-wg-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmpFile.WriteString(merged); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, confPath)
}

// LiveDriver executes real `wg` binary commands (no shell!).
type LiveDriver struct {
	WGBinary string
}

func (d LiveDriver) wgBin() string {
	if d.WGBinary != "" {
		return d.WGBinary
	}
	return "wg"
}

func (d LiveDriver) Dump(iface string) (ServerDump, error) {
	if err := ValidateInterface(iface); err != nil {
		return ServerDump{}, err
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(d.wgBin(), "show", iface, "dump")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return ServerDump{}, fmt.Errorf("wg show dump failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return ParseWGDumpStripped(stdout.String())
}

func (d LiveDriver) SetPeer(iface, pubKey, allowedIP string) error {
	if err := ValidateInterface(iface); err != nil {
		return err
	}
	if _, err := wireguard.ValidatePublicKey(pubKey); err != nil {
		return err
	}
	if err := validateHostRoutes(allowedIP); err != nil {
		return err
	}
	cmd := exec.Command(d.wgBin(), "set", iface, "peer", pubKey, "allowed-ips", allowedIP)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("wg set peer failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (d LiveDriver) RemovePeer(iface, pubKey string) error {
	if err := ValidateInterface(iface); err != nil {
		return err
	}
	if _, err := wireguard.ValidatePublicKey(pubKey); err != nil {
		return err
	}
	cmd := exec.Command(d.wgBin(), "set", iface, "peer", pubKey, "remove")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("wg remove peer failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	// Verify peer is genuinely absent from running interface (PRD §4.4)
	dump, err := d.Dump(iface)
	if err != nil {
		return err
	}
	for _, p := range dump.Peers {
		if p.PublicKey == pubKey {
			return ErrPeerStillPresent
		}
	}
	return nil
}
