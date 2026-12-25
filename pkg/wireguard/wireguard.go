package wireguard

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var (
	ErrInvalidKey           = errors.New("invalid WireGuard key: expected 32-byte standard base64")
	ErrWeakKey              = errors.New("weak all-zero WireGuard key rejected")
	ErrAddressPoolExhausted = errors.New("tunnel IP address pool is exhausted")
	ErrInvalidTunnelIP      = errors.New("invalid or unauthorized tunnel IP")
	ErrUnsafeConfigField    = errors.New("unsafe characters in WireGuard config field")
)

// GenerateKeypair generates a fresh RFC 7748 X25519 WireGuard keypair using crypto/rand.
// Must ONLY be called on client/member devices — never on the control plane for member keys.
func GenerateKeypair() (privateKeyBase64 string, publicKeyBase64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate X25519 key: %w", err)
	}
	pub := priv.PublicKey()
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(pub.Bytes()),
		nil
}

// PublicKeyFromPrivate derives the WireGuard base64 public key from a base64 private key.
func PublicKeyFromPrivate(privBase64 string) (string, error) {
	raw, err := decodeKey32(privBase64)
	if err != nil {
		return "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", ErrInvalidKey
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// ValidatePublicKey strictly verifies a WireGuard public key (44-char base64 -> 32 non-zero bytes).
func ValidatePublicKey(pubBase64 string) ([]byte, error) {
	if strings.TrimSpace(pubBase64) != pubBase64 || len(pubBase64) != 44 {
		return nil, ErrInvalidKey
	}
	return decodeKey32(pubBase64)
}

func decodeKey32(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return nil, ErrInvalidKey
	}
	var nonZero byte
	for _, b := range raw {
		nonZero |= b
	}
	if nonZero == 0 {
		return nil, ErrWeakKey
	}
	return raw, nil
}

// ShortFingerprint returns a deterministic human-readable short fingerprint ("XXXX-XXXX")
// derived from SHA-256 of the decoded 32-byte public key.
func ShortFingerprint(pubBase64 string) (string, error) {
	raw, err := ValidatePublicKey(pubBase64)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	hx := strings.ToUpper(hex.EncodeToString(sum[:4]))
	return hx[:4] + "-" + hx[4:8], nil
}

// ValidateSingleHostIPInPool checks that ipOrCIDR represents a single host IP (/32 for IPv4)
// strictly within poolCIDR, not equal to network, broadcast, or serverTunnelIP.
func ValidateSingleHostIPInPool(ipOrCIDR, poolCIDR, serverTunnelIP string) (string, error) {
	pool, err := netip.ParsePrefix(strings.TrimSpace(poolCIDR))
	if err != nil || !pool.Addr().Is4() {
		return "", fmt.Errorf("invalid IPv4 pool CIDR %q", poolCIDR)
	}
	pool = pool.Masked()

	ipStr := strings.TrimSpace(ipOrCIDR)
	var addr netip.Addr
	if strings.Contains(ipStr, "/") {
		p, err := netip.ParsePrefix(ipStr)
		if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
			return "", ErrInvalidTunnelIP
		}
		addr = p.Addr()
	} else {
		a, err := netip.ParseAddr(ipStr)
		if err != nil || !a.Is4() {
			return "", ErrInvalidTunnelIP
		}
		addr = a
	}

	if !pool.Contains(addr) {
		return "", ErrInvalidTunnelIP
	}
	netAddr, bcastAddr := ipv4Bounds(pool)
	if addr == netAddr || addr == bcastAddr {
		return "", ErrInvalidTunnelIP
	}
	if serverTunnelIP != "" {
		srv, err := parseAddrFlexible(serverTunnelIP)
		if err == nil && addr == srv {
			return "", ErrInvalidTunnelIP
		}
	}
	return addr.String() + "/32", nil
}

// AllocateNextIPv4 deterministically allocates the next free host IP (/32) in poolCIDR,
// skipping network address, broadcast address, serverTunnelIP, and all existing/reserved IPs.
func AllocateNextIPv4(poolCIDR, serverTunnelIP string, occupiedIPs []string) (string, error) {
	pool, err := netip.ParsePrefix(strings.TrimSpace(poolCIDR))
	if err != nil || !pool.Addr().Is4() || pool.Bits() > 30 {
		return "", fmt.Errorf("invalid IPv4 pool CIDR %q", poolCIDR)
	}
	pool = pool.Masked()

	used := make(map[netip.Addr]struct{}, len(occupiedIPs)+3)
	netAddr, bcastAddr := ipv4Bounds(pool)
	used[netAddr] = struct{}{}
	used[bcastAddr] = struct{}{}
	if serverTunnelIP != "" {
		if srv, err := parseAddrFlexible(serverTunnelIP); err == nil {
			used[srv] = struct{}{}
		}
	}
	for _, s := range occupiedIPs {
		if a, err := parseAddrFlexible(s); err == nil {
			used[a] = struct{}{}
		}
	}

	start := ip4ToUint32(netAddr) + 1
	end := ip4ToUint32(bcastAddr) - 1
	for cur := start; cur <= end; cur++ {
		cand := uint32ToIP4(cur)
		if _, taken := used[cand]; !taken {
			return cand.String() + "/32", nil
		}
	}
	return "", ErrAddressPoolExhausted
}

func ipv4Bounds(p netip.Prefix) (netip.Addr, netip.Addr) {
	netU := ip4ToUint32(p.Addr())
	hostBits := uint32(32 - p.Bits())
	mask := (uint32(1) << hostBits) - 1
	return uint32ToIP4(netU), uint32ToIP4(netU | mask)
}

func ip4ToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIP4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func parseAddrFlexible(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, err
		}
		return p.Addr(), nil
	}
	return netip.ParseAddr(s)
}

// ClientConfigParams holds client-side-only assembly inputs (PrivateKey MUST stay local).
type ClientConfigParams struct {
	ProxyName           string
	ClientPrivateKey    string
	ClientTunnelIP      string // e.g. "10.66.66.5/32"
	DNS                 string // e.g. "1.1.1.1"
	MTU                 int    // e.g. 1420
	ServerPublicKey     string
	EndpointHost        string
	EndpointPort        int
	AllowedIPs          string // e.g. "0.0.0.0/0, ::/0"
	PersistentKeepalive int    // e.g. 25
}

func validateSafeLine(s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return ErrUnsafeConfigField
	}
	return nil
}

// BuildWireGuardConf assembles a standard WireGuard client .conf file locally.
func BuildWireGuardConf(p ClientConfigParams) (string, error) {
	if _, err := decodeKey32(p.ClientPrivateKey); err != nil {
		return "", fmt.Errorf("client private key: %w", err)
	}
	if _, err := ValidatePublicKey(p.ServerPublicKey); err != nil {
		return "", fmt.Errorf("server public key: %w", err)
	}
	for _, field := range []string{p.ClientTunnelIP, p.DNS, p.EndpointHost, p.AllowedIPs} {
		if err := validateSafeLine(field); err != nil {
			return "", err
		}
	}
	if p.EndpointHost == "" || p.EndpointPort <= 0 || p.EndpointPort > 65535 {
		return "", errors.New("invalid server endpoint")
	}
	allowed := p.AllowedIPs
	if allowed == "" {
		allowed = "0.0.0.0/0, ::/0"
	}
	mtu := p.MTU
	if mtu <= 0 {
		mtu = 1420
	}
	keepalive := p.PersistentKeepalive
	if keepalive <= 0 {
		keepalive = 25
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + p.ClientPrivateKey + "\n")
	b.WriteString("Address = " + p.ClientTunnelIP + "\n")
	if p.DNS != "" {
		b.WriteString("DNS = " + p.DNS + "\n")
	}
	b.WriteString(fmt.Sprintf("MTU = %d\n\n", mtu))
	b.WriteString("[Peer]\n")
	b.WriteString("PublicKey = " + p.ServerPublicKey + "\n")
	b.WriteString(fmt.Sprintf("Endpoint = %s:%d\n", p.EndpointHost, p.EndpointPort))
	b.WriteString("AllowedIPs = " + allowed + "\n")
	b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", keepalive))
	return b.String(), nil
}

// BuildMihomoProxyYAML assembles a Mihomo / Clash Meta WireGuard proxy entry locally.
func BuildMihomoProxyYAML(p ClientConfigParams) (string, error) {
	return BuildMihomoMultiNodeYAML("misslsf-wg", []ClientConfigParams{p})
}

// BuildMihomoMultiNodeYAML assembles a ready-to-import Clash Meta / Mihomo YAML containing
// one or more independent WireGuard nodes plus a selectable proxy group (V1.1 §3.3, B04).
// Private keys remain strictly local and are never transmitted or logged.
func BuildMihomoMultiNodeYAML(groupName string, nodes []ClientConfigParams) (string, error) {
	if len(nodes) == 0 {
		return "", errors.New("at least one node config is required")
	}
	if strings.TrimSpace(groupName) == "" {
		groupName = "misslsf-VPN"
	}
	if err := validateSafeLine(groupName); err != nil {
		return "", err
	}

	var b strings.Builder
	var names []string
	b.WriteString("proxies:\n")
	for i, p := range nodes {
		if _, err := decodeKey32(p.ClientPrivateKey); err != nil {
			return "", fmt.Errorf("node %d client private key: %w", i, err)
		}
		if _, err := ValidatePublicKey(p.ServerPublicKey); err != nil {
			return "", fmt.Errorf("node %d server public key: %w", i, err)
		}
		name := strings.TrimSpace(p.ProxyName)
		if name == "" {
			name = fmt.Sprintf("misslsf-node-%d", i+1)
		}
		for _, field := range []string{name, p.ClientTunnelIP, p.EndpointHost} {
			if err := validateSafeLine(field); err != nil {
				return "", err
			}
		}
		if p.EndpointHost == "" || p.EndpointPort <= 0 || p.EndpointPort > 65535 {
			return "", fmt.Errorf("node %d invalid server endpoint", i)
		}
		ipOnly := strings.Split(p.ClientTunnelIP, "/")[0]
		mtu := p.MTU
		if mtu <= 0 {
			mtu = 1420
		}
		names = append(names, name)
		b.WriteString(fmt.Sprintf("  - name: %q\n", name))
		b.WriteString("    type: wireguard\n")
		b.WriteString(fmt.Sprintf("    server: %q\n", p.EndpointHost))
		b.WriteString(fmt.Sprintf("    port: %d\n", p.EndpointPort))
		b.WriteString(fmt.Sprintf("    ip: %q\n", ipOnly))
		b.WriteString(fmt.Sprintf("    private-key: %q\n", p.ClientPrivateKey))
		b.WriteString(fmt.Sprintf("    public-key: %q\n", p.ServerPublicKey))
		b.WriteString("    remote-dns-resolve: true\n")
		b.WriteString("    udp: true\n")
		b.WriteString(fmt.Sprintf("    mtu: %d\n", mtu))
	}

	if len(names) > 1 {
		b.WriteString("\nproxy-groups:\n")
		b.WriteString(fmt.Sprintf("  - name: %q\n", groupName))
		b.WriteString("    type: select\n")
		b.WriteString("    proxies:\n")
		for _, n := range names {
			b.WriteString(fmt.Sprintf("      - %q\n", n))
		}
	}
	return b.String(), nil
}

// ExtractedClientIdentity holds ONLY the derived client public identity from an existing config.
// Server public keys ([Peer].PublicKey / public-key) are strictly ignored as client identity (V1.1 §3.2).
type ExtractedClientIdentity struct {
	ClientPublicKey  string `json:"clientPublicKey"`
	ShortFingerprint string `json:"shortFingerprint"`
	TunnelIPHint     string `json:"tunnelIpHint,omitempty"`
	EndpointHint     string `json:"endpointHint,omitempty"`
	Format           string `json:"format"` // "wireguard_conf" | "mihomo_yaml"
}

// ExtractClientIdentitiesFromConfig locally parses a WireGuard .conf or Mihomo YAML file,
// derives the client PublicKey from each client PrivateKey using RFC 7748 X25519,
// and returns ONLY public keys & short fingerprints (never returning private keys).
func ExtractClientIdentitiesFromConfig(content string) ([]ExtractedClientIdentity, error) {
	var out []ExtractedClientIdentity
	seen := make(map[string]bool)

	// 1. Check standard WireGuard .conf ([Interface] PrivateKey = ...)
	inInterface := false
	inPeer := false
	var wgPriv, wgAddr, wgEndpoint string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.EqualFold(line, "[Interface]") {
			inInterface, inPeer = true, false
			continue
		}
		if strings.EqualFold(line, "[Peer]") {
			inInterface, inPeer = false, true
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		if inInterface && strings.EqualFold(k, "PrivateKey") {
			wgPriv = v
		} else if inInterface && strings.EqualFold(k, "Address") {
			wgAddr = strings.Split(v, ",")[0]
		} else if inPeer && strings.EqualFold(k, "Endpoint") {
			wgEndpoint = v
		}
	}
	if wgPriv != "" {
		pub, err := PublicKeyFromPrivate(wgPriv)
		if err != nil {
			return nil, fmt.Errorf("invalid WireGuard [Interface] PrivateKey: %w", err)
		}
		fp, _ := ShortFingerprint(pub)
		seen[pub] = true
		out = append(out, ExtractedClientIdentity{
			ClientPublicKey:  pub,
			ShortFingerprint: fp,
			TunnelIPHint:     strings.TrimSpace(wgAddr),
			EndpointHint:     strings.TrimSpace(wgEndpoint),
			Format:           "wireguard_conf",
		})
	}

	// 2. Check Mihomo / Clash Meta YAML (`private-key: "..."` entries; NEVER reads `public-key` as client identity!)
	var curIP, curServer string
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		trimmed := strings.TrimPrefix(line, "- ")
		kv := strings.SplitN(trimmed, ":", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
		switch k {
		case "ip":
			curIP = v
		case "server":
			curServer = v
		case "private-key":
			if pub, err := PublicKeyFromPrivate(v); err == nil && !seen[pub] {
				fp, _ := ShortFingerprint(pub)
				seen[pub] = true
				out = append(out, ExtractedClientIdentity{
					ClientPublicKey:  pub,
					ShortFingerprint: fp,
					TunnelIPHint:     curIP,
					EndpointHint:     curServer,
					Format:           "mihomo_yaml",
				})
			}
		}
	}

	if len(out) == 0 {
		return nil, errors.New("未在配置中找到有效的客户端 PrivateKey / private-key（注意：不会将服务端 PublicKey 误作客户端身份）")
	}
	return out, nil
}
