package wireguard

import (
	"strings"
	"testing"
)

func TestKeypairAndFingerprint(t *testing.T) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair error: %v", err)
	}
	derived, err := PublicKeyFromPrivate(priv)
	if err != nil || derived != pub {
		t.Fatalf("PublicKeyFromPrivate mismatch: got %q want %q (err=%v)", derived, pub, err)
	}
	fp, err := ShortFingerprint(pub)
	if err != nil || len(fp) != 9 || fp[4] != '-' {
		t.Fatalf("unexpected fingerprint %q (err=%v)", fp, err)
	}

	// Reject shell injection / bad base64 / all-zero
	for _, bad := range []string{
		"",
		"not-a-key",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", // all-zero 32 bytes
		pub + "\nmalicious",
	} {
		if _, err := ValidatePublicKey(bad); err == nil {
			t.Fatalf("expected invalid key error for %q", bad)
		}
	}
}

func TestIPAllocationAndSingleHostValidation(t *testing.T) {
	pool := "10.66.66.0/29" // hosts: .1 .. .6
	server := "10.66.66.1"

	ip1, err := AllocateNextIPv4(pool, server, nil)
	if err != nil || ip1 != "10.66.66.2/32" {
		t.Fatalf("expected 10.66.66.2/32, got %q (%v)", ip1, err)
	}

	occupied := []string{"10.66.66.2/32", "10.66.66.3/32", "10.66.66.4/32", "10.66.66.5/32", "10.66.66.6/32"}
	if _, err := AllocateNextIPv4(pool, server, occupied); err != ErrAddressPoolExhausted {
		t.Fatalf("expected ErrAddressPoolExhausted, got %v", err)
	}

	// Reject overlapping/wildcard or server IP
	for _, bad := range []string{"0.0.0.0/0", "10.66.66.0/29", "10.66.66.1/32", "10.66.66.7/32", "10.66.67.2/32"} {
		if _, err := ValidateSingleHostIPInPool(bad, pool, server); err == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
}

func TestLocalConfigAssembly(t *testing.T) {
	cPriv, _, _ := GenerateKeypair()
	_, sPub, _ := GenerateKeypair()

	params := ClientConfigParams{
		ProxyName:           "tokyo-wg",
		ClientPrivateKey:    cPriv,
		ClientTunnelIP:      "10.66.66.2/32",
		DNS:                 "1.1.1.1",
		MTU:                 1420,
		ServerPublicKey:     sPub,
		EndpointHost:        "203.0.113.10",
		EndpointPort:        51820,
		AllowedIPs:          "0.0.0.0/0, ::/0",
		PersistentKeepalive: 25,
	}
	conf, err := BuildWireGuardConf(params)
	if err != nil {
		t.Fatalf("BuildWireGuardConf failed: %v", err)
	}
	if !strings.Contains(conf, "PrivateKey = "+cPriv) || !strings.Contains(conf, "PublicKey = "+sPub) {
		t.Fatalf("conf missing expected keys:\n%s", conf)
	}

	yaml, err := BuildMihomoProxyYAML(params)
	if err != nil {
		t.Fatalf("BuildMihomoProxyYAML failed: %v", err)
	}
	if !strings.Contains(yaml, "type: wireguard") || !strings.Contains(yaml, `ip: "10.66.66.2"`) {
		t.Fatalf("mihomo yaml unexpected:\n%s", yaml)
	}

	// V1.1: Multi-node Mihomo YAML + local client public-key extraction (must NEVER return server pubkey as client identity!)
	cPriv2, cPub2, _ := GenerateKeypair()
	cPub1, _ := PublicKeyFromPrivate(cPriv)
	_, sPub2, _ := GenerateKeypair()
	p2 := params
	p2.ProxyName = "oregon-wg"
	p2.ClientPrivateKey = cPriv2
	p2.ClientTunnelIP = "10.66.66.3/32"
	p2.ServerPublicKey = sPub2
	p2.EndpointHost = "198.51.100.20"

	multi, err := BuildMihomoMultiNodeYAML("雷神笔记本-日美", []ClientConfigParams{params, p2})
	if err != nil {
		t.Fatalf("BuildMihomoMultiNodeYAML failed: %v", err)
	}
	if !strings.Contains(multi, "proxy-groups:") || !strings.Contains(multi, "tokyo-wg") || !strings.Contains(multi, "oregon-wg") {
		t.Fatalf("multi-node yaml missing proxy-groups:\n%s", multi)
	}

	extractedConf, err := ExtractClientIdentitiesFromConfig(conf)
	if err != nil || len(extractedConf) != 1 || extractedConf[0].ClientPublicKey != cPub1 || extractedConf[0].ClientPublicKey == sPub {
		t.Fatalf("ExtractClientIdentitiesFromConfig(conf) unexpected: %+v (err=%v)", extractedConf, err)
	}
	extractedYaml, err := ExtractClientIdentitiesFromConfig(multi)
	if err != nil || len(extractedYaml) != 2 || extractedYaml[0].ClientPublicKey != cPub1 || extractedYaml[1].ClientPublicKey != cPub2 {
		t.Fatalf("ExtractClientIdentitiesFromConfig(multi) unexpected: %+v (err=%v)", extractedYaml, err)
	}
}
