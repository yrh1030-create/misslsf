package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
	"github.com/misslsf/misslsf/pkg/wireguard"
)

// misslsf-keygen V1.1 — Zero-dependency desktop onboarding & local public-key claim tool.
// - Supports V1.1 owner/member device binding codes (--binding BND-...) and V1.0 invites (--invite INV-...).
// - Generates distinct RFC 7748 X25519 keypairs per node locally (private keys NEVER uploaded or printed during onboarding).
// - Exports combined multi-node Clash Meta / Mihomo YAML + non-overwriting per-node WireGuard .conf files (B04).
// - Supports partial node failure recovery: already-approved nodes can be exported immediately while failed nodes are retried (B07).
// - Supports --extract-pubkey <file> to safely inspect existing WireGuard .conf / Mihomo YAML client public keys & short fingerprints for claiming (V1.1 §3.2).
func main() {
	endpoint := flag.String("endpoint", "", "Control service HTTPS URL")
	bindingCode := flag.String("binding", "", "V1.1 single-use 5-minute device binding code (BND-...)")
	inviteCode := flag.String("invite", "", "Legacy V1.0 member invite code (INV-...)")
	deviceLabel := flag.String("device", "My-PC", "Friendly label for this computer (e.g. 雷神笔记本)")
	nodesCSV := flag.String("nodes", "", "Comma-separated allowed nodeKeys")
	outDir := flag.String("out", "./misslsf-configs", "Local output directory for assembled WireGuard & Mihomo configs")
	offlineOnly := flag.Bool("offline-only", false, "Generate a local WireGuard keypair without contacting any server")
	extractPubkey := flag.String("extract-pubkey", "", "Extract client public key(s) & short fingerprints locally from a WireGuard .conf or Mihomo YAML (never uploads or prints private keys)")
	flag.Parse()

	if strings.TrimSpace(*extractPubkey) != "" {
		runExtractPubkey(strings.TrimSpace(*extractPubkey))
		return
	}

	if *offlineOnly {
		priv, pub, err := wireguard.GenerateKeypair()
		if err != nil {
			fatal(err)
		}
		fp, _ := wireguard.ShortFingerprint(pub)
		fmt.Println("========== 本地生成 WireGuard 密钥对（私钥仅保存在本机） ==========")
		fmt.Printf("公钥 (可发送给机主): %s\n", pub)
		fmt.Printf("短指纹 (供机主核对): %s\n", fp)
		fmt.Printf("私钥 (切勿外传)    : %s\n", priv)
		return
	}

	useBinding := strings.TrimSpace(*bindingCode) != ""
	code := strings.TrimSpace(*bindingCode)
	if !useBinding {
		code = strings.TrimSpace(*inviteCode)
	}

	if *endpoint == "" || code == "" || *nodesCSV == "" {
		fmt.Fprintln(os.Stderr, "misslsf-keygen V1.1 用法:")
		fmt.Fprintln(os.Stderr, "  1) 为本人笔记本/成员电脑配发多节点配置 (V1.1 绑定码):")
		fmt.Fprintln(os.Stderr, "     misslsf-keygen --endpoint https://... --binding BND-XXXX --device \"雷神笔记本\" --nodes \"proj/zone/vm1,proj/zone/vm2\"")
		fmt.Fprintln(os.Stderr, "  2) 从本机已有 .conf 或 Clash Meta/Mihomo YAML 提取客户端公钥与短指纹 (用于认领既有设备，绝不输出私钥):")
		fmt.Fprintln(os.Stderr, "     misslsf-keygen --extract-pubkey ./my-clash.yaml")
		fmt.Fprintln(os.Stderr, "  3) 纯离线生成 WireGuard 密钥对:")
		fmt.Fprintln(os.Stderr, "     misslsf-keygen --offline-only")
		os.Exit(2)
	}

	baseURL := strings.TrimRight(*endpoint, "/")
	nodeKeys := splitClean(*nodesCSV)
	if len(nodeKeys) == 0 {
		fatal(fmt.Errorf("at least one nodeKey required"))
	}

	// Generate one distinct local X25519 keypair per node
	localPrivs := make(map[string]string, len(nodeKeys))
	var entries []apiv1.GuestNodeKeyEntry
	fmt.Printf("正在本机为设备「%s」生成每节点独立 X25519 密钥对（私钥仅保留在本机，永不上传）...\n", *deviceLabel)
	for _, nk := range nodeKeys {
		priv, pub, err := wireguard.GenerateKeypair()
		if err != nil {
			fatal(err)
		}
		fp, _ := wireguard.ShortFingerprint(pub)
		localPrivs[nk] = priv
		entries = append(entries, apiv1.GuestNodeKeyEntry{NodeKey: nk, PublicKey: pub})
		fmt.Printf("  节点 %-35s 公钥短指纹: %s\n", nk, fp)
	}

	submitPath := "/guest/v1/submit-keys"
	if useBinding {
		submitPath = "/guest/v1/submit-binding"
	}

	subBody, _ := json.Marshal(apiv1.GuestSubmitKeysRequest{
		InviteCode:  code,
		DeviceLabel: strings.TrimSpace(*deviceLabel),
		NodeKeys:    entries,
	})
	resp, err := http.Post(baseURL+submitPath, "application/json", bytes.NewReader(subBody))
	if err != nil {
		fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		fatal(fmt.Errorf("提交失败 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg))))
	}
	var subResp apiv1.GuestSubmitKeysResponse
	if err := json.NewDecoder(resp.Body).Decode(&subResp); err != nil {
		fatal(err)
	}

	fmt.Printf("\n已提交申请 (ID: %s)。请在手机 App 的「成员 → 待审批设备」核对上方短指纹并点击批准...\n", subResp.RequestID)
	fmt.Println("正在轮询每节点下发状态（按 Ctrl+C 取消）...")

	if useBinding {
		pollV11AndExport(baseURL, subResp.RequestID, subResp.PollToken, *deviceLabel, *outDir, localPrivs)
	} else {
		pollLegacyAndExport(baseURL, subResp.RequestID, subResp.PollToken, *deviceLabel, *outDir, localPrivs)
	}
}

func pollV11AndExport(baseURL, reqID, pollToken, deviceLabel, outDir string, localPrivs map[string]string) {
	client := &http.Client{Timeout: 15 * time.Second}
	exportedNodes := make(map[string]bool)
	var collected []wireguard.ClientConfigParams

	for {
		time.Sleep(3 * time.Second)
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/guest/v1/bindings/"+reqID, nil)
		req.Header.Set("X-Poll-Token", pollToken)
		pResp, err := client.Do(req)
		if err != nil {
			fmt.Printf("轮询网络重试: %v\n", err)
			continue
		}
		var poll apiv1.DevicePollV11Response
		_ = json.NewDecoder(pResp.Body).Decode(&poll)
		_ = pResp.Body.Close()

		if poll.Status == "pending_approval" {
			continue
		}

		// Export any newly succeeded nodes immediately (supports partial_failed graceful export!)
		var failedNodes []string
		for _, ns := range poll.Nodes {
			if ns.Config != nil && !exportedNodes[ns.NodeKey] {
				if err := os.MkdirAll(outDir, 0700); err != nil {
					fatal(err)
				}
				params := toParams(deviceLabel, ns.Config, localPrivs[ns.NodeKey])
				wgConf, err := wireguard.BuildWireGuardConf(params)
				if err != nil {
					fatal(err)
				}
				baseName := sanitizeFile(deviceLabel) + "-" + sanitizeFile(ns.NodeAlias)
				wgPath := uniqueFilePath(outDir, baseName, ".conf")
				if err := os.WriteFile(wgPath, []byte(wgConf), 0600); err != nil {
					fatal(err)
				}
				fmt.Printf("  [已生成 WireGuard] %-18s -> %s (状态: %s)\n", ns.NodeAlias, wgPath, ns.Status)
				exportedNodes[ns.NodeKey] = true
				collected = append(collected, params)
			} else if ns.Status == "failed" {
				failedNodes = append(failedNodes, fmt.Sprintf("%s (%s)", ns.NodeAlias, ns.ErrorMessage))
			}
		}

		if len(collected) > 0 {
			combinedYAML, err := wireguard.BuildMihomoMultiNodeYAML(deviceLabel, collected)
			if err == nil {
				ymPath := uniqueFilePath(outDir, sanitizeFile(deviceLabel)+"-mihomo-multi", ".yaml")
				_ = os.WriteFile(ymPath, []byte(combinedYAML), 0600)
				fmt.Printf("  [已生成多节点 Mihomo/Clash Meta] -> %s (%d 个节点)\n", ymPath, len(collected))
			}
		}

		switch poll.Status {
		case "approved":
			fmt.Println("\n全部节点配置已安全组装完毕（权限 0600，绝不覆盖旧配置）。请导入 Clash Verge / Mihomo 或 WireGuard。")
			return
		case "partial_failed":
			fmt.Printf("\n⚠ 部分节点下发失败：%s\n", strings.Join(failedNodes, "；"))
			fmt.Println("  已成功的节点配置已导出可直接使用；请在手机 App 对失败节点点击「单独重试」，本程序继续等待补齐（或按 Ctrl+C 结束）...")
			continue
		default:
			fatal(fmt.Errorf("申请状态已终止: %s", poll.Status))
		}
	}
}

func pollLegacyAndExport(baseURL, reqID, pollToken, deviceLabel, outDir string, localPrivs map[string]string) {
	client := &http.Client{Timeout: 15 * time.Second}
	for {
		time.Sleep(3 * time.Second)
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/guest/v1/requests/"+reqID, nil)
		req.Header.Set("X-Poll-Token", pollToken)
		pResp, err := client.Do(req)
		if err != nil {
			fmt.Printf("轮询网络重试: %v\n", err)
			continue
		}
		var poll apiv1.GuestPollResponse
		_ = json.NewDecoder(pResp.Body).Decode(&poll)
		_ = pResp.Body.Close()

		switch poll.Status {
		case "pending_approval":
			continue
		case "approved":
			if err := os.MkdirAll(outDir, 0700); err != nil {
				fatal(err)
			}
			var allParams []wireguard.ClientConfigParams
			for _, cfg := range poll.NodeConfigs {
				params := toParams(deviceLabel, &cfg, localPrivs[cfg.NodeKey])
				allParams = append(allParams, params)
				wgConf, err := wireguard.BuildWireGuardConf(params)
				if err != nil {
					fatal(err)
				}
				baseName := sanitizeFile(deviceLabel) + "-" + sanitizeFile(cfg.NodeAlias)
				wgPath := uniqueFilePath(outDir, baseName, ".conf")
				_ = os.WriteFile(wgPath, []byte(wgConf), 0600)
				fmt.Printf("  [已生成 WireGuard] %s\n", wgPath)
			}
			if len(allParams) > 0 {
				combined, err := wireguard.BuildMihomoMultiNodeYAML(deviceLabel, allParams)
				if err == nil {
					ymPath := uniqueFilePath(outDir, sanitizeFile(deviceLabel)+"-mihomo-multi", ".yaml")
					_ = os.WriteFile(ymPath, []byte(combined), 0600)
					fmt.Printf("  [已生成 Mihomo]    %s\n", ymPath)
				}
			}
			fmt.Println("\n全部配置文件已在本地安全组装完毕（权限 0600，未覆盖旧文件）。")
			return
		default:
			fatal(fmt.Errorf("申请状态已终止: %s", poll.Status))
		}
	}
}

func runExtractPubkey(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal(fmt.Errorf("无法读取配置文件 %s: %w", path, err))
	}
	ids, err := wireguard.ExtractClientIdentitiesFromConfig(string(raw))
	if err != nil {
		fatal(err)
	}
	fmt.Println("========== 本地提取客户端公钥（仅输出公钥与短指纹，绝不输出私钥） ==========")
	for i, id := range ids {
		fmt.Printf("[%d] 格式: %s\n", i+1, id.Format)
		if id.EndpointHint != "" {
			fmt.Printf("    服务端端点: %s\n", id.EndpointHint)
		}
		if id.TunnelIPHint != "" {
			fmt.Printf("    客户端隧道IP: %s\n", id.TunnelIPHint)
		}
		fmt.Printf("    客户端短指纹: %s\n", id.ShortFingerprint)
		fmt.Printf("    客户端公钥  : %s\n", id.ClientPublicKey)
	}
	fmt.Println("提示：请在手机 App「成员 → 认领与整理既有设备」核对上方短指纹完成归并。")
}

func toParams(deviceLabel string, cfg *apiv1.NonSecretPeerConfig, priv string) wireguard.ClientConfigParams {
	return wireguard.ClientConfigParams{
		ProxyName:           "misslsf-" + sanitizeFile(cfg.NodeAlias),
		ClientPrivateKey:    priv,
		ClientTunnelIP:      cfg.AssignedTunnelIP,
		DNS:                 cfg.DNS,
		MTU:                 cfg.MTU,
		ServerPublicKey:     cfg.ServerPublicKey,
		EndpointHost:        cfg.EndpointHost,
		EndpointPort:        cfg.EndpointPort,
		AllowedIPs:          cfg.AllowedIPs,
		PersistentKeepalive: cfg.PersistentKeepalive,
	}
}

// uniqueFilePath guarantees exporting new device configs NEVER overwrites an existing file (V1.1 B04).
func uniqueFilePath(dir, base, ext string) string {
	candidate := filepath.Join(dir, base+ext)
	if _, err := os.Stat(candidate); os.IsNotExist(err) {
		return candidate
	}
	for i := 2; i < 1000; i++ {
		candidate = filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, i, ext))
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			return candidate
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, time.Now().Unix(), ext))
}

func splitClean(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func sanitizeFile(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", " ", "_", ":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	out := r.Replace(strings.TrimSpace(s))
	if out == "" {
		return "node"
	}
	return out
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
	os.Exit(1)
}
