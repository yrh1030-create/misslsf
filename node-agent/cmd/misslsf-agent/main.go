package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/misslsf/misslsf/node-agent/internal/client"
	"github.com/misslsf/misslsf/node-agent/internal/collector"
	"github.com/misslsf/misslsf/node-agent/internal/reconciler"
	"github.com/misslsf/misslsf/node-agent/internal/wghelper"
	apiv1 "github.com/misslsf/misslsf/pkg/api/v1"
)

const agentVersion = "1.2.0"

type agentConfig struct {
	Endpoint      string `json:"endpoint"`
	NodeAgentID   string `json:"nodeAgentId"`
	NodeKey       string `json:"nodeKey"`
	InterfaceName string `json:"interfaceName"`
	PrivateKeyB64 string `json:"privateKeyB64"`
}

// sudoHelperRunner invokes ONLY the restricted misslsf-wg-helper binary via sudo -n.
type sudoHelperRunner struct {
	helperPath string
	useSudo    bool
}

func (r sudoHelperRunner) run(stdin []byte, args ...string) ([]byte, error) {
	var cmd *exec.Cmd
	if r.useSudo {
		full := append([]string{"-n", r.helperPath}, args...)
		cmd = exec.Command("sudo", full...)
	} else {
		cmd = exec.Command(r.helperPath, args...)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("helper %v failed: %w (%s)", args, err, strings.TrimSpace(errBuf.String()))
	}
	return out.Bytes(), nil
}

func (r sudoHelperRunner) Dump(iface string) (wghelper.ServerDump, error) {
	out, err := r.run(nil, "dump", "--iface", iface)
	if err != nil {
		return wghelper.ServerDump{}, err
	}
	var d wghelper.ServerDump
	err = json.Unmarshal(out, &d)
	return d, err
}

func (r sudoHelperRunner) SetPeer(iface, pubKey, allowedIP string) error {
	_, err := r.run(nil, "set-peer", "--iface", iface, "--pubkey", pubKey, "--allowed-ip", allowedIP)
	return err
}

func (r sudoHelperRunner) RemovePeer(iface, pubKey string) error {
	_, err := r.run(nil, "remove-peer", "--iface", iface, "--pubkey", pubKey)
	return err
}

func (r sudoHelperRunner) SyncConfig(iface string, revision int64, peers []wghelper.ManagedPeerConf) error {
	raw, _ := json.Marshal(peers)
	_, err := r.run(raw, "sync-config", "--iface", iface, "--revision", strconv.FormatInt(revision, 10))
	return err
}

func main() {
	dataDir := flag.String("data-dir", "/var/lib/misslsf-agent", "Agent persistent state directory")
	helperBin := flag.String("helper", "/usr/local/bin/misslsf-wg-helper", "Path to restricted wg helper")
	useSudo := flag.Bool("sudo", true, "Invoke wg-helper via sudo -n")
	ifaceFlag := flag.String("iface", "wg0", "WireGuard interface")
	registerMode := flag.Bool("register", false, "Register agent using one-time bootstrap token")
	bootEnforce := flag.Bool("boot-enforce", false, "Boot-time fail-closed guard (keeps owner peers, blocks guests until synced)")
	endpointFlag := flag.String("endpoint", "", "Control plane HTTPS endpoint (for --register)")
	bootstrapToken := flag.String("bootstrap-token", "", "One-time bootstrap token (for --register)")
	flag.Parse()

	_ = os.MkdirAll(*dataDir, 0700)
	cfgPath := filepath.Join(*dataDir, "config.json")
	dbPath := filepath.Join(*dataDir, "agent.db")
	helper := sudoHelperRunner{helperPath: *helperBin, useSudo: *useSudo}

	if *registerMode {
		if *endpointFlag == "" || *bootstrapToken == "" {
			log.Fatal("--endpoint and --bootstrap-token are required for --register")
		}
		dump, err := helper.Dump(*ifaceFlag)
		if err != nil {
			log.Fatalf("read WireGuard server public key via helper: %v", err)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		resp, err := client.Register(ctx, *endpointFlag, apiv1.AgentRegisterRequest{
			BootstrapToken:  *bootstrapToken,
			AgentPublicKey:  base64.StdEncoding.EncodeToString(pub),
			ServerPublicKey: dump.ServerPublicKey,
			InterfaceName:   *ifaceFlag,
			ListenPort:      dump.ListenPort,
			AgentVersion:    agentVersion,
		})
		if err != nil {
			log.Fatalf("agent registration failed: %v", err)
		}
		cfg := agentConfig{
			Endpoint:      strings.TrimRight(*endpointFlag, "/"),
			NodeAgentID:   resp.NodeAgentID,
			NodeKey:       resp.NodeKey,
			InterfaceName: *ifaceFlag,
			PrivateKeyB64: base64.StdEncoding.EncodeToString(priv),
		}
		raw, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
			log.Fatalf("write config: %v", err)
		}
		log.Printf("Registered successfully as %s (node=%s, mode=%s)", resp.NodeAgentID, resp.NodeKey, resp.Mode)
		return
	}

	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		log.Fatalf("read config %s: %v", cfgPath, err)
	}
	var cfg agentConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	privBytes, err := base64.StdEncoding.DecodeString(cfg.PrivateKeyB64)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		log.Fatal("invalid Ed25519 private key in config")
	}

	st, err := collector.Open(dbPath, fmt.Sprintf("boot_%d", time.Now().UTC().Unix()))
	if err != nil {
		log.Fatalf("open sqlite store: %v", err)
	}
	defer st.Close()

	rec := reconciler.New(cfg.InterfaceName, helper, st)

	if *bootEnforce {
		if err := rec.BootEnforceFailClosed(); err != nil {
			log.Printf("[WARN] boot fail-closed enforcement returned error: %v", err)
		} else {
			log.Println("Boot fail-closed complete: verified owner tunnels preserved, guests held until control sync.")
		}
		return
	}

	cli := client.New(cfg.Endpoint, cfg.NodeAgentID, ed25519.PrivateKey(privBytes))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var latestObserved []apiv1.AgentObservedPeer

	flushUsage := func() {
		ids, deltas, err := st.PeekPendingDeltas(200)
		if err != nil {
			log.Printf("[WARN] peek deltas: %v", err)
			return
		}
		if len(deltas) == 0 && len(latestObserved) == 0 {
			return
		}
		err = cli.SendUsage(ctx, apiv1.AgentUsageReportRequest{
			AgentVersion:  agentVersion,
			ReportedAtUtc: time.Now().UTC().Format(time.RFC3339),
			ObservedPeers: latestObserved,
			Deltas:        deltas,
		})
		if err != nil {
			log.Printf("[WARN] usage upload failed (retained in SQLite queue): %v", err)
			return
		}
		_ = st.DeletePendingDeltas(ids)
	}

	doSync := func() {
		syncResp, changed, err := cli.PollSync(ctx)
		if err != nil {
			log.Printf("[WARN] sync poll error: %v", err)
			return
		}
		if !changed {
			return
		}
		applyRes, applyErr := rec.ApplySync(syncResp)
		ack := apiv1.AgentAckRequest{
			ConfigRevision:  syncResp.ConfigRevision,
			AppliedAtUtc:    time.Now().UTC().Format(time.RFC3339),
			Mode:            syncResp.Mode,
			VerifiedPresent: applyRes.VerifiedPresent,
			VerifiedAbsent:  applyRes.VerifiedAbsent,
			Status:          "applied",
		}
		if applyErr != nil {
			ack.Status = "failed"
			ack.ErrorMessage = applyErr.Error()
			cli.ResetETag()
			log.Printf("[ERROR] apply revision %d failed: %v", syncResp.ConfigRevision, applyErr)
		}
		// Immediately flush any final-before-revoke deltas captured during ApplySync!
		flushUsage()
		if err := cli.SendAck(ctx, ack); err != nil {
			log.Printf("[WARN] ack failed: %v", err)
		}
	}

	doSample := func() {
		dump, err := helper.Dump(cfg.InterfaceName)
		if err != nil {
			log.Printf("[WARN] wg dump failed: %v", err)
			return
		}
		obs, err := st.RecordSnapshot(dump, "")
		if err != nil {
			log.Printf("[WARN] record snapshot: %v", err)
			return
		}
		latestObserved = obs
	}

	// Startup sequence: immediate sample + sync + upload
	doSample()
	doSync()
	flushUsage()

	sampleTicker := time.NewTicker(15 * time.Second)
	syncTicker := time.NewTicker(10 * time.Second)
	uploadTicker := time.NewTicker(60 * time.Second)
	expiryTicker := time.NewTicker(30 * time.Second)
	defer sampleTicker.Stop()
	defer syncTicker.Stop()
	defer uploadTicker.Stop()
	defer expiryTicker.Stop()

	log.Printf("misslsf-agent v%s running (node=%s, iface=%s)", agentVersion, cfg.NodeKey, cfg.InterfaceName)
	for {
		select {
		case <-ctx.Done():
			log.Println("Shutting down: flushing pending deltas...")
			doSample()
			flushUsage()
			return
		case <-sampleTicker.C:
			doSample()
		case <-syncTicker.C:
			doSync()
		case <-uploadTicker.C:
			flushUsage()
		case <-expiryTicker.C:
			_ = rec.EnforceLocalExpirations()
		}
	}
}
