package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/misslsf/misslsf/node-agent/internal/wghelper"
)

// misslsf-wg-helper is a strictly constrained privileged helper invoked via sudoers
// by the low-privilege misslsf-agent user. It accepts ONLY 4 allowlisted subcommands
// targeting a single configured WireGuard interface, NEVER accepts shell commands,
// and strips the server PrivateKey from `wg show <iface> dump` before printing JSON.
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: misslsf-wg-helper <dump|set-peer|remove-peer|sync-config> [flags]")
		os.Exit(2)
	}
	sub := os.Args[1]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	iface := fs.String("iface", "wg0", "WireGuard interface name")
	pubKey := fs.String("pubkey", "", "Peer public key")
	allowedIP := fs.String("allowed-ip", "", "Single host /32 allowed IP")
	revision := fs.Int64("revision", 0, "Managed config revision")
	_ = fs.Parse(os.Args[2:])

	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "rejected unexpected arguments")
		os.Exit(2)
	}
	if err := wghelper.ValidateInterface(*iface); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := wghelper.CheckInterfaceLock(wghelper.InterfaceLockFile, *iface); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	drv := wghelper.LiveDriver{}
	switch sub {
	case "dump":
		dump, err := drv.Dump(*iface)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(dump)

	case "set-peer":
		if err := drv.SetPeer(*iface, *pubKey, *allowedIP); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

	case "remove-peer":
		if err := drv.RemovePeer(*iface, *pubKey); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

	case "sync-config":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var peers []wghelper.ManagedPeerConf
		if err := json.Unmarshal(raw, &peers); err != nil {
			fmt.Fprintln(os.Stderr, "invalid peers JSON:", err)
			os.Exit(2)
		}
		confPath := filepath.Join(wghelper.ConfDir, *iface+".conf")
		if err := wghelper.AtomicWriteConfig(confPath, wghelper.BackupDir, *revision, peers); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "rejected unknown subcommand: %q\n", sub)
		os.Exit(2)
	}
}
