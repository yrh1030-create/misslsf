package wghelper

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const conf = "[Interface]\nPrivateKey = test-only\n"

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestBackupNeverFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	path, backups, outside := filepath.Join(dir, "wg0.conf"), filepath.Join(dir, "backups"), filepath.Join(dir, "outside")
	write(t, path, conf)
	if err := os.Mkdir(backups, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(backups, "wg0.conf.pre-misslsf.bak")); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWriteConfig(path, backups, 1, nil); err == nil {
		t.Fatal("expected symlinked backup to be refused")
	}
	if _, err := os.Lstat(outside); !os.IsNotExist(err) {
		t.Fatal("wrote through symlink")
	}
	if got, _ := os.ReadFile(path); string(got) != conf {
		t.Fatal("config changed after refused backup")
	}
}

func TestBackupDirAndConfigSymlinksRefused(t *testing.T) {
	dir := t.TempDir()
	path, real := filepath.Join(dir, "wg0.conf"), filepath.Join(dir, "real")
	write(t, path, conf)
	if err := os.Mkdir(real, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if AtomicWriteConfig(path, link, 1, nil) == nil {
		t.Fatal("symlinked backup directory accepted")
	}
	confLink := filepath.Join(dir, "wg1.conf")
	if err := os.Symlink(path, confLink); err != nil {
		t.Fatal(err)
	}
	if AtomicWriteConfig(confLink, real, 1, nil) == nil {
		t.Fatal("symlinked config accepted")
	}
}

func TestInvalidConfigIsNotBackedUp(t *testing.T) {
	dir := t.TempDir()
	path, backups := filepath.Join(dir, "wg0.conf"), filepath.Join(dir, "backups")
	write(t, path, "not a config")
	if AtomicWriteConfig(path, backups, 1, nil) == nil {
		t.Fatal("invalid config accepted")
	}
	if _, err := os.Stat(backups); !os.IsNotExist(err) {
		t.Fatal("invalid content was copied")
	}
}

func TestOriginalBackedUpOnce(t *testing.T) {
	dir := t.TempDir()
	path, backups := filepath.Join(dir, "wg0.conf"), filepath.Join(dir, "backups")
	write(t, path, conf)
	for rev := int64(1); rev <= 2; rev++ {
		if err := AtomicWriteConfig(path, backups, rev, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.Join(backups, "wg0.conf.pre-misslsf.bak"))
	if err != nil || string(got) != conf {
		t.Fatalf("backup: %q %v", got, err)
	}
	// Upgrades must not label an already managed config as the original.
	other := filepath.Join(dir, "new")
	if err := AtomicWriteConfig(path, other, 3, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatal("managed config stored as original")
	}
}

func TestHostRoutes(t *testing.T) {
	for _, ok := range []string{"10.0.0.2/32", "fd00::2/128", "10.0.0.2/32,fd00::2/128"} {
		if err := validateHostRoutes(ok); err != nil {
			t.Error(err)
		}
	}
	for _, bad := range []string{"", "10.0.0.2", "0.0.0.0/0", "0.0.0.0/0,10.0.0.2/32", "fd00::2/32", "x/32"} {
		if validateHostRoutes(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestInterfaceLock(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "interface")
	if err := CheckInterfaceLock(lock, "wg9"); err != nil {
		t.Fatal(err)
	}
	write(t, lock, "wg0\n")
	if err := CheckInterfaceLock(lock, "wg0"); err != nil {
		t.Fatal(err)
	}
	if err := CheckInterfaceLock(lock, "wg1"); !errors.Is(err, ErrInvalidInterface) || !strings.Contains(err.Error(), "wg1") {
		t.Fatal(err)
	}
}
