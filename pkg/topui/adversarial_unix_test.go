//go:build !windows

package topui

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestAdversarial_RejectsSymlinkAndForeignUIDSocket proves fail-closed rejection of
// symlinked sockets/DBs/directories and foreign-UID ownership on Unix.
func TestAdversarial_RejectsSymlinkAndForeignUIDSocket(t *testing.T) {
	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "real.db")
	if err := os.WriteFile(realFile, []byte("not-a-db"), 0600); err != nil {
		t.Fatalf("write real file: %v", err)
	}

	// 1. Symlink planted at coppermind.db, oathgate ledger.db, sessions.json, and sockets.
	symDB := filepath.Join(tmp, "coppermind.db")
	if err := os.Symlink(realFile, symDB); err != nil {
		t.Fatalf("symlink db: %v", err)
	}
	symSock := filepath.Join(tmp, "fabrial.sock")
	if err := os.Symlink(realFile, symSock); err != nil {
		t.Fatalf("symlink sock: %v", err)
	}
	symTraces := filepath.Join(tmp, "traces-link")
	if err := os.Symlink(tmp, symTraces); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	if err := VerifyRegularFileOwned(symDB); !errors.Is(err, ErrSymlinkRejected) {
		t.Fatalf("FAIL-OPEN: expected ErrSymlinkRejected for symlinked DB, got %v", err)
	}
	if err := VerifySocketOwned(symSock); !errors.Is(err, ErrSymlinkRejected) {
		t.Fatalf("FAIL-OPEN: expected ErrSymlinkRejected for symlinked socket, got %v", err)
	}
	if err := VerifyDirOwned(symTraces); !errors.Is(err, ErrSymlinkRejected) {
		t.Fatalf("FAIL-OPEN: expected ErrSymlinkRejected for symlinked dir, got %v", err)
	}

	// Verify collector reports ProviderError fail-closed on symlinked sources.
	col := NewCollector(CollectorConfig{
		Workdir:         tmp,
		FabrialSock:     symSock,
		SessionsFile:    symDB,
		LocksmithSock:   symSock,
		CoppermindDBs:   []string{symDB},
		TinmindDir:      symTraces,
		OathgateDB:      symDB,
		ProviderTimeout: 250 * time.Millisecond,
		SkipDoctor:      true,
	})
	snap := col.Collect(context.Background())
	errProviders := map[string]bool{}
	for _, p := range snap.Providers {
		if p.State == ProviderError {
			errProviders[p.Name] = true
		}
	}
	for _, expected := range []string{"fabrial-sessions", "locksmith-leases", "coppermind-inbox", "tinmind-traces", "oathgate-checkpoints"} {
		if !errProviders[expected] {
			t.Fatalf("FAIL-OPEN: provider %s did not fail closed on symlinked path (providers=%+v)", expected, snap.Providers)
		}
	}

	// 2. Simulate foreign UID ownership on a real Unix socket and regular file.
	sockDir, err := os.MkdirTemp("/tmp", "ftop-")
	if err != nil {
		t.Fatalf("mkdirtemp sock: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	realSock := filepath.Join(sockDir, "real.sock")
	ln, err := net.Listen("unix", realSock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()
	_ = os.Chmod(realSock, 0600)

	origUID := currentUIDFunc
	currentUIDFunc = func() uint32 { return origUID() + 1000 }
	defer func() { currentUIDFunc = origUID }()

	if err := VerifySocketOwned(realSock); !errors.Is(err, ErrForeignUID) {
		t.Fatalf("FAIL-OPEN: expected ErrForeignUID for foreign-owned socket, got %v", err)
	}
	if err := VerifyRegularFileOwned(realFile); !errors.Is(err, ErrForeignUID) {
		t.Fatalf("FAIL-OPEN: expected ErrForeignUID for foreign-owned DB file, got %v", err)
	}
}
