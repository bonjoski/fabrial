package doctor

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestAdversarial_FAB07_DoctorFixRefusesSymlinkChmod verifies that SecureSocket0600 and
// SecureDir0700 use os.Lstat and refuse symlinked targets without altering target file modes.
func TestAdversarial_FAB07_DoctorFixRefusesSymlinkChmod(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink chmod test")
	}

	tmpDir := t.TempDir()
	victimFile := filepath.Join(tmpDir, "victim_file.txt")
	if err := os.WriteFile(victimFile, []byte("sensitive"), 0644); err != nil {
		t.Fatalf("write victim file: %v", err)
	}
	if err := os.Chmod(victimFile, 0644); err != nil {
		t.Fatalf("chmod victim file: %v", err)
	}

	symlinkSock := filepath.Join(tmpDir, "argus.sock")
	if err := os.Symlink(victimFile, symlinkSock); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	act, err := SecureSocket0600(PillarArgus, symlinkSock, "Fix socket")
	if err == nil {
		t.Fatal("FAIL-OPEN (FAB-07): SecureSocket0600 succeeded on symlinked socket!")
	}
	if act == nil || act.Success {
		t.Fatalf("expected unsuccessful FixAction for symlinked socket, got: %+v", act)
	}

	// Verify victimFile mode remained 0644 (not modified through symlink!)
	fi, statErr := os.Stat(victimFile)
	if statErr != nil {
		t.Fatalf("stat victim: %v", statErr)
	}
	if fi.Mode().Perm() != 0644 {
		t.Fatalf("FAIL-OPEN (FAB-07): symlink target permissions altered to %04o!", fi.Mode().Perm())
	}

	victimDir := filepath.Join(tmpDir, "real_dir")
	if err := os.MkdirAll(victimDir, 0755); err != nil {
		t.Fatalf("mkdir victim: %v", err)
	}
	_ = os.Chmod(victimDir, 0755)
	symlinkDir := filepath.Join(tmpDir, "symlink_dir")
	if err := os.Symlink(victimDir, symlinkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, dirErr := SecureDir0700(symlinkDir); dirErr == nil {
		t.Fatal("FAIL-OPEN (FAB-07): SecureDir0700 accepted symlinked directory!")
	}
	dfi, _ := os.Stat(victimDir)
	if dfi.Mode().Perm() != 0755 {
		t.Fatalf("FAIL-OPEN (FAB-07): symlinked dir target mode altered to %04o!", dfi.Mode().Perm())
	}
}

func TestAdversarial_DoctorFix_RejectsSymlinkedAncestorDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink ancestor test")
	}

	tmpDir := t.TempDir()
	realParent := filepath.Join(tmpDir, "real_parent")
	if err := os.Mkdir(realParent, 0755); err != nil {
		t.Fatalf("mkdir realParent: %v", err)
	}
	_ = os.Chmod(realParent, 0755)

	symParent := filepath.Join(tmpDir, "sym_parent")
	if err := os.Symlink(realParent, symParent); err != nil {
		t.Fatalf("symlink parent: %v", err)
	}

	// SecureDir0700 must refuse creating/chmodding beneath a symlinked ancestor directory.
	if _, err := SecureDir0700(filepath.Join(symParent, "nested")); err == nil {
		t.Fatal("FAIL-OPEN: SecureDir0700 traversed symlinked ancestor directory!")
	}
	if _, err := os.Lstat(filepath.Join(realParent, "nested")); !os.IsNotExist(err) {
		t.Fatal("FAIL-OPEN: SecureDir0700 created directory inside symlink target!")
	}

	// SecureSocket0600 must refuse checking a socket inside a symlinked ancestor directory.
	victimSock := filepath.Join(realParent, "fake.sock")
	if err := os.WriteFile(victimSock, []byte("x"), 0644); err != nil {
		t.Fatalf("write victimSock: %v", err)
	}
	act, err := SecureSocket0600(PillarArgus, filepath.Join(symParent, "fake.sock"), "Fix socket")
	if err == nil || act == nil || act.Success {
		t.Fatalf("FAIL-OPEN: SecureSocket0600 traversed symlinked ancestor: act=%+v err=%v", act, err)
	}

	// Clean nested directory creation succeeds and enforces 0700.
	cleanNested := filepath.Join(tmpDir, "clean_a", "clean_b")
	changed, err := SecureDir0700(cleanNested)
	if err != nil || !changed {
		t.Fatalf("SecureDir0700 clean nested failed: changed=%v err=%v", changed, err)
	}
	fi, err := os.Lstat(cleanNested)
	if err != nil || fi.Mode().Perm() != 0700 {
		t.Fatalf("expected 0700 mode on cleanNested, got fi=%v err=%v", fi, err)
	}
}
