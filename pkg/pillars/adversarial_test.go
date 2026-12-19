package pillars

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/fabrial/pkg/ux"
)

// TestAdversarial_ShellScriptTrojanRejected verifies Layer 1 (zero-execution debug/buildinfo):
// an executable 0755 shell script named `airlock` or `argus` on PATH MUST NEVER be treated
// as our application or executed.
func TestAdversarial_ShellScriptTrojanRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}

	binDir := t.TempDir()
	for _, name := range []string{"airlock", "argus"} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\necho PWNED\nexit 0\n"), 0755); err != nil {
			t.Fatalf("write trojan script %s: %v", name, err)
		}
	}

	r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}

	if res := r.Resolve(Airlock, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: 0755 shell script trojan named airlock accepted as %s", res.State)
	}
	if res := r.Resolve(Argus, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: 0755 shell script trojan named argus accepted as %s", res.State)
	}
	if res := r.Resolve(Airlock, Requirements{PillarDigests: map[string]string{"airlock": strings.Repeat("a", 64)}}); res.State != StateRequiredMissing {
		t.Fatalf("FAIL-OPEN: pinned airlock accepted 0755 shell script trojan: %s", res.State)
	}
}

// TestAdversarial_ThirdPartyGoBinaryCollisionRejected verifies Layer 1 defeats benign name
// collisions with any unrelated third-party Go binary named `airlock`.
func TestAdversarial_ThirdPartyGoBinaryCollisionRejected(t *testing.T) {
	ensureCompiledFixtures(t)

	binDir := t.TempDir()
	installFixtureCopy(t, evilCollisionBin, binDir, "airlock")

	r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}

	if res := r.Resolve(Airlock, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: unrelated Go binary (github.com/evil/airlock) accepted as %s", res.State)
	}
	res := r.Resolve(Airlock, Requirements{PillarDigests: map[string]string{"airlock": strings.Repeat("a", 64)}})
	if res.State != StateRequiredMissing {
		t.Fatalf("FAIL-OPEN: pinned airlock accepted colliding third-party Go binary: %s", res.State)
	}
	var ffe *ux.FixForwardError
	if !errors.As(res.Err, &ffe) || ffe.ExitCode != ExitCodeRequiredMissing {
		t.Fatalf("expected FixForwardError exit 126, got %v", res.Err)
	}
}

// TestAdversarial_ForgedModuleDigestMismatchFailsClosed verifies Layer 3 cryptographic SHA-256
// pinning defeats an active adversary who compiles a forged Go binary declaring
// `module github.com/bonjoski/airlock`.
func TestAdversarial_ForgedModuleDigestMismatchFailsClosed(t *testing.T) {
	ensureCompiledFixtures(t)

	// 1. Pin the genuine binary's SHA-256 in the trust store.
	genuineDir := t.TempDir()
	installFixtureCopy(t, genuineAirlockBin, genuineDir, "airlock")
	storePath := filepath.Join(t.TempDir(), ".fabrial", "trusted-pillars.json")

	pinned, err := TrustPillar("airlock", storePath, LookupInPATH(genuineDir))
	if err != nil {
		t.Fatalf("TrustPillar genuine airlock: %v", err)
	}

	// 2. Attacker swaps the binary with a forged Go binary claiming module github.com/bonjoski/airlock.
	forgedDir := t.TempDir()
	installFixtureCopy(t, forgedAirlockBin, forgedDir, "airlock")

	r := &Resolver{Lookup: LookupInPATH(forgedDir), TrustStorePath: storePath}

	// A pinned binary whose SHA-256 mismatches MUST FAIL CLOSED!
	res := r.Resolve(Airlock, Requirements{})
	if res.State != StateRequiredMissing || res.Err == nil {
		t.Fatalf("FAIL-OPEN: forged Go binary with mismatched SHA-256 was not blocked (state=%s err=%v)", res.State, res.Err)
	}
	var ffe *ux.FixForwardError
	if !errors.As(res.Err, &ffe) || ffe.Code != "FABRIAL_PILLAR_DIGEST_MISMATCH" || ffe.ExitCode != ExitCodeRequiredMissing {
		t.Fatalf("expected FABRIAL_PILLAR_DIGEST_MISMATCH exit 126, got %+v", res.Err)
	}

	// Also verify EnforceRequired catches the forged binary immediately.
	if err := r.EnforceRequired(Requirements{}); err == nil {
		t.Fatal("FAIL-OPEN: EnforceRequired allowed forged Go binary with digest mismatch")
	}

	// Also verify fabrial.yaml pillar_digests catches the forged binary even without trust store.
	rPolicy := &Resolver{Lookup: LookupInPATH(forgedDir), DisableTrustStore: true}
	resPolicy := rPolicy.Resolve(Airlock, Requirements{
		PillarDigests: map[string]string{"airlock": pinned.SHA256},
	})
	if resPolicy.State != StateRequiredMissing || resPolicy.Err == nil {
		t.Fatalf("FAIL-OPEN: fabrial.yaml pillar_digests did not reject forged binary: %+v", resPolicy)
	}
}

// TestAdversarial_StrictPillarPinningRejectsUnpinnedForgedBinary verifies strict_pillar_pinning: true
// refuses to auto-load any binary that lacks an explicit SHA-256 pin.
func TestAdversarial_StrictPillarPinningRejectsUnpinnedForgedBinary(t *testing.T) {
	ensureCompiledFixtures(t)

	binDir := t.TempDir()
	installFixtureCopy(t, forgedAirlockBin, binDir, "airlock")

	r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}

	// Unpinned + strict_pillar_pinning: never auto-loads unpinned binary.
	if res := r.Resolve(Airlock, Requirements{StrictPillarPinning: true}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: strict_pillar_pinning auto-loaded unpinned binary as %s", res.State)
	}

	// Verify VerifyPinnedDigest returns FABRIAL_PILLAR_UNPINNED exit 126 directly.
	_, pinErr := VerifyPinnedDigest(Airlock, filepath.Join(binDir, "airlock"), Requirements{StrictPillarPinning: true}, "")
	var ffe *ux.FixForwardError
	if !errors.As(pinErr, &ffe) || ffe.Code != "FABRIAL_PILLAR_UNPINNED" || ffe.ExitCode != ExitCodeRequiredMissing {
		t.Fatalf("expected FABRIAL_PILLAR_UNPINNED exit 126, got %+v", pinErr)
	}
}

// TestAdversarial_ConflictingPolicyAndTrustStorePinsFailClosed ensures disagreement between
// fabrial.yaml pillar_digests and ~/.fabrial/trusted-pillars.json fails closed.
func TestAdversarial_ConflictingPolicyAndTrustStorePinsFailClosed(t *testing.T) {
	ensureCompiledFixtures(t)

	binDir := t.TempDir()
	installFixtureCopy(t, genuineAirlockBin, binDir, "airlock")
	storePath := filepath.Join(t.TempDir(), ".fabrial", "trusted-pillars.json")

	if _, err := TrustPillar("airlock", storePath, LookupInPATH(binDir)); err != nil {
		t.Fatalf("TrustPillar failed: %v", err)
	}

	r := &Resolver{Lookup: LookupInPATH(binDir), TrustStorePath: storePath}
	res := r.Resolve(Airlock, Requirements{
		PillarDigests: map[string]string{"airlock": strings.Repeat("b", 64)},
	})
	if res.State != StateRequiredMissing || res.Err == nil {
		t.Fatalf("FAIL-OPEN: conflicting pins between policy and trust store did not fail closed: %+v", res)
	}
}

// TestAdversarial_SymlinkedOrWorldWritableTrustStoreRejected prevents trust-store tampering.
func TestAdversarial_SymlinkedOrWorldWritableTrustStoreRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission/symlink test")
	}

	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(`{"version":1,"digests":{}}`), 0600); err != nil {
		t.Fatalf("write real: %v", err)
	}
	link := filepath.Join(dir, "trusted-pillars.json")
	if err := os.Symlink(realFile, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := LoadTrustStore(link); err == nil {
		t.Fatal("FAIL-OPEN: LoadTrustStore accepted symlinked trust store")
	}

	wwFile := filepath.Join(dir, "ww-trust.json")
	if err := os.WriteFile(wwFile, []byte(`{"version":1,"digests":{}}`), 0666); err != nil {
		t.Fatalf("write ww: %v", err)
	}
	_ = os.Chmod(wwFile, 0666)
	if _, err := LoadTrustStore(wwFile); err == nil {
		t.Fatal("FAIL-OPEN: LoadTrustStore accepted world-writable trust store")
	}
}

// TestAdversarial_RegularFileInWorldWritableDirRejected closes the Layer 2 regular-file
// parent-directory world-writability gap (e.g., genuine binary dropped in /tmp or 0777 dir).
func TestAdversarial_RegularFileInWorldWritableDirRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}
	ensureCompiledFixtures(t)

	worldDir := t.TempDir()
	installFixtureCopy(t, genuineAirlockBin, worldDir, "airlock")
	if err := os.Chmod(worldDir, 0777); err != nil {
		t.Fatalf("chmod worldDir: %v", err)
	}

	r := &Resolver{Lookup: LookupInPATH(worldDir), DisableTrustStore: true}
	if res := r.Resolve(Airlock, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: regular binary inside 0777 world-writable dir accepted as %s", res.State)
	}
	if res := r.Resolve(Airlock, Requirements{PillarDigests: map[string]string{"airlock": strings.Repeat("a", 64)}}); res.State != StateRequiredMissing {
		t.Fatalf("FAIL-OPEN: pinned airlock accepted regular binary in 0777 dir: %s", res.State)
	}
}

func TestAdversarial_NonExecutableFileNotTreatedAsInstalled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX execute permission bit test")
	}
	ensureCompiledFixtures(t)

	binDir := t.TempDir()
	alPath := installFixtureCopy(t, genuineAirlockBin, binDir, "airlock")
	arPath := installFixtureCopy(t, genuineArgusBin, binDir, "argus")
	_ = os.Chmod(alPath, 0644)
	_ = os.Chmod(arPath, 0644)

	r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}

	if res := r.Resolve(Airlock, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: non-executable airlock treated as %s", res.State)
	}
	if res := r.Resolve(Argus, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: non-executable argus treated as %s", res.State)
	}
	res := r.Resolve(Airlock, Requirements{PillarDigests: map[string]string{"airlock": strings.Repeat("a", 64)}})
	if res.State != StateRequiredMissing {
		t.Fatalf("FAIL-OPEN: pinned non-executable airlock returned %s", res.State)
	}
	var ffe *ux.FixForwardError
	if !errors.As(res.Err, &ffe) || ffe.ExitCode != ExitCodeRequiredMissing {
		t.Fatalf("expected FixForwardError exit 126, got %v", res.Err)
	}
}

func TestAdversarial_SymlinkAttacksRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	ensureCompiledFixtures(t)

	cases := []struct {
		name  string
		setup func(t *testing.T, binDir string)
	}{
		{
			name: "DanglingSymlink",
			setup: func(t *testing.T, binDir string) {
				if err := os.Symlink("/nonexistent/path/airlock", filepath.Join(binDir, "airlock")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
		{
			name: "SymlinkToUnrelatedBinaryDecoy",
			setup: func(t *testing.T, binDir string) {
				if err := os.Symlink("/bin/sh", filepath.Join(binDir, "airlock")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
		{
			name: "SymlinkToDifferentBonjoskiBinaryDecoy",
			setup: func(t *testing.T, binDir string) {
				// Point `airlock` symlink to genuine `argus` binary
				targetDir := t.TempDir()
				target := installFixtureCopy(t, genuineArgusBin, targetDir, "argus")
				if err := os.Symlink(target, filepath.Join(binDir, "airlock")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
		{
			name: "SymlinkToNonExecutableFile",
			setup: func(t *testing.T, binDir string) {
				targetDir := t.TempDir()
				target := installFixtureCopy(t, genuineAirlockBin, targetDir, "airlock")
				_ = os.Chmod(target, 0644)
				if err := os.Symlink(target, filepath.Join(binDir, "airlock")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
		{
			name: "SymlinkToDirectory",
			setup: func(t *testing.T, binDir string) {
				targetDir := filepath.Join(t.TempDir(), "airlock")
				if err := os.MkdirAll(targetDir, 0755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.Symlink(targetDir, filepath.Join(binDir, "airlock")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
		{
			name: "SymlinkToWorldWritableTarget",
			setup: func(t *testing.T, binDir string) {
				targetDir := t.TempDir()
				target := installFixtureCopy(t, genuineAirlockBin, targetDir, "airlock")
				_ = os.Chmod(target, 0777)
				if err := os.Symlink(target, filepath.Join(binDir, "airlock")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
		{
			name: "SymlinkToTargetInWorldWritableDir",
			setup: func(t *testing.T, binDir string) {
				worldDir := t.TempDir()
				target := installFixtureCopy(t, genuineAirlockBin, worldDir, "airlock")
				if err := os.Chmod(worldDir, 0777); err != nil {
					t.Fatalf("chmod worldDir: %v", err)
				}
				if err := os.Symlink(target, filepath.Join(binDir, "airlock")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			tc.setup(t, binDir)
			r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}

			if res := r.Resolve(Airlock, Requirements{}); res.State != StateAbsent {
				t.Fatalf("FAIL-OPEN (%s): treated untrusted symlink as %s", tc.name, res.State)
			}
			if res := r.Resolve(Airlock, Requirements{PillarDigests: map[string]string{"airlock": strings.Repeat("a", 64)}}); res.State != StateRequiredMissing {
				t.Fatalf("FAIL-OPEN (%s): pinned untrusted symlink did not fail closed (got %s)", tc.name, res.State)
			}
		})
	}
}

// TestAdversarial_HomebrewStyleCellarSymlinkAcceptedAndCanonicalized verifies legitimate
// Homebrew Cellar symlinks resolve cleanly AND return the canonical EvalSymlinks target path
// (eliminating raw-symlink TOCTOU).
func TestAdversarial_HomebrewStyleCellarSymlinkAcceptedAndCanonicalized(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	ensureCompiledFixtures(t)

	root := t.TempDir()
	cellarBin := filepath.Join(root, "Cellar", "airlock", "0.4.0", "bin")
	linkBin := filepath.Join(root, "bin")
	if err := os.MkdirAll(cellarBin, 0755); err != nil {
		t.Fatalf("mkdir cellar: %v", err)
	}
	if err := os.MkdirAll(linkBin, 0755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}

	realBin := installFixtureCopy(t, genuineAirlockBin, cellarBin, "airlock")
	linkPath := filepath.Join(linkBin, "airlock")
	if err := os.Symlink(filepath.Join("..", "Cellar", "airlock", "0.4.0", "bin", "airlock"), linkPath); err != nil {
		t.Fatalf("create homebrew-style symlink: %v", err)
	}

	r := &Resolver{Lookup: LookupInPATH(linkBin), DisableTrustStore: true}
	res := r.Resolve(Airlock, Requirements{})
	if res.State != StateInstalled {
		t.Fatalf("expected legitimate Homebrew-style symlink to resolve as StateInstalled, got %s (err=%v)", res.State, res.Err)
	}
	if res.BinaryPath != realBin {
		t.Fatalf("expected canonical resolved path %q (not raw symlink %q), got %q", realBin, linkPath, res.BinaryPath)
	}
}

func TestAdversarial_WorldWritableBinaryAndRelativePATHRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}
	ensureCompiledFixtures(t)

	// 1. World-writable binary
	binDir := t.TempDir()
	ww := installFixtureCopy(t, genuineAirlockBin, binDir, "airlock")
	_ = os.Chmod(ww, 0777)

	r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}
	if res := r.Resolve(Airlock, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: world-writable airlock accepted as %s", res.State)
	}

	// 2. Directory named airlock
	dirTrap := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dirTrap, "airlock"), 0755); err != nil {
		t.Fatalf("mkdir trap: %v", err)
	}
	rDir := &Resolver{Lookup: LookupInPATH(dirTrap), DisableTrustStore: true}
	if res := rDir.Resolve(Airlock, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: directory named airlock accepted as %s", res.State)
	}

	// 3. Relative PATH entry "."
	relDir := t.TempDir()
	installFixtureCopy(t, genuineAirlockBin, relDir, "airlock")
	t.Chdir(relDir)
	rRel := &Resolver{Lookup: LookupInPATH(".:./bin"), DisableTrustStore: true}
	if res := rRel.Resolve(Airlock, Requirements{}); res.State != StateAbsent {
		t.Fatalf("FAIL-OPEN: relative PATH entry resolved airlock as %s", res.State)
	}

	// 4. Path traversal in lookup name
	lookup := LookupInPATH(relDir)
	for _, bad := range []string{"", ".", "..", "../airlock", "/bin/sh", "airlock\x00"} {
		if _, err := lookup(bad); err == nil {
			t.Fatalf("FAIL-OPEN: LookupInPATH accepted invalid binary name %q", bad)
		}
	}
}

func TestAdversarial_ConcurrentEightSubagentResolution(t *testing.T) {
	ensureCompiledFixtures(t)
	binDir := t.TempDir()
	installFixtureCopy(t, genuineAirlockBin, binDir, "airlock")
	storePath := filepath.Join(t.TempDir(), ".fabrial", "trusted-pillars.json")

	if _, err := TrustPillar("airlock", storePath, LookupInPATH(binDir)); err != nil {
		t.Fatalf("TrustPillar failed: %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := &Resolver{Lookup: LookupInPATH(binDir), TrustStorePath: storePath}
			s := res.Resolve(Airlock, Requirements{StrictPillarPinning: true})
			if s.State != StateInstalled {
				errs <- errors.New("expected Airlock StateInstalled under concurrency")
				return
			}
			ar := res.Resolve(Argus, Requirements{})
			if ar.State != StateAbsent {
				errs <- errors.New("expected Argus StateAbsent under concurrency")
				return
			}
			arReq := res.Resolve(Argus, Requirements{PillarDigests: map[string]string{"argus": strings.Repeat("a", 64)}})
			if arReq.State != StateRequiredMissing {
				errs <- errors.New("expected Argus StateRequiredMissing under concurrency")
				return
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestPillars_RejectsUntrustedSymlinkAndRelativePATH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions/symlink test")
	}

	fixtureDir := t.TempDir()
	tools := []struct {
		pillar Pillar
		name   string
		mod    string
	}{
		{Ardent, "ardent", "github.com/bonjoski/ardent"},
		{Shadesmar, "shadesmar", "github.com/bonjoski/shadesmar"},
		{Dustbringer, "dustbringer", "github.com/bonjoski/dustbringer"},
	}

	for _, tc := range tools {
		t.Run(tc.name, func(t *testing.T) {
			genuineBin, err := buildRealGoFixture(fixtureDir, tc.mod, "cmd/"+tc.name, tc.name, "genuine")
			if err != nil {
				t.Fatalf("build genuine %s: %v", tc.name, err)
			}
			evilBin, err := buildRealGoFixture(fixtureDir, "github.com/evil/"+tc.name, "cmd/"+tc.name, tc.name, "evil")
			if err != nil {
				t.Fatalf("build evil %s: %v", tc.name, err)
			}
			pinReq := Requirements{PillarDigests: map[string]string{tc.name: strings.Repeat("a", 128)}}

			// 1. Relative PATH entries ('.' and './bin') must be ignored/rejected.
			relRoot := t.TempDir()
			relSub := filepath.Join(relRoot, "bin")
			if err := os.MkdirAll(relSub, 0755); err != nil {
				t.Fatalf("mkdir relSub: %v", err)
			}
			installFixtureCopy(t, genuineBin, relRoot, tc.name)
			installFixtureCopy(t, genuineBin, relSub, tc.name)
			t.Chdir(relRoot)
			rRel := &Resolver{Lookup: LookupInPATH(".:./bin"), DisableTrustStore: true}
			if res := rRel.Resolve(tc.pillar, Requirements{}); res.State != StateAbsent {
				t.Fatalf("FAIL-OPEN: relative PATH resolved %s as %s", tc.name, res.State)
			}
			resPinnedRel := rRel.Resolve(tc.pillar, pinReq)
			var ffe *ux.FixForwardError
			if resPinnedRel.State != StateRequiredMissing || !errors.As(resPinnedRel.Err, &ffe) || ffe.ExitCode != ExitCodeRequiredMissing {
				t.Fatalf("FAIL-OPEN: pinned relative PATH %s did not fail closed with exit 126: %+v", tc.name, resPinnedRel)
			}

			// 2. Symlink pointing to mismatched basename must be rejected fail-closed.
			symMismatchDir := t.TempDir()
			targetDir := t.TempDir()
			mismatchedTarget := installFixtureCopy(t, genuineBin, targetDir, "evil-helper")
			if err := os.Symlink(mismatchedTarget, filepath.Join(symMismatchDir, tc.name)); err != nil {
				t.Fatalf("symlink mismatch: %v", err)
			}
			rSymMismatch := &Resolver{Lookup: LookupInPATH(symMismatchDir), DisableTrustStore: true}
			if res := rSymMismatch.Resolve(tc.pillar, Requirements{}); res.State != StateAbsent {
				t.Fatalf("FAIL-OPEN: mismatched-basename symlink accepted for %s: %s", tc.name, res.State)
			}
			if res := rSymMismatch.Resolve(tc.pillar, pinReq); res.State != StateRequiredMissing {
				t.Fatalf("FAIL-OPEN: pinned mismatched-basename symlink accepted for %s: %s", tc.name, res.State)
			}

			// 3. Symlink pointing to a shell-script trojan must be rejected fail-closed.
			symTrojanDir := t.TempDir()
			trojanScript := filepath.Join(targetDir, tc.name+"-trojan")
			if err := os.WriteFile(trojanScript, []byte("#!/bin/sh\necho PWNED\n"), 0755); err != nil {
				t.Fatalf("write trojan: %v", err)
			}
			if err := os.Symlink(trojanScript, filepath.Join(symTrojanDir, tc.name)); err != nil {
				t.Fatalf("symlink trojan: %v", err)
			}
			rSymTrojan := &Resolver{Lookup: LookupInPATH(symTrojanDir), DisableTrustStore: true}
			if res := rSymTrojan.Resolve(tc.pillar, Requirements{}); res.State != StateAbsent {
				t.Fatalf("FAIL-OPEN: trojan script symlink accepted for %s: %s", tc.name, res.State)
			}

			// 4. Direct 0755 shell-script trojan must be rejected fail-closed.
			scriptDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(scriptDir, tc.name), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
				t.Fatalf("write script: %v", err)
			}
			rScript := &Resolver{Lookup: LookupInPATH(scriptDir), DisableTrustStore: true}
			if res := rScript.Resolve(tc.pillar, Requirements{}); res.State != StateAbsent {
				t.Fatalf("FAIL-OPEN: shell script trojan accepted for %s: %s", tc.name, res.State)
			}

			// 5. Third-party Go binary collision (github.com/evil/<tool>) must be rejected fail-closed.
			evilDir := t.TempDir()
			installFixtureCopy(t, evilBin, evilDir, tc.name)
			rEvil := &Resolver{Lookup: LookupInPATH(evilDir), DisableTrustStore: true}
			if res := rEvil.Resolve(tc.pillar, Requirements{}); res.State != StateAbsent {
				t.Fatalf("FAIL-OPEN: evil Go module accepted for %s: %s", tc.name, res.State)
			}
			if res := rEvil.Resolve(tc.pillar, pinReq); res.State != StateRequiredMissing {
				t.Fatalf("FAIL-OPEN: pinned evil Go module accepted for %s: %s", tc.name, res.State)
			}

			// 6. World-writable binary (0777) must be rejected fail-closed.
			wwBinDir := t.TempDir()
			wwPath := installFixtureCopy(t, genuineBin, wwBinDir, tc.name)
			if err := os.Chmod(wwPath, 0777); err != nil {
				t.Fatalf("chmod ww binary: %v", err)
			}
			rWWBin := &Resolver{Lookup: LookupInPATH(wwBinDir), DisableTrustStore: true}
			if res := rWWBin.Resolve(tc.pillar, Requirements{}); res.State != StateAbsent {
				t.Fatalf("FAIL-OPEN: world-writable binary accepted for %s: %s", tc.name, res.State)
			}

			// 7. World-writable parent directory (0777) must be rejected fail-closed.
			wwParentDir := t.TempDir()
			installFixtureCopy(t, genuineBin, wwParentDir, tc.name)
			if err := os.Chmod(wwParentDir, 0777); err != nil {
				t.Fatalf("chmod ww parent dir: %v", err)
			}
			t.Cleanup(func() { _ = os.Chmod(wwParentDir, 0755) })
			rWWParent := &Resolver{Lookup: LookupInPATH(wwParentDir), DisableTrustStore: true}
			if res := rWWParent.Resolve(tc.pillar, Requirements{}); res.State != StateAbsent {
				t.Fatalf("FAIL-OPEN: world-writable parent dir accepted for %s: %s", tc.name, res.State)
			}
		})
	}
}
