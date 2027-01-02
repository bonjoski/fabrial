package pillars

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/fabrial/pkg/ux"
	"go.uber.org/goleak"
)

// compiledFixtures caches real compiled Go binaries once per test run so unit and
// adversarial tests exercise authentic Mach-O/ELF debug/buildinfo & SHA-256 verification
// in <200ms total without recompiling per subtest.
var (
	fixtureOnce       sync.Once
	fixtureErr        error
	fixtureRoot       string
	genuineAirlockBin string
	genuineArgusBin   string
	evilCollisionBin  string
	forgedAirlockBin  string
)

func TestMain(m *testing.M) {
	code := m.Run()
	if fixtureRoot != "" {
		_ = os.RemoveAll(fixtureRoot)
	}
	if code == 0 {
		if err := goleak.Find(); err != nil {
			_, _ = os.Stderr.WriteString("goleak: " + err.Error() + "\n")
			code = 1
		}
	}
	os.Exit(code)
}

func buildRealGoFixture(outDir, modPath, subPkg, binName, marker string) (string, error) {
	srcDir := filepath.Join(outDir, "src-"+binName+"-"+marker)
	pkgDir := filepath.Join(srcDir, filepath.FromSlash(subPkg))
	if err := os.MkdirAll(pkgDir, 0755); err != nil {
		return "", err
	}
	goMod := "module " + modPath + "\n\ngo 1.24\n"
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte(goMod), 0644); err != nil {
		return "", err
	}
	mainSrc := "package main\nconst marker = \"" + marker + "\"\nfunc main() { _ = marker }\n"
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(mainSrc), 0644); err != nil {
		return "", err
	}

	outBin := filepath.Join(outDir, binName+"-"+marker)
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", outBin, "./"+subPkg)
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", errors.New("go build fixture failed: " + err.Error() + ": " + string(out))
	}
	return outBin, nil
}

func ensureCompiledFixtures(t *testing.T) {
	t.Helper()
	fixtureOnce.Do(func() {
		dir, err := os.MkdirTemp("", "fabrial-pillars-fixtures-*")
		if err != nil {
			fixtureErr = err
			return
		}
		fixtureRoot = dir

		genuineAirlockBin, fixtureErr = buildRealGoFixture(dir, "github.com/bonjoski/airlock", "cmd/airlock", "airlock", "genuine")
		if fixtureErr != nil {
			return
		}
		genuineArgusBin, fixtureErr = buildRealGoFixture(dir, "github.com/bonjoski/argus", "cmd/argus", "argus", "genuine")
		if fixtureErr != nil {
			return
		}
		evilCollisionBin, fixtureErr = buildRealGoFixture(dir, "github.com/evil/airlock", "cmd/airlock", "airlock", "thirdparty")
		if fixtureErr != nil {
			return
		}
		forgedAirlockBin, fixtureErr = buildRealGoFixture(dir, "github.com/bonjoski/airlock", "cmd/airlock", "airlock", "forged-trojan-v2")
	})
	if fixtureErr != nil {
		t.Fatalf("compile Go provenance fixtures: %v", fixtureErr)
	}
}

func installFixtureCopy(t *testing.T, srcBin, dstDir, name string) string {
	t.Helper()
	data, err := os.ReadFile(srcBin)
	if err != nil {
		t.Fatalf("read fixture %s: %v", srcBin, err)
	}
	dst := filepath.Join(dstDir, name)
	if runtime.GOOS == "windows" {
		dst += ".exe"
	}
	if err := os.WriteFile(dst, data, 0755); err != nil {
		t.Fatalf("write fixture %s: %v", dst, err)
	}
	resolved, err := filepath.EvalSymlinks(dst)
	if err == nil {
		return resolved
	}
	return dst
}

func TestResolve_AbsentAndUnpinned(t *testing.T) {
	emptyDir := t.TempDir()
	r := &Resolver{Lookup: LookupInPATH(emptyDir), DisableTrustStore: true}
	req := Requirements{}

	alRes := r.Resolve(Airlock, req)
	if alRes.State != StateAbsent {
		t.Fatalf("expected Airlock StateAbsent, got %s", alRes.State)
	}
	if alRes.IsVisible() || alRes.IsActive() {
		t.Fatalf("expected Airlock invisible and inactive when absent, got %+v", alRes)
	}
	if alRes.Err != nil {
		t.Fatalf("expected nil Err when absent and unpinned, got %v", alRes.Err)
	}

	arRes := r.Resolve(Argus, req)
	if arRes.State != StateAbsent {
		t.Fatalf("expected Argus StateAbsent, got %s", arRes.State)
	}
	if arRes.IsVisible() || arRes.IsActive() {
		t.Fatalf("expected Argus invisible and inactive when absent, got %+v", arRes)
	}

	if err := r.EnforceRequired(req); err != nil {
		t.Fatalf("expected EnforceRequired nil when unpinned, got %v", err)
	}
}

func TestResolve_InstalledWithBuildInfo(t *testing.T) {
	ensureCompiledFixtures(t)
	binDir := t.TempDir()
	alPath := installFixtureCopy(t, genuineAirlockBin, binDir, "airlock")
	arPath := installFixtureCopy(t, genuineArgusBin, binDir, "argus")

	r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}
	req := Requirements{}

	alRes := r.Resolve(Airlock, req)
	if alRes.State != StateInstalled {
		t.Fatalf("expected Airlock StateInstalled, got %s (err=%v)", alRes.State, alRes.Err)
	}
	if !alRes.IsVisible() || !alRes.IsActive() {
		t.Fatalf("expected Airlock visible and active, got %+v", alRes)
	}
	if alRes.BinaryPath != alPath {
		t.Fatalf("expected canonical BinaryPath=%s, got %s", alPath, alRes.BinaryPath)
	}
	if alRes.ModulePath != "github.com/bonjoski/airlock" {
		t.Fatalf("expected ModulePath=github.com/bonjoski/airlock, got %q", alRes.ModulePath)
	}

	arRes := r.Resolve(Argus, req)
	if arRes.State != StateInstalled {
		t.Fatalf("expected Argus StateInstalled, got %s (err=%v)", arRes.State, arRes.Err)
	}
	if arRes.BinaryPath != arPath {
		t.Fatalf("expected canonical BinaryPath=%s, got %s", arPath, arRes.BinaryPath)
	}
	if arRes.ModulePath != "github.com/bonjoski/argus" {
		t.Fatalf("expected ModulePath=github.com/bonjoski/argus, got %q", arRes.ModulePath)
	}

	alDigest, err := ComputeFileSHA256(alPath)
	if err != nil {
		t.Fatalf("ComputeFileSHA256 airlock: %v", err)
	}
	arDigest, err := ComputeFileSHA256(arPath)
	if err != nil {
		t.Fatalf("ComputeFileSHA256 argus: %v", err)
	}

	if err := r.EnforceRequired(Requirements{
		PillarDigests: map[string]string{
			"airlock": alDigest,
			"argus":   arDigest,
		},
	}); err != nil {
		t.Fatalf("expected EnforceRequired nil when both verified pinned binaries installed, got %v", err)
	}
}

func TestResolve_PartialInstall(t *testing.T) {
	ensureCompiledFixtures(t)
	binDir := t.TempDir()
	installFixtureCopy(t, genuineAirlockBin, binDir, "airlock")

	r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}
	req := Requirements{}

	if got := r.Resolve(Airlock, req).State; got != StateInstalled {
		t.Fatalf("expected Airlock StateInstalled, got %s", got)
	}
	if got := r.Resolve(Argus, req).State; got != StateAbsent {
		t.Fatalf("expected Argus StateAbsent, got %s", got)
	}
}

func TestResolve_PinnedMissingFailClosed(t *testing.T) {
	emptyDir := t.TempDir()
	r := &Resolver{Lookup: LookupInPATH(emptyDir), DisableTrustStore: true}
	digest := strings.Repeat("a", 64)

	for _, tc := range []struct {
		name   string
		pillar Pillar
		req    Requirements
	}{
		{"AirlockPinnedMissing", Airlock, Requirements{PillarDigests: map[string]string{"airlock": digest}}},
		{"ArgusPinnedMissing", Argus, Requirements{PillarDigests: map[string]string{"argus": digest}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := r.Resolve(tc.pillar, tc.req)
			if res.State != StateRequiredMissing {
				t.Fatalf("expected StateRequiredMissing, got %s", res.State)
			}
			if !res.IsVisible() || res.IsActive() || !res.Required {
				t.Fatalf("unexpected resolution flags: %+v", res)
			}
			if res.Err == nil {
				t.Fatal("FAIL-OPEN: expected non-nil error for missing pinned pillar")
			}

			var ffe *ux.FixForwardError
			if !errors.As(res.Err, &ffe) {
				t.Fatalf("expected *ux.FixForwardError, got %T", res.Err)
			}
			if ffe.ExitCode != ExitCodeRequiredMissing {
				t.Fatalf("expected ExitCode %d, got %d", ExitCodeRequiredMissing, ffe.ExitCode)
			}
			if !strings.Contains(ffe.Summary, string(tc.pillar)) {
				t.Fatalf("expected Summary to mention %s, got %q", tc.pillar, ffe.Summary)
			}
			if ffe.RemediationCmd == "" || ffe.WhyOneLiner == "" {
				t.Fatalf("expected non-empty RemediationCmd and WhyOneLiner: %+v", ffe)
			}

			enforceErr := r.EnforceRequired(tc.req)
			if enforceErr == nil {
				t.Fatal("FAIL-OPEN: EnforceRequired returned nil for missing pinned pillar")
			}
		})
	}
}

func TestTrustPillar_RoundTripAndStrictPinning(t *testing.T) {
	ensureCompiledFixtures(t)
	binDir := t.TempDir()
	alPath := installFixtureCopy(t, genuineAirlockBin, binDir, "airlock")
	storePath := filepath.Join(t.TempDir(), ".fabrial", "trusted-pillars.json")

	res, err := TrustPillar("airlock", storePath, LookupInPATH(binDir))
	if err != nil {
		t.Fatalf("TrustPillar failed: %v", err)
	}
	if res.BinaryPath != alPath {
		t.Fatalf("expected pinned BinaryPath=%s, got %s", alPath, res.BinaryPath)
	}
	if !IsValidSHA512Hex(res.SHA512) {
		t.Fatalf("invalid SHA512 returned: %q", res.SHA512)
	}

	r := &Resolver{Lookup: LookupInPATH(binDir), TrustStorePath: storePath}
	resolved := r.Resolve(Airlock, Requirements{StrictPillarPinning: true})
	if resolved.State != StateInstalled || resolved.SHA512 != res.SHA512 {
		t.Fatalf("expected StateInstalled with matching SHA512, got %+v", resolved)
	}

	removed, err := RemoveTrustedPillar("airlock", storePath)
	if err != nil || !removed {
		t.Fatalf("RemoveTrustedPillar failed: removed=%v err=%v", removed, err)
	}
}

func TestLoadRequirements_FromFabrialYAML(t *testing.T) {
	dir := t.TempDir()

	// Default (no fabrial.yaml): all false/empty
	req, err := LoadRequirements("", dir)
	if err != nil {
		t.Fatalf("LoadRequirements without file failed: %v", err)
	}
	if req.StrictPillarPinning || len(req.PillarDigests) != 0 {
		t.Fatalf("expected empty requirements by default, got %+v", req)
	}

	// Explicit fabrial.yaml with strict_pillar_pinning & pillar_digests
	digest := strings.Repeat("a", 64)
	yamlContent := "version: \"1\"\nstrict_pillar_pinning: true\npillar_digests:\n  airlock: \"" + digest + "\"\n"
	yamlPath := filepath.Join(dir, "fabrial.yaml")
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("write fabrial.yaml: %v", err)
	}

	req2, err := LoadRequirements("", dir)
	if err != nil {
		t.Fatalf("LoadRequirements with file failed: %v", err)
	}
	if !req2.StrictPillarPinning {
		t.Fatalf("expected StrictPillarPinning true, got %+v", req2)
	}
	if req2.PillarDigests["airlock"] != digest {
		t.Fatalf("expected pillar_digests.airlock=%s, got %q", digest, req2.PillarDigests["airlock"])
	}
}

func TestVerifyPinnedDigest_MixedSHA512AndSHA256AndDuplicateKeys(t *testing.T) {
	ensureCompiledFixtures(t)
	binDir := t.TempDir()
	alPath := installFixtureCopy(t, genuineAirlockBin, binDir, "airlock")
	storePath := filepath.Join(t.TempDir(), ".fabrial", "trusted-pillars.json")

	// Pin SHA-512 in local trust store (v2)
	res, err := TrustPillar("airlock", storePath, LookupInPATH(binDir))
	if err != nil {
		t.Fatalf("TrustPillar failed: %v", err)
	}
	sha256Dig, err := ComputeFileSHA256(alPath)
	if err != nil {
		t.Fatalf("ComputeFileSHA256 failed: %v", err)
	}

	// 1. Mixed fabrial.yaml (legacy SHA-256) + trust store (SHA-512) on untampered binary MUST succeed (AND-verify)
	reqMixed := Requirements{
		StrictPillarPinning: true,
		PillarDigests:       map[string]string{"airlock": sha256Dig},
	}
	gotDig, err := VerifyPinnedDigest(Airlock, alPath, reqMixed, storePath)
	if err != nil || gotDig != res.SHA512 {
		t.Fatalf("expected mixed sha256+sha512 AND-verification to pass with SHA-512, got dig=%q err=%v", gotDig, err)
	}

	// 2. Mixed pins where legacy SHA-256 mismatches MUST fail closed
	reqBadMixed := Requirements{
		StrictPillarPinning: true,
		PillarDigests:       map[string]string{"airlock": strings.Repeat("0", 64)},
	}
	if _, err := VerifyPinnedDigest(Airlock, alPath, reqBadMixed, storePath); err == nil {
		t.Fatal("expected mismatched legacy SHA-256 in mixed pin pair to fail closed")
	}

	// 3. Duplicate case-variant keys in pillar_digests MUST fail closed deterministically
	reqDup := Requirements{
		StrictPillarPinning: true,
		PillarDigests: map[string]string{
			"airlock": res.SHA512,
			"Airlock": sha256Dig,
		},
	}
	if _, err := VerifyPinnedDigest(Airlock, alPath, reqDup, ""); err == nil {
		t.Fatal("expected duplicate case-variant pillar_digests keys to fail closed")
	}

	// 4. FABRIAL_CNSA2_STRICT=1 rejects legacy SHA-256 pins fail-closed
	t.Setenv("FABRIAL_CNSA2_STRICT", "1")
	if _, err := VerifyPinnedDigest(Airlock, alPath, reqMixed, storePath); err == nil {
		t.Fatal("expected legacy SHA-256 pin to be rejected under FABRIAL_CNSA2_STRICT=1")
	}
}

func TestAll14PublicPillarsRegistered(t *testing.T) {
	cases := []struct {
		pillar  Pillar
		name    string
		display string
		module  string
	}{
		{Airlock, "airlock", "Airlock", "github.com/bonjoski/airlock"},
		{Aegisbox, "aegisbox", "Aegisbox", "github.com/bonjoski/aegisbox"},
		{Argus, "argus", "Argus", "github.com/bonjoski/argus"},
		{Locksmith, "locksmith", "Locksmith", "github.com/bonjoski/locksmith/v2"},
		{Conjoiner, "conjoiner", "Conjoiner", "github.com/bonjoski/conjoiner"},
		{Soulcaster, "soulcaster", "Soulcaster", "github.com/bonjoski/soulcaster"},
		{Bomhound, "bomhound", "Bomhound", "github.com/bonjoski/bomhound"},
		{Coppermind, "coppermind", "Coppermind", "github.com/bonjoski/coppermind"},
		{Tinmind, "tinmind", "Tinmind", "github.com/bonjoski/tinmind"},
		{Oathgate, "oathgate", "Oathgate", "github.com/bonjoski/oathgate"},
		{Ardent, "ardent", "Ardent", "github.com/bonjoski/ardent"},
		{Shadesmar, "shadesmar", "Shadesmar", "github.com/bonjoski/shadesmar"},
		{Dustbringer, "dustbringer", "Dustbringer", "github.com/bonjoski/dustbringer"},
		{Fabrial, "fabrial", "Fabrial", "github.com/bonjoski/fabrial"},
	}
	if len(cases) != 14 {
		t.Fatalf("expected 14 public pillars, got %d", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := IsKnownPillar(tc.name); !ok || got != tc.pillar {
				t.Fatalf("IsKnownPillar(%q) = (%q, %v), want (%q, true)", tc.name, got, ok, tc.pillar)
			}
			if got, ok := IsKnownPillar(strings.ToUpper(tc.name)); !ok || got != tc.pillar {
				t.Fatalf("IsKnownPillar(%q) = (%q, %v), want (%q, true)", strings.ToUpper(tc.name), got, ok, tc.pillar)
			}
			if got := tc.pillar.DisplayName(); got != tc.display {
				t.Fatalf("DisplayName() = %q, want %q", got, tc.display)
			}
			ident, ok := KnownBinaryIdentity(tc.name)
			if !ok {
				t.Fatalf("KnownBinaryIdentity(%q) returned ok=false", tc.name)
			}
			if ident.BinaryName != tc.name {
				t.Fatalf("KnownBinaryIdentity(%q).BinaryName = %q, want %q", tc.name, ident.BinaryName, tc.name)
			}
			foundMod := false
			for _, m := range ident.AllowedModules {
				if m == tc.module {
					foundMod = true
					break
				}
			}
			if !foundMod {
				t.Fatalf("KnownBinaryIdentity(%q).AllowedModules = %v, missing %q", tc.name, ident.AllowedModules, tc.module)
			}
		})
	}
}

func TestResolve_ArdentShadesmarDustbringerWithBuildInfoAndPinning(t *testing.T) {
	dir := t.TempDir()
	binDir := t.TempDir()
	storePath := filepath.Join(t.TempDir(), ".fabrial", "trusted-pillars.json")

	tools := []struct {
		pillar Pillar
		name   string
		mod    string
	}{
		{Ardent, "ardent", "github.com/bonjoski/ardent"},
		{Shadesmar, "shadesmar", "github.com/bonjoski/shadesmar"},
		{Dustbringer, "dustbringer", "github.com/bonjoski/dustbringer"},
	}

	digests := make(map[string]string, len(tools))
	for _, tc := range tools {
		srcBin, err := buildRealGoFixture(dir, tc.mod, "cmd/"+tc.name, tc.name, "genuine")
		if err != nil {
			t.Fatalf("build fixture %s: %v", tc.name, err)
		}
		installedPath := installFixtureCopy(t, srcBin, binDir, tc.name)

		r := &Resolver{Lookup: LookupInPATH(binDir), DisableTrustStore: true}
		res := r.Resolve(tc.pillar, Requirements{})
		if res.State != StateInstalled || !res.IsActive() {
			t.Fatalf("%s: expected StateInstalled, got %+v", tc.name, res)
		}
		if res.BinaryPath != installedPath {
			t.Fatalf("%s: BinaryPath=%q, want %q", tc.name, res.BinaryPath, installedPath)
		}
		if res.ModulePath != tc.mod {
			t.Fatalf("%s: ModulePath=%q, want %q", tc.name, res.ModulePath, tc.mod)
		}

		trusted, err := TrustPillar(tc.name, storePath, LookupInPATH(binDir))
		if err != nil {
			t.Fatalf("TrustPillar(%s): %v", tc.name, err)
		}
		if !IsValidSHA512Hex(trusted.SHA512) {
			t.Fatalf("%s: expected valid SHA-512 pin, got %q", tc.name, trusted.SHA512)
		}
		digests[tc.name] = trusted.SHA512
	}

	r := &Resolver{Lookup: LookupInPATH(binDir), TrustStorePath: storePath}
	req := Requirements{StrictPillarPinning: true, PillarDigests: digests}
	if err := r.EnforceRequired(req); err != nil {
		t.Fatalf("EnforceRequired failed for ardent/shadesmar/dustbringer: %v", err)
	}
	for _, tc := range tools {
		res := r.Resolve(tc.pillar, req)
		if res.State != StateInstalled || res.SHA512 != digests[tc.name] {
			t.Fatalf("%s: expected StateInstalled with pinned SHA-512, got %+v", tc.name, res)
		}
	}
}
