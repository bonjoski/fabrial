package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bonjoski/fabrial/pkg/version"
)

func writeMockValidatorScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mock validator scripts require Unix")
	}
	p := filepath.Join(dir, name)
	content := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(p, []byte(content), 0700); err != nil {
		t.Fatalf("write mock script: %v", err)
	}
	return p
}

func TestManifest_ParityVersionAndPublicHygiene(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("read repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded pkg/policy/policy.manifest.json drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("invalid manifest JSON: %v", err)
	}
	if doc["version"] != version.Version {
		t.Fatalf("manifest version %q != pkg/version.Version %q", doc["version"], version.Version)
	}

	// Validate Fabrial's own baseline and hardened defaults.
	defaults := doc["defaults"].(map[string]any)
	for _, name := range []string{"baseline", "hardened"} {
		b, _ := json.Marshal(defaults[name])
		errs, _ := ValidateFabrialPolicyBlock(b)
		if len(errs) > 0 {
			t.Fatalf("fabrial default %q invalid: %+v", name, errs)
		}
	}

	// Verify public hermeticity on both manifest and vendored ppms-v1.json.
	schemaBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "schemas", "ppms-v1.json"))
	if err != nil {
		t.Fatalf("read docs/schemas/ppms-v1.json: %v", err)
	}
	combined := string(embedded) + "\n" + string(schemaBytes)
	if strings.Contains(combined, "file://") || strings.Contains(combined, "/Users/") {
		t.Fatalf("public schema/manifest must not embed local workstation paths")
	}
}

func TestAdversarial_EPVP_RelativePathSpoofingRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix test")
	}
	tmpDir := t.TempDir()
	writeMockValidatorScript(t, tmpDir, "eviltool", `echo '{"protocol_version":"1.0","tool":"eviltool","valid":true}'`)

	origWD, _ := os.Getwd()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	t.Setenv("PATH", "./:/usr/bin")

	_, err := DefaultTrustedBinaryResolver("eviltool")
	if !errors.Is(err, ErrUntrustedSearchPath) {
		t.Fatalf("expected ErrUntrustedSearchPath for relative PATH entry, got %v", err)
	}
}

func TestAdversarial_EPVP_ToolNameInjectionRejected(t *testing.T) {
	v := NewDelegatedValidator()
	v.DisableCache = true
	for _, bad := range []string{"../airlock", "airlock;rm -rf /", "AIRLOCK", "a", "foo/bar", "tool name"} {
		res := v.ValidateTool(context.Background(), bad, json.RawMessage(`{}`), false)
		if res.Valid {
			t.Fatalf("expected invalid result for malicious tool name %q", bad)
		}
	}
}

func TestAdversarial_EPVP_MandatoryMissingFailsClosed_OptionalSkips(t *testing.T) {
	v := NewDelegatedValidator()
	v.DisableCache = true
	v.BinaryResolver = func(tool string) (string, error) {
		return "", errors.New("not installed")
	}

	mandatory := v.ValidateTool(context.Background(), "airlock", json.RawMessage(`{"profile_mode":"strict"}`), false)
	if mandatory.Valid {
		t.Fatalf("mandatory missing tool must fail closed")
	}

	opt := v.ValidateTool(context.Background(), "airlock", json.RawMessage(`{"profile_mode":"strict"}`), true)
	if !opt.Valid || !opt.Skipped {
		t.Fatalf("optional missing tool should skip cleanly, got %+v", opt)
	}
}

func TestAdversarial_EPVP_SpoofedAndHostileToolResponsesFailClosed(t *testing.T) {
	dir := t.TempDir()

	spoofTool := writeMockValidatorScript(t, dir, "spoof", `cat >/dev/null; echo '{"protocol_version":"1.0","tool":"other","valid":true}'`)
	wrongProto := writeMockValidatorScript(t, dir, "badproto", `cat >/dev/null; echo '{"protocol_version":"9.0","tool":"badproto","valid":true}'`)
	nonzeroValid := writeMockValidatorScript(t, dir, "nonzero", `cat >/dev/null; echo '{"protocol_version":"1.0","tool":"nonzero","valid":true}'; exit 1`)
	trailingGarbage := writeMockValidatorScript(t, dir, "trailing", `cat >/dev/null; echo '{"protocol_version":"1.0","tool":"trailing","valid":true}{"extra":1}'`)
	hanging := writeMockValidatorScript(t, dir, "hangtool", `sleep 2`)
	oversized := writeMockValidatorScript(t, dir, "bigout", `cat >/dev/null; dd if=/dev/zero bs=1024 count=1200 2>/dev/null | tr '\0' 'a'`)

	scripts := map[string]string{
		"spoof":    spoofTool,
		"badproto": wrongProto,
		"nonzero":  nonzeroValid,
		"trailing": trailingGarbage,
		"hangtool": hanging,
		"bigout":   oversized,
	}

	v := NewDelegatedValidator()
	v.DisableCache = true
	v.Timeout = 150 * time.Millisecond
	v.BinaryResolver = func(tool string) (string, error) {
		p, ok := scripts[tool]
		if !ok {
			return "", errors.New("missing")
		}
		return p, nil
	}

	for name := range scripts {
		t.Run(name, func(t *testing.T) {
			res := v.ValidateTool(context.Background(), name, json.RawMessage(`{"k":"v"}`), false)
			if res.Valid {
				t.Fatalf("expected fail-closed for hostile validator %q, got valid: %+v", name, res)
			}
		})
	}
}

func TestAdversarial_EPVP_CacheHitInvalidationAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), "epvp-cache")
	counterFile := filepath.Join(dir, "count.txt")

	mockBin := writeMockValidatorScript(t, dir, "mocktool", fmt.Sprintf(`
cat >/dev/null
echo x >> %q
echo '{"protocol_version":"1.0","tool":"mocktool","valid":true}'
`, counterFile))

	v := NewDelegatedValidator()
	v.CacheDir = cacheDir
	v.BinaryResolver = func(tool string) (string, error) { return mockBin, nil }

	p1 := json.RawMessage(`{"profile_mode":"strict"}`)
	r1 := v.ValidateTool(context.Background(), "mocktool", p1, false)
	if !r1.Valid || r1.Cached {
		t.Fatalf("first validation should run uncached and succeed: %+v", r1)
	}

	r2 := v.ValidateTool(context.Background(), "mocktool", p1, false)
	if !r2.Valid || !r2.Cached {
		t.Fatalf("second identical validation should hit cache: %+v", r2)
	}

	// Verify subprocess ran only once.
	countBytes, _ := os.ReadFile(counterFile)
	if lines := len(strings.Split(strings.TrimSpace(string(countBytes)), "\n")); lines != 1 {
		t.Fatalf("expected 1 subprocess invocation, got %d", lines)
	}

	// Changing policy bytes must miss cache and re-validate.
	p2 := json.RawMessage(`{"profile_mode":"read-only"}`)
	r3 := v.ValidateTool(context.Background(), "mocktool", p2, false)
	if !r3.Valid || r3.Cached {
		t.Fatalf("changed policy must miss cache and re-validate: %+v", r3)
	}

	// Symlinked cache directory must be refused safely without panic or trusting poisoned cache.
	realTarget := t.TempDir()
	symCache := filepath.Join(t.TempDir(), "sym-epvp")
	if err := os.Symlink(realTarget, symCache); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	v.CacheDir = symCache
	r4 := v.ValidateTool(context.Background(), "mocktool", p1, false)
	if !r4.Valid || r4.Cached {
		t.Fatalf("symlinked cache dir must bypass cache safely: %+v", r4)
	}
	entries, _ := os.ReadDir(realTarget)
	if len(entries) != 0 {
		t.Fatalf("symlinked cache target must not be written to, found %d entries", len(entries))
	}
}

func TestAdversarial_EPVP_BoundedConcurrencyN8(t *testing.T) {
	dir := t.TempDir()
	mockBin := writeMockValidatorScript(t, dir, "conc", `cat >/dev/null; sleep 0.03; echo '{"protocol_version":"1.0","tool":"conc","valid":true}'`)

	v := NewDelegatedValidator()
	v.DisableCache = true
	v.MaxWorkers = 4
	v.BinaryResolver = func(tool string) (string, error) { return mockBin, nil }

	var active atomic.Int32
	var maxSeen atomic.Int32

	// Wrap ValidateAll across 8 parallel subagent callers.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cur := active.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer active.Add(-1)

			res := v.ValidateTool(context.Background(), "conc", json.RawMessage(`{"ok":true}`), false)
			if !res.Valid {
				t.Errorf("concurrent validation failed: %+v", res)
			}
		}()
	}
	wg.Wait()

	if cap(v.sem) != 4 {
		t.Fatalf("expected bounded semaphore capacity 4, got %d", cap(v.sem))
	}
}

func TestPolicyV2_YAMLNormalizationAndEnvBindings(t *testing.T) {
	tmp := t.TempDir()
	yamlPath := filepath.Join(tmp, "fabrial.yaml")
	content := `version: "2.0"
default_tier: 1
policies:
  airlock:
    profile_mode: strict
    max_startup_ms: 15
  argus:
    optional: true
    strict_slopsquatting: true
    action_on_breach: SIGKILL
`
	if err := os.WriteFile(yamlPath, []byte(content), 0600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	pol, err := LoadFromFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	if len(pol.Policies) != 2 {
		t.Fatalf("expected 2 opaque policies, got %d", len(pol.Policies))
	}
	if pol.IsPolicyOptional("airlock") {
		t.Fatalf("airlock should not be optional")
	}
	if !pol.IsPolicyOptional("argus") {
		t.Fatalf("argus should be marked optional")
	}
	// Ensure "optional" marker was stripped from argus's raw JSON block.
	if strings.Contains(string(pol.Policies["argus"]), `"optional"`) {
		t.Fatalf("optional marker leaked into opaque policy JSON: %s", string(pol.Policies["argus"]))
	}

	envs := pol.EnvBindings()
	if len(envs) != 2 {
		t.Fatalf("expected 2 env bindings, got %v", envs)
	}
	if !strings.HasPrefix(envs[0], "BONJOSKI_POLICY_AIRLOCK={") || !strings.HasPrefix(envs[1], "BONJOSKI_POLICY_ARGUS={") {
		t.Fatalf("unexpected env bindings: %v", envs)
	}
}
