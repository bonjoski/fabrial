package router

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/fabrial/pkg/auth"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/ux"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	isoDir, err := os.MkdirTemp("", "fabrial-router-test-*")
	if err != nil {
		os.Exit(1)
	}
	_ = os.Setenv("FABRIAL_POLICY_FILE", filepath.Join(isoDir, "policy_cache.json"))
	_ = os.Setenv("FABRIAL_AUTH_FILE", filepath.Join(isoDir, "auth.json"))
	_ = os.Unsetenv("FABRIAL_AUTHORITY_PUBKEY")
	_ = os.Unsetenv("BONJOSKI_POLICY_FABRIAL")

	code := m.Run()
	if code == 0 {
		if err := goleak.Find(); err != nil {
			_, _ = os.Stderr.WriteString("goleak: " + err.Error() + "\n")
			code = 1
		}
	}
	_ = os.RemoveAll(isoDir)
	os.Exit(code)
}

func writeSignedCacheFile(t *testing.T, path string, priv *mldsa.PrivateKey, policies map[string]json.RawMessage, validUntil time.Time) {
	t.Helper()
	b := &auth.PolicyBundle{
		TenantID:   "local-e2e",
		Version:    9,
		CreatedAt:  time.Now().UTC().Add(-time.Minute),
		ValidUntil: validUntil,
		Policies:   policies,
	}
	if err := b.Sign(priv); err != nil {
		t.Fatalf("sign bundle: %v", err)
	}
	raw, err := json.Marshal(&auth.PolicyCache{
		Bundle:   b,
		CachedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("marshal cache: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write cache: %v", err)
	}
}

func TestRoute_SignedCachePrecedenceAndSiblingStripping(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())

	tmp := t.TempDir()
	polPath := filepath.Join(tmp, "policy_cache.json")
	authPath := filepath.Join(tmp, "auth.json")
	t.Setenv("FABRIAL_POLICY_FILE", polPath)
	t.Setenv("FABRIAL_AUTH_FILE", authPath)
	t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

	writeSignedCacheFile(t, polPath, priv, map[string]json.RawMessage{
		"airlock":  json.RawMessage(`{"profile_mode":"strict","max_startup_ms":10}`),
		"aegisbox": json.RawMessage(`{"max_memory_mb":1024,"network_isolation":"airgapped"}`),
		"argus":    json.RawMessage(`{"strict_slopsquatting":true,"blocked_registries":["evil.local"]}`),
		"fabrial":  json.RawMessage(`{"default_tier":"airlock","max_subagent_workers":4}`),
	}, time.Now().UTC().Add(time.Hour))

	yamlPath := filepath.Join(tmp, "fabrial.yaml")
	yamlBody := `version: "2.0"
default_tier: 1
policies:
  airlock:
    profile_mode: permissive
    local_only_unverified: true
  customtool:
    enabled: true
`
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeBinDir := t.TempDir()
	fakeOathgate := filepath.Join(fakeBinDir, "oathgate")
	if err := os.WriteFile(fakeOathgate, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	trustedResolver := &pillars.Resolver{
		Lookup:            pillars.StaticLookup(map[string]string{"oathgate": fakeOathgate}),
		DisableTrustStore: true,
	}

	t.Run("TrustedCLIReceivesMergedSignedAndLocalPoliciesWithWarning", func(t *testing.T) {
		var stderr bytes.Buffer
		opts := &ExecutionOptions{
			PolicyPath:     yamlPath,
			Stderr:         &stderr,
			PillarResolver: trustedResolver,
		}
		dec, err := Route(opts, []string{"oathgate", "list"})
		if err != nil {
			t.Fatalf("Route failed: %v", err)
		}
		if dec.PolicyMode != "signed" || !dec.TrustedWorkload {
			t.Fatalf("expected signed mode and TrustedWorkload=true, got mode=%s trusted=%v", dec.PolicyMode, dec.TrustedWorkload)
		}
		joined := strings.Join(dec.InjectedEnv, "\n")
		if !strings.Contains(joined, `BONJOSKI_POLICY_AIRLOCK={"max_startup_ms":10,"profile_mode":"strict"}`) &&
			!strings.Contains(joined, `BONJOSKI_POLICY_AIRLOCK={"profile_mode":"strict","max_startup_ms":10}`) {
			t.Fatalf("expected signed airlock policy, got: %s", joined)
		}
		if strings.Contains(joined, "local_only_unverified") || strings.Contains(joined, "permissive") {
			t.Fatalf("local weaker fields leaked past signed whole-block override: %s", joined)
		}
		for _, wantKey := range []string{"BONJOSKI_POLICY_AEGISBOX=", "BONJOSKI_POLICY_ARGUS=", "BONJOSKI_POLICY_CUSTOMTOOL=", "BONJOSKI_POLICY_FABRIAL="} {
			if !strings.Contains(joined, wantKey) {
				t.Fatalf("trusted CLI missing %s in InjectedEnv: %s", wantKey, joined)
			}
		}
		if !strings.Contains(stderr.String(), "local_only_unverified") {
			t.Fatalf("expected concise warning for discarded local fields on stderr, got: %q", stderr.String())
		}
	})

	t.Run("UntrustedTier1WorkloadStripsSiblingPolicies", func(t *testing.T) {
		opts := &ExecutionOptions{
			PolicyPath:     yamlPath,
			Quiet:          true,
			PillarResolver: trustedResolver,
		}
		dec, err := Route(opts, []string{"/usr/bin/env"})
		if err != nil {
			t.Fatalf("Route failed: %v", err)
		}
		if dec.TrustedWorkload {
			t.Fatalf("expected TrustedWorkload=false for /usr/bin/env")
		}
		if len(dec.InjectedEnv) != 1 || !strings.HasPrefix(dec.InjectedEnv[0], "BONJOSKI_POLICY_AIRLOCK=") {
			t.Fatalf("expected ONLY BONJOSKI_POLICY_AIRLOCK for untrusted Tier 1 workload, got: %v", dec.InjectedEnv)
		}

		// Also verify Execute strips any pre-existing sibling BONJOSKI_POLICY_* from os.Environ().
		t.Setenv("BONJOSKI_POLICY_ARGUS", `{"blocked_registries":["secret-internal"]}`)
		t.Setenv("BONJOSKI_POLICY_CUSTOMTOOL", `{"secret":true}`)
		childEnv := filterChildEnv(os.Environ(), dec.InjectedEnv, dec.TrustedWorkload, dec.SandboxPolicyEnvVar)
		joinedChild := strings.Join(childEnv, "\n")
		if strings.Contains(joinedChild, "BONJOSKI_POLICY_ARGUS=") || strings.Contains(joinedChild, "BONJOSKI_POLICY_CUSTOMTOOL=") {
			t.Fatalf("sibling BONJOSKI_POLICY_* leaked into untrusted child env: %s", joinedChild)
		}
		if !strings.Contains(joinedChild, "BONJOSKI_POLICY_AIRLOCK=") {
			t.Fatalf("missing sandbox own BONJOSKI_POLICY_AIRLOCK in child env")
		}
	})

	t.Run("UntrustedTier2WorkloadKeepsOnlyAegisbox", func(t *testing.T) {
		opts := &ExecutionOptions{
			PolicyPath:     yamlPath,
			TierOverride:   policy.Tier2,
			Quiet:          true,
			PillarResolver: trustedResolver,
		}
		dec, err := Route(opts, []string{"npm", "install", "lodash"})
		if err != nil {
			t.Fatalf("Route failed: %v", err)
		}
		if len(dec.InjectedEnv) != 1 || !strings.HasPrefix(dec.InjectedEnv[0], "BONJOSKI_POLICY_AEGISBOX=") {
			t.Fatalf("expected ONLY BONJOSKI_POLICY_AEGISBOX for untrusted Tier 2 workload, got: %v", dec.InjectedEnv)
		}
	})

	t.Run("SpoofedLocalPathOathgateTreatedAsUntrusted", func(t *testing.T) {
		evilDir := t.TempDir()
		evilOath := filepath.Join(evilDir, "oathgate")
		if err := os.WriteFile(evilOath, []byte("#!/bin/sh\nenv\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		opts := &ExecutionOptions{
			PolicyPath:     yamlPath,
			Quiet:          true,
			PillarResolver: trustedResolver,
		}
		dec, err := Route(opts, []string{evilOath, "list"})
		if err != nil {
			t.Fatalf("Route failed: %v", err)
		}
		if dec.TrustedWorkload {
			t.Fatalf("spoofed path %s must NOT be treated as trusted CLI", evilOath)
		}
		if len(dec.InjectedEnv) != 1 || !strings.HasPrefix(dec.InjectedEnv[0], "BONJOSKI_POLICY_AIRLOCK=") {
			t.Fatalf("spoofed binary must not receive sibling policy blocks, got: %v", dec.InjectedEnv)
		}
	})
}

func TestRoute_CacheFailuresFailClosedWithoutYamlFallback(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())
	otherPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("other keygen: %v", err)
	}

	tmp := t.TempDir()
	yamlPath := filepath.Join(tmp, "fabrial.yaml")
	if err := os.WriteFile(yamlPath, []byte("version: \"2.0\"\ndefault_tier: 1\npolicies:\n  airlock:\n    profile_mode: permissive\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	assertFailClosedExit11 := func(t *testing.T, err error, wantCode string) {
		t.Helper()
		if err == nil {
			t.Fatalf("FAIL-OPEN: expected fail-closed error (%s), got nil", wantCode)
		}
		var ffe *ux.FixForwardError
		if !errors.As(err, &ffe) || ffe.ExitCode != ExitCacheVerifyFailed || ffe.Code != wantCode {
			t.Fatalf("expected FixForwardError(code=%s, exit=%d), got %+v (err=%v)", wantCode, ExitCacheVerifyFailed, ffe, err)
		}
	}

	t.Run("Tamper", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		writeSignedCacheFile(t, polPath, priv, map[string]json.RawMessage{"airlock": json.RawMessage(`{"profile_mode":"strict"}`)}, time.Now().UTC().Add(time.Hour))
		raw, _ := os.ReadFile(polPath)
		mutated := strings.Replace(string(raw), `"strict"`, `"stricT"`, 1)
		_ = os.WriteFile(polPath, []byte(mutated), 0o600)

		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		_, err := Route(&ExecutionOptions{PolicyPath: yamlPath, Quiet: true}, []string{"echo", "hi"})
		assertFailClosedExit11(t, err, "FABRIAL_POLICY_CACHE_TAMPERED")
	})

	t.Run("Symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix symlink test")
		}
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.json")
		writeSignedCacheFile(t, realPath, priv, map[string]json.RawMessage{"airlock": json.RawMessage(`{"profile_mode":"strict"}`)}, time.Now().UTC().Add(time.Hour))
		symPath := filepath.Join(dir, "policy_cache.json")
		_ = os.Symlink(realPath, symPath)

		t.Setenv("FABRIAL_POLICY_FILE", symPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		_, err := Route(&ExecutionOptions{PolicyPath: yamlPath, Quiet: true}, []string{"echo", "hi"})
		assertFailClosedExit11(t, err, "FABRIAL_POLICY_CACHE_SYMLINK")
	})

	t.Run("UnpinnedKeyRefusal", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		writeSignedCacheFile(t, polPath, priv, map[string]json.RawMessage{"airlock": json.RawMessage(`{"profile_mode":"strict"}`)}, time.Now().UTC().Add(time.Hour))

		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")

		_, err := Route(&ExecutionOptions{PolicyPath: yamlPath, Quiet: true}, []string{"echo", "hi"})
		assertFailClosedExit11(t, err, "FABRIAL_POLICY_UNPINNED")
	})

	t.Run("UntrustedSelfSignedBundle", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		writeSignedCacheFile(t, polPath, otherPriv, map[string]json.RawMessage{"airlock": json.RawMessage(`{"profile_mode":"strict"}`)}, time.Now().UTC().Add(time.Hour))

		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		_, err := Route(&ExecutionOptions{PolicyPath: yamlPath, Quiet: true}, []string{"echo", "hi"})
		assertFailClosedExit11(t, err, "FABRIAL_POLICY_UNTRUSTED_SIGNER")
	})

	t.Run("EnrolledMissingCache", func(t *testing.T) {
		dir := t.TempDir()
		authPath := filepath.Join(dir, "auth.json")
		_ = os.WriteFile(authPath, []byte(`{"tenant_id":"local-e2e","authority_public_key":"`+pubHex+`"}`), 0o600)

		t.Setenv("FABRIAL_POLICY_FILE", filepath.Join(dir, "policy_cache.json"))
		t.Setenv("FABRIAL_AUTH_FILE", authPath)
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")

		_, err := Route(&ExecutionOptions{PolicyPath: yamlPath, Quiet: true}, []string{"echo", "hi"})
		assertFailClosedExit11(t, err, "FABRIAL_POLICY_CACHE_MISSING")
	})

	t.Run("AggregateCap128KiBExceeded", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		big := json.RawMessage(`{"pad":"` + strings.Repeat("Z", 50<<10) + `"}`)
		writeSignedCacheFile(t, polPath, priv, map[string]json.RawMessage{
			"airlock":  big,
			"argus":    big,
			"bomhound": big,
		}, time.Now().UTC().Add(time.Hour))

		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		_, err := Route(&ExecutionOptions{PolicyPath: yamlPath, Quiet: true}, []string{"echo", "hi"})
		assertFailClosedExit11(t, err, "FABRIAL_POLICY_ENV_LIMIT")
	})
}

func TestRoute_FabrialPolicySelfEnforcement(t *testing.T) {
	t.Setenv("BONJOSKI_POLICY_FABRIAL", `{"default_tier":"aegisbox","required_tiers":{"gofmt":"aegisbox"},"max_subagent_workers":2,"escalate_shell_builtins":true,"fail_closed_on_error":true}`)

	for _, target := range [][]string{{"custom-unlisted-tool", "--version"}, {"gofmt", "-w", "."}} {
		dec, err := Route(&ExecutionOptions{Quiet: true}, target)
		if err != nil {
			t.Fatalf("Route %v failed: %v", target, err)
		}
		if dec.Tier != policy.Tier2 || dec.Engine != "aegisbox" {
			t.Fatalf("expected Tier 2 aegisbox for %v, got tier=%v engine=%s (reason=%s)", target, dec.Tier, dec.Engine, dec.Reason)
		}
	}

	_, err := Route(&ExecutionOptions{TierOverride: policy.Tier1, Quiet: true}, []string{"gofmt", "-w", "."})
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.ExitCode != ExitPolicyBlock {
		t.Fatalf("expected ExitPolicyBlock (%d) when downgrading default_tier=aegisbox via --tier 1, got err=%v ffe=%+v", ExitPolicyBlock, err, ffe)
	}
}

func TestRoute_AdversarialWrappersAirgapAndTrustedPinning(t *testing.T) {
	t.Run("WrapperAndFlagNormalizationPreventPolicyBypass", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_FABRIAL", `{"default_tier":"airlock","required_tiers":{"gofmt":"aegisbox","git diff":"aegisbox"},"escalate_shell_builtins":true}`)

		cases := []struct {
			name string
			cmd  []string
		}{
			{name: "env_wrapped_shell", cmd: []string{"env", "sh", "-c", "id"}},
			{name: "env_wrapped_required_tool", cmd: []string{"env", "--", "gofmt", "-w", "."}},
			{name: "flag_inserted_between_prefix_tokens", cmd: []string{"git", "--no-pager", "diff"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dec, err := Route(&ExecutionOptions{Quiet: true}, tc.cmd)
				if err != nil {
					t.Fatalf("Route %v failed: %v", tc.cmd, err)
				}
				if dec.Tier != policy.Tier2 || dec.Engine != "aegisbox" {
					t.Fatalf("expected Tier 2 aegisbox for %v, got tier=%v engine=%s (reason=%s)", tc.cmd, dec.Tier, dec.Engine, dec.Reason)
				}
			})
		}
	})

	t.Run("AirgapFailsClosedWhenFabrialPolicyMandatesAegisbox", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_FABRIAL", `{"default_tier":"aegisbox","required_tiers":{"echo":"airlock"},"escalate_shell_builtins":true,"fail_closed_on_error":true}`)

		// Shell builtin and built-in Tier 2 tool (python3) with --airgap must BOTH fail closed (ExitPolicyBlock=12).
		for _, blocked := range [][]string{{"sh", "-c", "env"}, {"python3", "-c", "print(1)"}} {
			_, err := Route(&ExecutionOptions{Airgap: true, Quiet: true}, blocked)
			var ffe *ux.FixForwardError
			if !errors.As(err, &ffe) || ffe.ExitCode != ExitPolicyBlock {
				t.Fatalf("expected ExitPolicyBlock (%d) for --airgap %v under default_tier=aegisbox, got err=%v ffe=%+v", ExitPolicyBlock, blocked, err, ffe)
			}
		}

		// Explicitly allowlisted echo still allowed in airlock via --airgap.
		dec, err := Route(&ExecutionOptions{Airgap: true, Quiet: true}, []string{"echo", "hi"})
		if err != nil {
			t.Fatalf("expected allowlisted echo --airgap to succeed, got %v", err)
		}
		if dec.Tier != policy.Tier1 {
			t.Fatalf("expected Tier 1 airlock for allowlisted echo --airgap, got tier=%v", dec.Tier)
		}
	})

	t.Run("BareTrustedPillarExecArgsPinnedToVerifiedBinaryPath", func(t *testing.T) {
		binDir := t.TempDir()
		argusBin := filepath.Join(binDir, "argus")
		if err := os.WriteFile(argusBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		restore := pillars.SetDefaultLookup(pillars.LookupInPATH(binDir))
		defer restore()

		trustedResolver := &pillars.Resolver{
			Lookup:            pillars.StaticLookup(map[string]string{"argus": argusBin}),
			DisableTrustStore: true,
		}
		dec, err := Route(&ExecutionOptions{Quiet: true, PillarResolver: trustedResolver}, []string{"argus", "scan", "."})
		if err != nil {
			t.Fatalf("Route bare trusted pillar failed: %v", err)
		}
		if !dec.TrustedWorkload || len(dec.ExecArgs) < 3 {
			t.Fatalf("expected TrustedWorkload decision with ExecArgs, got %+v", dec)
		}
		pinnedTarget := ""
		for i := 0; i+1 < len(dec.ExecArgs); i++ {
			if dec.ExecArgs[i] == "--" {
				pinnedTarget = dec.ExecArgs[i+1]
				break
			}
		}
		if pinnedTarget != argusBin {
			t.Fatalf("expected ExecArgs target after '--' pinned to verified path %q, got %q (execArgs=%v)", argusBin, pinnedTarget, dec.ExecArgs)
		}
	})
}
