package auth

import (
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
)

func TestPolicyBundle_OpaquePoliciesSignVerifyAndEffectivePolicies(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pub := priv.PublicKey()

	bundle := &PolicyBundle{
		TenantID:   "local-dev",
		Version:    2,
		CreatedAt:  time.Now().UTC(),
		ValidUntil: time.Now().UTC().Add(time.Hour),
		Policies: map[string]json.RawMessage{
			"airlock": json.RawMessage(`{"profile_mode":"strict","max_startup_ms":15}`),
			"argus":   json.RawMessage(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}`),
		},
	}

	if err := bundle.Sign(priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	ok, err := bundle.VerifyWithTrustedKeys(pub)
	if err != nil || !ok {
		t.Fatalf("verify failed: ok=%v err=%v", ok, err)
	}

	eff, err := bundle.EffectivePolicies()
	if err != nil {
		t.Fatalf("EffectivePolicies: %v", err)
	}
	if len(eff) != 2 || string(eff["airlock"]) == "" || string(eff["argus"]) == "" {
		t.Fatalf("unexpected effective policies: %+v", eff)
	}

	// Tampering with an opaque policy block must invalidate Ed25519 signature.
	bundle.Policies["airlock"] = json.RawMessage(`{"profile_mode":"permissive"}`)
	if ok, err := bundle.VerifyWithTrustedKeys(pub); ok || err == nil {
		t.Fatalf("tampered opaque policy must fail signature verification")
	}
}

func TestPolicyBundle_LegacyToolchainProjectsToEffectivePolicies(t *testing.T) {
	tc := DefaultToolchainPolicies()
	bundle := &PolicyBundle{
		TenantID:  "legacy",
		Version:   1,
		Toolchain: &tc,
	}
	eff, err := bundle.EffectivePolicies()
	if err != nil {
		t.Fatalf("EffectivePolicies legacy: %v", err)
	}
	if _, ok := eff["airlock"]; !ok {
		t.Fatalf("expected legacy airlock block in EffectivePolicies")
	}
	if _, ok := eff["argus"]; !ok {
		t.Fatalf("expected legacy argus block in EffectivePolicies")
	}
}

func TestLoadCachedPolicy_PinnedAuthorityAndFailClosedGuards(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())

	otherPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("other keygen: %v", err)
	}

	makeSignedCache := func(t *testing.T, signer *mldsa.PrivateKey, validUntil time.Time) []byte {
		t.Helper()
		b := &PolicyBundle{
			TenantID:   "local-dev",
			Version:    5,
			CreatedAt:  time.Now().UTC().Add(-time.Minute),
			ValidUntil: validUntil,
			Policies: map[string]json.RawMessage{
				"airlock": json.RawMessage(`{"profile_mode":"strict"}`),
			},
		}
		if err := b.Sign(signer); err != nil {
			t.Fatalf("sign: %v", err)
		}
		raw, err := json.Marshal(&PolicyCache{
			Bundle:   b,
			CachedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatalf("marshal cache: %v", err)
		}
		return raw
	}

	t.Run("StandaloneWhenNeitherExists", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("FABRIAL_POLICY_FILE", filepath.Join(dir, "policy_cache.json"))
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")

		rep := InspectAndLoadCachedPolicy()
		if rep.Status != CacheStatusStandalone || rep.Err != nil {
			t.Fatalf("expected standalone status, got %+v", rep)
		}
	})

	t.Run("EnrolledMissingCacheFailsClosed", func(t *testing.T) {
		dir := t.TempDir()
		authPath := filepath.Join(dir, "auth.json")
		if err := os.WriteFile(authPath, []byte(`{"tenant_id":"local-dev","authority_public_key":"`+pubHex+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FABRIAL_POLICY_FILE", filepath.Join(dir, "policy_cache.json"))
		t.Setenv("FABRIAL_AUTH_FILE", authPath)
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")

		rep := InspectAndLoadCachedPolicy()
		if rep.Status != CacheStatusMissingEnrolled || !errors.Is(rep.Err, ErrPolicyCacheMissing) {
			t.Fatalf("expected CacheStatusMissingEnrolled, got %+v", rep)
		}
		if _, _, err := LoadCachedPolicy(); !errors.Is(err, ErrPolicyCacheMissing) {
			t.Fatalf("expected LoadCachedPolicy to fail closed with ErrPolicyCacheMissing, got %v", err)
		}
	})

	t.Run("UnpinnedKeyRefusedWhenCacheExists", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		if err := os.WriteFile(polPath, makeSignedCache(t, priv, time.Now().UTC().Add(time.Hour)), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")

		rep := InspectAndLoadCachedPolicy()
		if rep.Status != CacheStatusUnpinned || !errors.Is(rep.Err, ErrAuthorityKeyUnpinned) {
			t.Fatalf("expected CacheStatusUnpinned, got %+v", rep)
		}
	})

	t.Run("UntrustedSelfSignedBundleRejected", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		if err := os.WriteFile(polPath, makeSignedCache(t, otherPriv, time.Now().UTC().Add(time.Hour)), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		rep := InspectAndLoadCachedPolicy()
		if rep.Status != CacheStatusUntrusted || !errors.Is(rep.Err, ErrUntrustedSigner) {
			t.Fatalf("expected CacheStatusUntrusted, got %+v", rep)
		}
	})

	t.Run("SymlinkPolicyCacheRefused", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink test requires Unix")
		}
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real_cache.json")
		if err := os.WriteFile(realPath, makeSignedCache(t, priv, time.Now().UTC().Add(time.Hour)), 0o600); err != nil {
			t.Fatal(err)
		}
		symPath := filepath.Join(dir, "policy_cache.json")
		if err := os.Symlink(realPath, symPath); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FABRIAL_POLICY_FILE", symPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		rep := InspectAndLoadCachedPolicy()
		if rep.Status != CacheStatusSymlink || rep.Err == nil {
			t.Fatalf("expected CacheStatusSymlink, got %+v", rep)
		}
	})

	t.Run("ExpiredBundleRejected", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		if err := os.WriteFile(polPath, makeSignedCache(t, priv, time.Now().UTC().Add(-time.Minute)), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		rep := InspectAndLoadCachedPolicy()
		if rep.Status != CacheStatusExpired || !errors.Is(rep.Err, ErrPolicyExpired) {
			t.Fatalf("expected CacheStatusExpired, got %+v", rep)
		}
	})

	t.Run("TamperedCacheRejected", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		valid := makeSignedCache(t, priv, time.Now().UTC().Add(time.Hour))
		// Flip "strict" value -> "stricT" inside signed payload (with quotes so key names aren't targeted).
		mutated := []byte(strings.Replace(string(valid), `"strict"`, `"stricT"`, 1))
		if string(mutated) == string(valid) {
			t.Fatal("failed to locate \"strict\" value in cache JSON")
		}
		if err := os.WriteFile(polPath, mutated, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		rep := InspectAndLoadCachedPolicy()
		if rep.Status != CacheStatusTampered || rep.Err == nil {
			t.Fatalf("expected CacheStatusTampered, got %+v", rep)
		}
	})

	t.Run("PinnedViaAuthFileSucceeds", func(t *testing.T) {
		dir := t.TempDir()
		polPath := filepath.Join(dir, "policy_cache.json")
		authPath := filepath.Join(dir, "auth.json")
		if err := os.WriteFile(polPath, makeSignedCache(t, priv, time.Now().UTC().Add(time.Hour)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(authPath, []byte(`{"tenant_id":"local-dev","authority_public_key":"`+pubHex+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", authPath)
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")

		bundle, _, err := LoadCachedPolicy()
		if err != nil || bundle == nil || bundle.Version != 5 {
			t.Fatalf("expected verified bundle via auth.json pin, got bundle=%+v err=%v", bundle, err)
		}
	})
}
