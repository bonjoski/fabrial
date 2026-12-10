package auth

import (
	"crypto/mldsa"
	"encoding/json"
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
