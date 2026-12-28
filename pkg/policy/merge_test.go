package policy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestMergeSignedPolicies_WholeBlockPrecedenceAndWarnings(t *testing.T) {
	localPol := &Policy{
		Version: "2.0",
		Policies: map[string]json.RawMessage{
			"airlock": json.RawMessage(`{"profile_mode":"permissive","max_startup_ms":50,"local_only_field":"discard_me"}`),
			"custom":  json.RawMessage(`{"enabled":true}`),
		},
	}

	signed := map[string]json.RawMessage{
		"airlock": json.RawMessage(`{"profile_mode":"strict","max_startup_ms":15}`),
		"argus":   json.RawMessage(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}`),
	}

	rep, err := localPol.MergeSignedPoliciesDetailed(signed)
	if err != nil {
		t.Fatalf("MergeSignedPoliciesDetailed failed: %v", err)
	}

	if len(rep.Merged) != 3 {
		t.Fatalf("expected 3 merged tool policies, got %d (%+v)", len(rep.Merged), rep.Merged)
	}
	if rep.Sources["airlock"] != "signed" || rep.Sources["argus"] != "signed" || rep.Sources["custom"] != "local" {
		t.Fatalf("unexpected sources: %+v", rep.Sources)
	}

	var airlockObj map[string]any
	if err := json.Unmarshal(rep.Merged["airlock"], &airlockObj); err != nil {
		t.Fatalf("unmarshal merged airlock: %v", err)
	}
	if airlockObj["profile_mode"] != "strict" {
		t.Fatalf("expected signed profile_mode=strict, got %v", airlockObj["profile_mode"])
	}
	if _, leakedLocal := airlockObj["local_only_field"]; leakedLocal {
		t.Fatalf("expected local_only_field to be discarded by whole-block replacement")
	}

	if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "local_only_field") {
		t.Fatalf("expected concise warning naming discarded local field, got %+v", rep.Warnings)
	}
	if strings.Contains(rep.Warnings[0], "discard_me") {
		t.Fatalf("warning must not echo raw local field value: %s", rep.Warnings[0])
	}

	// Verify MergeSignedPolicies convenience wrapper matches.
	merged, err := localPol.MergeSignedPolicies(signed)
	if err != nil || len(merged) != 3 {
		t.Fatalf("MergeSignedPolicies failed: err=%v len=%d", err, len(merged))
	}
}

func TestEnvBindingsStrict_AggregateCap128KiB(t *testing.T) {
	// Each block ~50 KiB: 2 blocks (~100 KiB) fit within 128 KiB, 3 blocks (~150 KiB) must fail closed.
	bigBlock := json.RawMessage(`{"payload":"` + strings.Repeat("a", 50<<10) + `"}`)

	okPol := &Policy{
		Policies: map[string]json.RawMessage{
			"airlock": bigBlock,
			"argus":   bigBlock,
		},
	}
	bindings, err := okPol.EnvBindingsStrict()
	if err != nil || len(bindings) != 2 {
		t.Fatalf("expected 2 bindings (~100 KiB) under 128 KiB cap to pass, got err=%v len=%d", err, len(bindings))
	}

	overPol := &Policy{
		Policies: map[string]json.RawMessage{
			"airlock":  bigBlock,
			"argus":    bigBlock,
			"bomhound": bigBlock,
		},
	}
	if _, err := overPol.EnvBindingsStrict(); !errors.Is(err, ErrEnvPolicyBudgetExceeded) {
		t.Fatalf("expected ErrEnvPolicyBudgetExceeded (>128 KiB aggregate), got %v", err)
	}
}
