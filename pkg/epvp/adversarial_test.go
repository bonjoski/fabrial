package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/fabrial/pkg/version"
)

func TestManifest_ParityWithRepoRootAndVersion(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("failed reading repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded pkg/epvp/policy.manifest.json drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" {
		t.Fatalf("unexpected manifest/epvp version: %+v", doc)
	}
	if doc["tool"] != ToolName {
		t.Fatalf("expected tool %q, got %v", ToolName, doc["tool"])
	}
	if doc["category"] != "orchestration" {
		t.Fatalf("expected category orchestration, got %v", doc["category"])
	}
	if doc["version"] != version.Version {
		t.Fatalf("manifest version %q != pkg/version.Version %q", doc["version"], version.Version)
	}

	defaults, ok := doc["defaults"].(map[string]any)
	if !ok {
		t.Fatalf("missing defaults map in manifest")
	}
	for _, profileName := range []string{"baseline", "hardened"} {
		rawDef, err := json.Marshal(defaults[profileName])
		if err != nil {
			t.Fatalf("marshal default %s: %v", profileName, err)
		}
		errs, _ := ValidatePolicyBlock(rawDef)
		if len(errs) > 0 {
			t.Fatalf("default profile %q failed validation: %+v", profileName, errs)
		}
	}

	rawText := string(embedded)
	if strings.Contains(rawText, "file://") || strings.Contains(rawText, "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_ValidBaselineAndHardened(t *testing.T) {
	req := `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","required_tiers":{"npm install":"aegisbox","git":"airlock"},"biometric_preflight_amortized":true,"circuit_breaker_enabled":true,"max_subagent_workers":8,"escalate_shell_builtins":true,"fail_closed_on_error":true}}`
	resp := ValidateReader(strings.NewReader(req))
	if !resp.Valid || len(resp.Errors) != 0 {
		t.Fatalf("expected valid response, got %+v", resp)
	}
}

func TestValidate_AdversarialVectors(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{
			name:     "empty input",
			payload:  "   ",
			wantCode: "EMPTY_INPUT",
		},
		{
			name:     "malformed json",
			payload:  `{"protocol_version":"1.0"`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "trailing json smuggling",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock"}}{"extra":1}`,
			wantCode: "TRAILING_DATA",
		},
		{
			name:     "unknown envelope field",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","evil":true,"policy":{"default_tier":"airlock"}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "wrong protocol version",
			payload:  `{"protocol_version":"2.0","tool":"fabrial","policy":{"default_tier":"airlock"}}`,
			wantCode: "UNSUPPORTED_PROTOCOL",
		},
		{
			name:     "spoofed tool name",
			payload:  `{"protocol_version":"1.0","tool":"airlock","policy":{"default_tier":"airlock"}}`,
			wantCode: "TOOL_MISMATCH",
		},
		{
			name:     "null policy",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":null}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "missing required field",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":{"max_subagent_workers":4}}`,
			wantCode: "REQUIRED_FIELD",
		},
		{
			name:     "unknown policy property fail-closed",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","evil_flag":true}}`,
			wantCode: "UNKNOWN_FIELD",
		},
		{
			name:     "boolean type confusion",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","fail_closed_on_error":"true"}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_subagent_workers float rejection",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","max_subagent_workers":4.5}}`,
			wantCode: "INVALID_TYPE",
		},
		{
			name:     "max_subagent_workers above max",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","max_subagent_workers":999}}`,
			wantCode: "OUT_OF_RANGE",
		},
		{
			name:     "required_tiers invalid enum",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","required_tiers":{"npm":"bypass"}}}`,
			wantCode: "INVALID_ENUM",
		},
		{
			name:     "duplicate policy key rejected",
			payload:  `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"aegisbox","default_tier":"airlock"}}`,
			wantCode: "MALFORMED_JSON",
		},
		{
			name:     "case-mismatched envelope key rejected",
			payload:  `{"PROTOCOL_VERSION":"1.0","tool":"fabrial","policy":{"default_tier":"airlock"}}`,
			wantCode: "MALFORMED_JSON",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected invalid response for %q, got valid", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}
}

func TestEPVP_ErrorMessagesNeverEchoRawPolicyValues(t *testing.T) {
	sentinelSecret := "SENSITIVE_TIER_SECRET_9911!"
	payload := `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"` + sentinelSecret + `"}}`
	resp := ValidateReader(strings.NewReader(payload))
	if resp.Valid {
		t.Fatalf("expected invalid response")
	}
	rawResp, _ := json.Marshal(resp)
	if strings.Contains(string(rawResp), sentinelSecret) {
		t.Fatalf("EPVP error message leaked raw policy value: %s", string(rawResp))
	}

	_, _, err := LoadFromEnvValue(`{"default_tier":"`+sentinelSecret+`"}`, true)
	if err == nil || strings.Contains(err.Error(), sentinelSecret) {
		t.Fatalf("LoadFromEnvValue error leaked raw policy value or succeeded unexpectedly: %v", err)
	}
}

func TestLoadFromEnv_FailClosedAndUnsetDefaults(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active {
		t.Fatalf("unset env should succeed with active=false, got active=%t err=%v", active, err)
	}
	if pol.DefaultTier != "airlock" || pol.MaxSubagentWorkers != 8 || !pol.FailClosedOnError || !pol.EscalateShellBuiltins {
		t.Fatalf("unexpected default policy: %+v", pol)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{name: "empty set", raw: "   "},
		{name: "oversized >64KiB", raw: `{"default_tier":"` + strings.Repeat("A", MaxEnvPolicyBytes) + `"}`},
		{name: "malformed json", raw: `{"default_tier":`},
		{name: "unknown key", raw: `{"default_tier":"airlock","evil":1}`},
		{name: "missing required", raw: `{"max_subagent_workers":4}`},
		{name: "trailing token", raw: `{"default_tier":"airlock"}{}`},
		{name: "duplicate key", raw: `{"default_tier":"aegisbox","default_tier":"airlock"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, active, err := LoadFromEnvValue(tc.raw, true)
			if !active || !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid for %s, got active=%t err=%v", tc.name, active, err)
			}
		})
	}

	validPol, active, err := LoadFromEnvValue(`{"default_tier":"aegisbox","max_subagent_workers":4,"escalate_shell_builtins":true,"fail_closed_on_error":true}`, true)
	if err != nil || !active || validPol.DefaultTier != "aegisbox" || validPol.MaxSubagentWorkers != 4 || !validPol.FailClosedOnError {
		t.Fatalf("unexpected valid policy parse result: pol=%+v active=%t err=%v", validPol, active, err)
	}
}

func TestValidate_PayloadTooLargeDoS(t *testing.T) {
	oversized := strings.Repeat("a", MaxRequestBytes+128)
	resp := ValidateReader(strings.NewReader(oversized))
	if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}
}

func TestValidate_ConcurrentStressN16(t *testing.T) {
	payload := `{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","max_subagent_workers":8}}`
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				resp := ValidateReader(strings.NewReader(payload))
				if !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzValidateBytes(f *testing.F) {
	f.Add([]byte(`{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock"}}`))
	f.Add([]byte(`{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"aegisbox","max_subagent_workers":4}}{}`))
	f.Add([]byte(`{"protocol_version":"2.0","tool":"evil","policy":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		resp := ValidateBytes(data)
		if resp.ProtocolVersion != ProtocolVersion || resp.Tool != ToolName {
			t.Fatalf("unexpected envelope header: %+v", resp)
		}
		if resp.Valid && len(resp.Errors) > 0 {
			t.Fatalf("valid response must not contain errors: %+v", resp)
		}
	})
}

func TestValidate_RequiredTiersErrorCapAndFailClosed(t *testing.T) {
	secretKey := "sk-live-SUPERSECRET1234567890"
	_, _, err := LoadFromEnvValue(`{"default_tier":"airlock","required_tiers":{"`+secretKey+`":"invalid"}}`, true)
	if err == nil {
		t.Fatal("expected invalid required_tiers enum rejection")
	}
	if strings.Contains(err.Error(), secretKey) {
		t.Fatalf("error leaked secret-prefixed required_tiers key %q: %v", secretKey, err)
	}

	var b strings.Builder
	b.WriteString(`{"default_tier":"airlock","required_tiers":{`)
	for i := range 100 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"cmd`)
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString(string(rune('0' + i/26)))
		b.WriteString(`":"invalid"`)
	}
	b.WriteString(`}}`)
	errs, _ := ValidatePolicyBlock([]byte(b.String()))
	if len(errs) == 0 || len(errs) > 64 {
		t.Fatalf("expected capped error count in (0, 64], got %d", len(errs))
	}
}
