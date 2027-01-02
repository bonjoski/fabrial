package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/fabrial/pkg/auth"
	"github.com/bonjoski/fabrial/pkg/epvp"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/session"
	"github.com/bonjoski/fabrial/pkg/ux"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	isoDir, err := os.MkdirTemp("", "fabrial-cmd-test-*")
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

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "fabrial" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "orchestration" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","max_subagent_workers":4,"escalate_shell_builtins":true,"fail_closed_on_error":true}}`)
		code := runCLIWithIO([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp policy.EPVPResponse
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","max_subagent_workers":999}}`)
		code := runCLIWithIO([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp policy.EPVPResponse
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"policy", "validate", "--stdin", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedRedactedAndExemptions(t *testing.T) {
	const rawSentinel = "SECRET_UNTRUSTED_POLICY_VALUE_9911!"

	t.Run("malformed BONJOSKI_POLICY_FABRIAL fails closed with redacted UB-CLI-v2 JSON", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_FABRIAL", `{"default_tier":"`+rawSentinel+`","evil":1}`)
		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"run", "--dry-run", "--json", "--", "echo", "hi"}, nil, &stdout, &stderr)
		if code != 10 {
			t.Fatalf("expected exit 10, got %d (stderr=%q)", code, stderr.String())
		}
		if strings.Contains(stderr.String(), rawSentinel) || strings.Contains(stdout.String(), rawSentinel) {
			t.Fatalf("RAW_LEAK: raw policy value echoed to output: %q", stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "FABRIAL_POLICY_INVALID" || ff.EnvVar != "BONJOSKI_POLICY_FABRIAL" || ff.Field == "" || ff.RemediationCmd == "" {
			t.Fatalf("expected redacted UB-CLI-v2 FixForwardError JSON, got err=%v body=%q ff=%+v", err, stderr.String(), ff)
		}
	})

	t.Run("oversized and trailing-token BONJOSKI_POLICY_FABRIAL fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  string
		}{
			{"oversized", `{"default_tier":"` + strings.Repeat("Z", epvp.MaxEnvPolicyBytes+16) + `"}`},
			{"trailing", `{"default_tier":"airlock"}{"extra":1}`},
			{"duplicate", `{"default_tier":"aegisbox","default_tier":"airlock"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("BONJOSKI_POLICY_FABRIAL", tc.val)
				var stdout, stderr bytes.Buffer
				code := runCLIWithIO([]string{"run", "--dry-run", "--json", "--", "echo", "hi"}, nil, &stdout, &stderr)
				if code != 10 {
					t.Fatalf("expected exit 10 for %s, got %d (stderr=%q)", tc.name, code, stderr.String())
				}
				if strings.Contains(stderr.String(), strings.Repeat("Z", 32)) {
					t.Fatalf("RAW_LEAK: oversized policy payload leaked to stderr")
				}
			})
		}
	})

	t.Run("exemptions stay operational even when BONJOSKI_POLICY_FABRIAL is invalid", func(t *testing.T) {
		setTestHome(t, t.TempDir())
		restore := pillars.SetDefaultLookup(pillars.LookupInPATH(t.TempDir()))
		defer restore()

		t.Setenv("BONJOSKI_POLICY_FABRIAL", `{"default_tier":"invalid_evil"}`)
		exemptCmds := [][]string{
			{"--help"},
			{"version", "--json"},
			{"doctor", "--summary", "--json"},
			{"auth", "pull", "--help"},
			{"policy", "manifest", "--json"},
			{"policy", "validate", "--stdin"},
		}
		for _, args := range exemptCmds {
			var stdout, stderr bytes.Buffer
			var stdin *strings.Reader
			if len(args) >= 2 && args[1] == "validate" {
				stdin = strings.NewReader(`{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock"}}`)
			} else {
				stdin = strings.NewReader("")
			}
			code := runCLIWithIO(args, stdin, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exempt command %v failed under invalid BONJOSKI_POLICY_FABRIAL: code=%d stderr=%q", args, code, stderr.String())
			}
		}
	})

	t.Run("behavioral enforcement of default_tier and max_subagent_workers", func(t *testing.T) {
		tmpHome := t.TempDir()
		setTestHome(t, tmpHome)
		t.Setenv("BONJOSKI_POLICY_FABRIAL", `{"default_tier":"aegisbox","required_tiers":{"gofmt":"aegisbox"},"max_subagent_workers":1,"escalate_shell_builtins":true,"fail_closed_on_error":true}`)

		// 1. default_tier=aegisbox & required_tiers elevate unmatched/gofmt commands to Tier 2.
		for _, target := range [][]string{{"custom-unlisted-tool", "--version"}, {"gofmt", "-w", "."}} {
			var stdout, stderr bytes.Buffer
			args := append([]string{"run", "--dry-run", "--json", "--"}, target...)
			code := runCLIWithIO(args, nil, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("dry-run %v failed: code=%d stderr=%q", target, code, stderr.String())
			}
			var dec map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &dec); err != nil || dec["engine"] != "aegisbox" {
				t.Fatalf("expected aegisbox for %v, got %q", target, stdout.String())
			}
		}

		// 2. --tier 1 downgrade fails closed with ExitPolicyBlock (12).
		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"run", "--dry-run", "--tier", "1", "--json", "--", "gofmt", "-w", "."}, nil, &stdout, &stderr)
		if code != router.ExitPolicyBlock {
			t.Fatalf("expected ExitPolicyBlock (%d), got %d (stderr=%q)", router.ExitPolicyBlock, code, stderr.String())
		}

		// 3. session child enforces max_subagent_workers=1 fail-closed with ExitPolicyBlock (12).
		sm := session.NewSessionManager()
		master, err := sm.BeginSession(t.Context(), session.SessionConfig{
			WorkspacePath:      t.TempDir(),
			TTL:                10 * time.Minute,
			BiometricPreflight: false,
		})
		if err != nil {
			t.Fatalf("BeginSession: %v", err)
		}
		if _, err := sm.DeriveChildSession(t.Context(), master.ID, "worker-1", nil); err != nil {
			t.Fatalf("DeriveChildSession: %v", err)
		}
		if err := sm.SaveToFile(session.DefaultSessionFilePath()); err != nil {
			t.Fatalf("SaveToFile: %v", err)
		}

		stdout.Reset()
		stderr.Reset()
		code = runCLIWithIO([]string{"session", "child", "--parent", string(master.ID), "--task", "worker-2", "--json"}, nil, &stdout, &stderr)
		if code != router.ExitPolicyBlock {
			t.Fatalf("expected ExitPolicyBlock (%d) on max_subagent_workers breach, got %d (stderr=%q)", router.ExitPolicyBlock, code, stderr.String())
		}
	})
}

func TestCLI_PolicyEffectiveAndCacheExemptions(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())

	writeSignedCache := func(t *testing.T, path string, signer *mldsa.PrivateKey, validUntil time.Time) {
		t.Helper()
		b := &auth.PolicyBundle{
			TenantID:   "local-e2e",
			Version:    7,
			CreatedAt:  time.Now().UTC().Add(-time.Minute),
			ValidUntil: validUntil,
			Policies: map[string]json.RawMessage{
				"airlock": json.RawMessage(`{"profile_mode":"strict","max_startup_ms":10}`),
				"argus":   json.RawMessage(`{"strict_slopsquatting":true,"action_on_breach":"SIGKILL"}`),
			},
		}
		if err := b.Sign(signer); err != nil {
			t.Fatalf("sign: %v", err)
		}
		raw, _ := json.Marshal(&auth.PolicyCache{Bundle: b, CachedAt: time.Now().UTC()})
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("PolicyEffective_SignedAndExplain", func(t *testing.T) {
		tmp := t.TempDir()
		setTestHome(t, tmp)
		polPath := filepath.Join(tmp, "policy_cache.json")
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(tmp, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)
		writeSignedCache(t, polPath, priv, time.Now().UTC().Add(time.Hour))

		workDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(workDir, "fabrial.yaml"), []byte("version: \"2.0\"\npolicies:\n  airlock:\n    profile_mode: permissive\n    local_only: true\n  custom:\n    enabled: true\n"), 0o600)

		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"policy", "effective", "--dir", workDir, "--json", "--explain"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("policy effective failed: code=%d stderr=%q", code, stderr.String())
		}

		var rep struct {
			Mode       string                     `json:"mode"`
			Policies   map[string]json.RawMessage `json:"policies"`
			Sources    map[string]string          `json:"sources"`
			Warnings   []string                   `json:"warnings"`
			Provenance struct {
				Mode            string `json:"mode"`
				AuthorityPinned bool   `json:"authority_pinned"`
				BundleVersion   int64  `json:"bundle_version"`
			} `json:"provenance"`
			Explain *struct {
				Precedence string `json:"precedence"`
			} `json:"explain"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("decode policy effective: %v (raw=%s)", err, stdout.String())
		}
		if rep.Mode != "signed" || !rep.Provenance.AuthorityPinned || rep.Provenance.BundleVersion != 7 {
			t.Fatalf("unexpected provenance: %+v", rep)
		}
		if rep.Sources["airlock"] != "signed" || rep.Sources["argus"] != "signed" || rep.Sources["custom"] != "local" {
			t.Fatalf("unexpected sources: %+v", rep.Sources)
		}
		if rep.Explain == nil || rep.Explain.Precedence == "" || len(rep.Warnings) == 0 {
			t.Fatalf("expected explain block and local-override warnings, got %+v", rep)
		}
	})

	t.Run("ExemptionsAcrossAllCacheVerifyFailures", func(t *testing.T) {
		otherPriv, _ := mldsa.GenerateKey(mldsa.MLDSA87())

		scenarios := []struct {
			name  string
			setup func(t *testing.T, dir string)
		}{
			{
				name: "tampered",
				setup: func(t *testing.T, dir string) {
					p := filepath.Join(dir, "policy_cache.json")
					writeSignedCache(t, p, priv, time.Now().UTC().Add(time.Hour))
					raw, _ := os.ReadFile(p)
					_ = os.WriteFile(p, []byte(strings.Replace(string(raw), `"strict"`, `"stricT"`, 1)), 0o600)
					t.Setenv("FABRIAL_POLICY_FILE", p)
					t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
					t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)
				},
			},
			{
				name: "expired",
				setup: func(t *testing.T, dir string) {
					p := filepath.Join(dir, "policy_cache.json")
					writeSignedCache(t, p, priv, time.Now().UTC().Add(-time.Minute))
					t.Setenv("FABRIAL_POLICY_FILE", p)
					t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
					t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)
				},
			},
			{
				name: "unpinned",
				setup: func(t *testing.T, dir string) {
					p := filepath.Join(dir, "policy_cache.json")
					writeSignedCache(t, p, priv, time.Now().UTC().Add(time.Hour))
					t.Setenv("FABRIAL_POLICY_FILE", p)
					t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
					t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")
				},
			},
			{
				name: "untrusted_signer",
				setup: func(t *testing.T, dir string) {
					p := filepath.Join(dir, "policy_cache.json")
					writeSignedCache(t, p, otherPriv, time.Now().UTC().Add(time.Hour))
					t.Setenv("FABRIAL_POLICY_FILE", p)
					t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
					t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)
				},
			},
			{
				name: "enrolled_missing_cache",
				setup: func(t *testing.T, dir string) {
					a := filepath.Join(dir, "auth.json")
					_ = os.WriteFile(a, []byte(`{"tenant_id":"local-e2e","authority_public_key":"`+pubHex+`"}`), 0o600)
					t.Setenv("FABRIAL_POLICY_FILE", filepath.Join(dir, "policy_cache.json"))
					t.Setenv("FABRIAL_AUTH_FILE", a)
					t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")
				},
			},
			{
				name: "symlink",
				setup: func(t *testing.T, dir string) {
					if runtime.GOOS == "windows" {
						t.Skip("Unix symlink test")
					}
					realP := filepath.Join(dir, "real.json")
					writeSignedCache(t, realP, priv, time.Now().UTC().Add(time.Hour))
					symP := filepath.Join(dir, "policy_cache.json")
					_ = os.Symlink(realP, symP)
					t.Setenv("FABRIAL_POLICY_FILE", symP)
					t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(dir, "auth.json"))
					t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)
				},
			},
		}

		for _, sc := range scenarios {
			t.Run(sc.name, func(t *testing.T) {
				tmp := t.TempDir()
				setTestHome(t, tmp)
				restore := pillars.SetDefaultLookup(pillars.LookupInPATH(t.TempDir()))
				defer restore()
				sc.setup(t, tmp)

				// Operational commands MUST fail closed with ExitCacheVerifyFailed (11) and structured JSON.
				for _, opArgs := range [][]string{
					{"run", "--dry-run", "--json", "--", "echo", "hi"},
					{"policy", "effective", "--json"},
				} {
					var stdout, stderr bytes.Buffer
					code := runCLIWithIO(opArgs, nil, &stdout, &stderr)
					if code != router.ExitCacheVerifyFailed {
						t.Fatalf("%s: expected ExitCacheVerifyFailed (%d) on %v, got %d (stderr=%q)", sc.name, router.ExitCacheVerifyFailed, opArgs, code, stderr.String())
					}
					var ff ux.FixForwardError
					if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code == "" || ff.RemediationCmd != "fabrial auth pull" {
						t.Fatalf("%s: expected redacted UB-CLI-v2 JSON with fabrial auth pull remediation, got err=%v raw=%q", sc.name, err, stderr.String())
					}
				}

				// Recovery/diagnostic commands MUST remain exempt (exit 0).
				for _, exArgs := range [][]string{
					{"doctor", "--summary", "--json"},
					{"version", "--json"},
					{"--help"},
					{"auth", "pull", "--help"},
				} {
					var stdout, stderr bytes.Buffer
					code := runCLIWithIO(exArgs, nil, &stdout, &stderr)
					if code != 0 {
						t.Fatalf("%s: exempt command %v failed with exit %d (stderr=%q)", sc.name, exArgs, code, stderr.String())
					}
					if exArgs[0] == "doctor" && !strings.Contains(stdout.String(), `"FAIL"`) {
						t.Fatalf("%s: expected doctor --summary --json to report policy_cache FAIL, got: %s", sc.name, stdout.String())
					}
				}
			})
		}
	})
}

func TestCLI_SignedCacheEnforcedInSessionAndPolicyFlags(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())

	t.Run("SignedFabrialMaxSubagentWorkersEnforcedInSessionChild", func(t *testing.T) {
		tmp := t.TempDir()
		setTestHome(t, tmp)
		polPath := filepath.Join(tmp, "policy_cache.json")
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(tmp, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		b := &auth.PolicyBundle{
			TenantID:   "local-e2e",
			Version:    1,
			CreatedAt:  time.Now().UTC().Add(-time.Minute),
			ValidUntil: time.Now().UTC().Add(time.Hour),
			Policies: map[string]json.RawMessage{
				"fabrial": json.RawMessage(`{"default_tier":"aegisbox","max_subagent_workers":1}`),
			},
		}
		if err := b.Sign(priv); err != nil {
			t.Fatal(err)
		}
		cacheRaw, _ := json.Marshal(&auth.PolicyCache{Bundle: b, CachedAt: time.Now().UTC()})
		if err := os.WriteFile(polPath, cacheRaw, 0o600); err != nil {
			t.Fatal(err)
		}

		sm := session.NewSessionManager()
		master, err := sm.BeginSession(context.Background(), session.SessionConfig{
			WorkspacePath: tmp,
			TTL:           15 * time.Minute,
			AllowedScopes: []string{"read"},
		})
		if err != nil {
			t.Fatalf("begin master session: %v", err)
		}
		if _, err := sm.DeriveChildSession(context.Background(), master.ID, "w1", []string{"read"}); err != nil {
			t.Fatalf("begin child 1: %v", err)
		}
		if err := sm.SaveToFile(session.DefaultSessionFilePath()); err != nil {
			t.Fatalf("save session state: %v", err)
		}

		var stdout, stderr bytes.Buffer
		code := runCLIWithIO([]string{"session", "child", "--parent", string(master.ID), "--task", "w2"}, nil, &stdout, &stderr)
		if code != router.ExitPolicyBlock {
			t.Fatalf("expected ExitPolicyBlock (%d) from signed fabrial max_subagent_workers=1, got %d (stderr=%q)", router.ExitPolicyBlock, code, stderr.String())
		}
	})

	t.Run("PolicyStatusExemptAndPolicyEffectiveEmptyDirAndEnvMerge", func(t *testing.T) {
		tmp := t.TempDir()
		setTestHome(t, tmp)
		polPath := filepath.Join(tmp, "policy_cache.json")
		_ = os.WriteFile(polPath, []byte(`{"broken":true}`), 0o600)
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(tmp, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		if !isPolicyExemptCommand([]string{"policy", "status"}) {
			t.Fatalf("expected `policy status` to be policy-exempt alongside status commands")
		}
		var stOut, stErr bytes.Buffer
		if code := runCLIWithIO([]string{"policy", "status", "--help"}, nil, &stOut, &stErr); code != 0 {
			t.Fatalf("expected `policy status --help` exempt exit 0 against broken cache, got %d (stderr=%q)", code, stErr.String())
		}

		// Valid cache + env override on policy effective --dir="" and env+signed merge.
		bValid := &auth.PolicyBundle{
			TenantID:   "local-e2e",
			Version:    2,
			CreatedAt:  time.Now().UTC().Add(-time.Minute),
			ValidUntil: time.Now().UTC().Add(time.Hour),
			Policies: map[string]json.RawMessage{
				"fabrial": json.RawMessage(`{"default_tier":"aegisbox"}`),
				"airlock": json.RawMessage(`{"profile_mode":"strict"}`),
			},
		}
		if err := bValid.Sign(priv); err != nil {
			t.Fatal(err)
		}
		validRaw, _ := json.Marshal(&auth.PolicyCache{Bundle: bValid, CachedAt: time.Now().UTC()})
		if err := os.WriteFile(polPath, validRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		var badOut, badErr bytes.Buffer
		if code := runCLIWithIO([]string{"policy", "effective", "--dir=", "--json"}, nil, &badOut, &badErr); code != 2 {
			t.Fatalf("expected exit 2 for --dir=, got %d (stderr=%q)", code, badErr.String())
		}

		t.Setenv("BONJOSKI_POLICY_FABRIAL", `{"default_tier":"aegisbox","max_subagent_workers":2,"fail_closed_on_error":true}`)
		var effOut, effErr bytes.Buffer
		if code := runCLIWithIO([]string{"policy", "effective", "--dir", tmp, "--json", "--explain"}, nil, &effOut, &effErr); code != 0 {
			t.Fatalf("expected policy effective exit 0, got %d (stderr=%q)", code, effErr.String())
		}
		if !strings.Contains(effOut.String(), `"env"`) && !strings.Contains(effOut.String(), `"env+signed"`) {
			t.Fatalf("expected BONJOSKI_POLICY_FABRIAL reflected in policy effective sources, got %s", effOut.String())
		}
	})
}
