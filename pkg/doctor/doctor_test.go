package doctor

import (
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/fabrial/pkg/auth"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	isoDir, err := os.MkdirTemp("", "fabrial-doctor-test-*")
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

func createFakeBin(t *testing.T, dir, name string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		p += ".exe"
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("write fake binary %s: %v", name, err)
	}
}

func TestDoctor_InspectAll_CanonicalOrdering(t *testing.T) {
	ctx := context.Background()

	inspector := NewInspector(1 * time.Second)
	inspector.Resolver = &pillars.Resolver{
		Lookup:            pillars.LookupInPATH(t.TempDir()),
		DisableTrustStore: true,
	}
	inspector.Requirements = &pillars.Requirements{}

	results := inspector.InspectAll(ctx, t.TempDir())

	if len(results) != len(CanonicalOrder) {
		t.Fatalf("expected %d pillar reports, got %d", len(CanonicalOrder), len(results))
	}

	for i, pid := range CanonicalOrder {
		if results[i].Pillar != pid {
			t.Errorf("at index %d: expected pillar %s, got %s", i, pid, results[i].Pillar)
		}
	}
}

func TestDoctor_PinnedPillar_FailClosedContract(t *testing.T) {
	ctx := context.Background()

	t.Run("Unpinned_ReportsAllPublicPillars", func(t *testing.T) {
		emptyBin := t.TempDir()
		workDir := t.TempDir()

		inspector := NewInspector(500 * time.Millisecond)
		inspector.Resolver = &pillars.Resolver{Lookup: pillars.LookupInPATH(emptyBin), DisableTrustStore: true}
		results := inspector.InspectAll(ctx, workDir)

		if len(results) != len(CoreCanonicalOrder) {
			t.Fatalf("expected %d public pillars, got %d (%+v)", len(CoreCanonicalOrder), len(results), results)
		}
		for i, pid := range CoreCanonicalOrder {
			if results[i].Pillar != pid {
				t.Errorf("at index %d: expected %s, got %s", i, pid, results[i].Pillar)
			}
		}

		if ffe := CheckRequiredHealth(results); ffe != nil {
			t.Fatalf("unexpected required health error when unpinned: %v", ffe)
		}
	})

	t.Run("PinnedMissing_FailClosedExit126", func(t *testing.T) {
		emptyBin := t.TempDir()
		workDir := t.TempDir()
		digest := strings.Repeat("a", 64)
		yamlCfg := "version: \"1\"\npillar_digests:\n  airlock: \"" + digest + "\"\n  argus: \"" + digest + "\"\n"
		if err := os.WriteFile(filepath.Join(workDir, "fabrial.yaml"), []byte(yamlCfg), 0644); err != nil {
			t.Fatalf("write fabrial.yaml: %v", err)
		}

		inspector := NewInspector(500 * time.Millisecond)
		inspector.Resolver = &pillars.Resolver{Lookup: pillars.LookupInPATH(emptyBin), DisableTrustStore: true}
		results := inspector.InspectAll(ctx, workDir)

		var sawAirlock, sawArgus bool
		for _, r := range results {
			if r.Pillar == PillarAirlock {
				sawAirlock = true
				if r.Status != StatusOffline || !r.Required {
					t.Fatalf("expected Airlock OFFLINE+Required, got %+v", r)
				}
			}
			if r.Pillar == PillarArgus {
				sawArgus = true
				if r.Status != StatusOffline || !r.Required {
					t.Fatalf("expected Argus OFFLINE+Required, got %+v", r)
				}
			}
		}
		if !sawAirlock || !sawArgus {
			t.Fatalf("expected both pinned missing pillars in report, sawAirlock=%v sawArgus=%v", sawAirlock, sawArgus)
		}

		ffe := CheckRequiredHealth(results)
		if ffe == nil {
			t.Fatal("FAIL-OPEN: expected CheckRequiredHealth to return FixForwardError for missing pinned pillar")
		}
		if ffe.ExitCode != pillars.ExitCodeRequiredMissing {
			t.Fatalf("expected ExitCode 126, got %d", ffe.ExitCode)
		}
	})
}

func TestDoctor_FormatTableAndJSON(t *testing.T) {
	ctx := context.Background()

	inspector := NewInspector(500 * time.Millisecond)
	inspector.Resolver = &pillars.Resolver{
		Lookup:            pillars.LookupInPATH(t.TempDir()),
		DisableTrustStore: true,
	}

	results := inspector.InspectAll(ctx, t.TempDir())
	tbl := FormatTable(results)

	if !strings.Contains(tbl, "Fabrial Universal Security Fabric Diagnostic Suite") {
		t.Fatalf("table missing header: %s", tbl)
	}

	for _, pid := range CanonicalOrder {
		if !strings.Contains(tbl, string(pid)) {
			t.Errorf("table output missing pillar %s", pid)
		}
	}

	jsonBytes, err := FormatJSON(results)
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	jsonStr := string(jsonBytes)
	for _, pid := range CanonicalOrder {
		if !strings.Contains(jsonStr, string(pid)) {
			t.Errorf("json output missing pillar %s", pid)
		}
	}
}

func TestDoctor_SocketSecurityVerification(t *testing.T) {
	// Use short path in os.TempDir() to avoid Darwin sockaddr_un 104-byte overflow
	sockPath := filepath.Join(os.TempDir(), fmt.Sprintf("doc-%d.sock", time.Now().UnixNano()))
	defer func() { _ = os.Remove(sockPath) }()

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("failed to listen on test socket: %v", err)
	}
	defer ln.Close()

	// Default secure 0600
	_ = os.Chmod(sockPath, 0600)
	ok, reason := VerifySocketSecurity(sockPath)
	if !ok {
		t.Fatalf("expected 0600 socket to pass security check, failed: %s", reason)
	}

	// Insecure permissions 0666 (group/world writable)
	if runtime.GOOS != "windows" {
		_ = os.Chmod(sockPath, 0666)
		ok, reason = VerifySocketSecurity(sockPath)
		if ok {
			t.Fatalf("expected 0666 socket to fail security check")
		}
		if !strings.Contains(reason, "insecure permissions") {
			t.Errorf("expected insecure permissions reason, got: %s", reason)
		}
	}
}

func TestDoctor_PolicyProvenanceStates(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())

	t.Run("StandaloneMode", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("HOME", tmp)
		t.Setenv("USERPROFILE", tmp)
		t.Setenv("FABRIAL_POLICY_FILE", filepath.Join(tmp, "policy_cache.json"))
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(tmp, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", "")

		self := InspectSelfState(tmp)
		if self.PolicyProvenance != "standalone" || self.PolicyCache == nil || self.PolicyCache.Status != "PASS" {
			t.Fatalf("expected standalone PASS, got %+v", self)
		}
	})

	t.Run("SignedModeAndOverrideWarning", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("HOME", tmp)
		t.Setenv("USERPROFILE", tmp)
		polPath := filepath.Join(tmp, "policy_cache.json")
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(tmp, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		b := &auth.PolicyBundle{
			TenantID:   "local-dev",
			Version:    3,
			CreatedAt:  time.Now().UTC().Add(-time.Minute),
			ValidUntil: time.Now().UTC().Add(time.Hour),
			Policies: map[string]json.RawMessage{
				"airlock": json.RawMessage(`{"profile_mode":"strict"}`),
			},
		}
		if err := b.Sign(priv); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(&auth.PolicyCache{Bundle: b, CachedAt: time.Now().UTC()})
		_ = os.WriteFile(polPath, raw, 0o600)

		// Without local override -> PASS
		workClean := t.TempDir()
		selfClean := InspectSelfState(workClean)
		if selfClean.PolicyProvenance != "signed" || selfClean.PolicyCache == nil || selfClean.PolicyCache.Status != "PASS" || !selfClean.PolicyCache.AuthorityPinned {
			t.Fatalf("expected signed PASS, got %+v", selfClean)
		}

		// With weaker local fabrial.yaml -> WARN
		workWarn := t.TempDir()
		_ = os.WriteFile(filepath.Join(workWarn, "fabrial.yaml"), []byte("version: \"2.0\"\npolicies:\n  airlock:\n    profile_mode: permissive\n    extra_local: true\n"), 0o600)
		selfWarn := InspectSelfState(workWarn)
		if selfWarn.PolicyProvenance != "signed" || selfWarn.PolicyCache == nil || selfWarn.PolicyCache.Status != "WARN" || len(selfWarn.PolicyCache.Warnings) == 0 {
			t.Fatalf("expected signed WARN on local field override, got %+v", selfWarn)
		}
	})

	t.Run("BrokenCacheReportsFailWithoutPanicking", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("HOME", tmp)
		t.Setenv("USERPROFILE", tmp)
		polPath := filepath.Join(tmp, "policy_cache.json")
		_ = os.WriteFile(polPath, []byte(`{"not":"a valid cache"}`), 0o600)
		t.Setenv("FABRIAL_POLICY_FILE", polPath)
		t.Setenv("FABRIAL_AUTH_FILE", filepath.Join(tmp, "auth.json"))
		t.Setenv("FABRIAL_AUTHORITY_PUBKEY", pubHex)

		self := InspectSelfState(tmp)
		if self.Status != "DEGRADED" || self.PolicyProvenance != "degraded" || self.PolicyCache == nil || self.PolicyCache.Status != "FAIL" || self.PolicyCache.RemediationCmd != "fabrial auth pull" {
			t.Fatalf("expected DEGRADED/FAIL with remediation, got %+v", self)
		}
	})
}
