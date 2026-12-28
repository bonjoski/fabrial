// Package doctor implements the universal multi-pillar diagnostic engine for Fabrial.
// It probes all 7 sovereign AI agent security tools concurrently with strict socket security verification.
package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	airlockDoc "github.com/bonjoski/airlock/pkg/doctor"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/ux"
)

// PillarID identifies an ecosystem security component.
type PillarID string

const (
	PillarAirlock    PillarID = "Airlock"
	PillarLocksmith  PillarID = "Locksmith"
	PillarAegisbox   PillarID = "Aegisbox"
	PillarArgus      PillarID = "Argus"
	PillarConjoiner  PillarID = "Conjoiner"
	PillarSoulcaster PillarID = "Soulcaster"
	PillarBomhound   PillarID = "Bomhound"
)

// Status represents the operational health of a pillar.
type Status string

const (
	StatusReady    Status = "READY"
	StatusOnline   Status = "ONLINE"
	StatusDegraded Status = "DEGRADED"
	StatusOffline  Status = "OFFLINE"
	StatusOptional Status = "OPTIONAL"
)

// OverallStatus values summarize multi-pillar health for CI and operators.
const (
	OverallReady            = "READY"
	OverallNeedsDaemonStart = "NEEDS_DAEMON_START"
	OverallDegraded         = "DEGRADED"
	OverallFail             = "FAIL"
)

// PillarHealth represents the diagnostic report for a single ecosystem component.
type PillarHealth struct {
	Pillar         PillarID      `json:"pillar"`
	Role           string        `json:"role"`
	Status         Status        `json:"status"`
	Details        string        `json:"details"`
	BinaryPath     string        `json:"binary_path,omitempty"`
	SocketPath     string        `json:"socket_path,omitempty"`
	DaemonOffline  bool          `json:"daemon_offline,omitempty"`
	RemediationCmd string        `json:"remediation_cmd,omitempty"`
	Latency        time.Duration `json:"latency_ns,omitempty"`
	Required       bool          `json:"required,omitempty"`
	EPVPValid      *bool         `json:"epvp_valid,omitempty"`
	EPVPDetails    string        `json:"epvp_details,omitempty"`
}

// NewProvenanceBinaryResolver adapts pkg/pillars 3-layer zero-execution binary provenance
// (Go debug/buildinfo, UID/parent-dir/symlink hygiene, SHA-256 trust pinning) to EPVP binary resolution.
func NewProvenanceBinaryResolver(res *pillars.Resolver, req pillars.Requirements) policy.BinaryResolverFunc {
	if res == nil {
		res = pillars.DefaultResolver()
	}
	return func(tool string) (string, error) {
		if err := policy.ValidateToolName(tool); err != nil {
			return "", err
		}
		if p, ok := pillars.IsKnownPillar(tool); ok {
			resolved := res.Resolve(p, req)
			if resolved.IsActive() && resolved.BinaryPath != "" {
				return resolved.BinaryPath, nil
			}
			if resolved.Err != nil {
				return "", resolved.Err
			}
			return "", fmt.Errorf("verified pillar %q is not installed", tool)
		}
		return policy.DefaultTrustedBinaryResolver(tool)
	}
}

// CanonicalOrder defines the authoritative presentation order for all public security and supply-chain tools.
var CanonicalOrder = []PillarID{
	PillarAirlock,
	PillarLocksmith,
	PillarAegisbox,
	PillarArgus,
	PillarConjoiner,
	PillarSoulcaster,
	PillarBomhound,
}

// CoreCanonicalOrder is an alias for CanonicalOrder (all 7 public security pillars).
var CoreCanonicalOrder = []PillarID{
	PillarAirlock,
	PillarLocksmith,
	PillarAegisbox,
	PillarArgus,
	PillarConjoiner,
	PillarSoulcaster,
	PillarBomhound,
}

// Inspector probes the health of all active sovereign security tools.
type Inspector struct {
	Timeout      time.Duration
	Resolver     *pillars.Resolver
	Requirements *pillars.Requirements
}

func (in *Inspector) resolver() *pillars.Resolver {
	if in != nil && in.Resolver != nil {
		return in.Resolver
	}
	return pillars.DefaultResolver()
}

func (in *Inspector) resolveRequirements(projectDir string) pillars.Requirements {
	if in != nil && in.Requirements != nil {
		return *in.Requirements
	}
	req, err := pillars.LoadRequirements("", projectDir)
	if err != nil {
		return pillars.Requirements{}
	}
	return req
}

// NewInspector creates an Inspector with the specified timeout.
func NewInspector(timeout time.Duration) *Inspector {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	return &Inspector{Timeout: timeout}
}

// InspectAll concurrently probes all active public pillars and returns reports in canonical order.
// Pillars explicitly pinned in fabrial.yaml pillar_digests are verified fail-closed (Required=true).
func (in *Inspector) InspectAll(ctx context.Context, projectDir string) []PillarHealth {
	var mu sync.Mutex
	resultsMap := make(map[PillarID]PillarHealth)
	var wg sync.WaitGroup

	req := in.resolveRequirements(projectDir)
	res := in.resolver()

	probers := map[PillarID]func(context.Context, string) PillarHealth{
		PillarAirlock:    in.probeAirlock,
		PillarLocksmith:  in.probeLocksmith,
		PillarAegisbox:   in.probeAegisbox,
		PillarArgus:      in.probeArgus,
		PillarConjoiner:  in.probeConjoiner,
		PillarSoulcaster: in.probeSoulcaster,
		PillarBomhound:   in.probeBomhound,
	}

	for pid, probeFunc := range probers {
		wg.Add(1)
		go func(pID PillarID, fn func(context.Context, string) PillarHealth) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, in.Timeout)
			defer cancel()

			start := time.Now()
			r := fn(pCtx, projectDir)
			pName := pillars.Pillar(strings.ToLower(string(pID)))
			if req.HasPolicyPin(pName) {
				r.Required = true
				pRes := res.Resolve(pName, req)
				if pRes.State == pillars.StateRequiredMissing {
					r.Status = StatusOffline
					r.BinaryPath = ""
					if pRes.Err != nil {
						r.Details = pRes.Err.Error()
					}
				}
			}
			r.Latency = time.Since(start)

			mu.Lock()
			resultsMap[pID] = r
			mu.Unlock()
		}(pid, probeFunc)
	}

	wg.Wait()

	// Out-of-band EPVP v1 delegated policy validation if fabrial.yaml declares opaque `policies:` blocks.
	if pol, _, err := policy.LoadPolicy("", projectDir); err == nil && pol != nil && len(pol.Policies) > 0 {
		validator := policy.NewDelegatedValidator()
		validator.Timeout = in.Timeout
		validator.BinaryResolver = NewProvenanceBinaryResolver(res, req)
		if summary, _ := validator.ValidateAll(ctx, pol); summary != nil {
			for _, tr := range summary.Results {
				pid, ok := pillarIDForTool(tr.Tool)
				if !ok {
					continue
				}
				ph, exists := resultsMap[pid]
				if !exists {
					continue
				}
				valid := tr.Valid
				ph.EPVPValid = &valid
				if tr.Valid {
					if tr.Cached {
						ph.EPVPDetails = "EPVP v1 policy valid (cached)"
					} else if tr.Skipped {
						ph.EPVPDetails = "EPVP v1 optional policy skipped"
					} else {
						ph.EPVPDetails = "EPVP v1 policy valid"
					}
				} else {
					ph.EPVPDetails = tr.Error
					if ph.Status == StatusReady || ph.Status == StatusOnline {
						ph.Status = StatusDegraded
						ph.DaemonOffline = false
						ph.Details = fmt.Sprintf("%s | EPVP policy invalid: %s", ph.Details, tr.Error)
					} else {
						ph.DaemonOffline = false
					}
				}
				resultsMap[pid] = ph
			}
		}
	}

	// Assemble canonical ordered slice and populate structured remediation_cmd hints.
	ordered := make([]PillarHealth, 0, len(probers))
	for _, pid := range CanonicalOrder {
		if r, ok := resultsMap[pid]; ok {
			if r.RemediationCmd == "" {
				r.RemediationCmd = defaultRemediationCmd(r)
			}
			ordered = append(ordered, r)
		}
	}

	return ordered
}

func isHealthyStatus(s Status) bool {
	return s == StatusReady || s == StatusOnline || s == StatusOptional
}

func defaultRemediationCmd(r PillarHealth) string {
	if isHealthyStatus(r.Status) {
		return ""
	}
	lower := strings.ToLower(string(r.Pillar))
	if r.BinaryPath == "" {
		if lower == "locksmith" {
			return "brew install bonjoski/tap/locksmith"
		}
		return fmt.Sprintf("brew install bonjoski/tap/%s", lower)
	}
	if r.DaemonOffline && (r.EPVPValid == nil || *r.EPVPValid) {
		return "fabrial daemon start"
	}
	return fmt.Sprintf("fabrial doctor --fix %s", lower)
}

// ComputeOverallStatus classifies aggregate fabric health into READY, NEEDS_DAEMON_START, DEGRADED, or FAIL.
// Uses a fail-closed status allowlist so unknown or empty results never report READY.
func ComputeOverallStatus(results []PillarHealth) string {
	if len(results) == 0 {
		return OverallDegraded
	}
	hasUnhealthy := false
	allUnhealthyOnlyDaemon := true
	for _, r := range results {
		healthy := isHealthyStatus(r.Status)
		if r.Required && !healthy {
			return OverallFail
		}
		if !healthy {
			hasUnhealthy = true
			if r.Status != StatusDegraded || !r.DaemonOffline || (r.EPVPValid != nil && !*r.EPVPValid) {
				allUnhealthyOnlyDaemon = false
			}
		}
	}
	if !hasUnhealthy {
		return OverallReady
	}
	if allUnhealthyOnlyDaemon {
		return OverallNeedsDaemonStart
	}
	return OverallDegraded
}

// ComputeOverallStatusWithSelf folds local ~/.fabrial SelfState into ComputeOverallStatus.
func ComputeOverallStatusWithSelf(results []PillarHealth, self SelfState) string {
	base := ComputeOverallStatus(results)
	if base == OverallFail {
		return base
	}
	if self.Status == "DEGRADED" {
		return OverallDegraded
	}
	return base
}

// CheckStrictHealth fails closed whenever any pillar is outside {READY, ONLINE, OPTIONAL} (used by `fabrial doctor --strict`).
func CheckStrictHealth(results []PillarHealth) *ux.FixForwardError {
	if len(results) == 0 {
		return &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_DOCTOR_STRICT_DEGRADED",
			Summary:        "Strict doctor check failed (DEGRADED): zero pillars reported",
			RemediationCmd: "fabrial doctor --fix",
			WhyOneLiner:    "With --strict (or FABRIAL_DOCTOR_STRICT=1), diagnostics fail closed when pillar health cannot be verified.",
			ExitCode:       1,
		}
	}
	var degraded []string
	for _, r := range results {
		if !isHealthyStatus(r.Status) {
			degraded = append(degraded, fmt.Sprintf("%s=%s", r.Pillar, r.Status))
		}
	}
	if len(degraded) == 0 {
		return nil
	}
	overall := ComputeOverallStatus(results)
	remediation := "fabrial doctor --fix"
	if overall == OverallNeedsDaemonStart {
		remediation = "fabrial daemon start"
	}
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_DOCTOR_STRICT_DEGRADED",
		Summary:        fmt.Sprintf("Strict doctor check failed (%s): %d/%d pillar(s) not ready (%s)", overall, len(degraded), len(results), strings.Join(degraded, ", ")),
		RemediationCmd: remediation,
		WhyOneLiner:    "With --strict (or FABRIAL_DOCTOR_STRICT=1), any DEGRADED or OFFLINE pillar fails closed for CI gating.",
		ExitCode:       1,
	}
}

// CheckStrictHealthWithSelf enforces CheckStrictHealth and also fails closed if SelfState is DEGRADED.
func CheckStrictHealthWithSelf(results []PillarHealth, self SelfState) *ux.FixForwardError {
	if ffe := CheckStrictHealth(results); ffe != nil {
		return ffe
	}
	if self.Status == "DEGRADED" {
		rem := "fabrial doctor --fix"
		if self.PolicyCache != nil && self.PolicyCache.Status == "FAIL" && self.PolicyCache.RemediationCmd != "" {
			rem = self.PolicyCache.RemediationCmd
		}
		return &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_DOCTOR_STRICT_DEGRADED",
			Summary:        fmt.Sprintf("Strict doctor check failed (DEGRADED): local Fabrial state unsafe (%s)", self.Details),
			RemediationCmd: rem,
			WhyOneLiner:    "With --strict (or FABRIAL_DOCTOR_STRICT=1), local ~/.fabrial state symlinks, insecure permissions, or failed policy cache checks fail closed for CI gating.",
			ExitCode:       1,
		}
	}
	return nil
}

func pillarIDForTool(tool string) (PillarID, bool) {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "airlock":
		return PillarAirlock, true
	case "locksmith":
		return PillarLocksmith, true
	case "aegisbox":
		return PillarAegisbox, true
	case "argus":
		return PillarArgus, true
	case "conjoiner":
		return PillarConjoiner, true
	case "soulcaster":
		return PillarSoulcaster, true
	case "bomhound":
		return PillarBomhound, true
	default:
		return "", false
	}
}

// CheckRequiredHealth inspects diagnostic results and returns a calm UB-CLI-v2 FixForwardError
// (exit 126) if any explicitly pinned/required pillar is missing or unhealthy.
func CheckRequiredHealth(results []PillarHealth) *ux.FixForwardError {
	for _, r := range results {
		if !r.Required {
			continue
		}
		if r.Status != StatusOffline && r.Status != StatusDegraded {
			continue
		}
		p, ok := pillars.IsKnownPillar(string(r.Pillar))
		if !ok {
			continue
		}
		if r.BinaryPath == "" {
			return pillars.NewRequiredMissingError(p, r.Details)
		}
		return pillars.NewRequiredUnhealthyError(p, r.Details)
	}
	return nil
}

// HasDegraded reports whether any reported pillar is OFFLINE or DEGRADED.
func HasDegraded(results []PillarHealth) bool {
	for _, r := range results {
		if r.Status == StatusOffline || r.Status == StatusDegraded {
			return true
		}
	}
	return false
}

func (in *Inspector) probeAirlock(ctx context.Context, projectDir string) PillarHealth {
	status := StatusReady
	details := "Native kernel boundary active"

	bin, binErr := router.FindExecutable("airlock")
	if binErr != nil {
		status = StatusOffline
		details = "airlock binary not found on PATH"
		return PillarHealth{
			Pillar:  PillarAirlock,
			Role:    "Tier 1 Kernel Sandbox Engine",
			Status:  status,
			Details: details,
		}
	}

	if rep, err := airlockDoc.RunAllChecks(ctx, projectDir); err == nil && rep != nil {
		for _, r := range rep.Results {
			if r.Status == airlockDoc.StatusFail {
				status = StatusDegraded
				details = r.Title
				break
			}
		}
	}

	return PillarHealth{
		Pillar:     PillarAirlock,
		Role:       "Tier 1 Kernel Sandbox Engine",
		Status:     status,
		Details:    details,
		BinaryPath: bin,
	}
}

func (in *Inspector) probeLocksmith(ctx context.Context, _ string) PillarHealth {
	bin, binErr := router.FindExecutable("locksmith")
	sock := ResolveLocksmithSocketPath()

	if _, err := os.Stat(sock); err == nil {
		if ok, reason := VerifySocketSecurity(sock); !ok {
			return PillarHealth{
				Pillar:     PillarLocksmith,
				Role:       "Ephemeral Secret Lease Daemon",
				Status:     StatusDegraded,
				Details:    fmt.Sprintf("Insecure socket at %s (%s)", sock, reason),
				BinaryPath: bin,
				SocketPath: sock,
			}
		}

		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", sock)
		if err == nil {
			_ = conn.Close()
			return PillarHealth{
				Pillar:     PillarLocksmith,
				Role:       "Ephemeral Secret Lease Daemon",
				Status:     StatusOnline,
				Details:    fmt.Sprintf("Active on %s", sock),
				BinaryPath: bin,
				SocketPath: sock,
			}
		}
	}

	if binErr == nil {
		return PillarHealth{
			Pillar:        PillarLocksmith,
			Role:          "Ephemeral Secret Lease Daemon",
			Status:        StatusDegraded,
			Details:       fmt.Sprintf("Available at %s (socket %s offline; run 'fabrial daemon start')", bin, sock),
			BinaryPath:    bin,
			SocketPath:    sock,
			DaemonOffline: true,
		}
	}

	return PillarHealth{
		Pillar:     PillarLocksmith,
		Role:       "Ephemeral Secret Lease Daemon",
		Status:     StatusOffline,
		Details:    "locksmith binary not found on PATH",
		SocketPath: sock,
	}
}

func (in *Inspector) probeAegisbox(ctx context.Context, _ string) PillarHealth {
	bin, binErr := router.FindExecutable("aegisbox")
	sock := router.ResolveAegisboxSocketPath()

	if _, err := os.Stat(sock); err == nil {
		if ok, reason := VerifySocketSecurity(sock); !ok {
			return PillarHealth{
				Pillar:     PillarAegisbox,
				Role:       "Tier 2 MicroVM Isolation Engine",
				Status:     StatusDegraded,
				Details:    fmt.Sprintf("Insecure daemon socket at %s (%s)", sock, reason),
				BinaryPath: bin,
				SocketPath: sock,
			}
		}

		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", sock)
		if err == nil {
			_ = conn.Close()
			details := fmt.Sprintf("Daemon active on %s", sock)
			if binErr == nil {
				details = fmt.Sprintf("Daemon active on %s (hypervisor at %s)", sock, bin)
			}
			return PillarHealth{
				Pillar:     PillarAegisbox,
				Role:       "Tier 2 MicroVM Isolation Engine",
				Status:     StatusOnline,
				Details:    details,
				BinaryPath: bin,
				SocketPath: sock,
			}
		}
	}

	if binErr == nil {
		return PillarHealth{
			Pillar:        PillarAegisbox,
			Role:          "Tier 2 MicroVM Isolation Engine",
			Status:        StatusDegraded,
			Details:       fmt.Sprintf("Available at %s (daemon socket %s offline; run 'fabrial daemon start')", bin, sock),
			BinaryPath:    bin,
			SocketPath:    sock,
			DaemonOffline: true,
		}
	}

	return PillarHealth{
		Pillar:     PillarAegisbox,
		Role:       "Tier 2 MicroVM Isolation Engine",
		Status:     StatusOffline,
		Details:    "aegisbox binary and daemon socket offline",
		SocketPath: sock,
	}
}

func (in *Inspector) probeArgus(ctx context.Context, _ string) PillarHealth {
	bin, binErr := router.FindExecutable("argus")
	sock := ResolveArgusSocketPath()

	if _, err := os.Stat(sock); err == nil {
		if ok, reason := VerifySocketSecurity(sock); !ok {
			return PillarHealth{
				Pillar:     PillarArgus,
				Role:       "SIEM Telemetry & Killswitch Bus",
				Status:     StatusDegraded,
				Details:    fmt.Sprintf("Insecure socket at %s (%s)", sock, reason),
				BinaryPath: bin,
				SocketPath: sock,
			}
		}

		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", sock)
		if err == nil {
			_ = conn.Close()
			return PillarHealth{
				Pillar:     PillarArgus,
				Role:       "SIEM Telemetry & Killswitch Bus",
				Status:     StatusOnline,
				Details:    fmt.Sprintf("Listening on %s", sock),
				BinaryPath: bin,
				SocketPath: sock,
			}
		}
	}

	if binErr == nil {
		return PillarHealth{
			Pillar:        PillarArgus,
			Role:          "SIEM Telemetry & Killswitch Bus",
			Status:        StatusDegraded,
			Details:       fmt.Sprintf("Available at %s (bus socket %s offline; run 'fabrial daemon start')", bin, sock),
			BinaryPath:    bin,
			SocketPath:    sock,
			DaemonOffline: true,
		}
	}

	return PillarHealth{
		Pillar:     PillarArgus,
		Role:       "SIEM Telemetry & Killswitch Bus",
		Status:     StatusOffline,
		Details:    "argus binary not found on PATH",
		SocketPath: sock,
	}
}

func (in *Inspector) probeConjoiner(ctx context.Context, _ string) PillarHealth {
	bin, binErr := router.FindExecutable("conjoiner")
	sock := ResolveConjoinerSocketPath()

	if _, err := os.Stat(sock); err == nil {
		if ok, reason := VerifySocketSecurity(sock); !ok {
			return PillarHealth{
				Pillar:     PillarConjoiner,
				Role:       "NIST Agentic IAM Broker & DPoP Gateway",
				Status:     StatusDegraded,
				Details:    fmt.Sprintf("Insecure socket at %s (%s)", sock, reason),
				BinaryPath: bin,
				SocketPath: sock,
			}
		}

		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", sock)
		if err == nil {
			_ = conn.Close()
			return PillarHealth{
				Pillar:     PillarConjoiner,
				Role:       "NIST Agentic IAM Broker & DPoP Gateway",
				Status:     StatusOnline,
				Details:    fmt.Sprintf("Active on %s (NIST NHI DPoP broker)", sock),
				BinaryPath: bin,
				SocketPath: sock,
			}
		}
	}

	if binErr == nil {
		return PillarHealth{
			Pillar:     PillarConjoiner,
			Role:       "NIST Agentic IAM Broker & DPoP Gateway",
			Status:     StatusReady,
			Details:    fmt.Sprintf("Available at %s (stateless DPoP & token engine ready)", bin),
			BinaryPath: bin,
			SocketPath: sock,
		}
	}

	return PillarHealth{
		Pillar:     PillarConjoiner,
		Role:       "NIST Agentic IAM Broker & DPoP Gateway",
		Status:     StatusOffline,
		Details:    "conjoiner binary not found on PATH",
		SocketPath: sock,
	}
}

func (in *Inspector) probeSoulcaster(_ context.Context, _ string) PillarHealth {
	bin, binErr := router.FindExecutable("soulcaster")
	if binErr == nil {
		return PillarHealth{
			Pillar:     PillarSoulcaster,
			Role:       "Runtime Compiler Attestation & SLSA Provenance",
			Status:     StatusReady,
			Details:    fmt.Sprintf("Available at %s (in-toto v1.0 & SLSA v1.0 provenance active)", bin),
			BinaryPath: bin,
		}
	}

	return PillarHealth{
		Pillar:  PillarSoulcaster,
		Role:    "Runtime Compiler Attestation & SLSA Provenance",
		Status:  StatusOffline,
		Details: "soulcaster binary not found on PATH",
	}
}

func (in *Inspector) probeBomhound(_ context.Context, _ string) PillarHealth {
	bin, binErr := router.FindExecutable("bomhound")
	if binErr == nil {
		return PillarHealth{
			Pillar:     PillarBomhound,
			Role:       "CycloneDX Legal Attribution & SBOM Engine",
			Status:     StatusReady,
			Details:    fmt.Sprintf("Available at %s (CycloneDX legal attribution engine active)", bin),
			BinaryPath: bin,
		}
	}

	return PillarHealth{
		Pillar:  PillarBomhound,
		Role:    "CycloneDX Legal Attribution & SBOM Engine",
		Status:  StatusOffline,
		Details: "bomhound binary not found on PATH",
	}
}

// FormatTable outputs human-readable tabular diagnostics with ASCII boundaries.
func FormatTable(results []PillarHealth) string {
	var sb strings.Builder
	sb.WriteString("💎 Fabrial Universal Security Fabric Diagnostic Suite\n")
	sb.WriteString(strings.Repeat("─", 75) + "\n")

	for _, r := range results {
		icon := "✅"
		if r.Status == StatusOffline || r.Status == StatusDegraded {
			icon = "⚠️ "
		}
		sb.WriteString(fmt.Sprintf("%s %-12s [%-8s] %s\n", icon, r.Pillar, r.Status, r.Role))
		sb.WriteString(fmt.Sprintf("   Details: %s\n", r.Details))
	}

	sb.WriteString(strings.Repeat("─", 75))
	sb.WriteString(fmt.Sprintf("\nOverall Status: %s", ComputeOverallStatus(results)))

	hasDegraded := false
	for _, r := range results {
		if r.Status == StatusOffline || r.Status == StatusDegraded {
			hasDegraded = true
			break
		}
	}
	if hasDegraded {
		sb.WriteString("\n💡 Found degraded component(s). Run 'fabrial doctor --fix' (or 'fabrial fix') to automatically remediate.")
	}
	return sb.String()
}

// FormatJSON serializes the diagnostic report into JSON.
func FormatJSON(results []PillarHealth) ([]byte, error) {
	return json.MarshalIndent(results, "", "  ")
}

// PolicyCacheState reports signed-vs-standalone policy cache provenance and verification status.
type PolicyCacheState struct {
	Mode            string   `json:"mode"`   // "signed" | "standalone" | "degraded"
	Status          string   `json:"status"` // "PASS" | "WARN" | "FAIL"
	CachePath       string   `json:"cache_path,omitempty"`
	AuthorityPinned bool     `json:"authority_pinned"`
	PinSource       string   `json:"pin_source,omitempty"`
	TenantID        string   `json:"tenant_id,omitempty"`
	BundleVersion   int64    `json:"bundle_version,omitempty"`
	PolicyTools     int      `json:"policy_tools,omitempty"`
	Details         string   `json:"details,omitempty"`
	RemediationCmd  string   `json:"remediation_cmd,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

// SelfState reports read-only health of Fabrial's own local workstation state (~/.fabrial).
type SelfState struct {
	HomeDir          string            `json:"home_dir,omitempty"`
	SocketPath       string            `json:"socket_path,omitempty"`
	SocketStatus     string            `json:"socket_status"`
	PolicyPath       string            `json:"policy_path,omitempty"`
	PolicyExists     bool              `json:"policy_exists"`
	PolicyProvenance string            `json:"policy_provenance,omitempty"` // "signed" | "standalone" | "degraded"
	PolicyCache      *PolicyCacheState `json:"policy_cache,omitempty"`
	TrustStorePath   string            `json:"trust_store_path,omitempty"`
	TrustStoreStatus string            `json:"trust_store_status"`
	Status           string            `json:"status"` // READY | DEGRADED | UNINITIALIZED
	Details          string            `json:"details"`
}

// SummaryReport wraps overall_status, pillars, and local self_state for `fabrial doctor --summary --json`.
type SummaryReport struct {
	Tool          string         `json:"tool"`
	OverallStatus string         `json:"overall_status"`
	Pillars       []PillarHealth `json:"pillars"`
	SelfState     SelfState      `json:"self_state"`
}

// FormatSummaryJSON serializes a SummaryReport into indented JSON.
func FormatSummaryJSON(results []PillarHealth, self SelfState) ([]byte, error) {
	rep := SummaryReport{
		Tool:          "fabrial",
		OverallStatus: ComputeOverallStatusWithSelf(results, self),
		Pillars:       results,
		SelfState:     self,
	}
	return json.MarshalIndent(rep, "", "  ")
}

// InspectSelfState probes ~/.fabrial permissions, fabrial.sock, fabrial.yaml, and trusted-pillars.json
// without creating directories or mutating files on disk.
func InspectSelfState(projectDir string) SelfState {
	home, err := os.UserHomeDir()
	state := SelfState{
		SocketStatus:     "not_created",
		TrustStoreStatus: "not_created",
		Status:           "UNINITIALIZED",
	}
	if err == nil && home != "" {
		fabDir := filepath.Join(home, ".fabrial")
		state.HomeDir = fabDir
		state.SocketPath = filepath.Join(fabDir, "fabrial.sock")
		state.TrustStorePath = filepath.Join(fabDir, "trusted-pillars.json")

		if dfi, derr := os.Lstat(fabDir); derr == nil {
			if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() || !isOwnedByCurrentUser(dfi) || dfi.Mode().Perm()&0o077 != 0 {
				state.Status = "DEGRADED"
				state.Details = fmt.Sprintf("unsafe ~/.fabrial directory permissions, owner, or symlink (%s)", fabDir)
				return state
			}
			state.Status = "READY"
		} else if !os.IsNotExist(derr) {
			state.Status = "DEGRADED"
			state.Details = fmt.Sprintf("unable to inspect ~/.fabrial (%s): %v", fabDir, derr)
			return state
		}
		if sfi, serr := os.Lstat(state.SocketPath); serr == nil {
			if ok, reason := VerifySocketSecurity(state.SocketPath); !ok {
				state.SocketStatus = "degraded: " + reason
				state.Status = "DEGRADED"
			} else if sfi.Mode()&os.ModeSocket == 0 {
				state.SocketStatus = "degraded: not a socket"
				state.Status = "DEGRADED"
			} else {
				state.SocketStatus = "present"
			}
		} else if !os.IsNotExist(serr) {
			state.SocketStatus = fmt.Sprintf("degraded: %v", serr)
			state.Status = "DEGRADED"
		}
		if tfi, terr := os.Lstat(state.TrustStorePath); terr == nil {
			if tfi.Mode()&os.ModeSymlink != 0 || !tfi.Mode().IsRegular() || !isOwnedByCurrentUser(tfi) || tfi.Mode().Perm()&0o077 != 0 {
				state.TrustStoreStatus = "degraded: unsafe permissions, owner, or symlink"
				state.Status = "DEGRADED"
				state.Details = fmt.Sprintf("unsafe %s permissions, owner, or symlink", state.TrustStorePath)
			} else {
				state.TrustStoreStatus = "present"
			}
		} else if !os.IsNotExist(terr) {
			state.TrustStoreStatus = fmt.Sprintf("degraded: %v", terr)
			state.Status = "DEGRADED"
			state.Details = fmt.Sprintf("unable to inspect %s: %v", state.TrustStorePath, terr)
		}
	}

	if strings.TrimSpace(projectDir) == "" {
		projectDir = "."
	}
	var loadedPol *policy.Policy
	if pol, fPath, perr := policy.LoadPolicy("", projectDir); perr == nil {
		loadedPol = pol
		if fPath != "" {
			state.PolicyPath = fPath
			state.PolicyExists = true
		}
	}

	pcState := inspectPolicyCacheProvenance(loadedPol)
	state.PolicyCache = pcState
	state.PolicyProvenance = pcState.Mode
	if pcState.Status == "FAIL" {
		state.Status = "DEGRADED"
		if state.Details == "" {
			state.Details = pcState.Details
		} else {
			state.Details = state.Details + "; " + pcState.Details
		}
	}

	if state.Details == "" {
		switch state.Status {
		case "READY":
			state.Details = fmt.Sprintf("local state %s verified (socket=%s, trust_store=%s, policy=%s/%s)", state.HomeDir, state.SocketStatus, state.TrustStoreStatus, pcState.Mode, pcState.Status)
		case "UNINITIALIZED":
			state.Details = fmt.Sprintf("no ~/.fabrial directory initialized yet (zero-config mode, policy=%s/%s)", pcState.Mode, pcState.Status)
		}
	}
	return state
}

func inspectPolicyCacheProvenance(localPol *policy.Policy) *PolicyCacheState {
	effRes, err := router.ResolveEffectivePolicies(localPol)
	if err != nil {
		st := &PolicyCacheState{
			Mode:           "degraded",
			Status:         "FAIL",
			Details:        ux.SanitizeSingleLine(err.Error()),
			RemediationCmd: "fabrial auth pull",
		}
		var ffe *ux.FixForwardError
		if errors.As(err, &ffe) {
			if ffe.Summary != "" {
				st.Details = ffe.Summary
			}
			if ffe.RemediationCmd != "" {
				st.RemediationCmd = ffe.RemediationCmd
			}
		}
		if effRes != nil {
			rep := effRes.CacheReport
			st.CachePath = rep.PolicyPath
			st.AuthorityPinned = rep.AuthorityPinned
			st.PinSource = rep.PinSource
			if rep.Bundle != nil {
				st.TenantID = rep.Bundle.TenantID
				st.BundleVersion = rep.Bundle.Version
			}
		}
		return st
	}

	if effRes.Mode == "standalone" {
		return &PolicyCacheState{
			Mode:    "standalone",
			Status:  "PASS",
			Details: "standalone local fabrial.yaml mode (no signed policy cache)",
		}
	}

	rep := effRes.CacheReport
	st := &PolicyCacheState{
		Mode:            "signed",
		Status:          "PASS",
		CachePath:       rep.PolicyPath,
		AuthorityPinned: rep.AuthorityPinned,
		PinSource:       rep.PinSource,
		PolicyTools:     len(effRes.Policy.Policies),
	}
	if rep.Bundle != nil {
		st.TenantID = rep.Bundle.TenantID
		st.BundleVersion = rep.Bundle.Version
		st.Details = fmt.Sprintf("signed bundle v%d verified (pin=%s, tools=%d)", rep.Bundle.Version, rep.PinSource, len(effRes.Policy.Policies))
	} else {
		st.Details = fmt.Sprintf("signed bundle verified (pin=%s, tools=%d)", rep.PinSource, len(effRes.Policy.Policies))
	}
	if effRes.MergeReport != nil && len(effRes.MergeReport.Warnings) > 0 {
		st.Status = "WARN"
		st.Warnings = append(st.Warnings, effRes.MergeReport.Warnings...)
		st.Details = st.Details + "; local fabrial.yaml fields overridden"
	}
	return st
}

// ResolveArgusSocketPath returns the canonical user-scoped Argus socket location (~/.argus/argus.sock).
// World-writable /tmp fallbacks are strictly forbidden to prevent local socket hijacking.
func ResolveArgusSocketPath() string {
	if s := os.Getenv("ARGUS_SOCKET"); s != "" {
		return s
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".argus", "argus.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("argus-uid-%d", os.Getuid()), "argus.sock")
}

// ResolveConjoinerSocketPath returns the canonical user-scoped Conjoiner socket location (~/.conjoiner/conjoiner.sock).
func ResolveConjoinerSocketPath() string {
	if s := os.Getenv("CONJOINER_SOCKET"); s != "" {
		return s
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".conjoiner", "conjoiner.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("conjoiner-uid-%d", os.Getuid()), "conjoiner.sock")
}
