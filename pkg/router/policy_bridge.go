package router

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/bonjoski/fabrial/pkg/auth"
	"github.com/bonjoski/fabrial/pkg/epvp"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/ux"
)

const (
	// ExitCacheVerifyFailed is returned fail-closed when policy_cache.json fails verification
	// (tampered, symlinked, expired, unpinned, untrusted signer, corrupt, or missing on enrolled host)
	// or when BONJOSKI_POLICY_* env bindings exceed byte budgets.
	ExitCacheVerifyFailed = 11
	// ExitPolicyBlock is returned fail-closed when runtime BONJOSKI_POLICY_FABRIAL rules block an operation.
	ExitPolicyBlock = 12
)

// EffectivePolicyResolution captures the authoritative merged policy blocks and provenance.
type EffectivePolicyResolution struct {
	Mode        string // "signed" | "standalone"
	Policy      *policy.Policy
	MergeReport *policy.MergedPolicyReport
	EnvBindings []string
	CacheReport auth.CachedPolicyReport
}

// CacheVerifyError converts an auth.CachedPolicyReport failure into a redacted UB-CLI-v2 FixForwardError.
func CacheVerifyError(rep auth.CachedPolicyReport) *ux.FixForwardError {
	code := "FABRIAL_POLICY_CACHE_INVALID"
	summary := "Cached policy bundle verification failed (fail-closed)"
	why := "Fabrial refuses to fall back to local fabrial.yaml when the cached signed policy bundle cannot be verified."

	switch rep.Status {
	case auth.CacheStatusMissingEnrolled:
		code = "FABRIAL_POLICY_CACHE_MISSING"
		summary = "Enrolled host is missing policy_cache.json (fail-closed)"
		why = "Host enrollment context exists without a verified policy cache; pull the signed policy bundle before executing operational commands."
	case auth.CacheStatusSymlink:
		code = "FABRIAL_POLICY_CACHE_SYMLINK"
		summary = "Refusing symlinked or non-regular policy cache or auth file (fail-closed)"
		why = "Symlinked policy or auth files are rejected to prevent local file-swap downgrade attacks."
	case auth.CacheStatusUnpinned:
		code = "FABRIAL_POLICY_UNPINNED"
		summary = "Pinned authority public key is required when policy_cache.json exists (fail-closed)"
		why = "Set FABRIAL_AUTHORITY_PUBKEY or pin authority_public_key in auth context so unverified self-signed bundles are rejected."
	case auth.CacheStatusUntrusted:
		code = "FABRIAL_POLICY_UNTRUSTED_SIGNER"
		summary = "Policy cache signer does not match pinned authority public key (fail-closed)"
		why = "The cached bundle signature was produced by an untrusted key outside the pinned authority keyring."
	case auth.CacheStatusExpired:
		code = "FABRIAL_POLICY_CACHE_EXPIRED"
		summary = "Cached signed policy bundle has expired (fail-closed)"
		why = "Refresh the signed policy cache via `fabrial auth pull` before running operational commands."
	case auth.CacheStatusTampered:
		code = "FABRIAL_POLICY_CACHE_TAMPERED"
		summary = "Cached policy bundle ML-DSA-87 signature verification failed (fail-closed)"
		why = "Tampered policy caches are rejected immediately without falling back to fabrial.yaml."
	case auth.CacheStatusCorrupt:
		code = "FABRIAL_POLICY_CACHE_CORRUPT"
		summary = "Cached policy bundle is unreadable or malformed (fail-closed)"
		why = "Re-pull a fresh signed policy bundle via `fabrial auth pull`."
	}

	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           code,
		Summary:        summary,
		RemediationCmd: "fabrial auth pull",
		WhyOneLiner:    why,
		DeepWhy:        "Run `fabrial doctor --summary` to inspect cache status or `fabrial auth pull` to refresh a verified signed bundle.",
		ExitCode:       ExitCacheVerifyFailed,
	}
}

// PolicyBudgetError converts a BONJOSKI_POLICY_* byte-cap violation into a redacted UB-CLI-v2 FixForwardError.
func PolicyBudgetError(err error) *ux.FixForwardError {
	summary := "Policy environment bindings exceed safety byte cap (fail-closed)"
	if errors.Is(err, policy.ErrEnvPolicyBudgetExceeded) {
		summary = ux.SanitizeSingleLine(err.Error())
	}
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_POLICY_ENV_LIMIT",
		Summary:        summary,
		RemediationCmd: "fabrial policy effective --json --explain",
		WhyOneLiner:    "Aggregate BONJOSKI_POLICY_* bindings are capped at 128 KiB (64 KiB per tool) to prevent execve ARG_MAX E2BIG failures.",
		ExitCode:       ExitCacheVerifyFailed,
	}
}

// PolicyBlockError constructs a redacted UB-CLI-v2 [POLICY_BLOCK] runtime denial error.
func PolicyBlockError(code, summary, remediation, why string) *ux.FixForwardError {
	if code == "" {
		code = "FABRIAL_POLICY_BLOCK"
	}
	if remediation == "" {
		remediation = "fabrial policy effective --json --explain"
	}
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           code,
		Summary:        summary,
		RemediationCmd: remediation,
		WhyOneLiner:    why,
		ExitCode:       ExitPolicyBlock,
	}
}

// ResolveEffectivePolicies overlays verified signed policy_cache.json blocks (when present)
// onto localPol using whole-block authoritative replacement and enforces byte caps.
func ResolveEffectivePolicies(localPol *policy.Policy) (*EffectivePolicyResolution, error) {
	if localPol == nil {
		localPol = policy.DefaultPolicy()
	}
	rep := auth.InspectAndLoadCachedPolicy()
	if rep.Err != nil {
		return &EffectivePolicyResolution{
			Mode:        "degraded",
			CacheReport: rep,
		}, CacheVerifyError(rep)
	}

	effPol := *localPol
	res := &EffectivePolicyResolution{
		Mode:        "standalone",
		Policy:      &effPol,
		CacheReport: rep,
	}

	if rep.Status == auth.CacheStatusVerified && rep.Bundle != nil {
		signedMap, err := rep.Bundle.EffectivePolicies()
		if err != nil {
			res.Mode = "degraded"
			return res, &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_POLICY_CACHE_CORRUPT",
				Summary:        "Failed to extract effective policies from verified bundle (fail-closed)",
				RemediationCmd: "fabrial auth pull",
				WhyOneLiner:    "Verify the signed policy bundle structure and re-pull.",
				ExitCode:       ExitCacheVerifyFailed,
			}
		}
		mergedRep, err := localPol.MergeSignedPoliciesDetailed(signedMap)
		if err != nil {
			res.Mode = "degraded"
			if errors.Is(err, policy.ErrEnvPolicyBudgetExceeded) {
				return res, PolicyBudgetError(err)
			}
			return res, &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_POLICY_CACHE_CORRUPT",
				Summary:        "Signed policy bundle failed merge validation (fail-closed)",
				RemediationCmd: "fabrial auth pull",
				WhyOneLiner:    "Signed policy blocks must be valid JSON objects with canonical tool identifiers.",
				ExitCode:       ExitCacheVerifyFailed,
			}
		}
		effPol.Policies = mergedRep.Merged
		res.Mode = "signed"
		res.MergeReport = mergedRep
	} else {
		mergedRep, err := localPol.MergeSignedPoliciesDetailed(nil)
		if err != nil {
			res.Mode = "degraded"
			if errors.Is(err, policy.ErrEnvPolicyBudgetExceeded) {
				return res, PolicyBudgetError(err)
			}
			return res, err
		}
		effPol.Policies = mergedRep.Merged
		res.MergeReport = mergedRep
	}

	bindings, err := effPol.EnvBindingsStrict()
	if err != nil {
		res.Mode = "degraded"
		return res, PolicyBudgetError(err)
	}
	res.EnvBindings = bindings
	return res, nil
}

// isTrustedEcosystemCLI reports whether cmdArgs directly invokes a provenance-verified
// ecosystem CLI (excluding sandbox engines airlock/aegisbox which host untrusted workloads)
// and returns the canonical verified binary path so callers can pin argv[0].
func isTrustedEcosystemCLI(cmdArgs []string, resolver *pillars.Resolver, req pillars.Requirements) (bool, string) {
	if len(cmdArgs) == 0 {
		return false, ""
	}
	rawBin := strings.TrimSpace(cmdArgs[0])
	if rawBin == "" {
		return false, ""
	}
	// Reject wrappers/shells (e.g. `env oathgate`, `sh -c oathgate`) immediately.
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(rawBin), ".exe"))
	p, ok := pillars.IsKnownPillar(base)
	if !ok || p == pillars.Airlock || p == pillars.Aegisbox {
		return false, ""
	}
	if resolver == nil {
		resolver = pillars.DefaultResolver()
	}
	res := resolver.Resolve(p, req)
	if res.State != pillars.StateInstalled || res.BinaryPath == "" {
		return false, ""
	}
	// If caller gave an explicit path (e.g. /tmp/evil/oathgate or ./oathgate), require canonical match.
	if strings.ContainsRune(rawBin, filepath.Separator) || strings.ContainsAny(rawBin, `/\`) {
		resolvedArg, err := filepath.EvalSymlinks(rawBin)
		if err != nil {
			return false, ""
		}
		resolvedPin, err := filepath.EvalSymlinks(res.BinaryPath)
		if err != nil {
			resolvedPin = filepath.Clean(res.BinaryPath)
		}
		if filepath.Clean(resolvedArg) != filepath.Clean(resolvedPin) {
			return false, ""
		}
	}
	return true, res.BinaryPath
}

func filterSandboxEnvBindings(bindings []string, sandboxEngine string) []string {
	if len(bindings) == 0 {
		return nil
	}
	prefix := "BONJOSKI_POLICY_" + strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(sandboxEngine), "-", "_")) + "="
	var out []string
	for _, kv := range bindings {
		if strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}

func filterChildEnv(baseEnv, injectedEnv []string, trusted bool, sandboxEnvVar string) []string {
	injectedKeys := make(map[string]struct{}, len(injectedEnv))
	for _, kv := range injectedEnv {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			injectedKeys[kv[:idx]] = struct{}{}
		}
	}

	out := make([]string, 0, len(baseEnv)+len(injectedEnv))
	for _, kv := range baseEnv {
		idx := strings.IndexByte(kv, '=');
		if idx <= 0 {
			continue
		}
		key := kv[:idx]
		if _, overridden := injectedKeys[key]; overridden {
			continue
		}
		if strings.HasPrefix(key, "BONJOSKI_POLICY_") {
			if !trusted && (sandboxEnvVar == "" || key != sandboxEnvVar) {
				continue
			}
		}
		out = append(out, kv)
	}
	out = append(out, injectedEnv...)
	return out
}

var shellBuiltinNames = map[string]bool{
	"sh":   true,
	"bash": true,
	"zsh":  true,
	"dash": true,
	"ksh":  true,
	"fish": true,
	"eval": true,
}

func isShellBuiltinCommand(cmdArgs []string) bool {
	if len(cmdArgs) == 0 {
		return false
	}
	candidates, exceeded := policy.UnwrapCommands(cmdArgs)
	if exceeded {
		return true
	}
	for _, cand := range candidates {
		canon := policy.CanonicalizeCommand(cand)
		if len(canon) == 0 {
			continue
		}
		norm := strings.ToLower(policy.NormalizeBinaryName(canon[0]))
		if shellBuiltinNames[norm] {
			return true
		}
	}
	return false
}

func commandMatchesPrefix(cmdArgs []string, prefix string) bool {
	if len(cmdArgs) == 0 || strings.TrimSpace(prefix) == "" {
		return false
	}
	cleanPrefix := strings.ToLower(strings.TrimSpace(prefix))
	candidates, exceeded := policy.UnwrapCommands(cmdArgs)
	if exceeded {
		return true
	}
	for _, cand := range candidates {
		if len(cand) == 0 {
			continue
		}
		for _, view := range [][]string{cand, policy.CanonicalizeCommand(cand)} {
			if len(view) == 0 {
				continue
			}
			normBin := strings.ToLower(policy.NormalizeBinaryName(view[0]))
			full := strings.ToLower(strings.TrimSpace(strings.Join(view, " ")))
			if normBin == cleanPrefix || full == cleanPrefix || strings.HasPrefix(full, cleanPrefix+" ") {
				return true
			}
		}
	}
	return false
}

func resolveEffectiveFabrialPolicy(opts *ExecutionOptions, eff *EffectivePolicyResolution) (*epvp.Policy, error) {
	var combined epvp.Policy
	var active bool

	if opts != nil && opts.FabrialPolicy != nil {
		combined = *opts.FabrialPolicy
		active = true
	} else {
		envPol, envActive, err := epvp.LoadFromEnv()
		if err != nil {
			return nil, &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_POLICY_INVALID",
				Summary:        ux.SanitizeSingleLine(err.Error()),
				RemediationCmd: "fabrial policy validate --stdin",
				WhyOneLiner:    "BONJOSKI_POLICY_FABRIAL failed fail-closed PPMS v1 schema validation.",
				ExitCode:       10,
			}
		}
		if envActive {
			combined = envPol
			active = true
		}
	}

	if eff != nil && eff.Policy != nil && len(eff.Policy.Policies) > 0 {
		if rawFab, ok := eff.Policy.Policies["fabrial"]; ok {
			signedPol, err := epvp.DecodePolicyBlock(rawFab)
			if err != nil {
				return nil, &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_POLICY_INVALID",
					Summary:        "Effective fabrial policy block failed PPMS v1 schema validation (fail-closed)",
					RemediationCmd: "fabrial policy validate --stdin",
					WhyOneLiner:    "The fabrial policy block must conform to the PPMS v1 schema.",
					ExitCode:       10,
				}
			}
			if active {
				combined = epvp.MergeMostRestrictive(combined, signedPol)
			} else {
				combined = signedPol
				active = true
			}
		}
	}

	if !active {
		return nil, nil
	}
	return &combined, nil
}

// CheckOperationalPolicyGates validates both BONJOSKI_POLICY_FABRIAL and policy_cache.json
// for non-exempt operational commands and returns the merged effective Fabrial policy when active.
func CheckOperationalPolicyGates() (epvp.Policy, bool, error) {
	envPol, envActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return epvp.Policy{}, false, &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_POLICY_INVALID",
			EnvVar:         epvp.PolicyEnvVar,
			Summary:        ux.SanitizeSingleLine(envErr.Error()),
			RemediationCmd: "fabrial policy validate --stdin",
			WhyOneLiner:    "BONJOSKI_POLICY_FABRIAL failed fail-closed PPMS v1 schema validation.",
			ExitCode:       10,
		}
	}

	rep := auth.InspectAndLoadCachedPolicy()
	if rep.Err != nil {
		return epvp.Policy{}, false, CacheVerifyError(rep)
	}

	combined := envPol
	active := envActive
	if rep.Status == auth.CacheStatusVerified && rep.Bundle != nil {
		if effMap, err := rep.Bundle.EffectivePolicies(); err == nil {
			if rawFab, ok := effMap["fabrial"]; ok {
				signedPol, decErr := epvp.DecodePolicyBlock(rawFab)
				if decErr != nil {
					return epvp.Policy{}, false, &ux.FixForwardError{
						Tool:           "fabrial",
						Code:           "FABRIAL_POLICY_INVALID",
						Summary:        "Signed fabrial policy block failed PPMS v1 schema validation (fail-closed)",
						RemediationCmd: "fabrial auth pull",
						WhyOneLiner:    "Signed fabrial policy blocks must conform to the PPMS v1 schema.",
						ExitCode:       10,
					}
				}
				if active {
					combined = epvp.MergeMostRestrictive(combined, signedPol)
				} else {
					combined = signedPol
					active = true
				}
			}
		}
	}
	return combined, active, nil
}
