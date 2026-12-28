package auth

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrSignatureVerificationFailed = errors.New("policy: ML-DSA-87 signature verification failed")
	ErrSignatureInvalid            = errors.New("policy signature verification failed; bundle is tampered or untrusted")
	ErrTenantMismatch              = errors.New("policy bundle tenant_id does not match requested tenant")
	ErrPolicyRollback              = errors.New("policy bundle rollback detected: incoming version or timestamp is older than active policy")
	ErrPolicyExpired               = errors.New("policy: policy bundle has expired")
	ErrMissingKey                  = errors.New("policy: public key or private key missing")
	ErrInvalidPolicyStructure      = errors.New("policy: invalid policy bundle structure")
	ErrUntrustedSigner             = errors.New("policy: signer public key is not in trusted authority keyring")
	ErrPolicyCacheMissing          = errors.New("policy: enrolled host is missing policy_cache.json")
	ErrPolicyCacheSymlink          = errors.New("policy: refusing symlink or non-regular policy cache or auth file")
	ErrAuthorityKeyUnpinned        = errors.New("policy: pinned authority public key is required when policy_cache.json exists")
)

const maxPolicyHTTPBytes = 4 << 20 // 4 MiB cap on control-plane policy responses

// AirlockConfig defines Tier-1 kernel sandbox policy (Seatbelt, Landlock, seccomp).
type AirlockConfig struct {
	BlockedSyscalls     []string `json:"blocked_syscalls"`
	RestrictedPaths     []string `json:"restricted_paths"`
	AllowedWorktreeDirs []string `json:"allowed_worktree_dirs,omitempty"`
	BlockLoopbackNet    bool     `json:"block_loopback_net"`
	DenyNetworkEgress   bool     `json:"deny_network_egress"`
	MaxStartupMs        int      `json:"max_startup_ms"`
	ProfileMode         string   `json:"profile_mode"` // "strict", "read-only", "permissive"
	StripEnvVars        []string `json:"strip_env_vars,omitempty"`
}

// AegisboxConfig defines Tier-2 hardware microVM isolation policy (libkrun).
type AegisboxConfig struct {
	MaxMemoryMB       int      `json:"max_memory_mb"`
	MaxVCPUs          int      `json:"max_vcpus"`
	TimeoutSeconds    int      `json:"timeout_seconds"`
	EphemeralCOW      bool     `json:"ephemeral_cow"`
	NetworkIsolation  string   `json:"network_isolation"` // "airgapped" | "bridge" | "pinned"
	PinnedDNSDomains  []string `json:"pinned_dns_domains,omitempty"`
	PrewarmPoolSize   int      `json:"prewarm_pool_size"`
	VsockCIDBase      int      `json:"vsock_cid_base"`
	AllowHostApproval bool     `json:"allow_host_approval"`
}

// ArgusConfig defines pre-flight slopsquatting, registry whitelist/blacklist, and killswitch policy.
type ArgusConfig struct {
	AllowedRegistries        []string `json:"allowed_registries"`
	BlockedRegistries        []string `json:"blocked_registries"`
	AllowedInternalScopes    []string `json:"allowed_internal_scopes"`
	StrictSlopsquatting      bool     `json:"strict_slopsquatting"`
	MaxLevenshteinDistance   int      `json:"max_levenshtein_distance"`
	MinPackageAgeHours       int      `json:"min_package_age_hours"`
	QuarryEngineEnabled      bool     `json:"quarry_engine_enabled"`
	MinQuarryReputationScore int      `json:"min_quarry_reputation_score"`
	KillswitchBusActive      bool     `json:"killswitch_bus_active"`
	ActionOnBreach           string   `json:"action_on_breach"` // "SIGKILL", "BLOCK", "WARN"
	SupportedPackageManagers []string `json:"supported_package_managers"`
}

// LocksmithConfig defines hardware biometric secrets vault, sovereign SPIFFE CA & cert issuance policy.
type LocksmithConfig struct {
	BiometricRequired            bool     `json:"biometric_required"`
	BiometricAmortizationSeconds int      `json:"biometric_amortization_seconds"`
	MaxLeaseDurationMinutes      int      `json:"max_lease_duration_minutes"`
	DPoPProofEnforced            bool     `json:"dpop_proof_enforced"`
	InMemorySlicingEnabled       bool     `json:"in_memory_slicing_enabled"`
	CertIssuanceEnabled          bool     `json:"cert_issuance_enabled"`
	AllowedCertDomains           []string `json:"allowed_cert_domains"`
	MaxCertTTLHours              int      `json:"max_cert_ttl_hours"`
	AllowedKeyAlgorithms         []string `json:"allowed_key_algorithms"`
	SPIFFEAuthorityDomain        string   `json:"spiffe_authority_domain"`
	AllowedSPIFFEIDPatterns      []string `json:"allowed_spiffe_id_patterns"`
	MaxBurstSVIDsPerSec          int      `json:"max_burst_svids_per_sec"`
	MCPEnabled                   bool     `json:"mcp_enabled"`
	AllowedMCPTools              []string `json:"allowed_mcp_tools"`
	DisallowedSecretPrefixes     []string `json:"disallowed_secret_prefixes"`
}

// ConjoinerConfig defines NIST SP 800-207A agentic IAM broker & gateway policy.
type ConjoinerConfig struct {
	NISTTenetsEnforced     bool     `json:"nist_tenets_enforced"`
	AllowedMCPTools        []string `json:"allowed_mcp_tools"`
	MonotonicAttenuation   bool     `json:"monotonic_attenuation"`
	MaxTokenTTLSeconds     int      `json:"max_token_ttl_seconds"`
	DPoPRequired           bool     `json:"dpop_required"`
	MaxDelegationDepth     int      `json:"max_delegation_depth"`
	InstantRevocationBus   bool     `json:"instant_revocation_bus"`
	AllowedTargetAudiences []string `json:"allowed_target_audiences,omitempty"`
}

// SoulcasterConfig defines runtime hermetic compiler attestation policy.
type SoulcasterConfig struct {
	SLSALevel                string   `json:"slsa_level"` // "SLSA_BUILD_LEVEL_1".."4"
	InTotoProvenance         bool     `json:"in_toto_provenance"`
	TOCTOUDefenseEnabled     bool     `json:"toctou_defense_enabled"`
	HermeticNetworkIsolation bool     `json:"hermetic_network_isolation"`
	StripHostPaths           bool     `json:"strip_host_paths"`
	AllowedCompilers         []string `json:"allowed_compilers"`
}

// BomhoundConfig defines CycloneDX SBOM compliance and legal attribution policy.
type BomhoundConfig struct {
	RequireCopyrightNotice   bool     `json:"require_copyright_notice"`
	StrictLicenseAttribution bool     `json:"strict_license_attribution"`
	DisallowedLicenses       []string `json:"disallowed_licenses"`
	ResolveVanityDomains     bool     `json:"resolve_vanity_domains"`
	OfflineLicenseCache      bool     `json:"offline_license_cache"`
	MaxRedirectHops          int      `json:"max_redirect_hops"`
}

// FabrialConfig defines multi-tier security fabric & dynamic routing policy.
type FabrialConfig struct {
	DefaultTier                 string            `json:"default_tier"` // "airlock" | "aegisbox"
	RequiredTiers               map[string]string `json:"required_tiers"`
	BiometricPreflightAmortized bool              `json:"biometric_preflight_amortized"`
	CircuitBreakerEnabled       bool              `json:"circuit_breaker_enabled"`
	MaxSubagentWorkers          int               `json:"max_subagent_workers"`
	EscalateShellBuiltins       bool              `json:"escalate_shell_builtins"`
	FailClosedOnError           bool              `json:"fail_closed_on_error"`
}

// ToolchainPolicies aggregates policies across all 8 public bonjoski sovereign tools.
type ToolchainPolicies struct {
	Airlock    AirlockConfig    `json:"airlock"`
	Aegisbox   AegisboxConfig   `json:"aegisbox"`
	Argus      ArgusConfig      `json:"argus"`
	Locksmith  LocksmithConfig  `json:"locksmith"`
	Conjoiner  ConjoinerConfig  `json:"conjoiner"`
	Soulcaster SoulcasterConfig `json:"soulcaster"`
	Bomhound   BomhoundConfig   `json:"bomhound"`
	Fabrial    FabrialConfig    `json:"fabrial"`
}

// DefaultToolchainPolicies produces hardened, production-grade defaults for all ecosystem tools.
func DefaultToolchainPolicies() ToolchainPolicies {
	return ToolchainPolicies{
		Airlock: AirlockConfig{
			BlockedSyscalls:     []string{"ptrace", "process_vm_writev", "reboot", "sys_chroot", "setuid", "setgid", "kexec_load", "mount"},
			RestrictedPaths:     []string{"~/.ssh", "~/.aws", "~/.gnupg", "~/.kube/config", "~/.docker/config.json", "/etc/shadow", "~/Library/Keychains"},
			AllowedWorktreeDirs: []string{"."},
			BlockLoopbackNet:    true,
			DenyNetworkEgress:   false,
			MaxStartupMs:        15,
			ProfileMode:         "strict",
			StripEnvVars:        []string{"LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "LD_LIBRARY_PATH"},
		},
		Aegisbox: AegisboxConfig{
			MaxMemoryMB:       2048,
			MaxVCPUs:          2,
			TimeoutSeconds:    300,
			EphemeralCOW:      true,
			NetworkIsolation:  "airgapped",
			PinnedDNSDomains:  []string{"github.com", "api.github.com", "registry.npmjs.org", "pypi.org"},
			PrewarmPoolSize:   2,
			VsockCIDBase:      2,
			AllowHostApproval: true,
		},
		Argus: ArgusConfig{
			AllowedRegistries: []string{
				"https://registry.npmjs.org",
				"https://pypi.org/simple",
				"https://crates.io",
				"https://proxy.golang.org",
			},
			BlockedRegistries: []string{
				"untrusted-registry.io",
				"internal-mirror.xyz",
			},
			AllowedInternalScopes: []string{
				"@bonjo/*",
				"@bonjoski/*",
			},
			StrictSlopsquatting:      true,
			MaxLevenshteinDistance:   2,
			MinPackageAgeHours:       72,
			QuarryEngineEnabled:      true,
			MinQuarryReputationScore: 70,
			KillswitchBusActive:      true,
			ActionOnBreach:           "SIGKILL",
			SupportedPackageManagers: []string{"npm", "pip", "cargo", "go", "rubygems", "composer"},
		},
		Locksmith: LocksmithConfig{
			BiometricRequired:            true,
			BiometricAmortizationSeconds: 300,
			MaxLeaseDurationMinutes:      15,
			DPoPProofEnforced:            true,
			InMemorySlicingEnabled:       true,
			CertIssuanceEnabled:          true,
			AllowedCertDomains: []string{
				"*.bonjo.dev",
				"localhost",
				"127.0.0.1",
				"*.internal",
			},
			MaxCertTTLHours: 24,
			AllowedKeyAlgorithms: []string{
				"ML-DSA-87",
				"ECDSA_P384",
				"Ed25519",
				"ECDSA_P256",
			},
			SPIFFEAuthorityDomain: "bonjo.dev",
			AllowedSPIFFEIDPatterns: []string{
				"spiffe://bonjo.dev/agent/*",
				"spiffe://bonjo.dev/workload/*",
			},
			MaxBurstSVIDsPerSec: 32,
			MCPEnabled:          true,
			AllowedMCPTools:     []string{"get_secret", "list_secrets"},
			DisallowedSecretPrefixes: []string{
				"ROOT_",
				"PROD_MASTER_",
			},
		},
		Conjoiner: ConjoinerConfig{
			NISTTenetsEnforced:   true,
			AllowedMCPTools:      []string{"read_file", "git_status", "run_command"},
			MonotonicAttenuation: true,
			MaxTokenTTLSeconds:   30,
			DPoPRequired:         true,
			MaxDelegationDepth:   3,
			InstantRevocationBus: true,
			AllowedTargetAudiences: []string{
				"https://api.bonjo.dev",
				"fabrial-control-plane",
			},
		},
		Soulcaster: SoulcasterConfig{
			SLSALevel:                "SLSA_BUILD_LEVEL_3",
			InTotoProvenance:         true,
			TOCTOUDefenseEnabled:     true,
			HermeticNetworkIsolation: true,
			StripHostPaths:           true,
			AllowedCompilers: []string{
				"/usr/local/go/bin/go",
				"/usr/bin/go",
				"/usr/bin/clang",
				"/usr/bin/cargo",
			},
		},
		Bomhound: BomhoundConfig{
			RequireCopyrightNotice:   true,
			StrictLicenseAttribution: true,
			DisallowedLicenses: []string{
				"AGPL-3.0-only",
				"GPL-3.0-only",
				"SSPL-1.0",
			},
			ResolveVanityDomains: true,
			OfflineLicenseCache:  true,
			MaxRedirectHops:      3,
		},
		Fabrial: FabrialConfig{
			DefaultTier: "airlock",
			RequiredTiers: map[string]string{
				"npm install":  "aegisbox",
				"pip install":  "aegisbox",
				"cargo build":  "aegisbox",
				"docker build": "aegisbox",
				"git":          "airlock",
			},
			BiometricPreflightAmortized: true,
			CircuitBreakerEnabled:       true,
			MaxSubagentWorkers:          8,
			EscalateShellBuiltins:       true,
			FailClosedOnError:           true,
		},
	}
}

// PolicyRule defines specific constraints enforced by the local client sandbox.
type PolicyRule struct {
	AllowedTools     []string                   `json:"allowed_tools"`
	BlockedSyscalls  []string                   `json:"blocked_syscalls"`
	RestrictedPaths  []string                   `json:"restricted_paths"`
	RequiredTiers    map[string]string          `json:"required_tiers"`     // command prefix -> "airlock" | "aegisbox"
	BlockLoopbackNet bool                       `json:"block_loopback_net"` // Block localhost/127.0.0.1 against CVE-2026-25253
	// Policies holds opaque per-tool JSON policy blocks validated out-of-band via EPVP v1.
	Policies         map[string]json.RawMessage `json:"policies,omitempty"`
	// Deprecated: prefer opaque Policies map[string]json.RawMessage (EPVP v1).
	Tools    ToolchainPolicies `json:"tools"`
	rawTools json.RawMessage   `json:"-"`
}

// UnmarshalJSON preserves the exact JSON object for `tools` so signed bundles containing
// opaque tool entries verify identically without schema coupling.
func (r *PolicyRule) UnmarshalJSON(data []byte) error {
	type policyRuleAlias PolicyRule
	var alias policyRuleAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*r = PolicyRule(alias)
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err == nil {
		if rawTools, ok := rawMap["tools"]; ok && len(bytes.TrimSpace(rawTools)) > 0 {
			var buf bytes.Buffer
			if json.Compact(&buf, rawTools) == nil {
				r.rawTools = json.RawMessage(buf.Bytes())
			}
		}
	}
	return nil
}

// MarshalJSON preserves raw `tools` JSON when decoded from a signed bundle.
func (r PolicyRule) MarshalJSON() ([]byte, error) {
	if len(r.rawTools) == 0 {
		type policyRuleAlias PolicyRule
		return json.Marshal(policyRuleAlias(r))
	}
	type policyRuleWithRawTools struct {
		AllowedTools     []string                   `json:"allowed_tools"`
		BlockedSyscalls  []string                   `json:"blocked_syscalls"`
		RestrictedPaths  []string                   `json:"restricted_paths"`
		RequiredTiers    map[string]string          `json:"required_tiers"`
		BlockLoopbackNet bool                       `json:"block_loopback_net"`
		Policies         map[string]json.RawMessage `json:"policies,omitempty"`
		Tools            json.RawMessage            `json:"tools"`
	}
	return json.Marshal(policyRuleWithRawTools{
		AllowedTools:     r.AllowedTools,
		BlockedSyscalls:  r.BlockedSyscalls,
		RestrictedPaths:  r.RestrictedPaths,
		RequiredTiers:    r.RequiredTiers,
		BlockLoopbackNet: r.BlockLoopbackNet,
		Policies:         r.Policies,
		Tools:            r.rawTools,
	})
}

// PolicyBundle represents an immutable, signed organizational policy package.
type PolicyBundle struct {
	TenantID        string                     `json:"tenant_id"`
	Version         int64                      `json:"version"`
	CreatedAt       time.Time                  `json:"created_at"`
	ValidUntil      time.Time                  `json:"valid_until"`
	Rule            PolicyRule                 `json:"rule"`
	// Policies carries opaque tool-owned JSON policy blocks (EPVP v1).
	Policies        map[string]json.RawMessage `json:"policies,omitempty"`
	// Deprecated: prefer opaque Policies map[string]json.RawMessage (EPVP v1).
	Toolchain       *ToolchainPolicies         `json:"toolchain,omitempty"`
	rawToolchain    json.RawMessage            `json:"-"`
	SignerPublicKey []byte                     `json:"signer_public_key"`
	Signature       []byte                     `json:"signature,omitempty"`
}

// UnmarshalJSON preserves the exact JSON object for `toolchain` when present in a signed bundle.
func (p *PolicyBundle) UnmarshalJSON(data []byte) error {
	type policyBundleAlias PolicyBundle
	var alias policyBundleAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*p = PolicyBundle(alias)
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawMap); err == nil {
		if rawTC, ok := rawMap["toolchain"]; ok && len(bytes.TrimSpace(rawTC)) > 0 && string(bytes.TrimSpace(rawTC)) != "null" {
			var buf bytes.Buffer
			if json.Compact(&buf, rawTC) == nil {
				p.rawToolchain = json.RawMessage(buf.Bytes())
			}
		}
	}
	return nil
}

// MarshalJSON preserves raw `toolchain` JSON when decoded from a signed bundle.
func (p PolicyBundle) MarshalJSON() ([]byte, error) {
	if len(p.rawToolchain) == 0 {
		type policyBundleAlias PolicyBundle
		return json.Marshal(policyBundleAlias(p))
	}
	type policyBundleWithRawToolchain struct {
		TenantID        string                     `json:"tenant_id"`
		Version         int64                      `json:"version"`
		CreatedAt       time.Time                  `json:"created_at"`
		ValidUntil      time.Time                  `json:"valid_until"`
		Rule            PolicyRule                 `json:"rule"`
		Policies        map[string]json.RawMessage `json:"policies,omitempty"`
		Toolchain       json.RawMessage            `json:"toolchain,omitempty"`
		SignerPublicKey []byte                     `json:"signer_public_key"`
		Signature       []byte                     `json:"signature,omitempty"`
	}
	return json.Marshal(policyBundleWithRawToolchain{
		TenantID:        p.TenantID,
		Version:         p.Version,
		CreatedAt:       p.CreatedAt,
		ValidUntil:      p.ValidUntil,
		Rule:            p.Rule,
		Policies:        p.Policies,
		Toolchain:       p.rawToolchain,
		SignerPublicKey: p.SignerPublicKey,
		Signature:       p.Signature,
	})
}

// EffectivePolicies returns the bundle's opaque per-tool JSON policy blocks.
// If the bundle uses the v2 Policies map (top-level or inside Rule), it is returned directly;
// otherwise legacy ToolchainPolicies are projected into opaque JSON blocks for backward compatibility.
func (p *PolicyBundle) EffectivePolicies() (map[string]json.RawMessage, error) {
	if p == nil {
		return nil, nil
	}
	if len(p.Policies) > 0 {
		out := make(map[string]json.RawMessage, len(p.Policies))
		for k, v := range p.Policies {
			out[k] = v
		}
		return out, nil
	}
	if len(p.Rule.Policies) > 0 {
		out := make(map[string]json.RawMessage, len(p.Rule.Policies))
		for k, v := range p.Rule.Policies {
			out[k] = v
		}
		return out, nil
	}
	var src *ToolchainPolicies
	if p.Toolchain != nil {
		src = p.Toolchain
	} else if hasSignedRuleToolchain(p.Rule.Tools) {
		t := p.Rule.Tools
		src = &t
	}
	if src == nil {
		return nil, nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		return nil, err
	}
	var projected map[string]json.RawMessage
	if err := json.Unmarshal(raw, &projected); err != nil {
		return nil, err
	}
	return projected, nil
}

const (
	mldsa87PubKeySize = 2592
	mldsa87SigSize    = 4627
)

func canonicalizePolicyMap(m map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	if m == nil {
		return nil, nil
	}
	out := make(map[string]json.RawMessage, len(m))
	for k, raw := range m {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			out[k] = raw
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("canonicalize policy %q: %w", k, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, fmt.Errorf("canonicalize policy %q: trailing JSON data", k)
		}
		canon, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("canonicalize policy %q: %w", k, err)
		}
		out[k] = canon
	}
	return out, nil
}

func canonicalDigest(bundle *PolicyBundle) ([]byte, error) {
	clone := *bundle
	clone.Signature = nil
	clone.CreatedAt = clone.CreatedAt.UTC().Truncate(time.Second)
	clone.ValidUntil = clone.ValidUntil.UTC().Truncate(time.Second)

	if clone.Policies != nil {
		canon, err := canonicalizePolicyMap(clone.Policies)
		if err != nil {
			return nil, err
		}
		clone.Policies = canon
	}
	if clone.Rule.Policies != nil {
		canon, err := canonicalizePolicyMap(clone.Rule.Policies)
		if err != nil {
			return nil, err
		}
		clone.Rule.Policies = canon
	}

	data, err := json.Marshal(clone)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal policy bundle: %w", err)
	}

	hash := sha512.Sum512(data)
	return hash[:], nil
}

// Sign compiles the canonical SHA-512 digest and signs it with the tenant's ML-DSA-87 private key.
func (p *PolicyBundle) Sign(privateKey *mldsa.PrivateKey) error {
	if privateKey == nil || privateKey.PublicKey().Parameters() != mldsa.MLDSA87() {
		return ErrMissingKey
	}

	p.rawToolchain = nil
	p.Rule.rawTools = nil
	p.CreatedAt = p.CreatedAt.UTC().Truncate(time.Second)
	p.ValidUntil = p.ValidUntil.UTC().Truncate(time.Second)

	p.SignerPublicKey = privateKey.PublicKey().Bytes()

	digest, err := canonicalDigest(p)
	if err != nil {
		return err
	}

	sig, err := privateKey.Sign(nil, digest, nil)
	if err != nil {
		return fmt.Errorf("policy: ML-DSA-87 sign failed: %w", err)
	}
	p.Signature = sig
	return nil
}

// Verify checks the cryptographic ML-DSA-87 signature against the bundle contents.
func (p *PolicyBundle) Verify() (bool, error) {
	if len(p.Signature) != mldsa87SigSize || len(p.SignerPublicKey) != mldsa87PubKeySize {
		return false, ErrInvalidPolicyStructure
	}

	pubKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), p.SignerPublicKey)
	if err != nil {
		return false, ErrInvalidPolicyStructure
	}

	digest, err := canonicalDigest(p)
	if err != nil {
		return false, err
	}

	if err := mldsa.Verify(pubKey, digest, p.Signature, nil); err != nil {
		return false, ErrSignatureVerificationFailed
	}

	return true, nil
}

// VerifyWithTrustedKeys verifies the ML-DSA-87 signature of the bundle AND enforces that
// SignerPublicKey matches one of trustedKeys (when at least one trusted key is supplied).
func (p *PolicyBundle) VerifyWithTrustedKeys(trustedKeys ...*mldsa.PublicKey) (bool, error) {
	valid, err := p.Verify()
	if err != nil || !valid {
		return false, err
	}

	if len(trustedKeys) == 0 {
		return true, nil
	}

	for _, trusted := range trustedKeys {
		if trusted != nil && trusted.Parameters() == mldsa.MLDSA87() &&
			subtle.ConstantTimeCompare(p.SignerPublicKey, trusted.Bytes()) == 1 {
			return true, nil
		}
	}

	return false, ErrUntrustedSigner
}

// ParseAuthorityPublicKeys parses comma-separated hex or base64 ML-DSA-87 public keys.
func ParseAuthorityPublicKeys(raw string) ([]*mldsa.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	parts := strings.Split(trimmed, ",")
	keys := make([]*mldsa.PublicKey, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if decoded, err := hex.DecodeString(token); err == nil && len(decoded) == mldsa87PubKeySize {
			if pk, pkErr := mldsa.NewPublicKey(mldsa.MLDSA87(), decoded); pkErr == nil {
				keys = append(keys, pk)
				continue
			}
		}
		if decoded, err := base64.StdEncoding.DecodeString(token); err == nil && len(decoded) == mldsa87PubKeySize {
			if pk, pkErr := mldsa.NewPublicKey(mldsa.MLDSA87(), decoded); pkErr == nil {
				keys = append(keys, pk)
				continue
			}
		}
		if decoded, err := base64.RawStdEncoding.DecodeString(token); err == nil && len(decoded) == mldsa87PubKeySize {
			if pk, pkErr := mldsa.NewPublicKey(mldsa.MLDSA87(), decoded); pkErr == nil {
				keys = append(keys, pk)
				continue
			}
		}
		return nil, fmt.Errorf("%w: malformed ML-DSA-87 authority public key", ErrMissingKey)
	}

	if len(keys) == 0 {
		return nil, ErrMissingKey
	}
	return keys, nil
}

// IsExpired checks whether the bundle has exceeded its ValidUntil TTL.
func (p *PolicyBundle) IsExpired(at time.Time) bool {
	return at.After(p.ValidUntil)
}

// PolicyCache holds the cached policy bundle and toolchain policies on disk.
type PolicyCache struct {
	Bundle    *PolicyBundle      `json:"bundle"`
	Toolchain *ToolchainPolicies `json:"toolchain"`
	CachedAt  time.Time          `json:"cached_at"`
}

// GetFabrialPolicyPath returns the canonical path to ~/.fabrial/policy_cache.json.
func GetFabrialPolicyPath() string {
	if p := os.Getenv("FABRIAL_POLICY_FILE"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "fabrial-policy-cache.json")
	}
	return filepath.Join(home, ".fabrial", "policy_cache.json")
}

func resolvePinnedAuthorityKeys(prevCache *PolicyCache) ([]*mldsa.PublicKey, error) {
	if envPub := strings.TrimSpace(os.Getenv("FABRIAL_AUTHORITY_PUBKEY")); envPub != "" {
		return ParseAuthorityPublicKeys(envPub)
	}

	if auth, err := LoadFabrialAuth(); err == nil && auth != nil && strings.TrimSpace(auth.AuthorityPublicKey) != "" {
		return ParseAuthorityPublicKeys(auth.AuthorityPublicKey)
	}

	// TOFU authority key pinning across refreshes for the same tenant when a verified cache exists.
	if prevCache != nil && prevCache.Bundle != nil && len(prevCache.Bundle.SignerPublicKey) == mldsa87PubKeySize {
		if ok, err := prevCache.Bundle.Verify(); err == nil && ok {
			if pk, pkErr := mldsa.NewPublicKey(mldsa.MLDSA87(), prevCache.Bundle.SignerPublicKey); pkErr == nil {
				return []*mldsa.PublicKey{pk}, nil
			}
		}
	}

	return nil, nil
}

func hasSignedRuleToolchain(t ToolchainPolicies) bool {
	return len(t.Airlock.BlockedSyscalls) > 0 ||
		len(t.Airlock.RestrictedPaths) > 0 ||
		len(t.Argus.AllowedRegistries) > 0 ||
		t.Fabrial.DefaultTier != "" ||
		t.Soulcaster.SLSALevel != ""
}

// PullAndVerifyPolicy pulls the latest signed PolicyBundle and ToolchainPolicies from the Fabrial control plane.
// It cryptographically verifies the ML-DSA-87 signature, pinned authority key, TenantID binding, expiration,
// and anti-rollback monotonicity before persisting to disk.
func PullAndVerifyPolicy(serverURL, token, tenantID string, insecure bool) (*PolicyBundle, *ToolchainPolicies, error) {
	tr := &http.Transport{
		TLSClientConfig: NewTLSConfig(insecure),
	}
	httpClient := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}

	var prevCache *PolicyCache
	if existingData, err := os.ReadFile(GetFabrialPolicyPath()); err == nil {
		var parsed PolicyCache
		if json.Unmarshal(existingData, &parsed) == nil && parsed.Bundle != nil {
			if tenantID == "" || parsed.Bundle.TenantID == tenantID {
				prevCache = &parsed
			}
		}
	}

	trustedKeys, err := resolvePinnedAuthorityKeys(prevCache)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}

	// 1. Fetch PolicyBundle
	escapedTenant := url.QueryEscape(tenantID)
	bundleReq, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/policy?tenant_id=%s", strings.TrimRight(serverURL, "/"), escapedTenant), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build policy bundle request: %w", err)
	}
	if token != "" {
		bundleReq.Header.Set("Authorization", "Bearer "+token)
	}
	if tenantID != "" {
		bundleReq.Header.Set("X-Tenant-ID", tenantID)
	}

	bundleResp, err := httpClient.Do(bundleReq)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch policy bundle: %w", err)
	}
	defer bundleResp.Body.Close()

	if bundleResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(bundleResp.Body, 64<<10))
		return nil, nil, fmt.Errorf("control plane returned status %d: %s", bundleResp.StatusCode, string(body))
	}

	var bundle PolicyBundle
	if err := json.NewDecoder(io.LimitReader(bundleResp.Body, maxPolicyHTTPBytes)).Decode(&bundle); err != nil {
		return nil, nil, fmt.Errorf("invalid policy bundle response json: %w", err)
	}

	// Enforce strict tenant match
	if tenantID != "" && bundle.TenantID != tenantID {
		return nil, nil, fmt.Errorf("%w: expected %q, got %q", ErrTenantMismatch, tenantID, bundle.TenantID)
	}

	// Reject expired bundles on pull
	if bundle.IsExpired(time.Now()) {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, ErrPolicyExpired)
	}

	// Cryptographic signature & pinned authority key verification
	valid, err := bundle.VerifyWithTrustedKeys(trustedKeys...)
	if err != nil || !valid {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}

	// Anti-rollback check against previously cached policy for the same tenant.
	// Preserve the monotonic Version/CreatedAt floor even across Ed25519 -> ML-DSA-87 cache upgrades
	// so upgrading authority keys cannot silently reset anti-rollback protection.
	if prevCache != nil && prevCache.Bundle != nil && prevCache.Bundle.TenantID == bundle.TenantID {
		prevTrusted := false
		if ok, verifyErr := prevCache.Bundle.Verify(); verifyErr == nil && ok {
			prevTrusted = true
		} else if len(prevCache.Bundle.SignerPublicKey) == 32 && len(prevCache.Bundle.Signature) == 64 && prevCache.Bundle.Version > 0 {
			// Legacy v0.7.x Ed25519 cached bundle: still preserve monotonic version/timestamp floor.
			prevTrusted = true
		}
		if prevTrusted {
			if bundle.Version < prevCache.Bundle.Version || bundle.CreatedAt.Before(prevCache.Bundle.CreatedAt) {
				return nil, nil, fmt.Errorf("%w: incoming version=%d (created %s) < cached version=%d (created %s)",
					ErrPolicyRollback,
					bundle.Version, bundle.CreatedAt.UTC().Format(time.RFC3339),
					prevCache.Bundle.Version, prevCache.Bundle.CreatedAt.UTC().Format(time.RFC3339))
			}
		}
	}

	// 2. Resolve ToolchainPolicies
	var toolchain ToolchainPolicies
	switch {
	case bundle.Toolchain != nil:
		toolchain = *bundle.Toolchain
	case hasSignedRuleToolchain(bundle.Rule.Tools):
		toolchain = bundle.Rule.Tools
	default:
		toolsReq, reqErr := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/policy/tools?tenant_id=%s", strings.TrimRight(serverURL, "/"), escapedTenant), nil)
		if reqErr != nil {
			return nil, nil, fmt.Errorf("failed to build tools policy request: %w", reqErr)
		}
		if token != "" {
			toolsReq.Header.Set("Authorization", "Bearer "+token)
		}
		if tenantID != "" {
			toolsReq.Header.Set("X-Tenant-ID", tenantID)
		}

		toolsResp, doErr := httpClient.Do(toolsReq)
		if doErr != nil {
			return nil, nil, fmt.Errorf("failed to fetch toolchain policies: %w", doErr)
		}
		defer toolsResp.Body.Close()

		if toolsResp.StatusCode == http.StatusOK {
			if decErr := json.NewDecoder(io.LimitReader(toolsResp.Body, maxPolicyHTTPBytes)).Decode(&toolchain); decErr != nil {
				toolchain = DefaultToolchainPolicies()
			}
		} else {
			toolchain = DefaultToolchainPolicies()
		}
	}

	// Pin authority key into FabrialAuthContext on disk (TOFU) if session file exists without a pinned key.
	if authPath := GetFabrialAuthPath(); authPath != "" {
		if rawAuth, readErr := os.ReadFile(authPath); readErr == nil {
			var diskAuth FabrialAuthContext
			if json.Unmarshal(rawAuth, &diskAuth) == nil && diskAuth.IsValid() && strings.TrimSpace(diskAuth.AuthorityPublicKey) == "" && diskAuth.TenantID == bundle.TenantID {
				diskAuth.AuthorityPublicKey = hex.EncodeToString(bundle.SignerPublicKey)
				if saveErr := SaveFabrialAuth(&diskAuth); saveErr != nil {
					return nil, nil, fmt.Errorf("failed to pin authority key in auth context: %w", saveErr)
				}
			}
		}
	}

	// 3. Atomically persist to disk cache
	cache := PolicyCache{
		Bundle:    &bundle,
		Toolchain: &toolchain,
		CachedAt:  time.Now().UTC(),
	}

	if err := SavePolicyCache(&cache); err != nil {
		return &bundle, &toolchain, fmt.Errorf("failed to persist policy cache: %w", err)
	}

	return &bundle, &toolchain, nil
}

// SavePolicyCache atomically writes the verified policy cache to disk with 0600 permissions.
func SavePolicyCache(cache *PolicyCache) error {
	if cache == nil || cache.Bundle == nil {
		return errors.New("cannot save nil policy cache")
	}
	data, err := json.MarshalIndent(cache, "", "  ")
	if err != nil {
		return err
	}

	return writeAtomic0600(GetFabrialPolicyPath(), data)
}

// CacheVerifyStatus classifies the state of ~/.fabrial/policy_cache.json and enrollment context.
type CacheVerifyStatus string

const (
	CacheStatusStandalone      CacheVerifyStatus = "standalone"
	CacheStatusVerified        CacheVerifyStatus = "verified"
	CacheStatusMissingEnrolled CacheVerifyStatus = "missing_enrolled"
	CacheStatusSymlink         CacheVerifyStatus = "symlink"
	CacheStatusUnpinned        CacheVerifyStatus = "unpinned"
	CacheStatusUntrusted       CacheVerifyStatus = "untrusted"
	CacheStatusExpired         CacheVerifyStatus = "expired"
	CacheStatusTampered        CacheVerifyStatus = "tampered"
	CacheStatusCorrupt         CacheVerifyStatus = "corrupt"
)

// CachedPolicyReport captures the fail-closed verification outcome and provenance for policy_cache.json.
type CachedPolicyReport struct {
	Status          CacheVerifyStatus
	PolicyPath      string
	AuthPath        string
	AuthorityPinned bool
	PinSource       string // "FABRIAL_AUTHORITY_PUBKEY" | "auth_file" | ""
	Bundle          *PolicyBundle
	Toolchain       *ToolchainPolicies
	Err             error
}

func readRegularFileConfined(path string, maxBytes int64) ([]byte, bool, error) {
	clean := filepath.Clean(path)
	lfi, err := os.Lstat(clean)
	if err != nil {
		return nil, false, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%w: %s", ErrPolicyCacheSymlink, filepath.Base(clean))
	}
	if lfi.Size() > maxBytes {
		return nil, false, fmt.Errorf("%w: file %s exceeds %d byte cap", ErrInvalidPolicyStructure, filepath.Base(clean), maxBytes)
	}
	absPath, err := filepath.Abs(clean)
	if err != nil {
		return nil, false, err
	}
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(absPath))
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fdInfo, err := f.Stat()
	if err != nil || !fdInfo.Mode().IsRegular() || fdInfo.Size() > maxBytes {
		return nil, false, fmt.Errorf("%w: post-open verification failed for %s", ErrInvalidPolicyStructure, filepath.Base(clean))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return nil, false, fmt.Errorf("%w: file %s exceeds %d byte cap", ErrInvalidPolicyStructure, filepath.Base(clean), maxBytes)
	}
	return data, false, nil
}

// InspectAndLoadCachedPolicy evaluates FABRIAL_POLICY_FILE and FABRIAL_AUTH_FILE fail-closed:
//   - If neither exists: returns CacheStatusStandalone (standalone OSS workflow).
//   - If FABRIAL_AUTH_FILE exists without policy_cache.json: fails closed with CacheStatusMissingEnrolled.
//   - If policy_cache.json exists (including symlinks): requires regular non-symlink file, pinned authority
//     key (FABRIAL_AUTHORITY_PUBKEY or FABRIAL_AUTH_FILE AuthorityPublicKey), valid ML-DSA-87 signature,
//     trusted signer match, and unexpired ValidUntil.
func InspectAndLoadCachedPolicy() CachedPolicyReport {
	policyPath := filepath.Clean(GetFabrialPolicyPath())
	authPath := filepath.Clean(GetFabrialAuthPath())
	rep := CachedPolicyReport{
		PolicyPath: policyPath,
		AuthPath:   authPath,
	}

	_, authErr := os.Lstat(authPath)
	authExists := authErr == nil
	if authErr != nil && !os.IsNotExist(authErr) {
		rep.Status = CacheStatusCorrupt
		rep.Err = fmt.Errorf("%w: cannot stat auth file: %v", ErrInvalidPolicyStructure, authErr)
		return rep
	}
	var diskAuth *FabrialAuthContext
	if authExists {
		rawAuth, isSym, readErr := readRegularFileConfined(authPath, maxPolicyHTTPBytes)
		if isSym {
			rep.Status = CacheStatusSymlink
			rep.Err = fmt.Errorf("%w: refusing symlink or non-regular auth file", ErrPolicyCacheSymlink)
			return rep
		}
		if readErr != nil {
			rep.Status = CacheStatusCorrupt
			rep.Err = fmt.Errorf("%w: unreadable auth file: %v", ErrInvalidPolicyStructure, readErr)
			return rep
		}
		var parsedAuth FabrialAuthContext
		if jErr := json.Unmarshal(rawAuth, &parsedAuth); jErr != nil {
			rep.Status = CacheStatusCorrupt
			rep.Err = fmt.Errorf("%w: malformed auth file JSON", ErrInvalidPolicyStructure)
			return rep
		}
		diskAuth = &parsedAuth
	}

	_, polErr := os.Lstat(policyPath)
	if polErr != nil {
		if os.IsNotExist(polErr) {
			if authExists {
				rep.Status = CacheStatusMissingEnrolled
				rep.Err = ErrPolicyCacheMissing
				return rep
			}
			rep.Status = CacheStatusStandalone
			return rep
		}
		rep.Status = CacheStatusCorrupt
		rep.Err = fmt.Errorf("%w: cannot stat policy cache: %v", ErrInvalidPolicyStructure, polErr)
		return rep
	}

	data, isSym, readErr := readRegularFileConfined(policyPath, maxPolicyHTTPBytes)
	if isSym {
		rep.Status = CacheStatusSymlink
		rep.Err = fmt.Errorf("%w: refusing symlink policy cache", ErrSignatureInvalid)
		return rep
	}
	if readErr != nil {
		rep.Status = CacheStatusCorrupt
		rep.Err = readErr
		return rep
	}

	var cache PolicyCache
	if err := json.Unmarshal(data, &cache); err != nil {
		rep.Status = CacheStatusCorrupt
		rep.Err = fmt.Errorf("%w: malformed policy cache JSON", ErrInvalidPolicyStructure)
		return rep
	}
	if cache.Bundle == nil {
		rep.Status = CacheStatusCorrupt
		rep.Err = fmt.Errorf("%w: policy cache has nil bundle", ErrInvalidPolicyStructure)
		return rep
	}

	var trustedKeys []*mldsa.PublicKey
	if envPub := strings.TrimSpace(os.Getenv("FABRIAL_AUTHORITY_PUBKEY")); envPub != "" {
		keys, err := ParseAuthorityPublicKeys(envPub)
		if err != nil {
			rep.Status = CacheStatusUnpinned
			rep.Err = fmt.Errorf("%w: %w", ErrAuthorityKeyUnpinned, err)
			return rep
		}
		trustedKeys = keys
		rep.AuthorityPinned = true
		rep.PinSource = "FABRIAL_AUTHORITY_PUBKEY"
	} else if diskAuth != nil && strings.TrimSpace(diskAuth.AuthorityPublicKey) != "" {
		keys, err := ParseAuthorityPublicKeys(diskAuth.AuthorityPublicKey)
		if err != nil {
			rep.Status = CacheStatusUnpinned
			rep.Err = fmt.Errorf("%w: %w", ErrAuthorityKeyUnpinned, err)
			return rep
		}
		trustedKeys = keys
		rep.AuthorityPinned = true
		rep.PinSource = "auth_file"
	}

	if len(trustedKeys) == 0 {
		rep.Status = CacheStatusUnpinned
		rep.Err = ErrAuthorityKeyUnpinned
		return rep
	}

	valid, err := cache.Bundle.VerifyWithTrustedKeys(trustedKeys...)
	if err != nil || !valid {
		if errors.Is(err, ErrUntrustedSigner) {
			rep.Status = CacheStatusUntrusted
			rep.Err = fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
			return rep
		}
		rep.Status = CacheStatusTampered
		rep.Err = fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
		return rep
	}

	if cache.Bundle.IsExpired(time.Now()) {
		rep.Status = CacheStatusExpired
		rep.Err = fmt.Errorf("%w: %w", ErrSignatureInvalid, ErrPolicyExpired)
		return rep
	}

	switch {
	case cache.Bundle.Toolchain != nil:
		tc := *cache.Bundle.Toolchain
		cache.Toolchain = &tc
	case hasSignedRuleToolchain(cache.Bundle.Rule.Tools):
		tc := cache.Bundle.Rule.Tools
		cache.Toolchain = &tc
	}

	rep.Status = CacheStatusVerified
	rep.Bundle = cache.Bundle
	rep.Toolchain = cache.Toolchain
	return rep
}

// LoadCachedPolicy loads and verifies the locally cached policy bundle against a pinned authority key.
func LoadCachedPolicy() (*PolicyBundle, *ToolchainPolicies, error) {
	rep := InspectAndLoadCachedPolicy()
	if rep.Err != nil {
		return nil, nil, rep.Err
	}
	if rep.Status == CacheStatusStandalone {
		return nil, nil, os.ErrNotExist
	}
	return rep.Bundle, rep.Toolchain, nil
}
