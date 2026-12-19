// Package pillars implements 3-Layer Binary Provenance & Identity Verification
// (zero-execution Go debug/buildinfo module identity, filesystem/UID/symlink hygiene,
// and cryptographic SHA-256 digest pinning) for bonjoski ecosystem binaries.
package pillars

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/ux"
)

// Pillar identifies a public bonjoski ecosystem pillar binary subject to provenance verification.
type Pillar string

const (
	Airlock     Pillar = "airlock"
	Aegisbox    Pillar = "aegisbox"
	Argus       Pillar = "argus"
	Locksmith   Pillar = "locksmith"
	Conjoiner   Pillar = "conjoiner"
	Soulcaster  Pillar = "soulcaster"
	Bomhound    Pillar = "bomhound"
	Coppermind  Pillar = "coppermind"
	Tinmind     Pillar = "tinmind"
	Oathgate    Pillar = "oathgate"
	Ardent      Pillar = "ardent"
	Shadesmar   Pillar = "shadesmar"
	Dustbringer Pillar = "dustbringer"
	Fabrial     Pillar = "fabrial"
)

// DiscoveryState represents the resolved verification state of a pillar binary.
type DiscoveryState string

const (
	// StateAbsent indicates no verified binary is installed and it is not pinned/required by policy.
	StateAbsent DiscoveryState = "absent"
	// StateInstalled indicates a verified bonjoski executable passed Layers 1-3.
	StateInstalled DiscoveryState = "installed"
	// StateRequiredMissing indicates the binary is missing/invalid/tampered while pinned or required (fail-closed).
	StateRequiredMissing DiscoveryState = "required_missing"
)

// ExitCodeRequiredMissing is the fail-closed exit code returned when a required or pinned pillar
// is missing, unhealthy, or fails cryptographic digest verification (POSIX EACCES/ENOEXEC).
const ExitCodeRequiredMissing = 126

// LookupFunc resolves an executable name to an absolute canonical path or returns an error.
type LookupFunc func(name string) (string, error)

// Requirements captures explicit policy pinning constraints for ecosystem pillars.
type Requirements struct {
	StrictPillarPinning bool
	PillarDigests       map[string]string
}

// HasPolicyPin reports whether pillar p has an explicit SHA-256 digest pin in fabrial.yaml.
func (r Requirements) HasPolicyPin(p Pillar) bool {
	if len(r.PillarDigests) == 0 {
		return false
	}
	target := strings.ToLower(strings.TrimSpace(string(p)))
	for k := range r.PillarDigests {
		if strings.ToLower(strings.TrimSpace(k)) == target {
			return true
		}
	}
	return false
}

// Resolution captures the provenance verification result for a pillar.
type Resolution struct {
	Pillar     Pillar
	State      DiscoveryState
	BinaryPath string
	ModulePath string
	SHA512     string
	SHA256     string
	Required   bool
	Err        error
}

// IsVisible returns true if the pillar is installed or required-missing.
func (r Resolution) IsVisible() bool {
	return r.State == StateInstalled || r.State == StateRequiredMissing
}

// IsActive returns true only when a verified binary is installed and passes all checks (StateInstalled).
func (r Resolution) IsActive() bool {
	return r.State == StateInstalled
}

// DisplayName returns the canonical capitalized display name of the pillar.
func (p Pillar) DisplayName() string {
	switch Pillar(strings.ToLower(strings.TrimSpace(string(p)))) {
	case Airlock:
		return "Airlock"
	case Aegisbox:
		return "Aegisbox"
	case Argus:
		return "Argus"
	case Locksmith:
		return "Locksmith"
	case Conjoiner:
		return "Conjoiner"
	case Soulcaster:
		return "Soulcaster"
	case Bomhound:
		return "Bomhound"
	case Coppermind:
		return "Coppermind"
	case Tinmind:
		return "Tinmind"
	case Oathgate:
		return "Oathgate"
	case Ardent:
		return "Ardent"
	case Shadesmar:
		return "Shadesmar"
	case Dustbringer:
		return "Dustbringer"
	case Fabrial:
		return "Fabrial"
	default:
		return string(p)
	}
}

// IsKnownPillar reports whether name (case-insensitive) identifies a known public pillar.
func IsKnownPillar(name string) (Pillar, bool) {
	clean := strings.ToLower(strings.TrimSpace(name))
	if _, ok := KnownBinaryIdentity(clean); ok {
		return Pillar(clean), true
	}
	return "", false
}

// RequirementsFromPolicy extracts pillar pinning constraints from a parsed fabrial Policy.
func RequirementsFromPolicy(p *policy.Policy) Requirements {
	if p == nil {
		return Requirements{}
	}
	var digests map[string]string
	if len(p.PillarDigests) > 0 {
		digests = make(map[string]string, len(p.PillarDigests))
		for k, v := range p.PillarDigests {
			digests[k] = v
		}
	}
	return Requirements{
		StrictPillarPinning: p.StrictPillarPinning,
		PillarDigests:       digests,
	}
}

// LoadRequirements loads fabrial.yaml policy requirements starting from startDir (or explicitPath).
// If no fabrial.yaml exists, it returns zero-value Requirements.
func LoadRequirements(explicitPath, startDir string) (Requirements, error) {
	pol, _, err := policy.LoadPolicy(explicitPath, startDir)
	if err != nil {
		return Requirements{}, err
	}
	return RequirementsFromPolicy(pol), nil
}

// Resolver evaluates 3-layer binary provenance using an injectable executable lookup function
// and an optional local trust store path (defaulting to ~/.fabrial/trusted-pillars.json).
type Resolver struct {
	Lookup         LookupFunc
	TrustStorePath string
	// DisableTrustStore disables reading ~/.fabrial/trusted-pillars.json when true (e.g. isolated tests).
	DisableTrustStore bool
}

var (
	defaultLookupMu sync.RWMutex
	defaultLookupFn LookupFunc = DefaultLookup
)

// DefaultResolver returns a Resolver backed by the current package default LookupFunc.
func DefaultResolver() *Resolver {
	defaultLookupMu.RLock()
	fn := defaultLookupFn
	defaultLookupMu.RUnlock()
	if fn == nil {
		fn = DefaultLookup
	}
	return &Resolver{Lookup: fn}
}

// SetDefaultLookup overrides the package-level default lookup function (for deterministic
// downstream unit tests without mutating global PATH) and returns a restore closure.
func SetDefaultLookup(fn LookupFunc) func() {
	defaultLookupMu.Lock()
	prev := defaultLookupFn
	if fn == nil {
		defaultLookupFn = DefaultLookup
	} else {
		defaultLookupFn = fn
	}
	defaultLookupMu.Unlock()

	return func() {
		defaultLookupMu.Lock()
		defaultLookupFn = prev
		defaultLookupMu.Unlock()
	}
}

// StaticLookup returns a deterministic LookupFunc backed by an explicit name->path map.
// Intended strictly for downstream unit tests that mock installed/absent states without
// compiling real Go binaries; production discovery always uses DefaultLookup / LookupInPATH.
func StaticLookup(binaries map[string]string) LookupFunc {
	copied := make(map[string]string, len(binaries))
	for k, v := range binaries {
		copied[strings.ToLower(strings.TrimSpace(k))] = v
	}
	return func(name string) (string, error) {
		if p, ok := copied[strings.ToLower(strings.TrimSpace(name))]; ok && p != "" {
			return p, nil
		}
		return "", fmt.Errorf("%s binary not found", name)
	}
}

// LookupExecutable resolves a binary using the active default LookupFunc.
func LookupExecutable(name string) (string, error) {
	return DefaultResolver().lookup(name)
}

func (r *Resolver) lookup(name string) (string, error) {
	if r != nil && r.Lookup != nil {
		return r.Lookup(name)
	}
	defaultLookupMu.RLock()
	fn := defaultLookupFn
	defaultLookupMu.RUnlock()
	if fn == nil {
		fn = DefaultLookup
	}
	return fn(name)
}

func (r *Resolver) trustStorePath() string {
	if r != nil {
		if r.DisableTrustStore {
			return ""
		}
		if r.TrustStorePath != "" {
			return r.TrustStorePath
		}
	}
	return DefaultTrustStorePath()
}

// Resolve evaluates 3-layer binary provenance and cryptographic SHA-256 pinning for a pillar.
func (r *Resolver) Resolve(p Pillar, req Requirements) Resolution {
	required := req.HasPolicyPin(p)

	bin, err := r.lookup(string(p))
	if err == nil && bin != "" {
		// Layer 3: Verify SHA-256 cryptographic digest pin (when pinned or strict_pillar_pinning: true).
		digest, pinErr := VerifyPinnedDigest(p, bin, req, r.trustStorePath())
		if pinErr != nil {
			// If strict_pillar_pinning rejected an unpinned binary that is not explicitly pinned in policy,
			// treat it as StateAbsent unless required; ALWAYS fail closed on an explicit digest mismatch!
			var ffe *ux.FixForwardError
			isUnpinnedOnly := false
			if asFixForward(pinErr, &ffe) && ffe.Code == "FABRIAL_PILLAR_UNPINNED" {
				isUnpinnedOnly = true
			}
			if isUnpinnedOnly && !required {
				return Resolution{
					Pillar:   p,
					State:    StateAbsent,
					Required: false,
				}
			}
			res := Resolution{
				Pillar:     p,
				State:      StateRequiredMissing,
				BinaryPath: bin,
				Required:   true,
				Err:        pinErr,
			}
			if len(digest) == 128 {
				res.SHA512 = digest
			} else {
				res.SHA256 = digest
			}
			return res
		}

		modPath, _ := VerifyGoBuildInfo(bin, string(p))
		res := Resolution{
			Pillar:     p,
			State:      StateInstalled,
			BinaryPath: bin,
			ModulePath: modPath,
			Required:   required,
		}
		if len(digest) == 128 {
			res.SHA512 = digest
		} else {
			res.SHA256 = digest
		}
		return res
	}

	if required {
		return Resolution{
			Pillar:   p,
			State:    StateRequiredMissing,
			Required: true,
			Err:      NewRequiredMissingError(p, "pinned in fabrial.yaml pillar_digests"),
		}
	}

	return Resolution{
		Pillar:   p,
		State:    StateAbsent,
		Required: false,
	}
}

func asFixForward(err error, target **ux.FixForwardError) bool {
	if err == nil {
		return false
	}
	if ffe, ok := err.(*ux.FixForwardError); ok {
		*target = ffe
		return true
	}
	return false
}

// EnforceRequired verifies that all pillars pinned in fabrial.yaml pillar_digests (or installed
// while pinned in the local trust store) pass Layers 1-3 provenance and SHA-256 verification.
// Returns a *ux.FixForwardError with ExitCode 126 on any required-missing or digest-mismatch failure.
func (r *Resolver) EnforceRequired(req Requirements) error {
	// 1. Check every pillar explicitly pinned in fabrial.yaml pillar_digests (fail closed if missing or mismatched).
	if len(req.PillarDigests) > 0 {
		names := make([]string, 0, len(req.PillarDigests))
		for k := range req.PillarDigests {
			names = append(names, strings.ToLower(strings.TrimSpace(k)))
		}
		sort.Strings(names)
		for _, name := range names {
			if name == "" {
				continue
			}
			res := r.Resolve(Pillar(name), req)
			if res.Err != nil {
				return res.Err
			}
		}
	}

	// 2. Check any pillars pinned in the local trust store if their binary is present on PATH.
	if storePath := r.trustStorePath(); storePath != "" {
		ts, err := LoadTrustStore(storePath)
		if err != nil {
			return NewDigestMismatchError(Fabrial, storePath, err.Error())
		}
		if len(ts.Digests) > 0 {
			names := make([]string, 0, len(ts.Digests))
			for k := range ts.Digests {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, name := range names {
				p := Pillar(name)
				if req.HasPolicyPin(p) {
					continue // already verified above
				}
				if bin, err := r.lookup(name); err == nil && bin != "" {
					if _, pinErr := VerifyPinnedDigest(p, bin, req, storePath); pinErr != nil {
						return pinErr
					}
				}
			}
		}
	}

	return nil
}

// Resolve evaluates provenance using the default resolver.
func Resolve(p Pillar, req Requirements) Resolution {
	return DefaultResolver().Resolve(p, req)
}

// EnforceRequired checks all pinned pillars using the default resolver.
func EnforceRequired(req Requirements) error {
	return DefaultResolver().EnforceRequired(req)
}

// NewRequiredMissingError constructs a calm UB-CLI-v2 FixForwardError (exit 126) for a
// missing required or pinned pillar.
func NewRequiredMissingError(p Pillar, detail string) *ux.FixForwardError {
	name := p.DisplayName()
	bin := string(p)
	summary := fmt.Sprintf("Required pillar %s (%s) not found on trusted PATH", name, bin)
	if detail != "" {
		summary = fmt.Sprintf("%s (%s)", summary, detail)
	}
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_REQUIRED_PILLAR_MISSING",
		Summary:        summary,
		RemediationCmd: fmt.Sprintf("Install verified bonjoski %s on a trusted PATH directory (e.g. brew install bonjoski/tap/%s)", bin, bin),
		WhyOneLiner:    fmt.Sprintf("fabrial.yaml pins %s in pillar_digests, so Fabrial fails closed instead of silently downgrading protection.", name),
		DeepWhy:        fmt.Sprintf("When %s is pinned in fabrial.yaml pillar_digests, Fabrial enforces fail-closed execution (exit 126) if a verified bonjoski %s binary (matching Go buildinfo, filesystem/UID hygiene, and the pinned SHA-256 digest) is absent.", bin, bin),
		References:     []string{"README.md"},
		ExitCode:       ExitCodeRequiredMissing,
	}
}

// NewRequiredUnhealthyError constructs a calm UB-CLI-v2 FixForwardError (exit 126) for an
// unhealthy/offline required pillar.
func NewRequiredUnhealthyError(p Pillar, detail string) *ux.FixForwardError {
	name := p.DisplayName()
	bin := string(p)
	summary := fmt.Sprintf("Required pillar %s is unhealthy/offline", name)
	if detail != "" {
		summary = fmt.Sprintf("%s: %s", summary, detail)
	}
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_REQUIRED_PILLAR_UNHEALTHY",
		Summary:        summary,
		RemediationCmd: fmt.Sprintf("fabrial doctor --fix %s", bin),
		WhyOneLiner:    fmt.Sprintf("fabrial.yaml mandates %s; execution halts fail-closed until %s is healthy.", name, name),
		DeepWhy:        fmt.Sprintf("An offline or degraded required %s daemon is treated as a hard security boundary violation (exit 126) rather than silently bypassed.", name),
		References:     []string{"README.md"},
		ExitCode:       ExitCodeRequiredMissing,
	}
}

// LookupInPATH returns a LookupFunc that strictly searches only the absolute directories
// listed in pathEnv, enforcing Layer 1 (Go debug/buildinfo module identity) and Layer 2
// (regular executable, non-world-writable file & parent dir, UID ownership, canonical EvalSymlinks).
func LookupInPATH(pathEnv string) LookupFunc {
	return func(name string) (string, error) {
		if !isValidBinaryName(name) {
			return "", fmt.Errorf("invalid executable lookup name %q", name)
		}
		exts := executableExtensions()
		for _, dir := range filepath.SplitList(pathEnv) {
			if dir == "" || !filepath.IsAbs(dir) {
				continue
			}
			for _, ext := range exts {
				if resolved, _, ok := verifyExecutableWithProvenance(filepath.Join(dir, name+ext), name); ok {
					return resolved, nil
				}
			}
		}
		return "", fmt.Errorf("verified %s binary not found on trusted PATH", name)
	}
}

// DefaultLookup searches trusted Homebrew/system install prefixes FIRST (/opt/homebrew/bin,
// /usr/local/bin) before absolute PATH entries and fallback user bin directories, enforcing
// Layer 1 (Go buildinfo provenance) and Layer 2 (filesystem/UID/canonical-path hygiene).
//
// Searching Homebrew prefixes first prevents a poisoned user shell PATH from shadowing
// official Homebrew-installed bonjoski binaries.
func DefaultLookup(name string) (string, error) {
	if !isValidBinaryName(name) {
		return "", fmt.Errorf("invalid executable lookup name %q", name)
	}

	exts := executableExtensions()

	// 1. Trusted Homebrew / system install prefixes FIRST (defeats PATH shadowing).
	trustedPrefixes := []string{
		"/opt/homebrew/bin",
		"/usr/local/bin",
	}
	for _, dir := range trustedPrefixes {
		for _, ext := range exts {
			if resolved, _, ok := verifyExecutableWithProvenance(filepath.Join(dir, name+ext), name); ok {
				return resolved, nil
			}
		}
	}

	// 2. Absolute entries from PATH (every candidate still verified against Layers 1 & 2).
	if p, err := LookupInPATH(os.Getenv("PATH"))(name); err == nil {
		return p, nil
	}

	// 3. Remaining standard install locations.
	home, _ := os.UserHomeDir()
	fallbackDirs := []string{"/usr/bin", "/bin"}
	if home != "" {
		fallbackDirs = append(fallbackDirs,
			filepath.Join(home, ".local", "bin"),
			filepath.Join(home, "bin"),
			filepath.Join(home, "go", "bin"),
		)
	}
	for _, dir := range fallbackDirs {
		for _, ext := range exts {
			if resolved, _, ok := verifyExecutableWithProvenance(filepath.Join(dir, name+ext), name); ok {
				return resolved, nil
			}
		}
	}

	return "", fmt.Errorf("verified %s binary not found on trusted PATH or standard install directories", name)
}

func isValidBinaryName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsRune(name, filepath.Separator) || strings.ContainsAny(name, `/\`) {
		return false
	}
	if strings.Contains(name, "..") || strings.ContainsRune(name, '\x00') {
		return false
	}
	return true
}

func executableExtensions() []string {
	if runtime.GOOS == "windows" {
		return []string{".exe", ".bat", ".cmd", ""}
	}
	return []string{""}
}
