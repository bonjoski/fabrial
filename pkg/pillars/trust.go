package pillars

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/ux"
)

// TrustStoreVersion is the schema version for ~/.fabrial/trusted-pillars.json (v2 = CNSA 2.0 SHA-512).
const TrustStoreVersion = 2

// TrustStore persists user-pinned SHA-512 (or legacy transition SHA-256) binary digests for local pillars.
type TrustStore struct {
	Version   int               `json:"version"`
	UpdatedAt string            `json:"updated_at,omitempty"`
	Digests   map[string]string `json:"digests"`
}

// DefaultTrustStorePath returns ~/.fabrial/trusted-pillars.json.
func DefaultTrustStorePath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".fabrial", "trusted-pillars.json")
}

// ComputeFileSHA512 streams the contents of path and returns its lowercase hex SHA-512 digest.
func ComputeFileSHA512(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open binary %q for SHA-512 verification: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash binary %q: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeFileSHA256 streams the contents of path and returns its lowercase hex SHA-256 digest
// for backward-compatible verification of legacy v1 64-hex pins during transition.
func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open binary %q for SHA-256 verification: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	// cbom:ignore-non-crypto reason="backward-compatible v1 trusted-pillars.json pin verification alongside sha512"
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash binary %q: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeFileDualDigests streams path once and returns both SHA-512 and SHA-256 hex digests
// for mixed-algorithm AND verification when fabrial.yaml and trusted-pillars.json span v1/v2.
func ComputeFileDualDigests(path string) (sha512Hex string, sha256Hex string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", fmt.Errorf("open binary %q for dual digest verification: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	h512 := sha512.New()
	// cbom:ignore-non-crypto reason="backward-compatible mixed v1/v2 pin AND-verification alongside sha512"
	h256 := sha256.New()
	if _, err := io.Copy(io.MultiWriter(h512, h256), f); err != nil {
		return "", "", fmt.Errorf("hash binary %q: %w", path, err)
	}
	return hex.EncodeToString(h512.Sum(nil)), hex.EncodeToString(h256.Sum(nil)), nil
}

// IsValidSHA512Hex validates that s is a canonical 128-character lowercase hexadecimal SHA-512 digest.
func IsValidSHA512Hex(s string) bool {
	if len(s) != 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// IsValidSHA256Hex validates that s is a canonical 64-character lowercase hexadecimal SHA-256 digest.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// NormalizeSHA512 strips an optional "sha512:" prefix and lowercases the 128-hex digest.
func NormalizeSHA512(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "sha512:")
	if !IsValidSHA512Hex(clean) {
		return "", fmt.Errorf("invalid SHA-512 digest %q (expected 128 hex characters)", raw)
	}
	return clean, nil
}

// NormalizeSHA256 strips an optional "sha256:" prefix and lowercases the 64-hex digest.
func NormalizeSHA256(raw string) (string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "sha256:")
	if !IsValidSHA256Hex(clean) {
		return "", fmt.Errorf("invalid SHA-256 digest %q (expected 64 hex characters)", raw)
	}
	return clean, nil
}

// NormalizePinDigest parses a CNSA 2.0 SHA-512 (128-hex) or legacy SHA-256 (64-hex) pin digest.
// Returns (algo, hexDigest, error) where algo is "sha512" or "sha256".
func NormalizePinDigest(raw string) (string, string, error) {
	clean := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(clean, "sha512:") {
		h := strings.TrimPrefix(clean, "sha512:")
		if !IsValidSHA512Hex(h) {
			return "", "", fmt.Errorf("invalid SHA-512 digest %q (expected 128 hex characters)", raw)
		}
		return "sha512", h, nil
	}
	if strings.HasPrefix(clean, "sha256:") {
		h := strings.TrimPrefix(clean, "sha256:")
		if !IsValidSHA256Hex(h) {
			return "", "", fmt.Errorf("invalid SHA-256 digest %q (expected 64 hex characters)", raw)
		}
		return "sha256", h, nil
	}
	if IsValidSHA512Hex(clean) {
		return "sha512", clean, nil
	}
	if IsValidSHA256Hex(clean) {
		return "sha256", clean, nil
	}
	return "", "", fmt.Errorf("invalid digest %q (expected 128-hex SHA-512 or legacy 64-hex SHA-256)", raw)
}

// LoadTrustStore reads a local trust store file with strict non-symlink and permission hygiene.
// If the file does not exist, it returns an empty initialized TrustStore and nil error.
func LoadTrustStore(path string) (*TrustStore, error) {
	empty := &TrustStore{
		Version: TrustStoreVersion,
		Digests: make(map[string]string),
	}
	if strings.TrimSpace(path) == "" {
		return empty, nil
	}

	lfi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return empty, nil
		}
		return nil, fmt.Errorf("stat trust store %q: %w", path, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlinked trust store %q (fail-closed)", path)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular trust store %q", path)
	}
	if runtime.GOOS != "windows" {
		if lfi.Mode().Perm()&0022 != 0 {
			return nil, fmt.Errorf("refusing group/world-writable trust store %q (mode %04o; expected 0600)", path, lfi.Mode().Perm())
		}
		if !isOwnedByCurrentUserOrRoot(lfi) {
			return nil, fmt.Errorf("refusing trust store %q not owned by current user", path)
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trust store %q: %w", path, err)
	}

	var ts TrustStore
	if err := json.Unmarshal(data, &ts); err != nil {
		return nil, fmt.Errorf("parse trust store %q: %w", path, err)
	}
	if ts.Digests == nil {
		ts.Digests = make(map[string]string)
	}
	normalized := make(map[string]string, len(ts.Digests))
	for k, v := range ts.Digests {
		name := strings.ToLower(strings.TrimSpace(k))
		if name == "" {
			continue
		}
		if _, dup := normalized[name]; dup {
			return nil, fmt.Errorf("trust store %q contains duplicate case-variant key for %q (fail-closed)", path, name)
		}
		_, dig, err := NormalizePinDigest(v)
		if err != nil {
			return nil, fmt.Errorf("trust store %q invalid digest for %q: %w", path, name, err)
		}
		normalized[name] = dig
	}
	ts.Digests = normalized
	if ts.Version == 0 {
		ts.Version = TrustStoreVersion
	}
	return &ts, nil
}

// SaveTrustStore writes the trust store atomically (0600 inside 0700 parent dir) refusing symlinks.
func SaveTrustStore(path string, ts *TrustStore) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("trust store path cannot be empty")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create trust store dir %q: %w", dir, err)
	}
	if lfi, err := os.Lstat(dir); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked trust store directory %q", dir)
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(dir, 0700)
		}
	}
	if lfi, err := os.Lstat(path); err == nil && lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlinked trust store %q", path)
	}

	out := TrustStore{
		Version:   TrustStoreVersion,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Digests:   make(map[string]string, len(ts.Digests)),
	}
	for k, v := range ts.Digests {
		name := strings.ToLower(strings.TrimSpace(k))
		if name == "" {
			continue
		}
		if _, dup := out.Digests[name]; dup {
			return fmt.Errorf("duplicate case-variant digest key for %q (fail-closed)", name)
		}
		_, dig, err := NormalizePinDigest(v)
		if err != nil {
			return fmt.Errorf("invalid digest for %q: %w", name, err)
		}
		out.Digests[name] = dig
	}

	payload, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal trust store: %w", err)
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".trusted-pillars-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp trust store: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0600); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod temp trust store: %w", err)
		}
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp trust store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp trust store: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp trust store: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("atomic rename trust store: %w", err)
	}
	cleanup = false
	return nil
}

// TrustPillarResult describes a newly pinned bonjoski binary.
type TrustPillarResult struct {
	Name       string `json:"name"`
	BinaryPath string `json:"binary_path"`
	ModulePath string `json:"module_path"`
	SHA512     string `json:"sha512"`
	SHA256     string `json:"sha256,omitempty"`
	StorePath  string `json:"store_path"`
}

// TrustPillar verifies Layers 1 & 2 for name using lookup, computes its SHA-512 digest,
// and persists the cryptographic pin into storePath.
func TrustPillar(name, storePath string, lookup LookupFunc) (*TrustPillarResult, error) {
	cleanName := strings.ToLower(strings.TrimSpace(name))
	if _, ok := KnownBinaryIdentity(cleanName); !ok {
		return nil, fmt.Errorf("unknown bonjoski pillar %q", name)
	}
	if lookup == nil {
		lookup = DefaultLookup
	}
	binPath, err := lookup(cleanName)
	if err != nil || binPath == "" {
		return nil, fmt.Errorf("verified bonjoski binary %q not found: %w", cleanName, err)
	}
	// Re-verify Layers 1 & 2 directly on disk before pinning.
	resolved, modPath, ok := verifyExecutableWithProvenance(binPath, cleanName)
	if !ok {
		return nil, fmt.Errorf("binary %q failed provenance or filesystem hygiene verification", binPath)
	}
	digest, err := ComputeFileSHA512(resolved)
	if err != nil {
		return nil, err
	}
	if storePath == "" {
		storePath = DefaultTrustStorePath()
	}
	ts, err := LoadTrustStore(storePath)
	if err != nil {
		return nil, err
	}
	ts.Digests[cleanName] = digest
	if err := SaveTrustStore(storePath, ts); err != nil {
		return nil, err
	}
	return &TrustPillarResult{
		Name:       cleanName,
		BinaryPath: resolved,
		ModulePath: modPath,
		SHA512:     digest,
		StorePath:  storePath,
	}, nil
}

// TrustExternalTool verifies Layer 2 filesystem/UID/symlink hygiene for an external
// (non-built-in) CLI tool such as a custom push_gate.scanner, computes its SHA-512 digest,
// and persists the pin into the user-owned local trust store.
func TrustExternalTool(name, storePath string, lookup LookupFunc) (*TrustPillarResult, error) {
	cleanName := strings.ToLower(strings.TrimSpace(name))
	if err := policy.ValidateToolName(cleanName); err != nil {
		return nil, fmt.Errorf("invalid external tool name %q: %w", name, err)
	}
	if lookup == nil {
		lookup = DefaultLookup
	}
	binPath, err := lookup(cleanName)
	if err != nil || binPath == "" {
		return nil, fmt.Errorf("verified external tool binary %q not found: %w", cleanName, err)
	}
	resolved, modPath, ok := verifyExecutableWithProvenance(binPath, cleanName)
	if !ok {
		return nil, fmt.Errorf("binary %q failed filesystem/ownership hygiene verification", binPath)
	}
	digest, err := ComputeFileSHA512(resolved)
	if err != nil {
		return nil, err
	}
	if storePath == "" {
		storePath = DefaultTrustStorePath()
	}
	ts, err := LoadTrustStore(storePath)
	if err != nil {
		return nil, err
	}
	ts.Digests[cleanName] = digest
	if err := SaveTrustStore(storePath, ts); err != nil {
		return nil, err
	}
	return &TrustPillarResult{
		Name:       cleanName,
		BinaryPath: resolved,
		ModulePath: modPath,
		SHA512:     digest,
		StorePath:  storePath,
	}, nil
}

// VerifyUserTrustStorePin enforces that an external (non-built-in) tool is explicitly
// pinned in the user-owned local trust store (not merely in an untrusted repository's
// fabrial.yaml) and that binaryPath's SHA-512 (or legacy SHA-256) matches the user pin.
func VerifyUserTrustStorePin(name, binaryPath, storePath string) (string, error) {
	cleanName := strings.ToLower(strings.TrimSpace(name))
	if storePath == "" {
		return "", NewUnpinnedExternalToolError(cleanName, binaryPath)
	}
	ts, err := LoadTrustStore(storePath)
	if err != nil {
		return "", newExternalDigestMismatchError(cleanName, binaryPath, err.Error())
	}
	expectedHex, ok := ts.Digests[cleanName]
	if !ok || strings.TrimSpace(expectedHex) == "" {
		return "", NewUnpinnedExternalToolError(cleanName, binaryPath)
	}
	algo, expectedNorm, err := NormalizePinDigest(expectedHex)
	if err != nil {
		return "", newExternalDigestMismatchError(cleanName, binaryPath, fmt.Sprintf("invalid user trust store digest: %v", err))
	}
	if algo == "sha256" && os.Getenv("FABRIAL_CNSA2_STRICT") == "1" {
		return "", newExternalDigestMismatchError(cleanName, binaryPath, "legacy SHA-256 pin rejected under FABRIAL_CNSA2_STRICT=1; re-pin with fabrial trust external")
	}
	var actual string
	if algo == "sha512" {
		actual, err = ComputeFileSHA512(binaryPath)
	} else {
		actual, err = ComputeFileSHA256(binaryPath)
	}
	if err != nil {
		return "", newExternalDigestMismatchError(cleanName, binaryPath, fmt.Sprintf("hash error: %v", err))
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedNorm)) != 1 {
		return actual, newExternalDigestMismatchError(cleanName, binaryPath,
			fmt.Sprintf("%s mismatch against user trust store (got %s..., expected %s...)", strings.ToUpper(algo), actual[:16], expectedNorm[:16]))
	}
	return actual, nil
}

func newExternalDigestMismatchError(name, binaryPath, detail string) *ux.FixForwardError {
	ffe := NewDigestMismatchError(Pillar(name), binaryPath, detail)
	ffe.RemediationCmd = fmt.Sprintf("fabrial trust external %s", name)
	return ffe
}

// NewUnpinnedExternalToolError returns a fail-closed exit-126 FixForwardError
// when an external (non-built-in) tool has no SHA-256 pin in the user trust store.
func NewUnpinnedExternalToolError(name, binaryPath string) *ux.FixForwardError {
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_EXTERNAL_TOOL_UNPINNED",
		Summary:        fmt.Sprintf("External tool %q (%s) is not pinned in your local user trust store", name, binaryPath),
		RemediationCmd: fmt.Sprintf("fabrial trust external %s", name),
		WhyOneLiner:    "Non-built-in external scanners require an explicit SHA-512 (or legacy transition SHA-256) pin in ~/.fabrial/trusted-pillars.json before execution.",
		ExitCode:       ExitCodeRequiredMissing,
	}
}

// RemoveTrustedPillar removes name's SHA-256 pin from storePath.
func RemoveTrustedPillar(name, storePath string) (bool, error) {
	cleanName := strings.ToLower(strings.TrimSpace(name))
	if storePath == "" {
		storePath = DefaultTrustStorePath()
	}
	ts, err := LoadTrustStore(storePath)
	if err != nil {
		return false, err
	}
	if _, exists := ts.Digests[cleanName]; !exists {
		return false, nil
	}
	delete(ts.Digests, cleanName)
	if err := SaveTrustStore(storePath, ts); err != nil {
		return false, err
	}
	return true, nil
}

// ListTrustedPillars returns sorted pillar names currently pinned in storePath.
func ListTrustedPillars(storePath string) (*TrustStore, []string, error) {
	if storePath == "" {
		storePath = DefaultTrustStorePath()
	}
	ts, err := LoadTrustStore(storePath)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, len(ts.Digests))
	for k := range ts.Digests {
		names = append(names, k)
	}
	sort.Strings(names)
	return ts, names, nil
}

type pinSpec struct {
	algo string
	hex  string
}

// expectedPinsForPillar merges fabrial.yaml pillar_digests and the local trust store.
// Rejects case-variant duplicate keys deterministically. If both sources specify the SAME
// algorithm and disagree, it fails closed immediately. If they specify different algorithms
// (sha512 + legacy sha256 during upgrade), both pins are returned for AND-verification.
func expectedPinsForPillar(name string, req Requirements, trustStorePath string) ([]pinSpec, error) {
	cleanName := strings.ToLower(strings.TrimSpace(name))

	resolveMapPin := func(m map[string]string, sourceLabel string) (pinSpec, bool, error) {
		var matched pinSpec
		found := false
		for k, v := range m {
			ck := strings.ToLower(strings.TrimSpace(k))
			if ck != cleanName {
				continue
			}
			if found {
				return pinSpec{}, false, fmt.Errorf("%s contains duplicate case-variant keys for %q (fail-closed)", sourceLabel, cleanName)
			}
			algo, dig, err := NormalizePinDigest(v)
			if err != nil {
				return pinSpec{}, false, fmt.Errorf("%s.%s: %w", sourceLabel, cleanName, err)
			}
			matched = pinSpec{algo: algo, hex: dig}
			found = true
		}
		return matched, found, nil
	}

	policyPin, hasPolicyPin, err := resolveMapPin(req.PillarDigests, "fabrial.yaml pillar_digests")
	if err != nil {
		return nil, err
	}

	var storePin pinSpec
	var hasStorePin bool
	if trustStorePath != "" {
		ts, err := LoadTrustStore(trustStorePath)
		if err != nil {
			return nil, err
		}
		storePin, hasStorePin, err = resolveMapPin(ts.Digests, "trust store")
		if err != nil {
			return nil, err
		}
	}

	if hasPolicyPin && hasStorePin {
		if policyPin.algo == storePin.algo {
			if subtle.ConstantTimeCompare([]byte(policyPin.hex), []byte(storePin.hex)) != 1 {
				return nil, fmt.Errorf("conflicting %s pins for %s between fabrial.yaml (%s) and trust store (%s)", strings.ToUpper(policyPin.algo), cleanName, policyPin.hex[:12], storePin.hex[:12])
			}
			return []pinSpec{policyPin}, nil
		}
		// Distinct algorithms (sha512 + legacy sha256): verify BOTH against the identical binary on disk (AND semantics).
		return []pinSpec{policyPin, storePin}, nil
	}
	if hasPolicyPin {
		return []pinSpec{policyPin}, nil
	}
	if hasStorePin {
		return []pinSpec{storePin}, nil
	}
	return nil, nil
}

// VerifyPinnedDigest enforces Layer 3 cryptographic SHA-512 (or legacy transition SHA-256) digest pinning on resolvedPath.
// Returns (actualDigest, nil) on success, or a fail-closed exit-126 *ux.FixForwardError on
// mismatch, tampering, invalid pin, or unpinned binary under StrictPillarPinning.
func VerifyPinnedDigest(p Pillar, resolvedPath string, req Requirements, trustStorePath string) (string, error) {
	pins, err := expectedPinsForPillar(string(p), req, trustStorePath)
	if err != nil {
		return "", NewDigestMismatchError(p, resolvedPath, err.Error())
	}

	if len(pins) == 0 {
		if req.StrictPillarPinning {
			return "", NewUnpinnedPillarError(p, resolvedPath)
		}
		return "", nil
	}

	strictCNSA2 := os.Getenv("FABRIAL_CNSA2_STRICT") == "1"
	need512 := false
	need256 := false
	for _, pin := range pins {
		if pin.algo == "sha256" {
			if strictCNSA2 {
				return "", NewDigestMismatchError(p, resolvedPath, "legacy SHA-256 pin rejected under FABRIAL_CNSA2_STRICT=1; re-pin with fabrial trust pillar")
			}
			need256 = true
		} else {
			need512 = true
		}
	}

	var actual512, actual256 string
	switch {
	case need512 && need256:
		actual512, actual256, err = ComputeFileDualDigests(resolvedPath)
	case need512:
		actual512, err = ComputeFileSHA512(resolvedPath)
	default:
		actual256, err = ComputeFileSHA256(resolvedPath)
	}
	if err != nil {
		return "", NewDigestMismatchError(p, resolvedPath, err.Error())
	}

	for _, pin := range pins {
		actual := actual512
		if pin.algo == "sha256" {
			actual = actual256
		}
		if subtle.ConstantTimeCompare([]byte(actual), []byte(pin.hex)) != 1 {
			return actual, NewDigestMismatchError(
				p,
				resolvedPath,
				fmt.Sprintf("%s mismatch (got %s..., expected %s...)", strings.ToUpper(pin.algo), actual[:16], pin.hex[:16]),
			)
		}
	}
	if actual512 != "" {
		return actual512, nil
	}
	return actual256, nil
}

// NewDigestMismatchError constructs a calm UB-CLI-v2 fail-closed FixForwardError (exit 126)
// when a discovered binary fails cryptographic digest verification (defeating forged Go binaries).
func NewDigestMismatchError(p Pillar, binaryPath, detail string) *ux.FixForwardError {
	name := p.DisplayName()
	bin := string(p)
	summary := fmt.Sprintf("Pillar %s (%s) failed cryptographic digest verification: %s", name, binaryPath, detail)
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_PILLAR_DIGEST_MISMATCH",
		Summary:        summary,
		RemediationCmd: fmt.Sprintf("Verify binary provenance then run: fabrial trust pillar %s", bin),
		WhyOneLiner:    fmt.Sprintf("The %s binary on disk does not match its pinned cryptographic digest; Fabrial refuses to execute an unverified or tampered binary.", name),
		DeepWhy:        fmt.Sprintf("Go debug/buildinfo prevents accidental name collisions, while SHA-512 pinning cryptographically blocks forged or trojanized %s binaries. Re-pin only after confirming a legitimate upgrade.", bin),
		References:     []string{"README.md"},
		ExitCode:       ExitCodeRequiredMissing,
	}
}

// NewUnpinnedPillarError constructs a calm UB-CLI-v2 fail-closed FixForwardError (exit 126)
// when strict_pillar_pinning: true is active and a pillar has no cryptographic pin.
func NewUnpinnedPillarError(p Pillar, binaryPath string) *ux.FixForwardError {
	name := p.DisplayName()
	bin := string(p)
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_PILLAR_UNPINNED",
		Summary:        fmt.Sprintf("Pillar %s (%s) has no trusted digest pin while strict_pillar_pinning: true is active", name, binaryPath),
		RemediationCmd: fmt.Sprintf("fabrial trust pillar %s", bin),
		WhyOneLiner:    fmt.Sprintf("strict_pillar_pinning: true requires every loaded %s binary to match an explicit SHA-512 digest pin.", name),
		DeepWhy:        "Strict pinning prevents an adversary with local PATH write access from dropping a freshly compiled Go binary claiming our module path.",
		References:     []string{"README.md"},
		ExitCode:       ExitCodeRequiredMissing,
	}
}
