package policy

import (
	"bytes"
	"context"
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// EPVPProtocolVersion is the supported Ecosystem Policy Validation Protocol version.
	EPVPProtocolVersion = "1.0"
	// DefaultEPVPTimeout caps per-tool CLI validation execution.
	DefaultEPVPTimeout = 1500 * time.Millisecond
	// DefaultEPVPCacheTTL controls how long validated policy digests remain fresh on disk.
	DefaultEPVPCacheTTL = 15 * time.Minute
	// DefaultEPVPMaxWorkers bounds concurrent validator subprocesses under N=8 parallel subagents.
	DefaultEPVPMaxWorkers = 4
	// MaxEPVPOutputBytes caps stdout read from a delegated tool validator at 1 MiB.
	MaxEPVPOutputBytes = 1 << 20
	// MaxEnvPolicyBytes caps a single BONJOSKI_POLICY_<TOOL> environment value at 64 KiB.
	MaxEnvPolicyBytes = 64 << 10
)

var (
	// ErrUntrustedSearchPath is returned when binary resolution encounters a relative or unsafe PATH entry.
	ErrUntrustedSearchPath = errors.New("epvp: untrusted or relative binary search path rejected")
	// ErrInvalidToolName is returned when a policy tool identifier contains unsafe characters.
	ErrInvalidToolName = errors.New("epvp: invalid tool identifier")
	// ErrValidationFailed is returned when one or more mandatory downstream policy blocks fail EPVP validation.
	ErrValidationFailed = errors.New("epvp: delegated policy validation failed")

	reValidToolName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

	//go:embed policy.manifest.json
	embeddedFabrialManifest []byte
)

// EPVPRequest is piped via stdin to `<tool> policy validate --stdin`.
type EPVPRequest struct {
	ProtocolVersion string          `json:"protocol_version"`
	Tool            string          `json:"tool"`
	Policy          json.RawMessage `json:"policy"`
}

// EPVPValidationError represents one structured validation failure emitted by a tool.
type EPVPValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// EPVPResponse is the structured response emitted on stdout by `<tool> policy validate --stdin`.
type EPVPResponse struct {
	ProtocolVersion string                `json:"protocol_version"`
	Tool            string                `json:"tool"`
	Valid           bool                  `json:"valid"`
	Errors          []EPVPValidationError `json:"errors,omitempty"`
	Warnings        []string              `json:"warnings,omitempty"`
}

// ToolValidationResult captures the outcome of validating a single tool's opaque policy block.
type ToolValidationResult struct {
	Tool       string                `json:"tool"`
	Valid      bool                  `json:"valid"`
	Cached     bool                  `json:"cached,omitempty"`
	Skipped    bool                  `json:"skipped,omitempty"`
	Optional   bool                  `json:"optional,omitempty"`
	BinaryPath string                `json:"binary_path,omitempty"`
	LatencyMs  int64                 `json:"latency_ms,omitempty"`
	Errors     []EPVPValidationError `json:"errors,omitempty"`
	Warnings   []string              `json:"warnings,omitempty"`
	Error      string                `json:"error,omitempty"`
}

// ValidationSummary aggregates EPVP validation results across all configured tools.
type ValidationSummary struct {
	ProtocolVersion string                 `json:"protocol_version"`
	AllValid        bool                   `json:"all_valid"`
	Results         []ToolValidationResult `json:"results"`
}

// BinaryResolverFunc resolves a canonical executable path for tool.
// Callers in higher-level packages (e.g. pkg/doctor, cmd/fabrial) should pass a resolver
// backed by pkg/pillars 3-layer binary provenance.
type BinaryResolverFunc func(tool string) (string, error)

// DelegatedValidator orchestrates out-of-band EPVP v1 policy validation with
// bounded concurrency and symlink-safe SHA-256 disk caching.
type DelegatedValidator struct {
	CacheDir       string
	CacheTTL       time.Duration
	Timeout        time.Duration
	MaxWorkers     int
	BinaryResolver BinaryResolverFunc
	DisableCache   bool

	semOnce sync.Once
	sem     chan struct{}
}

// NewDelegatedValidator constructs a DelegatedValidator with hardened production defaults.
func NewDelegatedValidator() *DelegatedValidator {
	return &DelegatedValidator{
		CacheDir:       DefaultEPVPCacheDir(),
		CacheTTL:       DefaultEPVPCacheTTL,
		Timeout:        DefaultEPVPTimeout,
		MaxWorkers:     DefaultEPVPMaxWorkers,
		BinaryResolver: DefaultTrustedBinaryResolver,
	}
}

// DefaultEPVPCacheDir returns ~/.fabrial/cache/epvp.
func DefaultEPVPCacheDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(os.TempDir(), "fabrial-epvp-cache")
	}
	return filepath.Join(home, ".fabrial", "cache", "epvp")
}

// ManifestBytes returns a copy of Fabrial's embedded canonical PPMS v1 policy manifest.
func ManifestBytes() []byte {
	out := make([]byte, len(embeddedFabrialManifest))
	copy(out, embeddedFabrialManifest)
	return out
}

// ValidateToolName verifies tool conforms strictly to PPMS v1 tool identifier rules.
func ValidateToolName(tool string) error {
	if !reValidToolName.MatchString(tool) {
		return fmt.Errorf("%w: %q must match ^[a-z][a-z0-9-]{1,31}$", ErrInvalidToolName, tool)
	}
	return nil
}

// DefaultTrustedBinaryResolver resolves tool strictly across trusted absolute search directories,
// rejecting relative PATH entries (e.g. "." or "./bin") and world-writable files/directories.
func DefaultTrustedBinaryResolver(tool string) (string, error) {
	if err := ValidateToolName(tool); err != nil {
		return "", err
	}

	trustedDirs := []string{
		"/opt/homebrew/bin",
		"/usr/local/bin",
		"/usr/bin",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		trustedDirs = append(trustedDirs, filepath.Join(home, ".local", "bin"))
	}

	// Inspect PATH strictly: reject any relative or empty entries if they contain a matching binary,
	// and only consider absolute, non-world-writable directories.
	if envPath := os.Getenv("PATH"); envPath != "" {
		for _, dir := range filepath.SplitList(envPath) {
			trimmed := strings.TrimSpace(dir)
			if trimmed == "" || !filepath.IsAbs(trimmed) || trimmed == "." || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") {
				// Fail closed if a rogue binary sits in a relative PATH directory!
				if trimmed != "" {
					cand := filepath.Join(trimmed, tool)
					if _, err := os.Lstat(cand); err == nil {
						return "", fmt.Errorf("%w: relative directory %q contains %q", ErrUntrustedSearchPath, trimmed, tool)
					}
				}
				continue
			}
			trustedDirs = append(trustedDirs, trimmed)
		}
	}

	seen := make(map[string]struct{}, len(trustedDirs))
	for _, dir := range trustedDirs {
		cleanDir := filepath.Clean(dir)
		if _, dup := seen[cleanDir]; dup {
			continue
		}
		seen[cleanDir] = struct{}{}

		if !isSafeDirectory(cleanDir) {
			continue
		}
		cand := filepath.Join(cleanDir, tool)
		resolved, ok := verifyTrustedExecutable(cand, tool)
		if ok {
			return resolved, nil
		}
	}

	return "", fmt.Errorf("binary %q not found in trusted search paths", tool)
}

func isSafeDirectory(dir string) bool {
	if !filepath.IsAbs(dir) {
		return false
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0002 != 0 {
		return false
	}
	return true
}

func verifyTrustedExecutable(cand, expectedName string) (string, bool) {
	if _, err := os.Lstat(cand); err != nil {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(cand)
	if err != nil || resolved == "" {
		return "", false
	}
	if !isSafeDirectory(filepath.Dir(resolved)) {
		return "", false
	}
	base := strings.TrimSuffix(filepath.Base(resolved), ".exe")
	if !strings.EqualFold(base, expectedName) {
		return "", false
	}
	fi, err := os.Stat(resolved)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	if runtime.GOOS != "windows" {
		if fi.Mode()&0111 == 0 {
			return "", false
		}
		if fi.Mode().Perm()&0002 != 0 {
			return "", false
		}
		if fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return "", false
		}
	}
	return resolved, true
}

func (v *DelegatedValidator) initSem() {
	v.semOnce.Do(func() {
		maxW := v.MaxWorkers
		if maxW <= 0 {
			maxW = DefaultEPVPMaxWorkers
		}
		v.sem = make(chan struct{}, maxW)
	})
}

func (v *DelegatedValidator) timeout() time.Duration {
	if v.Timeout > 0 {
		return v.Timeout
	}
	return DefaultEPVPTimeout
}

func (v *DelegatedValidator) cacheTTL() time.Duration {
	if v.CacheTTL > 0 {
		return v.CacheTTL
	}
	return DefaultEPVPCacheTTL
}

func (v *DelegatedValidator) resolver() BinaryResolverFunc {
	if v.BinaryResolver != nil {
		return v.BinaryResolver
	}
	return DefaultTrustedBinaryResolver
}

// ValidateAll validates every opaque downstream policy block configured on p concurrently
// using the bounded worker pool. Returns ErrValidationFailed if any mandatory block fails.
func (v *DelegatedValidator) ValidateAll(ctx context.Context, p *Policy) (*ValidationSummary, error) {
	summary := &ValidationSummary{
		ProtocolVersion: EPVPProtocolVersion,
		AllValid:        true,
	}
	if p == nil || len(p.Policies) == 0 {
		return summary, nil
	}

	tools := make([]string, 0, len(p.Policies))
	for tool := range p.Policies {
		tools = append(tools, tool)
	}
	sort.Strings(tools)

	results := make([]ToolValidationResult, len(tools))
	var wg sync.WaitGroup
	for i, tool := range tools {
		wg.Add(1)
		go func(idx int, toolName string, raw json.RawMessage, optional bool) {
			defer wg.Done()
			results[idx] = v.ValidateTool(ctx, toolName, raw, optional)
		}(i, tool, p.Policies[tool], p.IsPolicyOptional(tool))
	}
	wg.Wait()

	summary.Results = results
	for _, r := range results {
		if !r.Valid {
			summary.AllValid = false
		}
	}
	if !summary.AllValid {
		return summary, ErrValidationFailed
	}
	return summary, nil
}

// ValidateTool validates a single tool's opaque JSON policy block via EPVP v1.
func (v *DelegatedValidator) ValidateTool(ctx context.Context, tool string, rawPolicy json.RawMessage, optional bool) ToolValidationResult {
	start := time.Now()
	res := ToolValidationResult{
		Tool:     tool,
		Optional: optional,
	}

	if err := ValidateToolName(tool); err != nil {
		res.Error = err.Error()
		res.Errors = []EPVPValidationError{{Field: "tool", Code: "INVALID_TOOL", Message: err.Error()}}
		return res
	}

	compact, err := compactJSON(rawPolicy)
	if err != nil {
		res.Error = fmt.Sprintf("invalid policy JSON for %s: %v", tool, err)
		res.Errors = []EPVPValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: res.Error}}
		return res
	}

	// Self-validate fabrial policy blocks in-process without spawning a subprocess.
	if tool == "fabrial" {
		errs, warnings := ValidateFabrialPolicyBlock(compact)
		res.Valid = len(errs) == 0
		res.Errors = errs
		res.Warnings = warnings
		res.LatencyMs = time.Since(start).Milliseconds()
		if !res.Valid {
			res.Error = fmt.Sprintf("fabrial policy validation failed with %d error(s)", len(errs))
		}
		return res
	}

	binPath, err := v.resolver()(tool)
	if err != nil {
		if optional && !errors.Is(err, ErrUntrustedSearchPath) {
			res.Valid = true
			res.Skipped = true
			res.Warnings = []string{fmt.Sprintf("optional tool %q is not installed; skipped EPVP validation", tool)}
			res.LatencyMs = time.Since(start).Milliseconds()
			return res
		}
		res.Error = fmt.Sprintf("failed to resolve trusted binary for %s: %v", tool, err)
		res.Errors = []EPVPValidationError{{Field: tool, Code: "BINARY_UNAVAILABLE", Message: res.Error}}
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.BinaryPath = binPath

	cacheKey := computeCacheKey(tool, binPath, compact)
	if !v.DisableCache {
		if cached, ok := v.readCache(cacheKey); ok {
			cached.BinaryPath = binPath
			cached.Optional = optional
			cached.Cached = true
			cached.LatencyMs = time.Since(start).Milliseconds()
			return cached
		}
	}

	// Acquire bounded worker pool slot to avoid fork storms under N=8 parallel subagents.
	v.initSem()
	select {
	case v.sem <- struct{}{}:
		defer func() { <-v.sem }()
	case <-ctx.Done():
		res.Error = fmt.Sprintf("context cancelled waiting for EPVP worker slot: %v", ctx.Err())
		res.Errors = []EPVPValidationError{{Field: tool, Code: "CANCELLED", Message: res.Error}}
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	reqPayload, err := json.Marshal(EPVPRequest{
		ProtocolVersion: EPVPProtocolVersion,
		Tool:            tool,
		Policy:          compact,
	})
	if err != nil {
		res.Error = fmt.Sprintf("failed to encode EPVP request: %v", err)
		return res
	}

	runCtx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()

	// Policy is piped strictly via stdin — NEVER via argv (STRIDE Information Disclosure).
	cmd := exec.CommandContext(runCtx, binPath, "policy", "validate", "--stdin")
	cmd.Stdin = bytes.NewReader(reqPayload)

	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit = MaxEPVPOutputBytes + 1
	stderrBuf.limit = 64 << 10
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	runErr := cmd.Run()
	res.LatencyMs = time.Since(start).Milliseconds()

	if stdoutBuf.buf.Len() > MaxEPVPOutputBytes {
		res.Error = fmt.Sprintf("tool %s EPVP stdout exceeded %d bytes", tool, MaxEPVPOutputBytes)
		res.Errors = []EPVPValidationError{{Field: tool, Code: "OUTPUT_TOO_LARGE", Message: res.Error}}
		return res
	}

	if runCtx.Err() == context.DeadlineExceeded {
		res.Error = fmt.Sprintf("tool %s EPVP validation timed out after %v", tool, v.timeout())
		res.Errors = []EPVPValidationError{{Field: tool, Code: "TIMEOUT", Message: res.Error}}
		return res
	}

	var parsed EPVPResponse
	dec := json.NewDecoder(bytes.NewReader(stdoutBuf.buf.Bytes()))
	dec.DisallowUnknownFields()
	if decErr := dec.Decode(&parsed); decErr != nil {
		errMsg := strings.TrimSpace(stderrBuf.buf.String())
		if errMsg == "" {
			errMsg = decErr.Error()
		}
		res.Error = fmt.Sprintf("tool %s returned malformed EPVP response: %s", tool, errMsg)
		res.Errors = []EPVPValidationError{{Field: tool, Code: "MALFORMED_RESPONSE", Message: res.Error}}
		return res
	}

	// Reject trailing garbage in tool stdout.
	var trailing any
	if trailErr := dec.Decode(&trailing); trailErr != io.EOF {
		res.Error = fmt.Sprintf("tool %s emitted trailing data after EPVP response", tool)
		res.Errors = []EPVPValidationError{{Field: tool, Code: "MALFORMED_RESPONSE", Message: res.Error}}
		return res
	}

	if parsed.ProtocolVersion != EPVPProtocolVersion || parsed.Tool != tool {
		res.Error = fmt.Sprintf("tool %s EPVP response header mismatch (protocol=%q tool=%q)", tool, parsed.ProtocolVersion, parsed.Tool)
		res.Errors = []EPVPValidationError{{Field: tool, Code: "PROTOCOL_MISMATCH", Message: res.Error}}
		return res
	}

	// Fail closed if exit code != 0 even if JSON claimed valid=true.
	if runErr != nil {
		res.Valid = false
		res.Errors = parsed.Errors
		res.Warnings = parsed.Warnings
		if len(res.Errors) == 0 {
			res.Errors = []EPVPValidationError{{
				Field:   tool,
				Code:    "NONZERO_EXIT",
				Message: fmt.Sprintf("validator exited non-zero: %v", runErr),
			}}
		}
		res.Error = fmt.Sprintf("tool %s rejected policy block (%d error(s))", tool, len(res.Errors))
		return res
	}

	if !parsed.Valid {
		res.Valid = false
		res.Errors = parsed.Errors
		res.Warnings = parsed.Warnings
		res.Error = fmt.Sprintf("tool %s marked policy invalid (%d error(s))", tool, len(res.Errors))
		return res
	}

	res.Valid = true
	res.Warnings = parsed.Warnings

	if !v.DisableCache {
		v.writeCache(cacheKey, res)
	}
	return res
}

// ProbeToolManifest executes `<tool> policy manifest --json` with timeout and stdout bounds
// to verify whether an installed tool supports PPMS v1 introspection.
func (v *DelegatedValidator) ProbeToolManifest(ctx context.Context, tool string) (string, error) {
	if err := ValidateToolName(tool); err != nil {
		return "", err
	}
	binPath, err := v.resolver()(tool)
	if err != nil {
		return "", err
	}
	runCtx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath, "policy", "manifest", "--json")
	var stdoutBuf limitedBuffer
	stdoutBuf.limit = MaxEPVPOutputBytes + 1
	cmd.Stdout = &stdoutBuf

	if err := cmd.Run(); err != nil {
		return "", err
	}
	if stdoutBuf.buf.Len() > MaxEPVPOutputBytes {
		return "", fmt.Errorf("manifest output exceeded %d bytes", MaxEPVPOutputBytes)
	}

	var hdr struct {
		ManifestVersion string `json:"manifest_version"`
		Tool            string `json:"tool"`
		Version         string `json:"version"`
	}
	if err := json.Unmarshal(stdoutBuf.buf.Bytes(), &hdr); err != nil {
		return "", err
	}
	if hdr.ManifestVersion != "1.0" || hdr.Tool != tool {
		return "", fmt.Errorf("unexpected PPMS header (manifest_version=%q tool=%q)", hdr.ManifestVersion, hdr.Tool)
	}
	return hdr.Version, nil
}

type epvpCacheEntry struct {
	CachedAt time.Time            `json:"cached_at"`
	Result   ToolValidationResult `json:"result"`
}

func computeCacheKey(tool, binPath string, compactPolicy []byte) string {
	h := sha512.New()
	_, _ = h.Write([]byte(EPVPProtocolVersion))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(tool))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(binPath))
	if fi, err := os.Stat(binPath); err == nil {
		_, _ = fmt.Fprintf(h, "\x00%d:%d", fi.Size(), fi.ModTime().UnixNano())
	}
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(compactPolicy)
	return hex.EncodeToString(h.Sum(nil))
}

func (v *DelegatedValidator) readCache(key string) (ToolValidationResult, bool) {
	if v.CacheDir == "" {
		return ToolValidationResult{}, false
	}
	// Refuse symlinked cache directory.
	if lfi, err := os.Lstat(v.CacheDir); err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return ToolValidationResult{}, false
	}
	root, err := os.OpenRoot(v.CacheDir)
	if err != nil {
		return ToolValidationResult{}, false
	}
	defer root.Close()

	fileName := key + ".json"
	lfi, err := root.Lstat(fileName)
	if err != nil || !lfi.Mode().IsRegular() || lfi.Mode()&os.ModeSymlink != 0 {
		return ToolValidationResult{}, false
	}
	f, err := root.Open(fileName)
	if err != nil {
		return ToolValidationResult{}, false
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxEPVPOutputBytes))
	if err != nil {
		return ToolValidationResult{}, false
	}
	var entry epvpCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return ToolValidationResult{}, false
	}
	if !entry.Result.Valid || time.Since(entry.CachedAt) > v.cacheTTL() {
		return ToolValidationResult{}, false
	}
	return entry.Result, true
}

func (v *DelegatedValidator) writeCache(key string, res ToolValidationResult) {
	if v.CacheDir == "" || !res.Valid {
		return
	}
	if err := os.MkdirAll(v.CacheDir, 0700); err != nil {
		return
	}
	// Refuse symlinked cache directory.
	if lfi, err := os.Lstat(v.CacheDir); err != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return
	}
	root, err := os.OpenRoot(v.CacheDir)
	if err != nil {
		return
	}
	defer root.Close()

	payload, err := json.Marshal(epvpCacheEntry{
		CachedAt: time.Now().UTC(),
		Result:   res,
	})
	if err != nil {
		return
	}

	tmpName := fmt.Sprintf(".tmp-%s-%d", key[:12], time.Now().UnixNano())
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	_, wErr := f.Write(payload)
	cErr := f.Close()
	if wErr != nil || cErr != nil {
		_ = root.Remove(tmpName)
		return
	}
	if err := root.Rename(tmpName, key+".json"); err != nil {
		_ = root.Remove(tmpName)
	}
}

func compactJSON(raw json.RawMessage) ([]byte, error) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

// ValidateFabrialPolicyBlock validates Fabrial's own PPMS v1 policy block strictly (fail-closed).
func ValidateFabrialPolicyBlock(rawPolicy []byte) ([]EPVPValidationError, []string) {
	var errs []EPVPValidationError
	var warnings []string

	dec := json.NewDecoder(bytes.NewReader(rawPolicy))
	dec.UseNumber()

	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return []EPVPValidationError{{Field: "policy", Code: "INVALID_TYPE", Message: "policy must be a JSON object"}}, nil
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return []EPVPValidationError{{Field: "policy", Code: "TRAILING_DATA", Message: "unexpected trailing data"}}, nil
	}

	allowed := map[string]struct{}{
		"default_tier":                  {},
		"required_tiers":                {},
		"biometric_preflight_amortized": {},
		"circuit_breaker_enabled":       {},
		"max_subagent_workers":          {},
		"escalate_shell_builtins":       {},
		"fail_closed_on_error":          {},
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, ok := allowed[k]; !ok {
			errs = append(errs, EPVPValidationError{
				Field:   k,
				Code:    "UNKNOWN_FIELD",
				Message: fmt.Sprintf("unknown Fabrial policy field %q", k),
			})
		}
	}

	rawTier, ok := obj["default_tier"]
	if !ok {
		errs = append(errs, EPVPValidationError{Field: "default_tier", Code: "REQUIRED_FIELD", Message: "default_tier is required (airlock or aegisbox)"})
	} else if tier, isStr := rawTier.(string); !isStr {
		errs = append(errs, EPVPValidationError{Field: "default_tier", Code: "INVALID_TYPE", Message: "default_tier must be a string"})
	} else if tier != "airlock" && tier != "aegisbox" {
		errs = append(errs, EPVPValidationError{Field: "default_tier", Code: "INVALID_ENUM", Message: fmt.Sprintf("default_tier %q must be airlock or aegisbox", tier)})
	}

	for _, bf := range []string{"biometric_preflight_amortized", "circuit_breaker_enabled", "escalate_shell_builtins", "fail_closed_on_error"} {
		if v, exists := obj[bf]; exists {
			b, isBool := v.(bool)
			if !isBool {
				errs = append(errs, EPVPValidationError{Field: bf, Code: "INVALID_TYPE", Message: fmt.Sprintf("%s must be a boolean", bf)})
			} else if bf == "fail_closed_on_error" && !b {
				warnings = append(warnings, "fail_closed_on_error=false weakens fail-closed guarantees")
			}
		}
	}

	if v, exists := obj["max_subagent_workers"]; exists {
		num, ok := v.(json.Number)
		if !ok || strings.ContainsAny(num.String(), ".eE") {
			errs = append(errs, EPVPValidationError{Field: "max_subagent_workers", Code: "INVALID_TYPE", Message: "max_subagent_workers must be an integer"})
		} else if n, err := num.Int64(); err != nil || n == math.MinInt64 || n < 1 || n > 32 {
			errs = append(errs, EPVPValidationError{Field: "max_subagent_workers", Code: "OUT_OF_RANGE", Message: "max_subagent_workers must be between 1 and 32"})
		}
	}

	if v, exists := obj["required_tiers"]; exists {
		m, ok := v.(map[string]any)
		if !ok {
			errs = append(errs, EPVPValidationError{Field: "required_tiers", Code: "INVALID_TYPE", Message: "required_tiers must be an object mapping command prefix to tier"})
		} else {
			for k, val := range m {
				s, isStr := val.(string)
				if !isStr || (s != "airlock" && s != "aegisbox") {
					errs = append(errs, EPVPValidationError{
						Field:   "required_tiers." + k,
						Code:    "INVALID_ENUM",
						Message: fmt.Sprintf("required_tiers[%q] must be airlock or aegisbox", k),
					})
				}
			}
		}
	}

	return errs, warnings
}

// ValidateFabrialEPVPReader handles `fabrial policy validate --stdin` requests for Fabrial itself.
func ValidateFabrialEPVPReader(r io.Reader) EPVPResponse {
	resp := EPVPResponse{
		ProtocolVersion: EPVPProtocolVersion,
		Tool:            "fabrial",
		Valid:           false,
	}
	if r == nil {
		resp.Errors = []EPVPValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty stdin"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxEPVPOutputBytes+1))
	if err != nil {
		resp.Errors = []EPVPValidationError{{Field: "$", Code: "READ_ERROR", Message: err.Error()}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []EPVPValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxEPVPOutputBytes {
		resp.Errors = []EPVPValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: "payload exceeds 1 MiB"}}
		return resp
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req EPVPRequest
	if err := dec.Decode(&req); err != nil {
		resp.Errors = []EPVPValidationError{{Field: "$", Code: "MALFORMED_JSON", Message: err.Error()}}
		return resp
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		resp.Errors = []EPVPValidationError{{Field: "$", Code: "TRAILING_DATA", Message: "unexpected trailing data"}}
		return resp
	}
	if req.ProtocolVersion != EPVPProtocolVersion {
		resp.Errors = append(resp.Errors, EPVPValidationError{Field: "protocol_version", Code: "UNSUPPORTED_PROTOCOL", Message: fmt.Sprintf("expected %q", EPVPProtocolVersion)})
	}
	if req.Tool != "fabrial" {
		resp.Errors = append(resp.Errors, EPVPValidationError{Field: "tool", Code: "TOOL_MISMATCH", Message: fmt.Sprintf("expected tool %q, got %q", "fabrial", req.Tool)})
	}
	if len(bytes.TrimSpace(req.Policy)) == 0 || bytes.Equal(bytes.TrimSpace(req.Policy), []byte("null")) {
		resp.Errors = append(resp.Errors, EPVPValidationError{Field: "policy", Code: "REQUIRED_FIELD", Message: "policy object is required"})
		return resp
	}
	errs, warnings := ValidateFabrialPolicyBlock(req.Policy)
	resp.Errors = append(resp.Errors, errs...)
	resp.Warnings = append(resp.Warnings, warnings...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}
