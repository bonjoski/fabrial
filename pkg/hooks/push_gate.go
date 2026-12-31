package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
)

// PushTargetKind identifies a container registry or git push operation intercepted
// by Fabrial's pre-push secret gate.
type PushTargetKind string

const (
	PushKindDockerImage PushTargetKind = "docker_image"
	PushKindBuildxPush  PushTargetKind = "buildx_push"
	PushKindPodmanImage PushTargetKind = "podman_image"
	PushKindORAS        PushTargetKind = "oras_push"
	PushKindSkopeo      PushTargetKind = "skopeo_copy"
	PushKindCrane       PushTargetKind = "crane_push"
	PushKindGit         PushTargetKind = "git_push"
)

const (
	// ExitCodePushSecretBlocked is the semantic fail-closed code recorded when the pre-push gate blocks a secret leak.
	ExitCodePushSecretBlocked = 20

	defaultExternalScannerTimeout = 15 * time.Second
	maxBaselineFileBytes          = 1 << 20  // 1 MiB cap per baseline file scan
	maxBaselineDiffStreamBytes    = 16 << 20 // 16 MiB streaming git diff scan cap
	maxExternalScannerOutBytes    = 2 << 20  // 2 MiB cap for external scanner JSON output
	maxBaselineWalkDepth          = 8
	maxBaselineWalkEntries        = 4096
)

// PushCommand captures the parsed metadata for an intercepted container or git push command.
type PushCommand struct {
	Kind           PushTargetKind
	ImageRef       string
	ContextDir     string
	ContextCands   []string // All positional build-context candidates (resolved against baseDir)
	DockerfilePath string
	GitChangeDir   string   // Optional -C path(s) (git chdir()s here BEFORE resolving relative --git-dir / --work-tree)
	GitWorkTree    string   // Optional --work-tree path
	GitDir         string   // Optional --git-dir path
	GitRefs        []string // Optional explicit branch/refspec args passed to `git push`
	GitAllRefs     bool     // True when --all/--branches/--mirror/--tags, `:`, or glob refspec is passed
	RawArgs        []string // Normalized tokenized command args for --build-arg inspection
}

type baselineSecretPattern struct {
	ruleID string
	re     *regexp.Regexp
}

var (
	baselineSecretPatterns = []baselineSecretPattern{
		{ruleID: "AWS_ACCESS_KEY_ID", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{ruleID: "GITHUB_PAT", re: regexp.MustCompile(`\b(?:gh[pousr]_[a-zA-Z0-9]{36,255}|github_pat_[a-zA-Z0-9_]{22,255})\b`)},
		{ruleID: "ANTHROPIC_API_KEY", re: regexp.MustCompile(`\bsk-ant-[a-zA-Z0-9_\-]{20,}\b`)},
		{ruleID: "OPENAI_API_KEY", re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)[a-zA-Z0-9_\-]{20,}\b`)},
		{ruleID: "GOOGLE_API_KEY", re: regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
		{ruleID: "PRIVATE_KEY", re: regexp.MustCompile(`-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY-----`)},
	}

	rePushSensitiveVarName = regexp.MustCompile(`(?i)(?:SECRET|TOKEN|PASS(?:WORD|WD)?|(?:^|[_-])PWD(?:$|[_-])|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH|CRED(?:ENTIAL)?|(?:^|[_-])PAT(?:$|[_-])|BEARER|JWT|COOKIE|DSN|DATABASE[_-]?URL|SIGNING[_-]?KEY)`)
	rePushStrictVarRef     = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$`)
	rePushURLCreds         = regexp.MustCompile(`(?i)\bhttps?://[^/\s:@]+(?::[^/\s@]{4,}|)@[^\s"']+`)
	reSafeOCIImageRef      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,511}$`)
)

// ParsePushCommand inspects an argument vector for container registry or git push

// evaluatePrePushSecretGate executes the sub-8-second pre-push defense gate
// (RFC-2026-11-27-68).
func (e *DefaultEvaluator) evaluatePrePushSecretGate(ctx context.Context, in *NormalizedHookInput, normCmd string, segments [][]string, unwrapped [][]string) *Decision {
	// Fast path (<0.02ms): verify at least one unwrapped command is a push operation.
	var matched []*PushCommand
	hasGitPush := false
	for _, cand := range unwrapped {
		if pc, ok := parseDirectPushCommand(cand); ok {
			matched = append(matched, pc)
			if pc.Kind == PushKindGit {
				hasGitPush = true
			}
		}
	}
	if len(matched) == 0 {
		return nil
	}
	firstKind := matched[0].Kind

	// Default-deny: reject raw OR dequoted GIT_* env overrides, cd/pushd/popd/builtin,
	// and env/sudo chdir flags across all top-level and nested shell segments.
	if hasGitPush && reGitEnvOverride.MatchString(normCmd) {
		return unsafePushRedirectDecision(
			PushKindGit,
			"GIT_DIR/GIT_WORK_TREE/GIT_COMMON_DIR/GIT_INDEX_FILE environment override is disallowed on push commands",
			"Use explicit 'git -C <repo> push' instead of GIT_* environment overrides.",
		)
	}
	segBudget := 0
	allSegs, depthExceeded := collectRecursiveShellSegments(segments, 0, &segBudget)
	if depthExceeded {
		return unsafePushRedirectDecision(
			firstKind,
			"nested shell wrapper depth exceeded safe analysis limit on push command",
			"Invoke the push command directly without deeply nested shell wrappers.",
		)
	}
	for _, seg := range allSegs {
		if dec := inspectSegmentForUnsafeRedirects(seg, firstKind, hasGitPush); dec != nil {
			return dec
		}
	}

	worktree := e.resolveWorktreeRoot(in.CWD)
	baseDir := worktree
	if strings.TrimSpace(in.CWD) != "" {
		baseDir = in.CWD
	}

	// 1. Always run zero-dependency public baseline across every matched push command,
	//    AND inspect --build-arg smuggling across ALL compound unwrapped segments
	//    (catches `docker build --build-arg "AWS_SECRET_ACCESS_KEY=..." ./sub && docker push app:v1`).
	for _, cand := range unwrapped {
		if dec := inspectTokenizedBuildArgs(firstKind, cand); dec != nil {
			return dec
		}
	}
	for _, pc := range matched {
		if dec := runPublicBaselinePushGate(ctx, pc, baseDir, normCmd); dec != nil {
			return dec
		}
	}

	// 2. Load optional fabrial.yaml push_gate external scanner policy.
	pol := e.PushGatePolicy
	if pol == nil {
		loaded, _, err := policy.LoadPolicy("", worktree)
		if err != nil {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_POLICY_INVALID",
				Summary:        "Blocked push: fabrial.yaml push_gate configuration is invalid (fail-closed).",
				RemediationCmd: "fabrial policy validate",
				Why:            "Pre-push secret gates fail closed when workspace policy cannot be parsed safely.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
		pol = loaded
	}

	if pol == nil || pol.PushGate == nil || strings.TrimSpace(pol.PushGate.Scanner) == "" {
		return nil
	}

	scannerName := strings.ToLower(strings.TrimSpace(pol.PushGate.Scanner))
	if err := policy.ValidateToolName(scannerName); err != nil {
		return &Decision{
			Allow:          false,
			Code:           "FABRIAL_PUSH_GATE_POLICY_INVALID",
			Summary:        "Blocked push: invalid external push_gate.scanner name in fabrial.yaml.",
			RemediationCmd: "fabrial policy validate",
			Why:            "External scanner identifiers must be simple lowercase tool names without path separators.",
			HardBlock:      true,
			ExitCode:       ExitCodePushSecretBlocked,
		}
	}

	resolver := e.PushGateResolver
	if resolver == nil {
		resolver = pillars.DefaultResolver()
	}

	reqs := pillars.RequirementsFromPolicy(pol)
	res := resolver.Resolve(pillars.Pillar(scannerName), reqs)

	switch res.State {
	case pillars.StateRequiredMissing:
		return requiredMissingPushDecision(scannerName, res.Err)
	case pillars.StateAbsent:
		if pol.PushGate.Required {
			return requiredMissingPushDecision(scannerName, pillars.NewRequiredMissingError(pillars.Pillar(scannerName), "push_gate.required=true in fabrial.yaml"))
		}
		return nil
	case pillars.StateInstalled:
		if _, isKnown := pillars.KnownBinaryIdentity(scannerName); !isKnown {
			trustStorePath := resolver.TrustStorePath
			if trustStorePath == "" && !resolver.DisableTrustStore {
				trustStorePath = pillars.DefaultTrustStorePath()
			}
			if _, pinErr := pillars.VerifyUserTrustStorePin(scannerName, res.BinaryPath, trustStorePath); pinErr != nil {
				if pol.PushGate.Required || reqs.HasPolicyPin(pillars.Pillar(scannerName)) {
					return requiredMissingPushDecision(scannerName, pinErr)
				}
				return nil
			}
		}

		timeout := defaultExternalScannerTimeout
		if strings.TrimSpace(pol.PushGate.Timeout) != "" {
			if d, err := time.ParseDuration(strings.TrimSpace(pol.PushGate.Timeout)); err == nil && d > 0 && d <= 60*time.Second {
				timeout = d
			}
		}
		for _, pc := range matched {
			if dec := invokeExternalPushScanner(ctx, res.BinaryPath, scannerName, pc, baseDir, timeout); dec != nil {
				return dec
			}
		}
	}

	return nil
}

func requiredMissingPushDecision(scannerName string, err error) *Decision {
	detail := "required external pre-push scanner is missing or failed provenance verification"
	if err != nil {
		detail = sanitizeSingleLineText(err.Error())
	}
	return &Decision{
		Allow:          false,
		Code:           "FABRIAL_PILLAR_REQUIRED_MISSING",
		Summary:        fmt.Sprintf("Blocked push: required scanner %q unavailable (%s).", scannerName, detail),
		RemediationCmd: fmt.Sprintf("fabrial trust external %s", scannerName),
		Why:            "Workspace policy requires this pre-push secret scanner to be cryptographically pinned in your local trust store.",
		HardBlock:      true,
		ExitCode:       pillars.ExitCodeRequiredMissing,
	}
}

func runPublicBaselinePushGate(ctx context.Context, pc *PushCommand, baseDir string, normCommand string) *Decision {
	// Inspect both normalized command string and shell-dequoted tokenized args!
	for _, txt := range append([]string{normCommand}, pc.RawArgs...) {
		if ruleID, hint := scanHighConfidencePrefixes(txt); ruleID != "" {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_SECRET_DETECTED",
				Summary:        fmt.Sprintf("Blocked %s: %s detected in push command arguments (%s).", pc.Kind, ruleID, hint),
				RemediationCmd: "Use ephemeral BuildKit --mount=type=secret (locksmith docker-build) or credential helpers instead of inline secrets.",
				Why:            "Secrets embedded in push commands or build arguments persist in shell history and OCI config history.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
		if rePushURLCreds.MatchString(txt) {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_SECRET_DETECTED",
				Summary:        fmt.Sprintf("Blocked %s: embedded URL credential detected in push command (****).", pc.Kind),
				RemediationCmd: "Configure git/registry credential helpers instead of embedding tokens in URLs.",
				Why:            "Embedded URL tokens leak into process arguments, logs, and remote configs.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
	}

	// Inspect shell-tokenized --build-arg arguments directly (handles quoted `--build-arg "AWS_SECRET_ACCESS_KEY=..."` cleanly!).
	if dec := inspectTokenizedBuildArgs(pc.Kind, pc.RawArgs); dec != nil {
		return dec
	}

	if pc.Kind == PushKindGit {
		return runBaselineGitPushCheck(ctx, baseDir, pc.GitChangeDir, pc.GitWorkTree, pc.GitDir, pc.GitRefs, pc.GitAllRefs)
	}

	ctxDir := resolveBestContextDir(pc, baseDir)
	if strings.TrimSpace(ctxDir) == "" {
		return nil
	}
	return runBaselineDockerContextCheck(ctxDir, baseDir, pc.DockerfilePath, pc.Kind)
}

func inspectTokenizedBuildArgs(kind PushTargetKind, args []string) *Decision {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		var spec string
		switch {
		case tok == "--build-arg" && i+1 < len(args):
			spec = args[i+1]
			i++
		case strings.HasPrefix(tok, "--build-arg="):
			spec = strings.TrimPrefix(tok, "--build-arg=")
		default:
			continue
		}
		spec = strings.Trim(strings.TrimSpace(spec), `"'`)
		k, v, hasVal := strings.Cut(spec, "=")
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if rePushSensitiveVarName.MatchString(k) && (!hasVal || v != "") {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET",
				Summary:        fmt.Sprintf("Blocked %s: sensitive --build-arg %q detected (%s).", kind, sanitizeSingleLineText(k), redactSecretPrefix(v)),
				RemediationCmd: "Replace --build-arg credentials with BuildKit --mount=type=secret via `locksmith docker-build`.",
				Why:            "Build arguments persist verbatim in OCI image history[].created_by.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
	}
	return nil
}

type externalScannerFinding struct {
	RuleID             string `json:"rule_id"`
	Path               string `json:"path"`
	Redacted           string `json:"redacted"`
	ShadowedByWhiteout bool   `json:"shadowed_by_whiteout"`
}

type externalScannerReport struct {
	Clean    bool                     `json:"clean"`
	Blocked  bool                     `json:"blocked"`
	Findings []externalScannerFinding `json:"findings"`
	Error    string                   `json:"error"`
}

func validateSafeFSArg(p string) (string, error) {
	if strings.ContainsAny(p, "\x00\r\n") {
		return "", errors.New("path contains control characters")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(abs, "-") {
		return "", errors.New("path starts with '-'")
	}
	return abs, nil
}

func invokeExternalPushScanner(ctx context.Context, binPath, scannerName string, pc *PushCommand, baseDir string, timeout time.Duration) *Decision {
	var args []string
	switch pc.Kind {
	case PushKindBuildxPush:
		ctxDir := resolveBestContextDir(pc, baseDir)
		if ctxDir == "" {
			ctxDir = "."
		}
		safeCtx, err := validateSafeFSArg(ctxDir)
		if err != nil {
			return invalidPushTargetDecision(pc.Kind, scannerName)
		}
		args = []string{"scan", "--docker-context", safeCtx, "--json"}
		if strings.TrimSpace(pc.DockerfilePath) != "" {
			dfArg := pc.DockerfilePath
			if !filepath.IsAbs(dfArg) && baseDir != "" {
				dfArg = filepath.Join(baseDir, dfArg)
			}
			safeDF, dfErr := validateSafeFSArg(dfArg)
			if dfErr != nil {
				return invalidPushTargetDecision(pc.Kind, scannerName)
			}
			args = append(args, "--dockerfile", safeDF)
		}
	case PushKindGit:
		repo := resolveGitRepoDir(ctx, pc.GitChangeDir, pc.GitWorkTree, pc.GitDir, baseDir)
		if repo == "" {
			repo = "."
		}
		safeRepo, err := validateSafeFSArg(repo)
		if err != nil {
			return invalidPushTargetDecision(pc.Kind, scannerName)
		}
		args = []string{"scan", "--staged", "--repo", safeRepo, "--json"}
	default:
		ref := strings.TrimSpace(pc.ImageRef)
		if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\x00\r\n") {
			return invalidPushTargetDecision(pc.Kind, scannerName)
		}
		// Resolve relative local tar paths against baseDir (in.CWD) rather than process CWD.
		localCand := ref
		if !filepath.IsAbs(localCand) && baseDir != "" {
			localCand = filepath.Join(baseDir, localCand)
		}
		if fi, statErr := os.Lstat(localCand); statErr == nil && fi.Mode().IsRegular() {
			safeTar, tErr := validateSafeFSArg(localCand)
			if tErr != nil {
				return invalidPushTargetDecision(pc.Kind, scannerName)
			}
			ref = safeTar
		} else if !reSafeOCIImageRef.MatchString(ref) {
			return invalidPushTargetDecision(pc.Kind, scannerName)
		}
		args = []string{"scan", "--oci", ref, "--json"}
	}

	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(sctx, binPath, args...)
	configureIsolatedSubprocess(cmd)
	if pc.Kind == PushKindGit {
		if strings.TrimSpace(pc.GitDir) != "" {
			_, _, resolvedGD := resolveGitTargetPaths(baseDir, pc.GitChangeDir, pc.GitWorkTree, pc.GitDir)
			if safeGD, gdErr := validateSafeFSArg(resolvedGD); gdErr == nil {
				cmd.Env = cleanGitSubprocessEnv(safeGD)
			} else {
				return invalidPushTargetDecision(pc.Kind, scannerName)
			}
		} else {
			cmd.Env = cleanGitSubprocessEnv("")
		}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &boundedWriter{buf: &stdout, max: maxExternalScannerOutBytes}
	cmd.Stderr = &boundedWriter{buf: &stderr, max: 8192}

	runErr := cmd.Run()
	rawOut := strings.TrimSpace(stdout.String())

	var rep externalScannerReport
	parseErr := json.Unmarshal([]byte(rawOut), &rep)

	if runErr != nil || parseErr != nil || rep.Blocked || !rep.Clean || len(rep.Findings) > 0 {
		summary := fmt.Sprintf("Blocked %s by external pre-push scanner %q.", pc.Kind, scannerName)
		if parseErr == nil && len(rep.Findings) > 0 {
			f := rep.Findings[0]
			whiteoutNote := ""
			if f.ShadowedByWhiteout {
				whiteoutNote = " (shadowed by upper whiteout layer)"
			}
			summary = fmt.Sprintf("Blocked %s by %s: %d finding(s), first [%s] at %s (%s)%s.",
				pc.Kind, scannerName, len(rep.Findings),
				sanitizeSingleLineText(f.RuleID),
				sanitizeSingleLineText(f.Path),
				safeRedactedHint(f.Redacted),
				whiteoutNote,
			)
		} else if parseErr == nil && rep.Error != "" {
			summary = fmt.Sprintf("Blocked %s by %s (fail-closed): %s", pc.Kind, scannerName, sanitizeSingleLineText(rep.Error))
		} else if sctx.Err() != nil {
			summary = fmt.Sprintf("Blocked %s: external scanner %q timed out after %s (fail-closed).", pc.Kind, scannerName, timeout)
		} else if parseErr != nil {
			summary = fmt.Sprintf("Blocked %s: external scanner %q returned invalid JSON (fail-closed).", pc.Kind, scannerName)
		}

		return &Decision{
			Allow:          false,
			Code:           "FABRIAL_PUSH_GATE_SCANNER_BLOCKED",
			Summary:        summary,
			RemediationCmd: fmt.Sprintf("Run `%s scan --json` locally, remove embedded secrets, and rebuild clean layers.", scannerName),
			Why:            "Pre-push container/context secret scanning blocks credentials before sub-8-second registry harvesting.",
			HardBlock:      true,
			ExitCode:       ExitCodePushSecretBlocked,
		}
	}

	return nil
}

func invalidPushTargetDecision(kind PushTargetKind, scannerName string) *Decision {
	return &Decision{
		Allow:          false,
		Code:           "FABRIAL_PUSH_GATE_INVALID_TARGET",
		Summary:        fmt.Sprintf("Blocked %s: invalid or unsafe target argument for scanner %q.", kind, scannerName),
		RemediationCmd: "Verify the container image reference or build path and retry.",
		Why:            "Malformed or flag-like target arguments fail closed to prevent option injection.",
		HardBlock:      true,
		ExitCode:       ExitCodePushSecretBlocked,
	}
}
