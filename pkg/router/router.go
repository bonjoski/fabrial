// Package router implements the multi-tier dynamic routing engine for Fabrial.
// It maps commands to Tier 1 (Airlock Kernel Sandbox) or Tier 2 (Aegisbox MicroVM).
package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bonjoski/airlock/pkg/bridge"
	"github.com/bonjoski/fabrial/pkg/epvp"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/procident"
	"github.com/bonjoski/fabrial/pkg/queue"
	"github.com/bonjoski/fabrial/pkg/ux"
)

var (
	tier2QueueMu sync.Mutex
	tier2Queues  = make(map[string]*queue.MicroVMQueue)
	tier2ReqSeq  atomic.Uint64
)

func getTier2ExecutionQueue() *queue.MicroVMQueue {
	lockDir := queue.DefaultQueueLockDir()
	key := lockDir + "|" + os.Getenv("FABRIAL_MAX_MICROVM_SLOTS")

	tier2QueueMu.Lock()
	defer tier2QueueMu.Unlock()

	if q, ok := tier2Queues[key]; ok {
		return q
	}
	q := queue.NewCrossProcessMicroVMQueue(
		lockDir,
		queue.WithMaxQueueCapacity(32),
		queue.WithPerSessionLimit(1),
		queue.WithDefaultWaitTimeout(60*time.Second),
	)
	tier2Queues[key] = q
	return q
}

// ExecutionOptions holds the resolved runtime flags and parameters for execution.
type ExecutionOptions struct {
	Profile       string
	TierOverride  policy.Tier
	PolicyPath    string
	LeaseSecrets  string
	SessionTicket string
	SubagentTask  string
	Airgap        bool
	Net           bool
	NoAttestation bool
	Quiet         bool
	DryRun        bool
	Dir           string
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
	PillarResolver *pillars.Resolver
	FabrialPolicy  *epvp.Policy
}

// Decision represents the dynamic routing choice made by the fabric router.
type Decision struct {
	Tier                policy.Tier
	Engine              string
	BinaryPath          string
	ExecArgs            []string
	InjectedEnv         []string
	Warnings            []string
	Reason              string
	Command             []string
	Options             *ExecutionOptions
	PolicyFile          string
	PolicyMode          string // "signed" | "standalone"
	TrustedWorkload     bool
	SandboxPolicyEnvVar string
}

// ParseArgs parses command line arguments into ExecutionOptions and command arguments.
func ParseArgs(args []string) (*ExecutionOptions, []string, error) {
	opts := &ExecutionOptions{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}

	// Look for explicit separator "--"
	cmdIdx := -1
	for i, arg := range args {
		if arg == "--" {
			cmdIdx = i
			break
		}
	}

	var flagArgs []string
	var cmdArgs []string

	if cmdIdx != -1 {
		flagArgs = args[:cmdIdx]
		cmdArgs = args[cmdIdx+1:]
	} else {
		// No "--" separator; parse flags until first non-flag argument
		i := 0
		for i < len(args) {
			arg := args[i]
			if !strings.HasPrefix(arg, "-") {
				// First non-flag argument starts the command
				cmdArgs = args[i:]
				break
			}

			// Value-bearing flags that may be passed as "--flag value"
			if KnownExecFlagValueBearing(arg) {
				flagArgs = append(flagArgs, arg)
				if i+1 < len(args) && args[i+1] != "--" && !strings.HasPrefix(args[i+1], "-") {
					flagArgs = append(flagArgs, args[i+1])
					i += 2
					continue
				}
				i++
				continue
			}

			flagArgs = append(flagArgs, arg)
			i++
		}
	}

	requireFlagValue := func(flagTok string, idx int) (string, error) {
		if idx+1 >= len(flagArgs) || flagArgs[idx+1] == "" || flagArgs[idx+1] == "--" || strings.HasPrefix(flagArgs[idx+1], "-") {
			return "", &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_MISSING_FLAG_VALUE",
				Summary:        fmt.Sprintf("Missing value for %s", ux.SanitizeSingleLine(flagTok)),
				RemediationCmd: "fabrial --help",
				WhyOneLiner:    "Value-bearing execution flags require an explicit non-flag argument.",
				ExitCode:       2,
			}
		}
		return flagArgs[idx+1], nil
	}

	// Parse extracted flagArgs
	for i := 0; i < len(flagArgs); i++ {
		arg := flagArgs[i]

		switch {
		case arg == "--microvm" || arg == "-microvm":
			opts.TierOverride = policy.Tier2

		case arg == "--tier" || arg == "-tier":
			val, err := requireFlagValue(arg, i)
			if err != nil {
				return nil, nil, err
			}
			i++
			t, err := policy.ParseTier(val)
			if err != nil {
				return nil, nil, err
			}
			opts.TierOverride = t

		case strings.HasPrefix(arg, "--tier=") || strings.HasPrefix(arg, "-tier="):
			val := arg[strings.IndexByte(arg, '=')+1:]
			t, err := policy.ParseTier(val)
			if err != nil {
				return nil, nil, err
			}
			opts.TierOverride = t

		case arg == "--profile" || arg == "-profile":
			val, err := requireFlagValue(arg, i)
			if err != nil {
				return nil, nil, err
			}
			i++
			opts.Profile = val

		case strings.HasPrefix(arg, "--profile=") || strings.HasPrefix(arg, "-profile="):
			val := arg[strings.IndexByte(arg, '=')+1:]
			if strings.TrimSpace(val) == "" {
				return nil, nil, &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        "Empty value for --profile",
					RemediationCmd: "fabrial --help",
					WhyOneLiner:    "Specify a non-empty execution profile name (e.g., --profile agent).",
					ExitCode:       2,
				}
			}
			opts.Profile = val

		case arg == "--policy" || arg == "-policy" || arg == "-c":
			val, err := requireFlagValue(arg, i)
			if err != nil {
				return nil, nil, err
			}
			i++
			opts.PolicyPath = val

		case strings.HasPrefix(arg, "--policy=") || strings.HasPrefix(arg, "-policy=") || strings.HasPrefix(arg, "-c="):
			val := arg[strings.IndexByte(arg, '=')+1:]
			if strings.TrimSpace(val) == "" {
				return nil, nil, &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        "Empty value for --policy",
					RemediationCmd: "fabrial --help",
					WhyOneLiner:    "Provide a path to fabrial.yaml after --policy.",
					ExitCode:       2,
				}
			}
			opts.PolicyPath = val

		case arg == "--lease-secret" || arg == "-lease-secret":
			val, err := requireFlagValue(arg, i)
			if err != nil {
				return nil, nil, err
			}
			i++
			opts.LeaseSecrets = val

		case strings.HasPrefix(arg, "--lease-secret=") || strings.HasPrefix(arg, "-lease-secret="):
			opts.LeaseSecrets = arg[strings.IndexByte(arg, '=')+1:]

		case arg == "--session-ticket" || arg == "-session-ticket":
			val, err := requireFlagValue(arg, i)
			if err != nil {
				return nil, nil, err
			}
			i++
			opts.SessionTicket = val

		case strings.HasPrefix(arg, "--session-ticket=") || strings.HasPrefix(arg, "-session-ticket="):
			opts.SessionTicket = arg[strings.IndexByte(arg, '=')+1:]

		case arg == "--subagent-task" || arg == "-subagent-task":
			val, err := requireFlagValue(arg, i)
			if err != nil {
				return nil, nil, err
			}
			i++
			opts.SubagentTask = val

		case strings.HasPrefix(arg, "--subagent-task=") || strings.HasPrefix(arg, "-subagent-task="):
			opts.SubagentTask = arg[strings.IndexByte(arg, '=')+1:]

		case arg == "--airgap" || arg == "-airgap":
			opts.Airgap = true

		case arg == "--net" || arg == "-net":
			opts.Net = true

		case arg == "--no-attestation" || arg == "-no-attestation":
			opts.NoAttestation = true

		case arg == "--quiet" || arg == "-quiet" || arg == "-q":
			opts.Quiet = true

		case arg == "--dry-run" || arg == "-dry-run":
			opts.DryRun = true

		case arg == "--json" || arg == "-json" ||
			arg == "--json=true" || arg == "-json=true" || arg == "--json=1" || arg == "-json=1" ||
			arg == "--json=false" || arg == "-json=false" || arg == "--json=0" || arg == "-json=0":
			// Handled at CLI rendering layer for structured errors/dry-run output.

		case arg == "--why" || arg == "-why" || arg == "--why=true" || arg == "-why=true" || arg == "--why=false" || arg == "-why=false":
			// Handled at CLI rendering layer for progressive-disclosure errors.

		default:
			if strings.HasPrefix(arg, "-") {
				return nil, nil, NewUnknownFlagError("fabrial run", arg, "fabrial --help", knownExecFlagNames)
			}
			return nil, nil, fmt.Errorf("unexpected argument before command: %s", arg)
		}
	}

	if opts.Airgap && opts.Net {
		return nil, nil, &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_CONFLICTING_FLAGS",
			Summary:        "Conflicting security flags: --airgap and --net are mutually exclusive",
			RemediationCmd: "fabrial run --airgap -- <command>  # or omit --airgap when --net is required",
			WhyOneLiner:    "Fabrial refuses ambiguous network isolation flags fail-closed.",
			ExitCode:       2,
		}
	}

	if opts.LeaseSecrets != "" {
		if err := validateLeaseSecrets(opts.LeaseSecrets); err != nil {
			return nil, nil, err
		}
	}

	return opts, cmdArgs, nil
}

// knownExecFlagNames is the canonical list of flags accepted by `fabrial run`/`exec`.
var knownExecFlagNames = []string{
	"--profile",
	"--tier",
	"--microvm",
	"--policy",
	"-c",
	"--lease-secret",
	"--session-ticket",
	"--subagent-task",
	"--airgap",
	"--net",
	"--no-attestation",
	"--quiet",
	"-q",
	"--dry-run",
	"--json",
	"--why",
}

// KnownExecFlagValueBearing reports whether a leading exec flag consumes the following token.
func KnownExecFlagValueBearing(arg string) bool {
	switch arg {
	case "--profile", "-profile",
		"--tier", "-tier",
		"--policy", "-policy", "-c",
		"--lease-secret", "-lease-secret",
		"--session-ticket", "-session-ticket",
		"--subagent-task", "-subagent-task":
		return true
	}
	return false
}

// IsKnownExecFlag reports whether arg (with optional =value) is a recognized `fabrial run` flag.
func IsKnownExecFlag(arg string) bool {
	name := arg
	if eq := strings.IndexByte(arg, '='); eq != -1 {
		name = arg[:eq]
	}
	switch name {
	case "--profile", "-profile",
		"--tier", "-tier",
		"--microvm", "-microvm",
		"--policy", "-policy", "-c",
		"--lease-secret", "-lease-secret",
		"--session-ticket", "-session-ticket",
		"--subagent-task", "-subagent-task",
		"--airgap", "-airgap",
		"--net", "-net",
		"--no-attestation", "-no-attestation",
		"--quiet", "-quiet", "-q",
		"--dry-run", "-dry-run",
		"--json", "-json",
		"--why", "-why":
		return true
	}
	return false
}

// FindUnknownLeadingExecFlag scans leading flag tokens before "--" or the first non-flag token
// and returns the first unrecognized flag, or "" if all leading flags are valid.
func FindUnknownLeadingExecFlag(args []string) string {
	for i := 0; i < len(args); {
		arg := args[i]
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			return ""
		}
		if !IsKnownExecFlag(arg) {
			return arg
		}
		if !strings.Contains(arg, "=") && KnownExecFlagValueBearing(arg) {
			if i+1 >= len(args) || args[i+1] == "--" || strings.HasPrefix(args[i+1], "-") {
				// Let ParseArgs report FABRIAL_MISSING_FLAG_VALUE instead of swallowing "--" or a flag.
				return ""
			}
			i += 2
			continue
		}
		i++
	}
	return ""
}

// NewUnknownFlagError builds a UB-CLI-v2 FixForwardError (exit 2) with a closest-match suggestion.
func NewUnknownFlagError(cmdName, badFlag, remediationCmd string, candidates []string) *ux.FixForwardError {
	cleanFlag := ux.SanitizeSingleLine(badFlag)
	suggestion := closestFlagMatch(cleanFlag, candidates)
	summary := fmt.Sprintf("unknown flag %s for %s", cleanFlag, cmdName)
	if suggestion != "" {
		summary = fmt.Sprintf("unknown flag %s for %s (did you mean %s?)", cleanFlag, cmdName, suggestion)
	}
	if remediationCmd == "" {
		remediationCmd = "fabrial --help"
	}
	return &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_UNKNOWN_FLAG",
		Summary:        summary,
		RemediationCmd: remediationCmd,
		WhyOneLiner:    fmt.Sprintf("Run `%s` to see all supported commands and flags.", remediationCmd),
		ExitCode:       2,
	}
}

func closestFlagMatch(input string, candidates []string) string {
	normIn := strings.TrimLeft(strings.ToLower(strings.TrimSpace(input)), "-")
	if eq := strings.IndexByte(normIn, '='); eq != -1 {
		normIn = normIn[:eq]
	}
	if normIn == "" {
		return ""
	}
	best := ""
	bestDist := 4 // require distance <= 3
	for _, cand := range candidates {
		normC := strings.TrimLeft(strings.ToLower(cand), "-")
		d := levenshteinDistance(normIn, normC)
		if d < bestDist {
			bestDist = d
			best = cand
		}
	}
	return best
}

func levenshteinDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

var dangerousEnvVars = map[string]bool{
	"LD_PRELOAD":            true,
	"LD_LIBRARY_PATH":       true,
	"DYLD_INSERT_LIBRARIES": true,
	"DYLD_LIBRARY_PATH":     true,
	"DYLD_FRAMEWORK_PATH":   true,
	"PATH":                  true,
	"SHELL":                 true,
	"IFS":                   true,
	"BASH_ENV":              true,
	"ENV":                   true,
	"PYTHONPATH":            true,
	"NODE_OPTIONS":          true,
	"PERL5LIB":              true,
	"RUBYOPT":               true,
}

func validateLeaseSecrets(secrets string) error {
	keys := strings.Split(secrets, ",")
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if dangerousEnvVars[strings.ToUpper(k)] {
			return fmt.Errorf("insecure leased secret %q: reserved system environment variables cannot be leased", k)
		}
		for _, r := range k {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				return fmt.Errorf("invalid leased secret identifier %q: must contain only alphanumeric characters and underscores", k)
			}
		}
	}
	return nil
}

var (
	reSubshellChaining = regexp.MustCompile(`(?i)(\$\(.*\)|` + "`.*`" + `|;\s*(curl|wget|bash|sh|nc|python|perl|eval|exec)|\|\|\s*(curl|wget|bash|sh)|&&\s*(curl|wget|bash|sh|nc))`)
	reFuzzingAnomalies = regexp.MustCompile(`(?i)(%[0-9a-f]{2}){8,}|(\x00|\x1b)|(\.\./){4,}|/proc/self/(mem|environ)`)
	reInlineEvalNet    = regexp.MustCompile(`(?i)(-c|-e|\beval\b).*(\bsocket\b|\bnet\b|\bhttp\b|\burllib\b|requests|fetch|tls|miren)`)
	reZipSlipTraversal = regexp.MustCompile(`(?i)((^|[/\\])\.\.([/\\]|$)|%2e%2e|%2e\.|\.%2e)`)
)

var archiveExtractionTools = map[string]bool{
	"7z":           true,
	"7za":          true,
	"7zz":          true,
	"7zr":          true,
	"sevenz":       true,
	"sevenz-rust":  true,
	"sevenz-rust2": true,
	"tar":          true,
	"gtar":         true,
	"bsdtar":       true,
	"unzip":        true,
	"unrar":        true,
	"rar":          true,
	"cpio":         true,
	"pax":          true,
}

func detectArchiveTraversalHazard(cmdArgs []string) (bool, string) {
	if len(cmdArgs) == 0 {
		return false, ""
	}

	candidates, exceeded := policy.UnwrapCommands(cmdArgs)
	if exceeded {
		return true, "deeply nested wrapper chain around command invocation"
	}

	for _, cand := range candidates {
		canon := policy.CanonicalizeCommand(cand)
		if len(canon) == 0 {
			continue
		}
		tool := strings.ToLower(policy.NormalizeBinaryName(canon[0]))
		if !archiveExtractionTools[tool] {
			continue
		}

		args := canon[1:]
		for i := 0; i < len(args); i++ {
			arg := args[i]
			lower := strings.ToLower(arg)

			// 1. Unsafe archive extraction flags allowing absolute paths or symlink escapes (Zip-Slip / GHSA-qh76-45cr-8xrc)
			if arg == "-P" || lower == "--absolute-names" ||
				lower == "--keep-directory-symlink" || lower == "--dereference" ||
				lower == "-spe" || lower == "-snl" || lower == "-snh" {
				return true, fmt.Sprintf("unsafe archive extraction flag %q on %s (Zip-Slip defense)", arg, tool)
			}

			// 2. Direct path traversal or encoded traversal segments anywhere in archive invocation
			if reZipSlipTraversal.MatchString(arg) {
				return true, fmt.Sprintf("archive path traversal segment detected in %s argument %q (Zip-Slip defense)", tool, arg)
			}

			// 3. Absolute extraction destination targets (-o/..., -C /..., --directory=/..., -d /...)
			var destTarget string
			switch {
			case strings.HasPrefix(lower, "-o") && len(arg) > 2 && strings.HasPrefix(tool, "7z"):
				destTarget = arg[2:]
			case strings.HasPrefix(lower, "--directory="):
				destTarget = arg[len("--directory="):]
			case (arg == "-C" || arg == "--directory" || arg == "-d") && i+1 < len(args):
				destTarget = args[i+1]
			}

			if destTarget != "" {
				if strings.HasPrefix(destTarget, "/") || strings.HasPrefix(destTarget, "\\") ||
					(len(destTarget) >= 2 && destTarget[1] == ':') || reZipSlipTraversal.MatchString(destTarget) {
					return true, fmt.Sprintf("out-of-workspace archive extraction target %q on %s (Zip-Slip defense)", destTarget, tool)
				}
			}
		}
	}

	return false, ""
}

// DetectAmbiguousParameters inspects command arguments for subshell injection,
// differential fuzzing payloads, archive Zip-Slip hazards, or inline network/eval execution
// that warrant Tier 2 hardware isolation.
func DetectAmbiguousParameters(cmdArgs []string) (bool, string) {
	if len(cmdArgs) == 0 {
		return false, ""
	}

	totalLen := 0
	for _, arg := range cmdArgs {
		totalLen += len(arg)
		if reSubshellChaining.MatchString(arg) {
			return true, "embedded subshell or command chaining detected in command arguments"
		}
		if reFuzzingAnomalies.MatchString(arg) {
			return true, "fuzzing payload anomaly or memory inspection pattern detected"
		}
	}

	if totalLen > 4096 {
		return true, fmt.Sprintf("argument vector size (%d bytes) exceeds Tier 1 fast-path threshold (>4096)", totalLen)
	}

	if isArchiveHazard, reason := detectArchiveTraversalHazard(cmdArgs); isArchiveHazard {
		return true, reason
	}

	fullCmd := strings.Join(cmdArgs, " ")
	if reInlineEvalNet.MatchString(fullCmd) {
		return true, "inline script execution with embedded network/eval primitives"
	}

	return false, ""
}

// Route analyzes execution options, commands, and repository policy to produce a routing Decision.
func Route(opts *ExecutionOptions, cmdArgs []string) (*Decision, error) {
	if len(cmdArgs) == 0 || strings.TrimSpace(cmdArgs[0]) == "" {
		return nil, errors.New("no command specified for execution")
	}

	// 1. Explicit airgap safety check:
	// If explicit Tier 2 was requested alongside --airgap, fail closed immediately
	// because Tier 2 (microVM) does not support verified network airgap.
	if opts.TierOverride == policy.Tier2 && opts.Airgap {
		return nil, errors.New("Tier 2 (Aegisbox MicroVM) does not support verified network airgap; execution halted to prevent isolation inversion (use Tier 1 for kernel-enforced airgap)")
	}

	var selectedTier policy.Tier
	var matchReason string
	var policyFile string

	// 2. Discover and evaluate repository-level fabrial.yaml policy, then overlay verified signed cache.
	pol, fPath, err := policy.LoadPolicy(opts.PolicyPath, opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("failed to load fabrial policy: %w", err)
	}
	policyFile = fPath

	effRes, err := ResolveEffectivePolicies(pol)
	if err != nil {
		return nil, err
	}
	pol = effRes.Policy

	var mergeWarnings []string
	if effRes.MergeReport != nil && len(effRes.MergeReport.Warnings) > 0 {
		mergeWarnings = append(mergeWarnings, effRes.MergeReport.Warnings...)
		if !opts.Quiet && opts.Stderr != nil {
			for _, w := range mergeWarnings {
				fmt.Fprintf(opts.Stderr, "fabrial: warning: %s\n", ux.SanitizeSingleLine(w))
			}
		}
	}

	fabPol, err := resolveEffectiveFabrialPolicy(opts, effRes)
	if err != nil {
		return nil, err
	}
	mandatesAegisbox := false
	if fabPol != nil {
		if fabPol.DefaultTier == "aegisbox" {
			if opts.TierOverride == policy.Tier1 {
				return nil, PolicyBlockError(
					"FABRIAL_POLICY_BLOCK",
					"[POLICY_BLOCK] BONJOSKI_POLICY_FABRIAL mandates default_tier=aegisbox; --tier 1 downgrade rejected",
					"fabrial run --tier 2 -- <command>",
					"Startup policy enforces Tier 2 hardware isolation and forbids downgrading to Tier 1.",
				)
			}
			pol.DefaultTier = policy.Tier2
			if pol.Routing != nil {
				pol.Routing.DefaultTier = policy.Tier2
			}
		}
		for prefix, reqTier := range fabPol.RequiredTiers {
			if reqTier == "aegisbox" && commandMatchesPrefix(cmdArgs, prefix) {
				mandatesAegisbox = true
				if opts.TierOverride == policy.Tier1 {
					return nil, PolicyBlockError(
						"FABRIAL_POLICY_BLOCK",
						fmt.Sprintf("[POLICY_BLOCK] required_tiers mandates aegisbox for %q; --tier 1 downgrade rejected", ux.SanitizeSingleLine(prefix)),
						"fabrial run --tier 2 -- <command>",
						"Effective Fabrial policy requires Tier 2 microVM isolation for this command prefix.",
					)
				}
				pol.Rules = append([]policy.Rule{{
					Name:     "policy-required-tier",
					Tier:     policy.Tier2,
					Tools:    []string{prefix},
					Patterns: []string{prefix, prefix + " *"},
				}}, pol.Rules...)
			}
		}
		if fabPol.EscalateShellBuiltins && isShellBuiltinCommand(cmdArgs) {
			mandatesAegisbox = true
			if opts.TierOverride == policy.Tier1 {
				return nil, PolicyBlockError(
					"FABRIAL_POLICY_BLOCK",
					"[POLICY_BLOCK] escalate_shell_builtins=true mandates Tier 2 microVM for shell invocation; --tier 1 rejected",
					"fabrial run --tier 2 -- <command>",
					"Effective Fabrial policy escalates shell builtins to Tier 2 hardware isolation.",
				)
			}
			pol.Rules = append([]policy.Rule{{
				Name:     "policy-escalate-shell-builtins",
				Tier:     policy.Tier2,
				Tools:    []string{"sh", "bash", "zsh", "dash", "ksh", "fish", "eval"},
				Patterns: []string{"sh *", "bash *", "zsh *", "dash *", "ksh *", "fish *"},
			}}, pol.Rules...)
		}
	}

	// CLI override takes highest precedence
	if opts.TierOverride != policy.TierUnknown {
		selectedTier = opts.TierOverride
		matchReason = fmt.Sprintf("explicit CLI tier override (%s)", selectedTier.String())
	} else {
		selectedTier, matchReason = pol.Match(cmdArgs)
		if fabPol != nil && fabPol.DefaultTier == "aegisbox" && selectedTier == policy.Tier2 {
			mandatesAegisbox = true
		}

		// Airgap confinement guarantee:
		// If --airgap was requested and policy matched Tier 2, route to Tier 1 where Airlock's
		// kernel sandbox enforces 100% offline network airgap — UNLESS effective Fabrial policy
		// explicitly mandates Tier 2 (aegisbox), in which case fail closed to prevent policy downgrade.
		if opts.Airgap && selectedTier == policy.Tier2 {
			if mandatesAegisbox {
				return nil, PolicyBlockError(
					"FABRIAL_POLICY_BLOCK",
					"[POLICY_BLOCK] effective policy mandates Tier 2 (aegisbox); --airgap cannot downgrade to Tier 1",
					"fabrial run --tier 2 -- <command>",
					"Effective Fabrial policy forbids downgrading mandatory Tier 2 workloads to Tier 1.",
				)
			}
			selectedTier = policy.Tier1
			matchReason = "airgap requested: routed to Tier 1 kernel sandbox to guarantee offline isolation (preventing Tier 2 network egress)"
		} else if !opts.Airgap && selectedTier == policy.Tier1 {
			// Dynamic Tier Escalation:
			// If arguments contain ambiguous subshell chaining, differential fuzzing payloads (ARTEX/PentAGI),
			// or inline network execution, escalate from Tier 1 to Tier 2 (Aegisbox MicroVM) for hardware isolation.
			if isAmbiguous, reason := DetectAmbiguousParameters(cmdArgs); isAmbiguous {
				selectedTier = policy.Tier2
				matchReason = fmt.Sprintf("dynamic tier escalation: %s (escalated to Tier 2 Aegisbox MicroVM for hardware isolation)", reason)
			}
		}
	}

	// 3. Resolve target engine binary and build invocation arguments
	var targetEngine string
	var binPath string
	var execArgs []string

	// Build effective command args, wrapping build commands with soulcaster if enabled by policy.
	// When EnforceHermetic is active, fail closed if --no-attestation is passed or soulcaster is missing.
	needsAttest := pol.ShouldAttest(cmdArgs) || (pol.Attestation == nil && isBuildCommand(cmdArgs))
	enforceHermetic := pol.Attestation != nil && pol.Attestation.Enabled && pol.Attestation.EnforceHermetic

	effectiveCmdArgs := cmdArgs
	if needsAttest {
		if opts.NoAttestation {
			if enforceHermetic {
				return nil, errors.New("hermetic build attestation enforced by policy (enforce_hermetic: true); --no-attestation bypass is forbidden")
			}
		} else {
			soulcasterBin, err := FindExecutable("soulcaster")
			if err != nil || soulcasterBin == "" {
				if enforceHermetic {
					return nil, fmt.Errorf("hermetic build attestation enforced by policy (enforce_hermetic: true), but soulcaster binary is unavailable: %w", err)
				}
			} else if len(cmdArgs) > 0 && policy.NormalizeBinaryName(cmdArgs[0]) != "soulcaster" {
				effectiveCmdArgs = append([]string{"soulcaster", "wrap", "--"}, cmdArgs...)
			}
		}
	}

	// Enforce cryptographic pillar digest pinning (when pillar_digests or trust pins are configured).
	pillarResolver := opts.PillarResolver
	if pillarResolver == nil {
		pillarResolver = pillars.DefaultResolver()
	}
	pillarReq := pillars.RequirementsFromPolicy(pol)
	if err := pillarResolver.EnforceRequired(pillarReq); err != nil {
		return nil, err
	}

	trustedCLI, trustedBinPath := isTrustedEcosystemCLI(cmdArgs, pillarResolver, pillarReq)
	if needsAttest {
		trustedCLI = false
	}
	if trustedCLI && trustedBinPath != "" {
		pinnedArgs := make([]string, len(effectiveCmdArgs))
		copy(pinnedArgs, effectiveCmdArgs)
		pinnedArgs[0] = trustedBinPath
		effectiveCmdArgs = pinnedArgs
	}

	var injectedEnv []string

	// Conjoiner DPoP subagent task binding
	if opts.SubagentTask != "" {
		if err := validateSubagentTaskID(opts.SubagentTask); err != nil {
			return nil, fmt.Errorf("invalid subagent task ID: %w (fail-closed to prevent environment injection)", err)
		}
		injectedEnv = append(injectedEnv, "CONJOINER_TASK_ID="+opts.SubagentTask)
	}

	switch selectedTier {
	case policy.Tier1:
		targetEngine = "airlock"
		bin, err := FindExecutable("airlock")
		if err != nil {
			bin = "airlock"
		}
		binPath = bin

		execArgs = append(execArgs, "run")
		if opts.Profile != "" {
			execArgs = append(execArgs, "-profile", opts.Profile)
		}
		if opts.Airgap {
			execArgs = append(execArgs, "-airgap")
		}
		if opts.Net {
			execArgs = append(execArgs, "-net")
		}
		if opts.LeaseSecrets != "" {
			execArgs = append(execArgs, "-lease-secret", opts.LeaseSecrets)
		}
		if opts.SessionTicket != "" {
			execArgs = append(execArgs, "-session-ticket", opts.SessionTicket)
		}

		execArgs = append(execArgs, "--")
		execArgs = append(execArgs, effectiveCmdArgs...)

	case policy.Tier2:
		targetEngine = "aegisbox"
		bin, err := bridge.DiscoverAegisbox()
		if err != nil {
			// Fallback to local search
			bin, err = FindExecutable("aegisbox")
		}
		if err != nil {
			bin = "aegisbox"
		}
		binPath = bin

		execArgs = append(execArgs, "exec", "-engine", "microvm")
		if opts.Airgap {
			execArgs = append(execArgs, "-airgap")
		}
		if opts.LeaseSecrets != "" {
			execArgs = append(execArgs, "-allow-env", opts.LeaseSecrets)
		}

		execArgs = append(execArgs, "--")
		execArgs = append(execArgs, effectiveCmdArgs...)

	default:
		return nil, fmt.Errorf("unsupported tier: %v", selectedTier)
	}

	// Zero-hop-tax ambient handoff of authoritative opaque downstream policy blocks (EPVP v1).
	// Trusted ecosystem CLIs receive full BONJOSKI_POLICY_* bindings; untrusted workloads routed
	// through airlock/aegisbox receive only the sandbox's own BONJOSKI_POLICY_<SANDBOX> binding.
	sandboxEnvVar := "BONJOSKI_POLICY_" + strings.ToUpper(targetEngine)
	if len(effRes.EnvBindings) > 0 {
		if trustedCLI {
			injectedEnv = append(injectedEnv, effRes.EnvBindings...)
		} else {
			injectedEnv = append(injectedEnv, filterSandboxEnvBindings(effRes.EnvBindings, targetEngine)...)
		}
	}

	return &Decision{
		Tier:                selectedTier,
		Engine:              targetEngine,
		BinaryPath:          binPath,
		ExecArgs:            execArgs,
		InjectedEnv:         injectedEnv,
		Warnings:            mergeWarnings,
		Reason:              matchReason,
		Command:             cmdArgs,
		Options:             opts,
		PolicyFile:          policyFile,
		PolicyMode:          effRes.Mode,
		TrustedWorkload:     trustedCLI,
		SandboxPolicyEnvVar: sandboxEnvVar,
	}, nil
}

// Execute runs the command according to the routing Decision.
func Execute(ctx context.Context, dec *Decision) (int, error) {
	if dec.Tier == policy.Tier2 {
		if err := VerifyTier2Health(); err != nil {
			return 1, fmt.Errorf("fabrial: %w", err)
		}
	}

	if dec.Options != nil && !dec.Options.Quiet {
		banner := "💎 Fabrial Multi-Tier Router"
		switch dec.Tier {
		case policy.Tier1:
			fmt.Fprintf(dec.Options.Stderr, "%s: Routing to %s (<15ms cold start)\n   Policy Rationale: %s\n",
				banner, dec.Tier.String(), dec.Reason)
		case policy.Tier2:
			fmt.Fprintf(dec.Options.Stderr, "%s: Routing to %s (~100ms hardware isolation)\n   Policy Rationale: %s\n",
				banner, dec.Tier.String(), dec.Reason)
		}
	}

	if dec.Options != nil && dec.Options.DryRun {
		if len(dec.InjectedEnv) > 0 {
			fmt.Fprintf(dec.Options.Stdout, "Injected-Env: %s\n", strings.Join(dec.InjectedEnv, " "))
		}
		fmt.Fprintf(dec.Options.Stdout, "Dry-run: %s %s\n", dec.BinaryPath, strings.Join(dec.ExecArgs, " "))
		return 0, nil
	}

	// Bound concurrent Tier 2 microVM launches across N subagents via cross-process flock queue
	if dec.Tier == policy.Tier2 {
		q := getTier2ExecutionQueue()
		reqID := fmt.Sprintf("exec-%d-%d", os.Getpid(), tier2ReqSeq.Add(1))
		subtask := ""
		if dec.Options != nil {
			subtask = dec.Options.SubagentTask
		}
		lease, err := q.AcquireSlot(ctx, queue.WorkloadRequest{
			SessionID: reqID,
			SubtaskID: subtask,
			Command:   dec.Command,
		})
		if err != nil {
			return 1, fmt.Errorf("fabrial: Tier 2 microVM queue rejected workload: %w", err)
		}
		defer lease.Release()
	}

	cmd := exec.CommandContext(ctx, dec.BinaryPath, dec.ExecArgs...)
	procident.ConfigureChildProcGroup(cmd)
	if !dec.TrustedWorkload || len(dec.InjectedEnv) > 0 {
		cmd.Env = filterChildEnv(os.Environ(), dec.InjectedEnv, dec.TrustedWorkload, dec.SandboxPolicyEnvVar)
	}
	if dec.Options != nil {
		if dec.Options.Dir != "" {
			cmd.Dir = dec.Options.Dir
		}
		cmd.Stdin = dec.Options.Stdin
		cmd.Stdout = dec.Options.Stdout
		cmd.Stderr = dec.Options.Stderr
	}

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}

	return 0, nil
}

// FindExecutable searches for a binary across trusted Homebrew/system prefixes and absolute
// PATH directories, enforcing Layer 1 (zero-execution Go debug/buildinfo provenance for all
// bonjoski ecosystem binaries) and Layer 2 (regular executable, non-world-writable binary and
// parent dir, UID ownership, canonical EvalSymlinks path).
func FindExecutable(name string) (string, error) {
	return pillars.LookupExecutable(name)
}

// ResolveAegisboxSocketPath returns the path to the Aegisbox daemon Unix domain socket.
func ResolveAegisboxSocketPath() string {
	if s := os.Getenv("AEGISBOX_SOCKET"); s != "" {
		return s
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".aegisbox", "aegisboxd.sock")
	}
	return filepath.Join(os.TempDir(), "aegisboxd.sock")
}

// CheckAegisboxDaemon checks whether the Aegisbox resident daemon socket is online and connectable.
// Invariant #2: Fail-closed if socket permissions are insecure (non-0600), symlinked, or owned by another user.
func CheckAegisboxDaemon() (bool, string) {
	sockPath := ResolveAegisboxSocketPath()

	fi, err := os.Lstat(sockPath)
	if err != nil {
		return false, sockPath
	}

	if !verifySocketSecurity(fi) {
		return false, sockPath
	}

	conn, err := net.DialTimeout("unix", sockPath, 500*time.Millisecond)
	if err != nil {
		return false, sockPath
	}
	_ = conn.Close()
	return true, sockPath
}

// VerifyTier2Health checks that the Tier 2 microVM engine is available and active.
// Fails closed if the daemon socket is offline or the binary is not found to prevent isolation inversion.
func VerifyTier2Health() error {
	bin, err := bridge.DiscoverAegisbox()
	if err != nil {
		bin, err = FindExecutable("aegisbox")
	}
	if err != nil {
		return fmt.Errorf("Tier 2 hypervisor engine unavailable: aegisbox executable not found (%w)", err)
	}

	online, sockPath := CheckAegisboxDaemon()
	if !online {
		return fmt.Errorf("Tier 2 microVM isolation unavailable: daemon socket %s is offline (fail-closed to prevent isolation inversion; run 'fabrial daemon start' or use Tier 1)", sockPath)
	}

	_ = bin
	return nil
}

// validateSubagentTaskID asserts that task tokens contain only safe alphanumeric characters,
// hyphens, and underscores to prevent newline/environment injection into the execution plane.
func validateSubagentTaskID(taskID string) error {
	if taskID == "" {
		return nil
	}
	if len(taskID) > 128 {
		return errors.New("subagent task ID exceeds 128 character limit")
	}
	for _, r := range taskID {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return fmt.Errorf("invalid character %q in subagent task ID: must only contain [a-zA-Z0-9_-]", r)
		}
	}
	return nil
}

// isBuildCommand checks if the command arguments match a compiler or build pipeline tool.
// Recursively unpeels wrappers (env, command, nohup, nice, timeout, stdbuf, xargs, sh/bash/zsh -c),
// normalizes versioned binaries, and strips global flags to defeat evasion.
func isBuildCommand(cmdArgs []string) bool {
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
		tool := canon[0]
		switch tool {
		case "make", "cmake", "ninja", "gcc", "g++", "clang", "clang++", "rustc":
			return true
		case "go":
			if len(canon) >= 2 {
				sub := canon[1]
				if sub == "build" || sub == "install" {
					return true
				}
				if sub == "test" {
					for _, a := range canon[2:] {
						if a == "-c" || strings.HasPrefix(a, "-c=") {
							return true
						}
					}
				}
			}
		case "cargo":
			if len(canon) >= 2 && (canon[1] == "build" || canon[1] == "check") {
				return true
			}
		}
	}

	return false
}
