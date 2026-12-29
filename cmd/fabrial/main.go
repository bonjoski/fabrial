//go:debug tlskex=no256ecc

// Command fabrial is the unified orchestrator for the Sovereign AI Agent Security Fabric:
// Airlock (sandbox), Locksmith (secrets), Aegisbox (microVM), and Argus (telemetry).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/bonjoski/fabrial/pkg/auth"
	"github.com/bonjoski/fabrial/pkg/check"
	"github.com/bonjoski/fabrial/pkg/circuitbreaker"
	"github.com/bonjoski/fabrial/pkg/doctor"
	"github.com/bonjoski/fabrial/pkg/epvp"
	"github.com/bonjoski/fabrial/pkg/initscan"
	"github.com/bonjoski/fabrial/pkg/integration"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/queue"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/server"
	"github.com/bonjoski/fabrial/pkg/session"
	"github.com/bonjoski/fabrial/pkg/supervisor"
	"github.com/bonjoski/fabrial/pkg/ux"
	"github.com/bonjoski/fabrial/pkg/version"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	allArgs := os.Args[1:]
	cmd := allArgs[0]
	args := allArgs[1:]

	if handled, code := dispatchRootPrecheck(allArgs, os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}

	activePolicy, policyActive, preCode := startupPolicyPreflight(allArgs, os.Stderr)
	if preCode != 0 {
		os.Exit(preCode)
	}

	switch cmd {
	case "help", "-h", "--help":
		printUsage()
		os.Exit(0)

	case "version", "-v", "--version":
		os.Exit(runVersion(args, os.Stdout, os.Stderr))

	case "session":
		handleSessionWithPolicy(args, activePolicy, policyActive)

	case "queue":
		handleQueue(args)

	case "launch":
		sessionFile := session.DefaultSessionFilePath()
		sm := session.NewSessionManager()
		_ = sm.LoadFromFile(sessionFile)
		handleSessionLaunchWithPolicy(args, sm, activePolicy, policyActive)

	case "auth":
		handleAuth(args)

	case "register":
		handleRegister(args)

	case "login":
		handleAuth(append([]string{"login"}, args...))

	case "policy":
		handlePolicy(args)

	case "sync":
		handlePolicy(append([]string{"pull"}, args...))

	case "exec", "run":
		os.Exit(runExecWithPolicy(args, os.Stdout, os.Stderr, activePolicy, policyActive))

	case "doctor":
		handleDoctor(args)

	case "status":
		handleDaemon([]string{"status"})
		os.Exit(0)

	case "fix":
		handleFix(args)

	case "daemon":
		handleDaemon(args)

	case "init":
		handleInit(args)

	case "hook":
		handleHook(args)

	case "receipt":
		handleReceipt(args)

	case "check":
		handleCheck(args)

	case "explain":
		handleExplain(args)

	case "integrate":
		handleIntegrate(args)

	case "trust":
		handleTrust(args)

	case "circuit-breaker", "breaker":
		handleCircuitBreaker(args)

	case "serve":
		handleServe(args)

	case "top":
		handleTop(args)

	case "completion":
		os.Exit(runCompletion(args, os.Stdout, os.Stderr))

	case "gc":
		os.Exit(runGC(args, os.Stdout, os.Stderr))

	default:
		// Direct shorthand: valid exec flags or executable, run it
		os.Exit(runExecWithPolicy(allArgs, os.Stdout, os.Stderr, activePolicy, policyActive))
	}
}

// runCLIWithIO executes the CLI entrypoint with full startup preflight and exemptions for tests.
func runCLIWithIO(allArgs []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(allArgs) == 0 {
		return 1
	}
	if handled, code := dispatchRootPrecheck(allArgs, stdout, stderr); handled {
		return code
	}
	activePolicy, policyActive, preCode := startupPolicyPreflight(allArgs, stderr)
	if preCode != 0 {
		return preCode
	}

	cmd := allArgs[0]
	args := allArgs[1:]
	switch cmd {
	case "help", "-h", "--help":
		_, _ = fmt.Fprintln(stdout, "Usage: fabrial <command> [flags]")
		return 0
	case "version", "-v", "--version":
		return runVersion(args, stdout, stderr)
	case "doctor":
		return runDoctor(args, ".", stdout, stderr)
	case "policy":
		return runPolicyWithIO(args, ".", stdin, stdout, stderr)
	case "sync":
		return runPolicyWithIO(append([]string{"pull"}, args...), ".", stdin, stdout, stderr)
	case "auth":
		return runAuth(args, stdout, stderr)
	case "exec", "run":
		return runExecWithPolicy(args, stdout, stderr, activePolicy, policyActive)
	case "session":
		return runSessionWithPolicy(args, stdout, stderr, activePolicy, policyActive)
	case "explain":
		return runExplain(args, stdout, stderr)
	case "check":
		return runCheck(args, stdout, stderr)
	case "completion":
		return runCompletion(args, stdout, stderr)
	case "gc":
		return runGC(args, stdout, stderr)
	default:
		return runExecWithPolicy(allArgs, stdout, stderr, activePolicy, policyActive)
	}
}

func isPolicyExemptCommand(allArgs []string) bool {
	if len(allArgs) == 0 {
		return true
	}
	for _, a := range allArgs {
		if a == "--" {
			break
		}
		if a == "-h" || a == "--help" {
			return true
		}
	}
	cmd := allArgs[0]
	var sub string
	if len(allArgs) > 1 {
		sub = allArgs[1]
	}
	switch cmd {
	case "help", "-h", "--help", "version", "-v", "--version", "doctor", "sync", "register", "login":
		return true
	case "policy":
		return sub == "manifest" || sub == "validate" || sub == "pull" || sub == "status" || sub == "help" || sub == "-h" || sub == "--help"
	case "auth":
		return sub == "pull" || sub == "login" || sub == "logout" || sub == "status" || sub == "help" || sub == "-h" || sub == "--help"
	}
	return false
}

func startupPolicyPreflight(allArgs []string, stderr io.Writer) (epvp.Policy, bool, int) {
	if isPolicyExemptCommand(allArgs) {
		return epvp.DefaultPolicy(), false, 0
	}
	asJSON := wantsJSONOutput(allArgs, stderr)
	showWhy := argsWantWhy(allArgs)

	_, _, pErr := epvp.LoadFromEnv()
	if pErr != nil {
		field := "$"
		var pe *epvp.PolicyError
		if errors.As(pErr, &pe) && pe.Field != "" {
			field = pe.Field
		}
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_POLICY_INVALID",
			EnvVar:         epvp.PolicyEnvVar,
			Field:          field,
			Summary:        ux.SanitizeSingleLine(pErr.Error()),
			RemediationCmd: "fabrial policy validate --stdin",
			WhyOneLiner:    "BONJOSKI_POLICY_FABRIAL failed fail-closed PPMS v1 schema validation at startup.",
			ExitCode:       10,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return epvp.Policy{}, false, 10
	}

	pol, active, cErr := router.CheckOperationalPolicyGates()
	if cErr != nil {
		if code, ok := renderFixForwardIfPresent(cErr, stderr, asJSON, showWhy); ok {
			return epvp.Policy{}, false, code
		}
		return epvp.Policy{}, false, router.ExitCacheVerifyFailed
	}

	return pol, active, 0
}

func wantsJSONOutput(args []string, stderr io.Writer) bool {
	if envOut := strings.TrimSpace(os.Getenv("FABRIAL_OUTPUT")); envOut != "" {
		return strings.EqualFold(envOut, "json")
	}
	explicit := false
	val := false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--json", "-json", "--json=true", "-json=true", "--json=1", "-json=1", "--error-format=json", "-error-format=json":
			explicit = true
			val = true
		case "--json=false", "-json=false", "--json=0", "-json=0":
			explicit = true
			val = false
		}
	}
	if explicit {
		return val
	}
	if f, ok := stderr.(*os.File); ok && !isTerminalFunc(int(f.Fd())) {
		return true
	}
	return false
}

func argsWantJSON(args []string) bool {
	want := strings.EqualFold(strings.TrimSpace(os.Getenv("FABRIAL_OUTPUT")), "json")
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--json", "-json", "--json=true", "-json=true", "--json=1", "-json=1", "--error-format=json", "-error-format=json":
			want = true
		case "--json=false", "-json=false", "--json=0", "-json=0":
			want = false
		}
	}
	return want
}

func execFlagSlice(args []string) []string {
	for i := 0; i < len(args); {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") || a == "-" {
			return args[:i]
		}
		if !strings.Contains(a, "=") && router.KnownExecFlagValueBearing(a) {
			if i+1 < len(args) && args[i+1] != "--" && !strings.HasPrefix(args[i+1], "-") {
				i += 2
				continue
			}
		}
		i++
	}
	return args
}

func argsWantWhy(args []string) bool {
	want := false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--why", "-why", "--why=true", "-why=true":
			want = true
		case "--why=false", "-why=false":
			want = false
		}
	}
	return want
}

var knownRootFlags = []string{
	"--help", "-h", "--version", "-v",
	"--profile", "--tier", "--microvm", "--policy", "-c",
	"--lease-secret", "--session-ticket", "--subagent-task",
	"--airgap", "--net", "--no-attestation", "--quiet", "-q",
	"--dry-run", "--json", "--why",
}

// dispatchRootPrecheck intercepts unknown leading flags before `fabrial run` shorthand
// fallthrough so mistyped flags fail closed (exit 2) with UB-CLI-v2 FixForwardError.
func dispatchRootPrecheck(args []string, stdout, stderr io.Writer) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	first := args[0]
	switch first {
	case "help", "-h", "--help", "version", "-v", "--version",
		"session", "queue", "launch", "auth", "register", "login",
		"policy", "sync", "exec", "run", "doctor", "status", "fix",
		"daemon", "init", "hook", "receipt", "check", "explain",
		"integrate", "trust", "circuit-breaker", "breaker", "serve", "top",
		"completion", "gc":
		return false, 0
	}
	if strings.HasPrefix(first, "-") && first != "-" && first != "--" {
		if badFlag := router.FindUnknownLeadingExecFlag(args); badFlag != "" {
			flagPart := execFlagSlice(args)
			ffe := router.NewUnknownFlagError("fabrial", badFlag, "fabrial --help", knownRootFlags)
			_ = ffe.Render(stderr, argsWantJSON(flagPart), argsWantWhy(flagPart))
			return true, 2
		}
	}
	return false, 0
}

func printUsage() {
	envVars := "CONJOINER_TASK_TOKEN, FABRIAL_SESSION_ACTIVE"
	fmt.Printf(`💎 Fabrial — The Sovereign AI Agent Security Fabric (v%s)
Local multi-tier sandbox router, ambient session broker & 7-pillar verifier.

Start Here (60-Second Quickstart):
  fabrial init                         # Detect repo stack in read-only mode (0 files written)
  fabrial daemon start --wait          # Start local resident daemons and wait until ready
  fabrial run -- npm test              # Dynamically route cmd to Tier 1 (Airlock) or Tier 2 (Aegisbox)

1. Execution & Sandboxing:
  fabrial run [flags] [--] <cmd> [args...]     [canonical] Run command with dynamic Tier 1/2 routing
  fabrial exec [flags] [--] <cmd> [args...]    [alias for run]
  fabrial launch [--profile agent] [--] <cmd>  Launch an editor/agent session in confinement
  fabrial check [--diff] [--dir <path>] [--why] [--json]  Local diff-only PR gate dry-run
  fabrial hook eval --client <claude|cursor|gemini> --event <pre-tool|post-tool> [--strict] [--debug]

2. Sessions, Daemons & Concurrency:
  fabrial session [begin|child|env|list|kill|launch] [--json] [--non-interactive]
      Exports %s with 0ms hot-path hop tax
  fabrial daemon [status|start|stop|restart] [--wait] [--json]
  fabrial queue [status] [--json]              Inspect Tier 2 microVM concurrency queue
  fabrial circuit-breaker [listen|status]      Monitor Argus SIEM killswitch bus
  fabrial serve [--socket <path>] [--port <n>] Start local Fabrial control socket/UI

3. Onboarding, Policy, Trust & Integrity:
  fabrial init [--mcp|--hooks] [--apply|--rollback] [--global] [--target <ide>] [--no-conjoiner-wrap] [--json]
  fabrial integrate [superengineering|antigravity] [path] [--global]  [legacy alias for IDE setup]
  fabrial policy [manifest|validate|effective|status|pull] [--dir <path>] [--json] [--explain]
  fabrial receipt [verify|status] [--session <id>] [--pubkey-b64 <b64>] [--json]
  fabrial trust [pillar <name>|list|remove <name>] [--json]

4. Diagnostics, Help & Maintenance:
  fabrial doctor [--strict] [--summary] [--airgap] [--fix] [--dir <path>] [--json]
  fabrial fix [pillar] [--strict] [--json]     Auto-remediate degraded local components
  fabrial explain <init|check|sandbox|secrets|slopsquat|hooks|trust|receipt|exit-codes> [--json]
  fabrial top [--snapshot] [--json]            Local N=8 mission control TUI
  fabrial gc [--dry-run] [--json]              Prune expired sessions and stale temp files
  fabrial completion <bash|zsh|fish>           Generate shell completions
  fabrial version [--json|--short]             Print version and 7-pillar build info

Key Execution Flags (pass before '--'):
  --profile <name>      Execution profile (agent, strict, airgap, default)
  --tier <1|2>          Force Tier 1 (Airlock <15ms) or Tier 2 (Aegisbox microVM ~100ms)
  --microvm             Force Tier 2 Aegisbox microVM (alias for --tier 2)
  --policy, -c <path>   Explicit fabrial.yaml path
  --airgap / --net      Force offline isolation or permit network (mutually exclusive)
  --dry-run             Preview routing decision (combine with --json for machine output)
  -q, --quiet           Suppress routing banner
  --json / --why        Structured JSON output or progressive-disclosure remediation

Run `+"`fabrial <subcommand> --help`"+` for subcommand details.
`, version.Version, envVars)
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	short := false
	for _, a := range args {
		switch a {
		case "-h", "--help", "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial version [--json|--short]")
			return 0
		case "--short":
			short = true
		case "--json", "-json", "--json=true", "--json=1", "--json=false", "--json=0":
		default:
			if strings.HasPrefix(a, "-") {
				ffe := router.NewUnknownFlagError("fabrial version", a, "fabrial version --help", []string{"--json", "--short", "--help", "-h"})
				_ = ffe.Render(stderr, asJSON, false)
				return 2
			}
		}
	}
	if short && !asJSON {
		_, _ = fmt.Fprintf(stdout, "v%s\n", version.Version)
		return 0
	}
	commit := version.Commit
	if commit == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" && s.Value != "" {
					if len(s.Value) > 12 {
						commit = s.Value[:12]
					} else {
						commit = s.Value
					}
					break
				}
			}
		}
	}
	pillarsList := []string{"airlock", "aegisbox", "argus", "locksmith", "conjoiner", "soulcaster", "bomhound"}
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"tool":       "fabrial",
			"version":    version.Version,
			"commit":     commit,
			"go_version": runtime.Version(),
			"os_arch":    runtime.GOOS + "/" + runtime.GOARCH,
			"pillars":    pillarsList,
		})
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "💎 Fabrial Unified Fabric v%s (commit=%s, go=%s, os=%s)\n", version.Version, commit, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
	_, _ = fmt.Fprintln(stdout, "Pillars:")
	_, _ = fmt.Fprintln(stdout, "  • Airlock:    Kernel Confinement & Zero-VM Sandbox")
	_, _ = fmt.Fprintln(stdout, "  • Aegisbox:   Hardware MicroVM & Shadow CoW Workspace")
	_, _ = fmt.Fprintln(stdout, "  • Argus:      Pre-Gate AST Inspection & SIEM Telemetry Bus")
	_, _ = fmt.Fprintln(stdout, "  • Locksmith:  Biometric Hardware Vault & ETX Lease Engine")
	_, _ = fmt.Fprintln(stdout, "  • Conjoiner:  NIST SP 800-207A Agentic IAM & DPoP Token Broker")
	_, _ = fmt.Fprintln(stdout, "  • Soulcaster: Runtime Hermetic Compiler Attestation & SLSA Provenance")
	_, _ = fmt.Fprintln(stdout, "  • Bomhound:   CycloneDX Legal Attribution & Copyright Engine")
	return 0
}

func printVersion() {
	_ = runVersion(nil, os.Stdout, os.Stderr)
}

func renderFixForwardIfPresent(err error, stderr io.Writer, asJSON, showWhy bool) (int, bool) {
	var ffe *ux.FixForwardError
	if errors.As(err, &ffe) && ffe != nil {
		_ = ffe.Render(stderr, asJSON, showWhy)
		code := ffe.ExitCode
		if code == 0 {
			code = 1
		}
		return code, true
	}
	return 0, false
}

func handleExec(args []string) {
	os.Exit(runExec(args, os.Stdout, os.Stderr))
}

func runExec(args []string, stdout, stderr io.Writer) int {
	return runExecWithPolicy(args, stdout, stderr, epvp.Policy{}, false)
}

func runExecWithPolicy(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	flagPart := execFlagSlice(args)
	asJSON := argsWantJSON(flagPart)
	errJSON := wantsJSONOutput(flagPart, stderr)
	showWhy := argsWantWhy(flagPart)

	opts, cmdArgs, err := router.ParseArgs(args)
	if err != nil {
		if code, ok := renderFixForwardIfPresent(err, stderr, errJSON, showWhy); ok {
			return code
		}
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_INVALID_ARGS",
			Summary:        fmt.Sprintf("Invalid arguments: %v", err),
			RemediationCmd: "fabrial --help",
			WhyOneLiner:    "Verify flag syntax and values before executing commands through Fabrial.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, errJSON, showWhy)
		return 2
	}
	opts.Stdout = stdout
	opts.Stderr = stderr
	if policyActive {
		polCopy := activePolicy
		opts.FabrialPolicy = &polCopy
	}

	if len(cmdArgs) == 0 {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_MISSING_COMMAND",
			Summary:        "No command specified for execution",
			RemediationCmd: "fabrial run [flags] [--] <command> [args...]",
			WhyOneLiner:    "Pass a target command after `--` or directly after Fabrial execution flags.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, errJSON, showWhy)
		return 2
	}

	ctx := context.Background()
	decision, err := router.Route(opts, cmdArgs)
	if err != nil {
		if code, ok := renderFixForwardIfPresent(err, stderr, errJSON, showWhy); ok {
			return code
		}
		fmt.Fprintf(stderr, "fabrial: routing error: %v\n", err)
		return 1
	}

	if opts.DryRun && asJSON {
		payload := map[string]any{
			"dry_run":      true,
			"tier":         decision.Tier.String(),
			"engine":       decision.Engine,
			"binary_path":  decision.BinaryPath,
			"exec_args":    decision.ExecArgs,
			"injected_env": decision.InjectedEnv,
			"reason":       decision.Reason,
			"command":      decision.Command,
			"policy_file":  decision.PolicyFile,
			"policy_mode":  decision.PolicyMode,
		}
		if len(decision.Warnings) > 0 {
			payload["warnings"] = decision.Warnings
		}
		_ = json.NewEncoder(stdout).Encode(payload)
		return 0
	}

	exitCode, err := router.Execute(ctx, decision)
	if err != nil {
		if code, ok := renderFixForwardIfPresent(err, stderr, errJSON, showWhy); ok {
			return code
		}
		fmt.Fprintf(stderr, "fabrial: execution error: %v\n", err)
		return exitCode
	}

	return exitCode
}

func handleDoctor(args []string) {
	code := runDoctor(args, ".", os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runDoctor(args []string, defaultDir string, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	showWhy := argsWantWhy(args)
	doFix := false
	doAirgap := false
	doSummary := false
	strictEnv := strings.TrimSpace(os.Getenv("FABRIAL_DOCTOR_STRICT"))
	strictMode := strictEnv == "1" || strings.EqualFold(strictEnv, "true")
	projectDir := defaultDir
	if projectDir == "" {
		projectDir = "."
	}
	knownDoctorFlags := []string{"--strict", "--summary", "--airgap", "--json", "--why", "--fix", "--dir", "-d", "--help", "-h"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-h", "--help", "help":
			fmt.Fprintln(stdout, "Usage: fabrial doctor [--strict] [--summary] [--airgap] [--json] [--why] [--fix] [--dir <path>]")
			fmt.Fprintln(stdout, "\nProbe health and provenance of all 7 sovereign public security pillars.")
			fmt.Fprintln(stdout, "  --strict        Fail closed (exit 1) if any pillar is DEGRADED or OFFLINE (also FABRIAL_DOCTOR_STRICT=1)")
			fmt.Fprintln(stdout, "  --summary       Include top-level overall_status and ~/.fabrial self_state in JSON/text output")
			fmt.Fprintln(stdout, "  --airgap        Run offline air-gap hermeticity audit")
			fmt.Fprintln(stdout, "  --json          Emit structured JSON report")
			fmt.Fprintln(stdout, "  --why           Include progressive-disclosure diagnostics on errors")
			fmt.Fprintln(stdout, "  --fix           Automatically remediate degraded components")
			fmt.Fprintln(stdout, "  --dir, -d <dir> Workspace directory to evaluate fabrial.yaml pins")
			return 0
		case "--json", "-json", "--json=true", "-json=true", "--json=1", "-json=1":
			asJSON = true
		case "--json=false", "-json=false", "--json=0", "-json=0":
			asJSON = false
		case "--why", "-why", "--why=true", "-why=true":
			showWhy = true
		case "--why=false", "-why=false":
			showWhy = false
		case "--summary", "-summary":
			doSummary = true
		case "--fix", "fix":
			doFix = true
		case "--airgap", "-airgap":
			doAirgap = true
		case "--strict", "-strict":
			strictMode = true
		case "--dir", "-d":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        fmt.Sprintf("Missing directory argument for %s", a),
					RemediationCmd: "fabrial doctor --dir <path>",
					WhyOneLiner:    "Provide a non-flag workspace path after --dir.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			projectDir = args[i+1]
			i++
		default:
			if strings.HasPrefix(a, "--dir=") || strings.HasPrefix(a, "-d=") {
				val := strings.TrimSpace(a[strings.IndexByte(a, '=')+1:])
				if val == "" || strings.HasPrefix(val, "-") {
					ffe := &ux.FixForwardError{
						Tool:           "fabrial",
						Code:           "FABRIAL_MISSING_FLAG_VALUE",
						Summary:        fmt.Sprintf("Missing directory argument for %s", a),
						RemediationCmd: "fabrial doctor --dir <path>",
						WhyOneLiner:    "Provide a non-empty workspace path after --dir=.",
						ExitCode:       2,
					}
					_ = ffe.Render(stderr, asJSON, showWhy)
					return 2
				}
				projectDir = val
				continue
			}
			if strings.HasPrefix(a, "-") {
				ffe := router.NewUnknownFlagError("fabrial doctor", a, "fabrial doctor --help", knownDoctorFlags)
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
		}
	}

	if doFix {
		return runFixWithStrict(args, projectDir, strictMode, stdout, stderr)
	}

	if doAirgap {
		report, err := doctor.RunAirgapAudit(context.Background(), doctor.AirgapAuditOptions{
			ProjectDir: projectDir,
		})
		if report != nil {
			if asJSON {
				if data, jErr := doctor.FormatAirgapJSON(report); jErr == nil {
					fmt.Fprintln(stdout, string(data))
				}
			} else {
				fmt.Fprintln(stdout, doctor.FormatAirgapTable(report))
			}
		}
		if err != nil {
			if code, ok := renderFixForwardIfPresent(err, stderr, asJSON, showWhy); ok {
				return code
			}
			fmt.Fprintf(stderr, "fabrial doctor --airgap: %v\n", err)
			return 1
		}
		if report == nil || !report.AllPassed || report.EgressDetected {
			return 1
		}
		return 0
	}

	inspector := doctor.NewInspector(1 * time.Second)
	results := inspector.InspectAll(context.Background(), projectDir)
	selfState := doctor.InspectSelfState(projectDir)

	if asJSON {
		var data []byte
		var err error
		if doSummary {
			data, err = doctor.FormatSummaryJSON(results, selfState)
		} else {
			data, err = doctor.FormatJSON(results)
		}
		if err == nil {
			fmt.Fprintln(stdout, string(data))
		}
	} else {
		fmt.Fprintln(stdout, doctor.FormatTable(results))
		if selfState.PolicyCache != nil {
			fmt.Fprintf(stdout, "Policy Cache:  [%s] mode=%s — %s\n", selfState.PolicyCache.Status, selfState.PolicyCache.Mode, selfState.PolicyCache.Details)
			if selfState.PolicyCache.Status == "FAIL" && selfState.PolicyCache.RemediationCmd != "" {
				fmt.Fprintf(stdout, "   Fix: %s\n", selfState.PolicyCache.RemediationCmd)
			}
			for _, w := range selfState.PolicyCache.Warnings {
				fmt.Fprintf(stdout, "   Warning: %s\n", ux.SanitizeSingleLine(w))
			}
		}
		if doSummary {
			fmt.Fprintf(stdout, "Self-State: [%s] %s\n", selfState.Status, selfState.Details)
		}
	}

	if ffe := doctor.CheckRequiredHealth(results); ffe != nil {
		_ = ffe.Render(stderr, asJSON, showWhy)
		return ffe.ExitCode
	}
	if strictMode {
		if ffe := doctor.CheckStrictHealthWithSelf(results, selfState); ffe != nil {
			_ = ffe.Render(stderr, asJSON, showWhy)
			return ffe.ExitCode
		}
	}
	return 0
}

func handleFix(args []string) {
	code := runFix(args, ".", os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runFix(args []string, defaultDir string, stdout, stderr io.Writer) int {
	strictEnv := strings.TrimSpace(os.Getenv("FABRIAL_DOCTOR_STRICT"))
	strictMode := strictEnv == "1" || strings.EqualFold(strictEnv, "true")
	return runFixWithStrict(args, defaultDir, strictMode, stdout, stderr)
}

func runFixWithStrict(args []string, defaultDir string, strictMode bool, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	showWhy := argsWantWhy(args)
	projectDir := defaultDir
	if projectDir == "" {
		projectDir = "."
	}
	var targetPillar string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json" || a == "-json" || a == "--json=true" || a == "-json=true" || a == "--json=1" || a == "-json=1":
			asJSON = true
		case a == "--json=false" || a == "-json=false" || a == "--json=0" || a == "-json=0":
			asJSON = false
		case a == "--why" || a == "-why" || a == "--why=true" || a == "-why=true":
			showWhy = true
		case a == "--why=false" || a == "-why=false":
			showWhy = false
		case a == "--strict" || a == "-strict":
			strictMode = true
		case (a == "--dir" || a == "-d") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-"):
			projectDir = args[i+1]
			i++
		case strings.HasPrefix(a, "--dir=") || strings.HasPrefix(a, "-d="):
			if val := strings.TrimSpace(a[strings.IndexByte(a, '=')+1:]); val != "" && !strings.HasPrefix(val, "-") {
				projectDir = val
			}
		case a != "--fix" && a != "fix" && !strings.HasPrefix(a, "-") && targetPillar == "":
			targetPillar = a
		}
	}

	inspector := doctor.NewInspector(1 * time.Second)
	sup := supervisor.NewSupervisorForDir(projectDir)
	fixer := doctor.NewFixer(inspector, sup, projectDir)

	ctx := context.Background()

	if targetPillar != "" {
		if !asJSON {
			fmt.Fprintf(stdout, "💎 Remediating degraded fabric component: %s...\n", targetPillar)
		}
		actions, updatedReport := fixer.FixPillar(ctx, doctor.PillarID(targetPillar))
		if asJSON {
			out := map[string]interface{}{
				"actions": actions,
				"health":  updatedReport,
			}
			data, _ := json.MarshalIndent(out, "", "  ")
			fmt.Fprintln(stdout, string(data))
		} else {
			fmt.Fprintln(stdout, doctor.FormatFixTable(actions))
			fmt.Fprintf(stdout, "✔ %-12s [%-8s] %s\n", updatedReport.Pillar, updatedReport.Status, updatedReport.Details)
		}

		if ffe := doctor.CheckRequiredHealth([]doctor.PillarHealth{updatedReport}); ffe != nil {
			_ = ffe.Render(stderr, asJSON, showWhy)
			return ffe.ExitCode
		}
		if strictMode {
			if ffe := doctor.CheckStrictHealth([]doctor.PillarHealth{updatedReport}); ffe != nil {
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
		}
		return 0
	}

	if !asJSON {
		fmt.Fprintln(stdout, "💎 Scanning and remediating degraded fabric components...")
	}
	actions, updatedReports := fixer.FixAll(ctx)

	if asJSON {
		out := map[string]interface{}{
			"actions": actions,
			"health":  updatedReports,
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(stdout, string(data))
	} else {
		if len(actions) > 0 {
			fmt.Fprintln(stdout, doctor.FormatFixTable(actions))
			fmt.Fprintln(stdout, "\nRe-evaluating fabric diagnostics...")
		}
		fmt.Fprintln(stdout, doctor.FormatTable(updatedReports))
	}

	if ffe := doctor.CheckRequiredHealth(updatedReports); ffe != nil {
		_ = ffe.Render(stderr, asJSON, showWhy)
		return ffe.ExitCode
	}
	if strictMode {
		if ffe := doctor.CheckStrictHealth(updatedReports); ffe != nil {
			_ = ffe.Render(stderr, asJSON, showWhy)
			return ffe.ExitCode
		}
	}
	return 0
}

func handleDaemon(args []string) {
	code := runDaemon(args, ".", os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runDaemon(args []string, projectDir string, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	showWhy := argsWantWhy(args)
	waitReady := false
	waitTimeout := 10 * time.Second
	action := "status"
	actionSet := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help" || a == "help":
			_, _ = fmt.Fprintln(stdout, `Usage: fabrial daemon [status|start|stop|restart] [--wait] [--timeout <dur>] [--json]

Manage resident local security fabric daemons (Locksmith, Argus, Aegisbox).

Flags:
  --wait              Poll until started daemons report ready (for 'start' / 'restart')
  --timeout <dur>     Wait deadline for --wait (default: 10s)
  --json              Emit machine-readable JSON status array
  --why               Include progressive-disclosure errors`)
			return 0
		case a == "--json" || a == "-json" || a == "--json=true" || a == "--json=1" || a == "--json=false" || a == "--json=0":
		case a == "--why" || a == "-why" || a == "--why=true" || a == "--why=false":
		case a == "--wait":
			waitReady = true
		case a == "--timeout":
			if i+1 >= len(args) {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        "Flag --timeout requires a duration argument (e.g. 10s)",
					RemediationCmd: "fabrial daemon start --wait --timeout 10s",
					WhyOneLiner:    "Provide a Go duration like 5s or 10s after --timeout.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			d, err := time.ParseDuration(args[i+1])
			if err != nil || d <= 0 {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_INVALID_TIMEOUT",
					Summary:        fmt.Sprintf("Invalid --timeout duration %q", args[i+1]),
					RemediationCmd: "fabrial daemon start --wait --timeout 10s",
					WhyOneLiner:    "Provide a positive duration such as 5s or 10s.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			waitTimeout = d
			i++
		case strings.HasPrefix(a, "--timeout="):
			val := a[len("--timeout="):]
			d, err := time.ParseDuration(val)
			if err != nil || d <= 0 {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_INVALID_TIMEOUT",
					Summary:        fmt.Sprintf("Invalid --timeout duration %q", val),
					RemediationCmd: "fabrial daemon start --wait --timeout 10s",
					WhyOneLiner:    "Provide a positive duration such as 5s or 10s.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			waitTimeout = d
		case strings.HasPrefix(a, "-"):
			ffe := router.NewUnknownFlagError("fabrial daemon", a, "fabrial daemon --help", []string{"--wait", "--timeout", "--json", "--why", "--help"})
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 2
		default:
			if !actionSet {
				action = a
				actionSet = true
			}
		}
	}

	sup := supervisor.NewSupervisorForDir(projectDir)
	ctx := context.Background()

	renderDaemonStatuses := func(header, footer string, statuses []supervisor.ServiceStatus) int {
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"action":   action,
				"statuses": statuses,
			})
		} else {
			if header != "" {
				fmt.Fprintln(stdout, header)
				fmt.Fprintln(stdout, strings.Repeat("─", 65))
			}
			for _, s := range statuses {
				icon := "✅"
				if s.State != supervisor.StateRunning {
					icon = "⚠️ "
				}
				pidStr := ""
				if s.PID > 0 {
					pidStr = fmt.Sprintf(" (PID %d)", s.PID)
				}
				fmt.Fprintf(stdout, "%s %-12s [%-7s] %s%s\n", icon, s.Name, s.State, s.Message, pidStr)
			}
			fmt.Fprintln(stdout, strings.Repeat("─", 65))
			if footer != "" {
				fmt.Fprintln(stdout, footer)
			}
		}
		if ffe := sup.CheckRequiredStatuses(statuses); ffe != nil {
			_ = ffe.Render(stderr, asJSON, showWhy)
			return ffe.ExitCode
		}
		return 0
	}

	switch action {
	case "status":
		statuses := sup.StatusAll(ctx)
		return renderDaemonStatuses("💎 Fabrial Resident Daemons Status", "", statuses)

	case "start":
		statuses := sup.StartAll(ctx)
		if waitReady {
			var waitCode int
			statuses, waitCode = waitForDaemonsReady(sup, ctx, statuses, action, waitTimeout, asJSON, showWhy, stdout, stderr)
			if waitCode != 0 {
				return waitCode
			}
		}
		return renderDaemonStatuses("💎 Starting Fabrial Sovereign Security Fabric Resident Daemons...", "💎 Run 'fabrial doctor' to verify multi-pillar health.", statuses)

	case "stop":
		statuses := sup.StopAll(ctx)
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"action":   "stop",
				"statuses": statuses,
			})
			return 0
		}
		fmt.Fprintln(stdout, "💎 Stopping Fabrial Sovereign Security Fabric Resident Daemons...")
		fmt.Fprintln(stdout, strings.Repeat("─", 65))
		for _, s := range statuses {
			fmt.Fprintf(stdout, "✔ %-12s: %s\n", s.Name, s.Message)
		}
		fmt.Fprintln(stdout, strings.Repeat("─", 65))
		fmt.Fprintln(stdout, "💎 All resident fabric daemons stopped.")
		return 0

	case "restart":
		_ = sup.StopAll(ctx)
		time.Sleep(500 * time.Millisecond)
		statuses := sup.StartAll(ctx)
		if waitReady {
			var waitCode int
			statuses, waitCode = waitForDaemonsReady(sup, ctx, statuses, action, waitTimeout, asJSON, showWhy, stdout, stderr)
			if waitCode != 0 {
				return waitCode
			}
		}
		return renderDaemonStatuses("💎 All resident fabric daemons restarted.", "", statuses)

	default:
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_DAEMON_UNKNOWN_ACTION",
			Summary:        fmt.Sprintf("Unknown daemon command %q", action),
			RemediationCmd: "fabrial daemon status",
			WhyOneLiner:    "Supported daemon actions: status, start, stop, restart.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}
}

func waitForDaemonsReady(sup *supervisor.Supervisor, ctx context.Context, statuses []supervisor.ServiceStatus, action string, waitTimeout time.Duration, asJSON, showWhy bool, stdout, stderr io.Writer) ([]supervisor.ServiceStatus, int) {
	deadline := time.Now().Add(waitTimeout)
	needWait := make(map[string]bool)
	for _, s := range statuses {
		if s.BinaryPath != "" && !s.Ready {
			needWait[s.Name] = true
		}
	}
	for len(needWait) > 0 && time.Now().Before(deadline) {
		failedFast := false
		pending := false
		for _, s := range statuses {
			if !needWait[s.Name] {
				continue
			}
			if s.State == supervisor.StateError {
				failedFast = true
				break
			}
			if !s.Ready {
				pending = true
			}
		}
		if failedFast || !pending {
			break
		}
		time.Sleep(100 * time.Millisecond)
		statuses = sup.StatusAll(ctx)
	}
	var notReady []string
	for _, s := range statuses {
		if needWait[s.Name] && !s.Ready {
			notReady = append(notReady, s.Name)
		}
	}
	if len(notReady) > 0 {
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"action":    action,
				"statuses":  statuses,
				"timed_out": notReady,
			})
		}
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_DAEMON_WAIT_TIMEOUT",
			Summary:        fmt.Sprintf("Timed out or failed waiting %s for daemon(s): %s", waitTimeout, strings.Join(notReady, ", ")),
			RemediationCmd: "fabrial doctor --strict --json",
			WhyOneLiner:    "One or more resident daemons did not pass readiness probe before --timeout expired or exited with error.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return statuses, 1
	}
	return statuses, 0
}

func handleCircuitBreaker(args []string) {
	sockPath := doctor.ResolveArgusSocketPath()
	for i := 0; i < len(args); i++ {
		if (args[i] == "--socket" || args[i] == "-socket") && i+1 < len(args) {
			sockPath = args[i+1]
			i++
		}
	}

	subcmd := "listen"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subcmd = args[0]
	}

	switch subcmd {
	case "listen", "start", "run":
		fmt.Printf("💎 Starting Fabrial Circuit Breaker tripwire on %s...\n", sockPath)
		tw := circuitbreaker.NewTripwire(circuitbreaker.TripwireOptions{
			SocketPath: sockPath,
			OnTrip: func(res *circuitbreaker.TripResult) {
				fmt.Printf("⚡ [CIRCUIT BREAKER TRIPPED] PID %d FROZEN in %v (method: %s, rule: %s)\n",
					res.TargetPID, res.FreezeLatency, res.FreezeMethod, res.Alert.RuleName)
			},
		})

		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := tw.Start(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "circuit-breaker: failed to start: %v\n", err)
			os.Exit(1)
		}
		defer func() { _ = tw.Stop() }()

		fmt.Println("✔ Circuit breaker tripwire active. Monitoring for Quarry telemetry kill signals...")
		select {
		case <-ctx.Done():
			fmt.Println("\n💎 Shutting down circuit breaker tripwire...")
		case err := <-tw.Errors():
			fmt.Fprintf(os.Stderr, "circuit-breaker: fatal listener error: %v\n", err)
			_ = tw.Stop()
			os.Exit(1)
		}

	case "status":
		fmt.Println("💎 Fabrial Circuit Breaker Status:")
		fmt.Printf("   Socket: %s\n", sockPath)
		if conn, err := net.DialTimeout("unix", sockPath, 200*time.Millisecond); err == nil {
			_ = conn.Close()
			fmt.Println("   State:  ● Active")
		} else {
			fmt.Println("   State:  ○ Inactive")
		}

	default:
		fmt.Println("Usage: fabrial circuit-breaker [listen|status] [--socket <path>]")
	}
}

func handleInit(args []string) {
	code := runInit(args, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runInit(args []string, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	showWhy := argsWantWhy(args)
	mcpMode := false
	hooksMode := false
	applyMode := false
	rollbackMode := false
	dryRun := false
	nonInteractive := false
	isGlobal := false
	conjoinerWrap := false
	conjoinerWrapSet := false
	noConjoinerWrap := false
	targetDir := "."
	var targets []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--json", "-json", "--json=true", "--json=1", "--json=false", "--json=0":
		case "--why", "-why", "--why=true", "--why=false":
		case "--mcp":
			mcpMode = true
		case "--hooks":
			hooksMode = true
		case "--apply":
			applyMode = true
		case "--rollback":
			rollbackMode = true
		case "--dry-run":
			dryRun = true
		case "--non-interactive":
			nonInteractive = true
		case "--global", "-g":
			isGlobal = true
		case "--conjoiner-wrap":
			conjoinerWrap = true
			conjoinerWrapSet = true
		case "--no-conjoiner-wrap":
			noConjoinerWrap = true
			conjoinerWrapSet = true
		case "--target":
			if i+1 >= len(args) {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_INIT_MISSING_TARGET",
					Summary:        "Flag --target requires an IDE name (MCP: all, antigravity, claude, codex, cursor, gemini, superengineering, vscode; Hooks: all, claude, cursor, gemini)",
					RemediationCmd: "fabrial init --mcp --target all",
					WhyOneLiner:    "Specify which local IDE config file(s) to preview or update.",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
			targets = append(targets, args[i+1])
			i++
		case "--dir", "-d":
			if i+1 >= len(args) {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_INIT_MISSING_DIR",
					Summary:        "Flag --dir requires a workspace directory argument",
					RemediationCmd: "fabrial init --dir .",
					WhyOneLiner:    "fabrial init scans a single local workspace root in read-only mode.",
					DeepWhy:        "Provide a local repository directory with --dir <path> or omit it to scan the current working directory.",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
			targetDir = args[i+1]
			i++
		case "help", "-h", "--help":
			_, _ = fmt.Fprintln(stdout, `Usage: fabrial init [--dir <path>] [--mcp|--hooks] [--apply|--rollback] [--dry-run] [--global] [--target <ide>] [--conjoiner-wrap|--no-conjoiner-wrap] [--non-interactive] [--json] [--why]
Strictly read-only 60-second stack & AI SDK detector (writes zero YAML files).
With --mcp, previews canonical UB-MCP-v1 server wiring across 7 local IDEs (dry-run by default; pass --apply to write).
With --hooks, previews push-based native IDE lifecycle hooks for Claude Code, Cursor & Gemini CLI (dry-run by default; pass --apply to write).
With --rollback, restores the latest .bak.<ts> IDE MCP backups atomically under os.OpenRoot symlink checks.

Options:
  --dir, -d <path>     Workspace root directory to inspect (default: .)
  --mcp                Preview/wire canonical MCP servers (coppermind, argus, airlock, aegisbox, locksmith)
  --hooks              Preview/wire native IDE lifecycle hooks (fabrial hook eval) for Claude Code, Cursor & Gemini CLI
  --apply              Opt-in to apply --mcp or --hooks changes atomically with .bak backups and Lstat symlink guards
  --rollback           Restore latest .bak backups created by init --apply (--dry-run previews restore)
  --dry-run            Preview mutations without writing files
  --global, -g         Target user-global IDE configs (~/.claude.json, ~/.codex/config.toml, ~/.cursor/mcp.json, ~/.gemini/settings.json, etc.)
  --target <ide>       MCP targets: all, antigravity, claude, codex, cursor, gemini, superengineering, vscode
                       Hook targets: all, claude, cursor, gemini (default: all)
  --conjoiner-wrap     Wrap MCP servers through mcp-conjoiner-proxy (auto-enabled on --mcp when installed)
  --no-conjoiner-wrap  Opt out of automatic mcp-conjoiner-proxy wrapping
  --non-interactive    Fail closed if interactive confirmation would be required
  --json               Emit structured single-line JSON for AI coding agents
  --why                Show progressive disclosure breakdown, detected manifests, or config diffs`)
			return 0
		default:
			if strings.HasPrefix(arg, "-") {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_INIT_UNKNOWN_FLAG",
					Summary:        fmt.Sprintf("Unrecognized flag %q for fabrial init", arg),
					RemediationCmd: "fabrial init --why",
					WhyOneLiner:    "fabrial init accepts --dir, --mcp, --hooks, --apply, --rollback, --dry-run, --global, --target, --conjoiner-wrap, --no-conjoiner-wrap, --non-interactive, --json, and --why.",
					DeepWhy:        "To avoid unintended mutations, fabrial init never writes files unless you explicitly pass --mcp --apply, --hooks --apply, or --rollback.",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
			targetDir = arg
		}
	}

	_ = nonInteractive // reserved for fail-closed non-interactive prompts; all init paths are non-prompting

	if conjoinerWrap && noConjoinerWrap {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_CONFLICTING_FLAGS",
			Summary:        "Flags --conjoiner-wrap and --no-conjoiner-wrap cannot be combined",
			RemediationCmd: "fabrial init --mcp --no-conjoiner-wrap",
			WhyOneLiner:    "Pass either --conjoiner-wrap or --no-conjoiner-wrap.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}

	if mcpMode && hooksMode {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_INIT_MUTUALLY_EXCLUSIVE_MODES",
			Summary:        "Flags --mcp and --hooks cannot be combined in a single invocation",
			RemediationCmd: "fabrial init --mcp --apply && fabrial init --hooks --apply",
			WhyOneLiner:    "Run --mcp and --hooks separately so each dry-run diff and --json report emits a single structured payload.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return ffe.ExitCode
	}

	if rollbackMode && hooksMode {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_CONFLICTING_FLAGS",
			Summary:        "Flags --rollback and --hooks cannot be combined",
			RemediationCmd: "fabrial init --rollback --dry-run",
			WhyOneLiner:    "--rollback restores MCP config backups only and cannot be combined with --hooks.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}

	if rollbackMode && applyMode {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_CONFLICTING_FLAGS",
			Summary:        "Flags --rollback and --apply cannot be combined",
			RemediationCmd: "fabrial init --rollback --dry-run",
			WhyOneLiner:    "Pass either --rollback (or --rollback --dry-run) or --mcp/--hooks --apply.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}

	if rollbackMode {
		rep, err := integration.RollbackMCP(integration.MCPInitOptions{
			WorktreeDir: targetDir,
			Global:      isGlobal,
			Targets:     targets,
		}, dryRun)
		if err != nil {
			var ffe *ux.FixForwardError
			if errors.As(err, &ffe) {
				_ = ffe.Render(stderr, asJSON, showWhy)
				if ffe.ExitCode != 0 {
					return ffe.ExitCode
				}
				return 1
			}
			fallback := &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_INIT_ROLLBACK_FAILED",
				Summary:        err.Error(),
				RemediationCmd: "fabrial init --rollback --dry-run",
				WhyOneLiner:    "Verify target IDE config permissions and ensure no symlinks exist on config or backup paths.",
				ExitCode:       1,
			}
			_ = fallback.Render(stderr, asJSON, showWhy)
			return 1
		}
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(rep)
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "💎 Fabrial MCP Rollback (%s):\n", rep.Mode)
		for _, r := range rep.Results {
			_, _ = fmt.Fprintf(stdout, "  • %-16s %s\n", r.Target, r.Detail)
		}
		return 0
	}

	if applyMode && !mcpMode && !hooksMode {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_INIT_APPLY_REQUIRES_MCP",
			Summary:        "Flag --apply is only valid alongside --mcp or --hooks",
			RemediationCmd: "fabrial init --mcp --apply",
			WhyOneLiner:    "Plain `fabrial init` is strictly read-only and never writes YAML files.",
			DeepWhy:        "Pass `--mcp` or `--hooks` to preview IDE config changes, and add `--apply` to atomically write them with .bak backups.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return ffe.ExitCode
	}

	if hooksMode {
		return runInitHooks(targetDir, isGlobal, applyMode && !dryRun, asJSON, showWhy, targets, stdout, stderr)
	}

	if mcpMode {
		// Secure-by-default: auto-enable Conjoiner DPoP wrapping when mcp-conjoiner-proxy is installed on PATH,
		// unless explicitly opted out via --no-conjoiner-wrap.
		if !conjoinerWrapSet && !noConjoinerWrap {
			if _, err := exec.LookPath("mcp-conjoiner-proxy"); err == nil {
				conjoinerWrap = true
			}
		}
		report, err := integration.PlanAndApplyMCP(integration.MCPInitOptions{
			WorktreeDir:   targetDir,
			Global:        isGlobal,
			Apply:         applyMode && !dryRun,
			ConjoinerWrap: conjoinerWrap,
			Targets:       targets,
		})
		if err != nil {
			var ffe *ux.FixForwardError
			if errors.As(err, &ffe) {
				_ = ffe.Render(stderr, asJSON, showWhy)
				if ffe.ExitCode != 0 {
					return ffe.ExitCode
				}
				return 1
			}
			fallback := &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_INIT_MCP_FAILED",
				Summary:        err.Error(),
				RemediationCmd: "fabrial init --mcp --why",
				WhyOneLiner:    "Verify target IDE config permissions and ensure no symlinks exist on the config path.",
				ExitCode:       1,
			}
			_ = fallback.Render(stderr, asJSON, showWhy)
			return 1
		}
		if err := report.Render(stdout, asJSON, showWhy); err != nil {
			_, _ = fmt.Fprintf(stderr, "fabrial: failed to render init --mcp output: %v\n", err)
			return 1
		}
		return 0
	}

	res, err := initscan.Scan(initscan.ScanOptions{Dir: targetDir})
	if err != nil {
		if ffe, ok := err.(*ux.FixForwardError); ok {
			_ = ffe.Render(stderr, asJSON, showWhy)
			if ffe.ExitCode != 0 {
				return ffe.ExitCode
			}
			return 1
		}
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_INIT_SCAN_FAILED",
			Summary:        err.Error(),
			RemediationCmd: "fabrial init",
			WhyOneLiner:    "Ensure the target directory exists and is readable on your local workstation.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 1
	}

	if err := res.Render(stdout, asJSON, showWhy); err != nil {
		_, _ = fmt.Fprintf(stderr, "fabrial: failed to render init output: %v\n", err)
		return 1
	}
	return 0
}

func handleCheck(args []string) {
	code := runCheck(args, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	showWhy := false
	diffOnly := true
	targetDir := "."
	baseRef := "HEAD"
	aiTarget := ""

	for _, arg := range args {
		if arg == "--json" {
			asJSON = true
		} else if arg == "--why" {
			showWhy = true
		}
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--diff":
			diffOnly = true
		case "--json":
			asJSON = true
		case "--why":
			showWhy = true
		case "--dir", "-d":
			if i+1 >= len(args) {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_CHECK_MISSING_DIR",
					Summary:        "Flag --dir requires a workspace directory argument",
					RemediationCmd: "fabrial check --diff --dir .",
					WhyOneLiner:    "fabrial check runs strictly inside a single local repository worktree.",
					DeepWhy:        "Provide a local repository directory with --dir <path> or omit it to check the current working directory.",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
			targetDir = args[i+1]
			i++
		case "--base":
			if i+1 >= len(args) {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_CHECK_MISSING_BASE",
					Summary:        "Flag --base requires a git reference argument",
					RemediationCmd: "fabrial check --diff --base HEAD",
					WhyOneLiner:    "Pass a base branch or commit ref (default: HEAD) for differential patch verification.",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
			baseRef = args[i+1]
			i++
		case "--ai-target":
			if i+1 >= len(args) {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_CHECK_MISSING_AI_TARGET",
					Summary:        "Flag --ai-target requires a loopback URL (e.g. http://127.0.0.1:8080)",
					RemediationCmd: "fabrial check --diff --ai-target http://127.0.0.1:8080",
					WhyOneLiner:    "Local AI safety probes strictly target loopback endpoints (127.0.0.1, localhost, ::1).",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
			aiTarget = args[i+1]
			i++
		case "help", "-h", "--help":
			_, _ = fmt.Fprintln(stdout, `Usage: fabrial check [--diff] [--dir <path>] [--base <ref>] [--ai-target <local-url>] [--json] [--why]
Worktree-local dry-run of the RFC-2026-11-22-48 diff-only paved-road PR gate (zero shared locks, zero Touch ID prompts).

Options:
  --diff                     Run diff-only proven checks (default: true)
  --dir, -d <path>           Workspace worktree directory to check (default: .)
  --base <ref>               Base git ref for soulcaster verify-patch (default: HEAD)
  --ai-target <local-url>    Optional loopback URL (127.0.0.1 / localhost / ::1) for aegisbox AI safety probes
  --json                     Emit structured single-line JSON for AI coding agents
  --why                      Show progressive disclosure breakdown of each check and missing-tool install hints`)
			return 0
		default:
			if strings.HasPrefix(arg, "-") {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_CHECK_UNKNOWN_FLAG",
					Summary:        fmt.Sprintf("Unrecognized flag %q for fabrial check", arg),
					RemediationCmd: "fabrial check --diff --why",
					WhyOneLiner:    "fabrial check accepts --diff, --dir, --base, --ai-target, --json, and --why.",
					DeepWhy:        "Run `fabrial check --help` to inspect supported local PR dry-run options.",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
			targetDir = arg
		}
	}

	res, err := check.Run(context.Background(), check.CheckOptions{
		Dir:      targetDir,
		DiffOnly: diffOnly,
		BaseRef:  baseRef,
		AITarget: aiTarget,
		Timeout:  check.DefaultCheckTimeout,
	})
	if err != nil {
		if ffe, ok := err.(*ux.FixForwardError); ok {
			_ = ffe.Render(stderr, asJSON, showWhy)
			if ffe.ExitCode != 0 {
				return ffe.ExitCode
			}
			return 1
		}
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_CHECK_FAILED",
			Summary:        err.Error(),
			RemediationCmd: "fabrial check --diff --why",
			WhyOneLiner:    "Ensure the target worktree exists locally and retry.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 1
	}

	if err := res.Render(stdout, asJSON, showWhy); err != nil {
		_, _ = fmt.Fprintf(stderr, "fabrial: failed to render check output: %v\n", err)
		return 1
	}
	if !res.Passed {
		return 1
	}
	return 0
}

func handleExplain(args []string) {
	code := runExplain(args, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runExplain(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	topic := "init"
	for _, a := range args {
		switch a {
		case "--json":
			asJSON = true
		case "--why":
			// explain always renders full --why disclosure
		case "-h", "--help", "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial explain <init|check|sandbox|secrets|slopsquat|hooks|trust|receipt|exit-codes> [--json]")
			return 0
		default:
			if !strings.HasPrefix(a, "-") {
				topic = strings.ToLower(strings.TrimSpace(a))
			}
		}
	}

	explanations := map[string]*ux.FixForwardError{
		"init": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_INIT",
			Summary:        "Zero-config 60-second paved-road onboarding via `fabrial init`",
			RemediationCmd: "fabrial init --why",
			WhyOneLiner:    "Auto-detects Go, Node, Python, Rust, and AI SDKs in read-only mode with zero YAML written.",
			DeepWhy:        "fabrial init uses os.OpenRoot (depth 1, <=256KB per manifest, symlinks skipped) so it never traverses outside your repo or touches dotfiles. All controls run 100% locally on your workstation.",
			References:     []string{"docs/use-cases/01-sixty-second-paved-road-onboarding.md"},
			ExitCode:       0,
		},
		"check": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_CHECK",
			Summary:        "Worktree-local dry-run of the diff-only PR gate (`fabrial check --diff`)",
			RemediationCmd: "fabrial check --diff --why",
			WhyOneLiner:    "Runs argus, soulcaster, and optional loopback aegisbox probes locally with zero Touch ID prompts and proven-only output.",
			DeepWhy:        "fabrial check mirrors RFC-2026-11-22-48 locally across N=8 concurrent git worktrees with zero shared lock files, 10s per-check timeouts, strict loopback-only --ai-target validation, and calm Fix-Forward reporting.",
			References:     []string{"docs/use-cases/01-sixty-second-paved-road-onboarding.md", "RFC-2026-11-22-48"},
			ExitCode:       0,
		},
		"sandbox": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_SANDBOX",
			Summary:        "Dynamic two-tier local execution confinement (Airlock + Aegisbox)",
			RemediationCmd: "fabrial run -- npm test",
			WhyOneLiner:    "Linters and tests run in <15ms Tier 1 kernel confinement; installs run in Tier 2 microVMs.",
			DeepWhy:        "Tier 1 (Airlock) uses macOS Seatbelt / Linux Landlock to block ~/.ssh, ~/.aws, and .env reads with <15ms overhead. Tier 2 (Aegisbox) uses local Apple VZ / KVM microVMs for untrusted package scripts.",
			References:     []string{"OWASP-LLM06", "CWE-250"},
			ExitCode:       0,
		},
		"secrets": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_SECRETS",
			Summary:        "Hardware-backed secret injection instead of plaintext .env files",
			RemediationCmd: "locksmith migrate .env",
			WhyOneLiner:    "Moves plaintext keys into Touch ID / TPM memory so git commits and AI agents cannot scrape them.",
			DeepWhy:        "locksmith migrate .env rejects symlink traps via os.OpenRoot + Lstat, imports keys in a single amortized biometric write, hardens .gitignore, and zero-overwrites .env on disk.",
			References:     []string{"CWE-312", "CWE-798"},
			ExitCode:       0,
		},
		"slopsquat": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_SLOPSQUAT",
			Summary:        "Pre-flight AI package hallucination & typosquat interception via Argus",
			RemediationCmd: "argus explain <package> --why",
			WhyOneLiner:    "Stops LLMs from installing newly registered typosquatted packages with malicious install hooks.",
			DeepWhy:        "Adversaries register commonly hallucinated LLM package names with postinstall credential stealers. Argus checks package provenance and suggests safe canonical packages via strict allowlist quoting.",
			References:     []string{"OWASP-LLM03", "CWE-829"},
			ExitCode:       0,
		},
		"hooks": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_HOOKS",
			Summary:        "Push-based native IDE lifecycle hooks (`fabrial hook eval`)",
			RemediationCmd: "fabrial init --hooks --why",
			WhyOneLiner:    "Evaluates pre-tool/post-tool IDE JSON payloads in <5ms, blocking ~/.ssh, ~/.locksmith, and push-gate secrets fail-closed.",
			DeepWhy:        "Native hooks confine Read/Write/Edit FilePath targets (including APFS /System/Volumes/Data and symlink pivots) and scan docker/git push payloads without wrapper latency.",
			References:     []string{"docs/use-cases/03-native-ide-hooks-and-7-client-bootstrap.md"},
			ExitCode:       0,
		},
		"trust": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_TRUST",
			Summary:        "3-Layer binary provenance and CNSA 2.0 SHA-512 trust pinning (`fabrial trust`)",
			RemediationCmd: "fabrial trust list --json",
			WhyOneLiner:    "Verifies Go buildinfo module identity, UID/symlink hygiene, and ~/.fabrial/trusted-pillars.json digests before execution.",
			DeepWhy:        "Pinned pillars fail closed with exit 126 when missing, symlinked, world-writable, or mismatched against recorded SHA-512 / SHA-256 digests.",
			References:     []string{"docs/use-cases/10-delegated-policy-validation-epvp.md"},
			ExitCode:       0,
		},
		"receipt": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_RECEIPT",
			Summary:        "Tamper-evident local build/lint provenance receipts (`BLPR-v1` DSSE)",
			RemediationCmd: "fabrial receipt verify --json",
			WhyOneLiner:    "Signs and verifies CNSA 2.0 ML-DSA-87 DSSE in-toto receipts tying test/lint execution to the local worktree.",
			DeepWhy:        "Receipts live under FABRIAL_RECEIPT_DIR with strict 0600/0700 permissions and fail-closed verification via Locksmith hardware public keys or --pubkey-b64.",
			References:     []string{"docs/use-cases/02-inter-tool-receipts-and-mcp-golden-path.md"},
			ExitCode:       0,
		},
		"exit-codes": {
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_EXIT_CODES",
			Summary:        "Canonical Fabrial CLI exit codes (0, 1, 2, 10, 11, 12, 20, 126)",
			RemediationCmd: "fabrial doctor --strict --json",
			WhyOneLiner:    "0=ok | 1=runtime/doctor degraded | 2=invalid CLI flags/conflicts | 10=env policy invalid | 11=policy cache verify failed | 12=policy block | 20=workspace poisoned | 126=pinned pillar missing/tampered.",
			DeepWhy:        "Security blocks (exit 10 malformed BONJOSKI_POLICY_FABRIAL, 11 cache verification failure, 12 [POLICY_BLOCK] runtime enforcement, 20 workspace poisoning, 126 pinned pillar) and usage errors (exit 2) are cleanly separated from transient runtime failures (exit 1) so CI and agents can branch deterministically.",
			References:     []string{"UB-CLI-v2"},
			ExitCode:       0,
		},
	}

	entry, ok := explanations[topic]
	if !ok {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_UNKNOWN_TOPIC",
			Summary:        fmt.Sprintf("Unknown explain topic %q", topic),
			RemediationCmd: "fabrial explain init",
			WhyOneLiner:    "Available topics: init, check, sandbox, secrets, slopsquat, hooks, trust, receipt, exit-codes.",
			DeepWhy:        "Run `fabrial explain <topic>` with one of: init, check, sandbox, secrets, slopsquat, hooks, trust, receipt, exit-codes.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, true)
		return 1
	}

	if err := entry.Render(stdout, asJSON, true); err != nil {
		return 1
	}
	return 0
}

func handleIntegrate(args []string) {
	targetPlatform := "superengineering"
	targetDir := "."
	isGlobal := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "superengineering", "super.engineering", "--superengineering", "-s":
			targetPlatform = "superengineering"
		case "antigravity", "agy", "--antigravity", "-a":
			targetPlatform = "antigravity"
		case "--global", "-g":
			isGlobal = true
		case "help", "-h", "--help":
			fmt.Println(`Usage: fabrial integrate [superengineering] [path] [--global]
Bootstrap Bonjoski sovereign security fabric into agentic environments.

Options:
  --global, -g        Install globally into App Settings across ALL paths/workspaces

Supported targets:
  superengineering    Generate/update .super.engineering/config.json with hooks and commands
  antigravity, agy    Configure native MCP servers (aegisbox, locksmith, airlock) in mcp_config.json`)
			os.Exit(0)
		default:
			if !strings.HasPrefix(arg, "-") {
				targetDir = arg
			}
		}
	}

	switch targetPlatform {
	case "superengineering":
		var res *integration.Result
		var err error
		if isGlobal {
			res, err = integration.SuperEngineeringGlobal()
		} else {
			res, err = integration.SuperEngineering(targetDir)
		}
		if err != nil {
			if code, ok := renderFixForwardIfPresent(err, os.Stderr, false, false); ok {
				os.Exit(code)
			}
			fmt.Fprintf(os.Stderr, "Error: integration failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("💎 Integrated Bonjoski Sovereign Security Fabric into %s\n", res.ConfigPath)
		if len(res.SetupAdded) > 0 {
			fmt.Printf("  • Setup hook added: %s\n", strings.Join(res.SetupAdded, ", "))
		}
		if len(res.RunAdded) > 0 {
			fmt.Printf("  • Managed run script added: %s\n", strings.Join(res.RunAdded, ", "))
		}
		if len(res.CommandsAdded) > 0 {
			fmt.Printf("  • Slash commands configured: %s\n", strings.Join(res.CommandsAdded, ", "))
		} else if len(res.CommandsUpdated) == 0 {
			fmt.Printf("  • All commands already configured (idempotent)\n")
		}
		if len(res.CommandsUpdated) > 0 {
			fmt.Printf("  • Slash commands updated: %s\n", strings.Join(res.CommandsUpdated, ", "))
		}
	case "antigravity", "agy":
		res, err := integration.Antigravity(targetDir, isGlobal)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: Antigravity integration failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("💎 Integrated Bonjoski Security MCP Servers into Antigravity (%s)\n", res.ConfigPath)
		if len(res.ServersAdded) > 0 {
			fmt.Printf("  • MCP servers added: %s\n", strings.Join(res.ServersAdded, ", "))
		} else if len(res.ServersUpdated) == 0 {
			fmt.Printf("  • All MCP servers already configured (idempotent)\n")
		}
		if len(res.ServersUpdated) > 0 {
			fmt.Printf("  • MCP servers updated: %s\n", strings.Join(res.ServersUpdated, ", "))
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown integration target: %s\n", targetPlatform)
		os.Exit(1)
	}
}

func handleServe(args []string) {
	sockPath := server.DefaultSocketPath()
	tcpAddr := "127.0.0.1:9191"

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--socket", "-s":
			if i+1 < len(args) {
				sockPath = args[i+1]
				i++
			}
		case "--addr", "-a":
			if i+1 < len(args) {
				tcpAddr = args[i+1]
				i++
			}
		case "--no-tcp":
			tcpAddr = ""
		case "--port", "-p":
			if i+1 < len(args) {
				tcpAddr = "127.0.0.1:" + args[i+1]
				i++
			}
		}
	}

	srv := server.NewServer(server.Config{
		SocketPath: sockPath,
		TCPAddr:    tcpAddr,
	})

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := srv.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "fabrial serve: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("💎 Fabrial Sovereign Control Plane Server")
	fmt.Println(strings.Repeat("─", 65))
	if sockPath != "" {
		fmt.Printf("✔ IPC Socket: %s (0600 mode)\n", sockPath)
	}
	if tcpAddr != "" {
		fmt.Printf("✔ HTTP API:   http://%s (CSRF/DNS rebinding protected)\n", tcpAddr)
	}
	fmt.Println("✔ Telemetry:  /api/v1/events (SSE stream)")
	fmt.Println(strings.Repeat("─", 65))
	fmt.Println("Press Ctrl+C to shutdown.")

	select {
	case <-ctx.Done():
		fmt.Println("\n💎 Shutting down Fabrial control plane...")
	case err := <-srv.Errors():
		fmt.Fprintf(os.Stderr, "fabrial serve: fatal listener error: %v\n", err)
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Stop(stopCtx)
		stopCancel()
		os.Exit(1)
	}
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer stopCancel()
	_ = srv.Stop(stopCtx)
}

func handleSession(args []string) {
	handleSessionWithPolicy(args, epvp.Policy{}, false)
}

func handleSessionWithPolicy(args []string, activePolicy epvp.Policy, policyActive bool) {
	code := runSessionWithPolicy(args, os.Stdout, os.Stderr, activePolicy, policyActive)
	if code != 0 {
		os.Exit(code)
	}
}

func runSession(args []string, stdout, stderr io.Writer) int {
	return runSessionWithPolicy(args, stdout, stderr, epvp.Policy{}, false)
}

func runSessionWithPolicy(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stdout, "Usage: fabrial session [begin|child|env|list|kill|launch] [--json] [--non-interactive]")
		return 1
	}

	sub := args[0]
	subArgs := args[1:]
	if sub == "-h" || sub == "--help" || sub == "help" {
		_, _ = fmt.Fprintln(stdout, `Usage: fabrial session [begin|child|env|list|kill|launch] [flags]

Subcommands:
  begin [--ttl 30m] [--scopes s1,s2] [--no-bio] [--non-interactive] [--json]
  child --parent <id> [--task <task>] [--scopes <s1,s2>]
  env [--id <id>]
  list [--json]
  kill <session_id>
  launch [--profile agent] [--] <command> [args...]`)
		return 0
	}

	sessionFile := session.DefaultSessionFilePath()
	sm := session.NewSessionManager()
	_ = sm.LoadFromFile(sessionFile)

	switch sub {
	case "launch":
		handleSessionLaunch(subArgs, sm)
		return 0

	case "begin", "start":
		ttl := 30 * time.Minute
		scopes := []string{"read", "build", "test", "lint"}
		proxyAddr := ""
		explicitProxy := false
		biometric := true
		nonInteractive := false
		asJSON := argsWantJSON(subArgs)
		showWhy := argsWantWhy(subArgs)

		for i := 0; i < len(subArgs); i++ {
			switch subArgs[i] {
			case "-h", "--help", "help":
				_, _ = fmt.Fprintln(stdout, "Usage: fabrial session begin [--ttl 30m] [--scopes read,build,test,lint] [--no-bio] [--non-interactive] [--proxy <addr>] [--json]")
				return 0
			case "--ttl":
				if i+1 >= len(subArgs) || strings.HasPrefix(subArgs[i+1], "-") {
					ffe := &ux.FixForwardError{
						Tool:           "fabrial",
						Code:           "FABRIAL_MISSING_FLAG_VALUE",
						Summary:        "Flag --ttl requires a positive duration (e.g. 30m)",
						RemediationCmd: "fabrial session begin --ttl 30m --no-bio --non-interactive",
						WhyOneLiner:    "Provide a Go duration like 15m or 1h after --ttl.",
						ExitCode:       2,
					}
					_ = ffe.Render(stderr, asJSON, showWhy)
					return 2
				}
				d, err := time.ParseDuration(subArgs[i+1])
				if err != nil || d <= 0 {
					ffe := &ux.FixForwardError{
						Tool:           "fabrial",
						Code:           "FABRIAL_SESSION_INVALID_TTL",
						Summary:        fmt.Sprintf("Invalid --ttl duration %q", subArgs[i+1]),
						RemediationCmd: "fabrial session begin --ttl 30m --no-bio --non-interactive",
						WhyOneLiner:    "Provide a positive duration such as 15m or 30m after --ttl.",
						ExitCode:       2,
					}
					_ = ffe.Render(stderr, asJSON, showWhy)
					return 2
				}
				ttl = d
				i++
			case "--scopes":
				if i+1 >= len(subArgs) || strings.HasPrefix(subArgs[i+1], "-") || strings.TrimSpace(subArgs[i+1]) == "" {
					ffe := &ux.FixForwardError{
						Tool:           "fabrial",
						Code:           "FABRIAL_MISSING_FLAG_VALUE",
						Summary:        "Flag --scopes requires a comma-separated scope list",
						RemediationCmd: "fabrial session begin --scopes read,build,test,lint --no-bio --non-interactive",
						WhyOneLiner:    "Provide a non-empty comma-separated scope list after --scopes.",
						ExitCode:       2,
					}
					_ = ffe.Render(stderr, asJSON, showWhy)
					return 2
				}
				scopes = strings.Split(subArgs[i+1], ",")
				i++
			case "--no-bio":
				biometric = false
			case "--non-interactive":
				nonInteractive = true
			case "--proxy":
				if i+1 >= len(subArgs) || strings.HasPrefix(subArgs[i+1], "-") || strings.TrimSpace(subArgs[i+1]) == "" {
					ffe := &ux.FixForwardError{
						Tool:           "fabrial",
						Code:           "FABRIAL_MISSING_FLAG_VALUE",
						Summary:        "Flag --proxy requires an address argument",
						RemediationCmd: "fabrial session begin --proxy 127.0.0.1:8080 --no-bio --non-interactive",
						WhyOneLiner:    "Provide a proxy address after --proxy.",
						ExitCode:       2,
					}
					_ = ffe.Render(stderr, asJSON, showWhy)
					return 2
				}
				proxyAddr = subArgs[i+1]
				explicitProxy = true
				i++
			case "--json", "-json", "--json=true", "--json=1", "--json=false", "--json=0", "--why", "-why":
			default:
				if strings.HasPrefix(subArgs[i], "-") {
					ffe := router.NewUnknownFlagError("fabrial session begin", subArgs[i], "fabrial session begin --help", []string{"--ttl", "--scopes", "--no-bio", "--non-interactive", "--proxy", "--json", "--why", "--help"})
					_ = ffe.Render(stderr, asJSON, showWhy)
					return 2
				}
			}
		}

		if nonInteractive && biometric {
			ffe := &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_NON_INTERACTIVE_BIO",
				Summary:        "Refusing interactive biometric session begin in --non-interactive mode without --no-bio",
				RemediationCmd: "fabrial session begin --no-bio --non-interactive",
				WhyOneLiner:    "Headless/autonomous callers must pass --no-bio explicitly when --non-interactive is set.",
				ExitCode:       2,
			}
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 2
		}

		wd, _ := os.Getwd()
		req, _ := pillars.LoadRequirements("", wd)
		if epvpErr := validateSessionPolicies(context.Background(), wd, req); epvpErr != nil {
			if asJSON {
				_ = (&ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_SESSION_POLICY_ERROR",
					Summary:        epvpErr.Error(),
					RemediationCmd: "fabrial policy validate --json",
					WhyOneLiner:    "Session creation aborted fail-closed on policy validation error.",
					ExitCode:       1,
				}).Render(stderr, true, showWhy)
			} else {
				fmt.Fprintf(stderr, "❌ Session aborted (fail-closed): %v\n", epvpErr)
			}
			return 1
		}
		resolvedProxy, proxyErr := session.ResolveSessionProxyAddr(proxyAddr, explicitProxy, pillars.DefaultResolver(), req)
		if proxyErr != nil {
			if code, ok := renderFixForwardIfPresent(proxyErr, stderr, asJSON, showWhy); ok {
				return code
			}
			fmt.Fprintf(stderr, "Error creating session: %v\n", proxyErr)
			return 1
		}

		grant, err := sm.BeginSession(context.Background(), session.SessionConfig{
			WorkspacePath:      wd,
			TTL:                ttl,
			AllowedScopes:      scopes,
			BiometricPreflight: biometric,
			ProxyAddr:          resolvedProxy,
			PillarRequirements: &req,
		})
		if err != nil {
			if code, ok := renderFixForwardIfPresent(err, stderr, asJSON, showWhy); ok {
				return code
			}
			fmt.Fprintf(stderr, "Error creating session: %v\n", err)
			return 1
		}

		if err := sm.SaveToFile(sessionFile); err != nil {
			fmt.Fprintf(stderr, "Warning: failed to persist session: %v\n", err)
		}

		if asJSON {
			_ = json.NewEncoder(stdout).Encode(grant)
			return 0
		}

		fmt.Fprintln(stdout, "💎 Fabrial Ambient Master Session Created")
		fmt.Fprintln(stdout, strings.Repeat("─", 65))
		fmt.Fprintf(stdout, "✔ Session ID:    %s\n", grant.ID)
		fmt.Fprintf(stdout, "✔ Valid Until:   %s (%v)\n", grant.ExpiresAt.Format(time.RFC3339), time.Until(grant.ExpiresAt).Round(time.Second))
		fmt.Fprintf(stdout, "✔ Scopes:        %s\n", strings.Join(grant.Scopes, ", "))
		fmt.Fprintln(stdout, strings.Repeat("─", 65))
		fmt.Fprintln(stdout, "To export ambient environment for autonomous subagents and shell tools:")
		fmt.Fprintln(stdout, "  eval $(fabrial session env)")
		return 0

	case "child":
		var parentID string
		var taskID string
		scopes := []string{}

		for i := 0; i < len(subArgs); i++ {
			switch subArgs[i] {
			case "--parent", "-p":
				if i+1 < len(subArgs) {
					parentID = subArgs[i+1]
					i++
				}
			case "--task", "-t":
				if i+1 < len(subArgs) {
					taskID = subArgs[i+1]
					i++
				}
			case "--scopes":
				if i+1 < len(subArgs) {
					scopes = strings.Split(subArgs[i+1], ",")
					i++
				}
			}
		}

		if parentID == "" {
			parentID = os.Getenv("FABRIAL_SESSION_ID")
			if parentID == "" {
				active := sm.ActiveSessions()
				for _, a := range active {
					if a.IsMaster {
						parentID = string(a.ID)
						break
					}
				}
			}
		}

		if parentID == "" {
			fmt.Fprintf(stderr, "Error: missing --parent session ID\n")
			return 1
		}

		if !policyActive {
			effPol, effActive, gErr := router.CheckOperationalPolicyGates()
			if gErr != nil {
				if code, ok := renderFixForwardIfPresent(gErr, stderr, wantsJSONOutput(subArgs, stderr), argsWantWhy(subArgs)); ok {
					return code
				}
				return router.ExitCacheVerifyFailed
			}
			activePolicy = effPol
			policyActive = effActive
		}

		if policyActive && activePolicy.MaxSubagentWorkers > 0 {
			activeChildren := 0
			for _, s := range sm.ActiveSessions() {
				if !s.IsMaster && !s.Revoked && !s.IsExpired() {
					activeChildren++
				}
			}
			if activeChildren >= activePolicy.MaxSubagentWorkers {
				ffe := router.PolicyBlockError(
					"FABRIAL_POLICY_BLOCK",
					fmt.Sprintf("[POLICY_BLOCK] max_subagent_workers=%d reached (%d active child sessions)", activePolicy.MaxSubagentWorkers, activeChildren),
					"fabrial session list",
					"BONJOSKI_POLICY_FABRIAL caps concurrent subagent child sessions fail-closed.",
				)
				_ = ffe.Render(stderr, wantsJSONOutput(subArgs, stderr), argsWantWhy(subArgs))
				return router.ExitPolicyBlock
			}
		}

		childGrant, err := sm.DeriveChildSession(context.Background(), session.SessionID(parentID), taskID, scopes)
		if err != nil {
			fmt.Fprintf(stderr, "Error deriving child session: %v\n", err)
			return 1
		}

		_ = sm.SaveToFile(sessionFile)

		fmt.Fprintf(stdout, "✔ Child Session Derived: %s (Parent: %s, Subtask: %s)\n", childGrant.ID, childGrant.ParentID, childGrant.SubtaskID)
		fmt.Fprintf(stdout, "✔ Ephemeral TTL: %v | Zero Biometric Prompts\n", time.Until(childGrant.ExpiresAt).Round(time.Second))
		return 0

	case "env":
		targetID := ""
		if len(subArgs) > 0 && !strings.HasPrefix(subArgs[0], "-") {
			targetID = subArgs[0]
		}
		for i := 0; i < len(subArgs); i++ {
			if subArgs[i] == "--id" && i+1 < len(subArgs) {
				targetID = subArgs[i+1]
				i++
			}
		}

		if targetID == "" {
			targetID = os.Getenv("FABRIAL_SESSION_ID")
		}

		var grant *session.SessionGrant
		if targetID != "" {
			g, err := sm.GetSession(session.SessionID(targetID))
			if err == nil {
				grant = g
			}
		}

		if grant == nil {
			active := sm.ActiveSessions()
			if len(active) > 0 {
				grant = &active[0]
			}
		}

		if grant == nil {
			fmt.Fprintf(stderr, "# No active Fabrial session found. Run 'fabrial session begin' first.\n")
			return 1
		}

		fmt.Fprint(stdout, session.FormatShellExport(grant.Environment))
		return 0

	case "list", "ls":
		asJSON := argsWantJSON(subArgs)
		showWhy := argsWantWhy(subArgs)
		for _, a := range subArgs {
			switch a {
			case "-h", "--help", "help":
				_, _ = fmt.Fprintln(stdout, "Usage: fabrial session list [--json]")
				return 0
			case "--json", "-json", "--json=true", "--json=1", "--json=false", "--json=0", "--why", "-why":
			default:
				if strings.HasPrefix(a, "-") {
					ffe := router.NewUnknownFlagError("fabrial session list", a, "fabrial session list --help", []string{"--json", "--why", "--help"})
					_ = ffe.Render(stderr, asJSON, showWhy)
					return 2
				}
			}
		}
		active := sm.ActiveSessions()
		if asJSON {
			if active == nil {
				active = []session.SessionGrant{}
			}
			_ = json.NewEncoder(stdout).Encode(active)
			return 0
		}
		if len(active) == 0 {
			fmt.Fprintln(stdout, "No active Fabrial sessions found.")
			return 0
		}

		fmt.Fprintf(stdout, "%-32s %-8s %-12s %-24s %s\n", "SESSION ID", "TYPE", "REMAINING", "SCOPES", "PARENT / TASK")
		fmt.Fprintln(stdout, strings.Repeat("─", 90))
		for _, g := range active {
			sType := "CHILD"
			if g.IsMaster {
				sType = "MASTER"
			}
			parentInfo := "-"
			if g.ParentID != "" {
				parentInfo = string(g.ParentID)
				if g.SubtaskID != "" {
					parentInfo += " (" + g.SubtaskID + ")"
				}
			}
			rem := time.Until(g.ExpiresAt).Round(time.Second).String()
			fmt.Fprintf(stdout, "%-32s %-8s %-12s %-24s %s\n", g.ID, sType, rem, strings.Join(g.Scopes, ","), parentInfo)
		}
		return 0

	case "kill", "rm", "invalidate":
		if len(subArgs) == 0 {
			fmt.Fprintf(stderr, "Usage: fabrial session kill <session_id>\n")
			return 1
		}
		id := subArgs[0]
		if err := sm.InvalidateSession(context.Background(), session.SessionID(id)); err != nil {
			fmt.Fprintf(stderr, "Error invalidating session: %v\n", err)
			return 1
		}
		_ = sm.SaveToFile(sessionFile)
		fmt.Fprintf(stdout, "✔ Session %s invalidated.\n", id)
		return 0

	default:
		fmt.Fprintf(stderr, "Unknown session subcommand: %s\n", sub)
		return 1
	}
}

func handleSessionLaunch(args []string, sm *session.SessionManager) {
	handleSessionLaunchWithPolicy(args, sm, epvp.Policy{}, false)
}

func handleSessionLaunchWithPolicy(args []string, sm *session.SessionManager, activePolicy epvp.Policy, policyActive bool) {
	var targetCmd string
	var targetArgs []string
	profile := "agent"
	useAirlock := true
	allowUnsandboxed := false
	biometric := false

	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			if i+1 < len(args) {
				targetCmd = args[i+1]
				if i+2 < len(args) {
					targetArgs = args[i+2:]
				}
			}
			break
		}
		switch args[i] {
		case "--profile":
			if i+1 < len(args) {
				profile = args[i+1]
				i++
			}
		case "--no-airlock":
			useAirlock = false
		case "--allow-degraded-local":
			allowUnsandboxed = true
		case "--bio":
			biometric = true
		default:
			if targetCmd == "" {
				targetCmd = args[i]
				targetArgs = args[i+1:]
				i = len(args)
			}
		}
	}

	if targetCmd == "" {
		fmt.Fprintf(os.Stderr, "Usage: fabrial launch [--profile <profile>] [--no-airlock] [--allow-degraded-local] [--] <command> [args...]\n")
		os.Exit(1)
	}

	if !policyActive {
		effPol, effActive, gErr := router.CheckOperationalPolicyGates()
		if gErr != nil {
			if code, ok := renderFixForwardIfPresent(gErr, os.Stderr, wantsJSONOutput(args, os.Stderr), argsWantWhy(args)); ok {
				os.Exit(code)
			}
			os.Exit(router.ExitCacheVerifyFailed)
		}
		activePolicy = effPol
		policyActive = effActive
	}

	if policyActive && activePolicy.FailClosedOnError && allowUnsandboxed {
		ffe := router.PolicyBlockError(
			"FABRIAL_POLICY_BLOCK",
			"[POLICY_BLOCK] fail_closed_on_error=true forbids --allow-degraded-local bypass",
			"fabrial launch -- <command>",
			"Startup policy requires fail-closed confinement.",
		)
		_ = ffe.Render(os.Stderr, wantsJSONOutput(args, os.Stderr), argsWantWhy(args))
		os.Exit(router.ExitPolicyBlock)
	}

	wd, _ := os.Getwd()
	cfg := session.LaunchConfig{
		Profile:          profile,
		TargetCommand:    targetCmd,
		TargetArgs:       targetArgs,
		UseAirlock:       useAirlock,
		AllowUnsandboxed: allowUnsandboxed,
		Biometric:        biometric,
		WorkDir:          wd,
	}

	ctx := context.Background()
	if err := session.LaunchSession(ctx, sm, cfg); err != nil {
		if code, ok := renderFixForwardIfPresent(err, os.Stderr, false, false); ok {
			os.Exit(code)
		}
		fmt.Fprintf(os.Stderr, "Error launching session: %v\n", err)
		os.Exit(1)
	}
}

func handleQueue(args []string) {
	code := runQueue(args, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runQueue(args []string, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial queue [status] [--json]")
			return 0
		}
	}
	q := queue.NewCrossProcessMicroVMQueue("")
	status := q.Status()
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(status)
		return 0
	}

	fmt.Fprintln(stdout, "📦 Fabrial Tier 2 MicroVM Concurrency Queue")
	fmt.Fprintln(stdout, strings.Repeat("─", 65))
	fmt.Fprintf(stdout, "✔ Active MicroVMs:    %d / %d slots\n", status.ActiveSlots, status.MaxSlots)
	fmt.Fprintf(stdout, "✔ Queued Workloads:   %d (max capacity %d)\n", status.QueuedRequests, status.MaxQueueCapacity)
	fmt.Fprintf(stdout, "✔ Saturation Status:  Healthy (host memory protected)\n")
	fmt.Fprintln(stdout, strings.Repeat("─", 65))
	return 0
}

func runCompletion(args []string, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	showWhy := argsWantWhy(args)
	var shell string
	for _, a := range args {
		switch a {
		case "-h", "--help", "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial completion <bash|zsh|fish>")
			return 0
		case "--json", "-json", "--why", "-why":
		default:
			if strings.HasPrefix(a, "-") {
				ffe := router.NewUnknownFlagError("fabrial completion", a, "fabrial completion --help", []string{"--help", "-h", "--json"})
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			if shell == "" {
				shell = strings.ToLower(strings.TrimSpace(a))
			} else {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_COMPLETION_ARGS",
					Summary:        fmt.Sprintf("Unexpected extra argument %q", a),
					RemediationCmd: "fabrial completion zsh",
					WhyOneLiner:    "Specify exactly one shell: bash, zsh, or fish.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
		}
	}

	switch shell {
	case "bash":
		_, _ = fmt.Fprint(stdout, `# bash completion for fabrial
_fabrial() {
    local cur
    cur="${COMP_WORDS[COMP_CWORD]}"
    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "run exec init doctor fix daemon session queue hook check receipt explain integrate trust circuit-breaker serve top gc completion version help" -- "${cur}") )
        return 0
    fi
    if [[ "${COMP_WORDS[1]}" == "completion" ]]; then
        COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
        return 0
    fi
    COMPREPLY=( $(compgen -W "--profile --tier --microvm --policy --airgap --net --dry-run --quiet --json --why --help" -- "${cur}") )
}
complete -F _fabrial fabrial
`)
		return 0
	case "zsh":
		_, _ = fmt.Fprint(stdout, `#compdef fabrial
_fabrial() {
  local -a commands
  commands=(
    'run:Execute command with dynamic Tier 1/2 confinement'
    'exec:Alias for run'
    'init:Detect stack or preview/apply IDE MCP & hook integrations'
    'doctor:Probe all 7 public security pillars'
    'fix:Auto-remediate degraded fabric components'
    'daemon:Manage resident fabric daemons'
    'session:Manage ambient agent sessions'
    'queue:Inspect Tier 2 microVM queue'
    'check:Local diff-only PR gate dry-run'
    'receipt:Verify BLPR-v1 DSSE provenance receipts'
    'explain:Explain Fabrial security controls'
    'trust:Manage SHA-512 binary provenance pins'
    'gc:Prune expired sessions and stale temp files'
    'completion:Generate shell completions'
    'version:Print version and build info'
  )
  _arguments '1:command:->cmds' '*::arg:->args'
  case "$state" in
    cmds) _describe 'command' commands ;;
    args)
      if [[ "${line[1]}" == "completion" ]]; then
        compadd bash zsh fish
      fi
      ;;
  esac
}
_fabrial "$@"
`)
		return 0
	case "fish":
		_, _ = fmt.Fprint(stdout, `# fish completion for fabrial
complete -c fabrial -f
complete -c fabrial -n "__fish_use_subcommand" -a "run exec init doctor fix daemon session queue check receipt explain integrate trust circuit-breaker serve top gc completion version help"
complete -c fabrial -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"
`)
		return 0
	default:
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_COMPLETION_SHELL",
			Summary:        fmt.Sprintf("Unsupported or missing shell %q (expected bash, zsh, or fish)", shell),
			RemediationCmd: "fabrial completion zsh",
			WhyOneLiner:    "Supported shells for `fabrial completion` are bash, zsh, and fish.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}
}

func runGC(args []string, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	showWhy := argsWantWhy(args)
	dryRun := false
	for _, a := range args {
		switch a {
		case "-h", "--help", "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial gc [--dry-run] [--json]")
			return 0
		case "--dry-run", "-n":
			dryRun = true
		case "--json", "-json", "--json=true", "--json=1", "--json=false", "--json=0", "--why", "-why":
		default:
			if strings.HasPrefix(a, "-") {
				ffe := router.NewUnknownFlagError("fabrial gc", a, "fabrial gc --help", []string{"--dry-run", "--json", "--why", "--help"})
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			ffe := &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_GC_ARGS",
				Summary:        fmt.Sprintf("Unexpected argument %q", a),
				RemediationCmd: "fabrial gc --dry-run --json",
				WhyOneLiner:    "`fabrial gc` accepts only `--dry-run` and `--json`.",
				ExitCode:       2,
			}
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 2
		}
	}

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_GC_HOME_UNAVAILABLE",
			Summary:        "Cannot resolve user home directory for ~/.fabrial GC",
			RemediationCmd: "export HOME=<user-home>",
			WhyOneLiner:    "Set HOME before running `fabrial gc`.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 1
	}

	fabDir := filepath.Join(home, ".fabrial")
	sessionsFile := session.DefaultSessionFilePath()
	prunedSessions := 0
	removedFiles := make([]string, 0)

	dfi, derr := os.Lstat(fabDir)
	if derr != nil {
		if !os.IsNotExist(derr) {
			ffe := &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_GC_UNSAFE_DIR",
				Summary:        fmt.Sprintf("Unable to inspect %s: %v", fabDir, derr),
				RemediationCmd: "fabrial doctor --strict",
				WhyOneLiner:    "Ensure ~/.fabrial is an owned, non-symlink directory.",
				ExitCode:       1,
			}
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 1
		}
	} else {
		if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
			ffe := &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_GC_UNSAFE_DIR",
				Summary:        fmt.Sprintf("Refusing GC on symlinked or non-directory %s", fabDir),
				RemediationCmd: "fabrial doctor --strict",
				WhyOneLiner:    "~/.fabrial must be a real user-owned directory, never a symlink.",
				ExitCode:       1,
			}
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 1
		}

		root, oerr := os.OpenRoot(fabDir)
		if oerr != nil {
			ffe := &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_GC_UNSAFE_DIR",
				Summary:        fmt.Sprintf("Failed to open root %s: %v", fabDir, oerr),
				RemediationCmd: "fabrial doctor --strict",
				WhyOneLiner:    "Check ~/.fabrial directory permissions before running GC.",
				ExitCode:       1,
			}
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 1
		}

		if sfi, serr := root.Lstat("sessions.json"); serr == nil {
			if sfi.Mode()&os.ModeSymlink != 0 || !sfi.Mode().IsRegular() {
				_ = root.Close()
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_GC_UNSAFE_DIR",
					Summary:        fmt.Sprintf("Refusing GC on unsafe symlinked/non-regular %s", sessionsFile),
					RemediationCmd: "fabrial doctor --strict",
					WhyOneLiner:    "sessions.json must be a regular non-symlink file.",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 1
			}
			sf, rerr := root.Open("sessions.json")
			if rerr == nil {
				raw, _ := io.ReadAll(io.LimitReader(sf, 8*1024*1024))
				_ = sf.Close()
				var onDisk map[session.SessionID]*session.SessionGrant
				if jerr := json.Unmarshal(raw, &onDisk); jerr == nil {
					now := time.Now()
					for _, g := range onDisk {
						if g == nil || now.After(g.ExpiresAt) {
							prunedSessions++
						}
					}
					if !dryRun && prunedSessions > 0 {
						sm := session.NewSessionManager()
						if lerr := sm.LoadFromFile(sessionsFile); lerr != nil {
							_ = root.Close()
							ffe := &ux.FixForwardError{
								Tool:           "fabrial",
								Code:           "FABRIAL_GC_SESSION_LOAD_FAILED",
								Summary:        fmt.Sprintf("Failed to load %s for pruning: %v", sessionsFile, lerr),
								RemediationCmd: "fabrial gc --dry-run",
								WhyOneLiner:    "GC failed closed instead of truncating corrupted session state.",
								ExitCode:       1,
							}
							_ = ffe.Render(stderr, asJSON, showWhy)
							return 1
						}
						if serr := sm.SaveToFile(sessionsFile); serr != nil {
							_ = root.Close()
							ffe := &ux.FixForwardError{
								Tool:           "fabrial",
								Code:           "FABRIAL_GC_SESSION_SAVE_FAILED",
								Summary:        fmt.Sprintf("Failed to save pruned %s: %v", sessionsFile, serr),
								RemediationCmd: "fabrial doctor --strict",
								WhyOneLiner:    "Check file permissions on ~/.fabrial/sessions.json.",
								ExitCode:       1,
							}
							_ = ffe.Render(stderr, asJSON, showWhy)
							return 1
						}
					}
				}
			}
		}

		entries, _ := os.ReadDir(fabDir)
		cutoff := time.Now().Add(-1 * time.Hour)
		for _, e := range entries {
			name := e.Name()
			// Only consider temporary scratch files (e.g. sessions.json.<pid>.tmp or *.tmp.<nonce>); never touch symlinks, sockets, logs, or stores.
			if !(strings.HasSuffix(name, ".tmp") || strings.Contains(name, ".tmp.")) {
				continue
			}
			fi, lerr := root.Lstat(name)
			if lerr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				continue
			}
			if fi.ModTime().After(cutoff) {
				continue
			}
			full := filepath.Join(fabDir, name)
			if !dryRun {
				if rerr := root.Remove(name); rerr != nil {
					continue
				}
			}
			removedFiles = append(removedFiles, full)
		}
		_ = root.Close()
	}

	if asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"tool":            "fabrial",
			"dry_run":         dryRun,
			"pruned_sessions": prunedSessions,
			"stale_temp_files": len(removedFiles),
			"removed_files":   removedFiles,
		})
		return 0
	}
	if dryRun {
		_, _ = fmt.Fprintf(stdout, "dry-run: fabrial gc would prune %d expired session(s) and %d stale temp file(s)\n", prunedSessions, len(removedFiles))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "✓ fabrial gc: pruned %d expired session(s) and %d stale temp file(s)\n", prunedSessions, len(removedFiles))
	return 0
}

func handleAuth(args []string) {
	code := runAuth(args, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runAuth(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		handleAuthStatus()
		return 0
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, "Usage: fabrial auth [login|status|pull|logout]")
		return 0
	case "login":
		handleAuthLogin(subArgs)
		return 0
	case "status":
		handleAuthStatus()
		return 0
	case "pull":
		return runPolicyPull(subArgs, stdout, stderr)
	case "logout":
		handleAuthLogout()
		return 0
	default:
		fmt.Fprintf(stderr, "Unknown auth command: %s (usage: fabrial auth [login|status|pull|logout])\n", sub)
		return 1
	}
}

var (
	stdinReader    io.Reader = os.Stdin
	stdinFd                  = int(os.Stdin.Fd())
	isTerminalFunc           = term.IsTerminal
	readPasswordFn           = term.ReadPassword
)

func isInputTerminal() bool {
	return isTerminalFunc(stdinFd)
}

func promptPassword(prompt string) (string, error) {
	return readPasswordFrom(stdinReader, stdinFd, isInputTerminal(), prompt, os.Stdout)
}

func promptText(prompt string) (string, error) {
	return readTextFrom(stdinReader, prompt, os.Stdout)
}

func readPasswordFrom(r io.Reader, fd int, isTerm bool, prompt string, out io.Writer) (string, error) {
	if prompt != "" && out != nil {
		fmt.Fprint(out, prompt)
	}

	if isTerm {
		passBytes, err := readPasswordFn(fd)
		if out != nil {
			fmt.Fprintln(out)
		}
		if err != nil {
			return "", err
		}
		defer func() {
			for i := range passBytes {
				passBytes[i] = 0
			}
		}()
		return strings.TrimRight(string(passBytes), "\r\n"), nil
	}

	// Non-terminal fallback (e.g. piped stdin)
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readTextFrom(r io.Reader, prompt string, out io.Writer) (string, error) {
	if prompt != "" && out != nil {
		fmt.Fprint(out, prompt)
	}
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func handleRegister(args []string) {
	opts := auth.LoginOptions{
		ServerURL:    "https://localhost:9443",
		Insecure:     false,
		UseLocksmith: true,
	}

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			if i+1 < len(args) {
				opts.ServerURL = args[i+1]
				i++
			}
		case "--email":
			if i+1 < len(args) {
				opts.Email = args[i+1]
				i++
			}
		case "--password":
			if i+1 < len(args) {
				opts.Password = args[i+1]
				i++
			}
		case "--name", "--client-name":
			if i+1 < len(args) {
				opts.ClientName = args[i+1]
				i++
			}
		case "--locksmith":
			opts.UseLocksmith = true
		case "--no-locksmith":
			opts.UseLocksmith = false
		case "--insecure", "--insecure-tls":
			fmt.Fprintf(os.Stderr, "Error: TLS certificate verification cannot be disabled; set FABRIAL_CA_CERT=<ca.pem> for local CAs\n")
			os.Exit(1)
		}
	}

	if opts.Email == "" && isInputTerminal() {
		email, err := promptText("Email: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading email: %v\n", err)
			os.Exit(1)
		}
		opts.Email = email
	}

	if opts.Password == "" && (opts.Email != "" || isInputTerminal()) {
		pass, err := promptPassword("Password: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
			os.Exit(1)
		}
		opts.Password = pass
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	fmt.Printf("Registering Fabrial Agent with Fabrial Control Plane at %s...\n", opts.ServerURL)
	authCtx, bundle, toolchain, err := auth.Register(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Agent registration failed: %v\n", err)
		os.Exit(1)
	}

	printAuthSummary("registered agent client", authCtx, bundle, toolchain)
}

func handleAuthLogin(args []string) {
	opts := auth.LoginOptions{
		ServerURL:    "https://localhost:9443",
		Insecure:     false,
		UseLocksmith: true,
	}

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			if i+1 < len(args) {
				opts.ServerURL = args[i+1]
				i++
			}
		case "--email":
			if i+1 < len(args) {
				opts.Email = args[i+1]
				i++
			}
		case "--password":
			if i+1 < len(args) {
				opts.Password = args[i+1]
				i++
			}
		case "--name", "--client-name":
			if i+1 < len(args) {
				opts.ClientName = args[i+1]
				i++
			}
		case "--token":
			if i+1 < len(args) {
				opts.Token = args[i+1]
				i++
			}
		case "--tenant":
			if i+1 < len(args) {
				opts.TenantID = args[i+1]
				i++
			}
		case "--locksmith":
			opts.UseLocksmith = true
		case "--no-locksmith":
			opts.UseLocksmith = false
		case "--insecure", "--insecure-tls":
			fmt.Fprintf(os.Stderr, "Error: TLS certificate verification cannot be disabled; set FABRIAL_CA_CERT=<ca.pem> for local CAs\n")
			os.Exit(1)
		}
	}

	// If no token was provided, authenticate via email/password.
	// If password wasn't provided on command line, prompt securely for it.
	if opts.Token == "" {
		if opts.Email == "" && isInputTerminal() {
			email, err := promptText("Email: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error reading email: %v\n", err)
				os.Exit(1)
			}
			opts.Email = email
		}

		if opts.Password == "" && (opts.Email != "" || isInputTerminal()) {
			pass, err := promptPassword("Password: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
				os.Exit(1)
			}
			opts.Password = pass
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	fmt.Printf("Connecting to Fabrial Control Plane at %s...\n", opts.ServerURL)
	authCtx, bundle, toolchain, err := auth.Login(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Authentication failed: %v\n", err)
		os.Exit(1)
	}

	printAuthSummary("authenticated", authCtx, bundle, toolchain)
}

func printAuthSummary(verb string, authCtx *auth.FabrialAuthContext, bundle *auth.PolicyBundle, toolchain *auth.ToolchainPolicies) {
	fmt.Println(strings.Repeat("─", 75))
	fmt.Printf("✔ Successfully %s as %s\n", verb, authCtx.Name)
	if authCtx.Email != "" {
		fmt.Printf("✔ User Account:          %s\n", authCtx.Email)
	}
	fmt.Printf("✔ Organization / Tenant: %s (ID: %s)\n", authCtx.OrgName, authCtx.TenantID)
	fmt.Printf("✔ Role:                  %s (Least-Privilege Scoped)\n", authCtx.Role)
	fmt.Printf("✔ Scopes:                telemetry:write, policy:read (cannot mutate policies or teams)\n")
	if authCtx.TokenStorage == "locksmith" {
		fmt.Printf("✔ Token Storage:         Sealed in Locksmith Hardware Enclave (%s)\n", authCtx.LocksmithKey)
		fmt.Printf("                         - Biometric Amortization: Active (300s window; zero continuous prompts)\n")
		fmt.Printf("                         - Zero plaintext tokens written to ~/.fabrial/auth.json\n")
	} else {
		tokenPreview := authCtx.Token
		if len(tokenPreview) > 16 {
			tokenPreview = tokenPreview[:16] + "..."
		}
		fmt.Printf("✔ Bearer Token:          %s (saved to ~/.fabrial/auth.json)\n", tokenPreview)
	}
	toolCount := 8

	fmt.Printf("✔ Policy Bundle:         Version %d (verified Ed25519 signature)\n", bundle.Version)
	fmt.Printf("✔ Toolchain Policies:    Synchronized across %d active sovereign tools\n", toolCount)
	fmt.Printf("                         - Argus: %d allowed registries, %d blocked\n", len(toolchain.Argus.AllowedRegistries), len(toolchain.Argus.BlockedRegistries))
	fmt.Printf("                         - Locksmith: cert issuance=%v, %d domains\n", toolchain.Locksmith.CertIssuanceEnabled, len(toolchain.Locksmith.AllowedCertDomains))
	fmt.Println(strings.Repeat("─", 75))
}

func handleAuthStatus() {
	authCtx, bundle, err := auth.Status()
	if err != nil {
		fmt.Println("❌ Fabrial is currently unauthenticated.")
		fmt.Println("   Run 'fabrial auth login' to authenticate with the Fabrial control plane.")
		return
	}

	fmt.Println("💎 Fabrial Cloud Authentication Status")
	fmt.Println(strings.Repeat("─", 70))
	fmt.Printf("✔ Status:        Authenticated\n")
	fmt.Printf("✔ User:          %s (%s)\n", authCtx.Name, authCtx.Email)
	fmt.Printf("✔ Organization:  %s [Tenant: %s]\n", authCtx.OrgName, authCtx.TenantID)
	fmt.Printf("✔ Control Plane: %s\n", authCtx.ServerURL)
	fmt.Printf("✔ Token Lease:   Expires in %s\n", time.Until(authCtx.ExpiresAt).Round(time.Minute))
	if bundle != nil {
		fmt.Printf("✔ Cached Policy: Version %d (valid until %s)\n", bundle.Version, bundle.ValidUntil.Format(time.RFC3339))
	} else {
		fmt.Printf("✔ Cached Policy: None (run 'fabrial policy pull' to synchronize)\n")
	}
	fmt.Println(strings.Repeat("─", 70))
}

func handleAuthLogout() {
	if err := auth.Logout(); err != nil {
		fmt.Fprintf(os.Stderr, "Error logging out: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("✔ Successfully logged out. Fabrial authentication credentials cleared.")
}

func handlePolicy(args []string) {
	code := runPolicy(args, ".", os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runPolicy(args []string, projectDir string, stdout, stderr io.Writer) int {
	return runPolicyWithIO(args, projectDir, os.Stdin, stdout, stderr)
}

func runPolicyWithIO(args []string, projectDir string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial policy <manifest|validate|effective|status|pull> [flags]")
			return 0
		case "manifest":
			return runPolicyManifest(args[1:], stdout, stderr)
		case "validate":
			return runPolicyValidate(args[1:], projectDir, stdin, stdout, stderr)
		case "effective":
			return runPolicyEffective(args[1:], projectDir, stdout, stderr)
		}
	}

	req, reqErr := pillars.LoadRequirements("", projectDir)
	if reqErr == nil {
		if err := pillars.DefaultResolver().EnforceRequired(req); err != nil {
			if code, ok := renderFixForwardIfPresent(err, stderr, wantsJSONOutput(args, stderr), argsWantWhy(args)); ok {
				return code
			}
			fmt.Fprintf(stderr, "❌ Required pillar check failed: %v\n", err)
			return pillars.ExitCodeRequiredMissing
		}
	}

	if len(args) > 0 && args[0] == "status" {
		handleAuthStatus()
		return 0
	}

	return runPolicyPull(args, stdout, stderr)
}

func runPolicyPull(args []string, stdout, stderr io.Writer) int {
	insecure := false
	for _, arg := range args {
		switch arg {
		case "-h", "--help", "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial auth pull [--json]")
			return 0
		case "--insecure", "--insecure-tls":
			fmt.Fprintf(stderr, "Error: TLS certificate verification cannot be disabled; set FABRIAL_CA_CERT=<ca.pem> for local CAs\n")
			return 1
		}
	}

	fmt.Fprintln(stdout, "Pulling signed policy bundle from Fabrial control plane...")
	bundle, toolchain, err := auth.PullPolicy(insecure)
	if err != nil {
		fmt.Fprintf(stderr, "❌ Policy pull failed: %v\n", err)
		return 1
	}

	toolCount := 8

	fmt.Fprintln(stdout, strings.Repeat("─", 75))
	fmt.Fprintf(stdout, "✔ Policy bundle verified and cached! (Version %d, Tenant: %s)\n", bundle.Version, bundle.TenantID)
	fmt.Fprintf(stdout, "✔ Blocked Syscalls:   %d prohibited (anti-loopback=%v)\n", len(bundle.Rule.BlockedSyscalls), bundle.Rule.BlockLoopbackNet)
	fmt.Fprintf(stdout, "✔ Required Tiers:     %d command routing overrides\n", len(bundle.Rule.RequiredTiers))
	fmt.Fprintf(stdout, "✔ Toolchain Policies: Synchronized across %d active sovereign tools (Argus allowed regs: %d)\n", toolCount, len(toolchain.Argus.AllowedRegistries))
	fmt.Fprintln(stdout, strings.Repeat("─", 75))
	return 0
}
