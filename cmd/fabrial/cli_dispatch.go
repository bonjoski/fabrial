package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/bonjoski/fabrial/internal/cliio"
	"github.com/bonjoski/fabrial/pkg/epvp"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/ux"
	"github.com/bonjoski/fabrial/pkg/version"
)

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
	return cliio.WantsJSONOutput(args, stderr, isTerminalFunc)
}

func argsWantJSON(args []string) bool {
	return cliio.ArgsWantJSON(args)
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
	return cliio.ArgsWantWhy(args)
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
	return cliio.RenderFixForwardIfPresent(err, stderr, asJSON, showWhy)
}
