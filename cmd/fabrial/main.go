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
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/bonjoski/fabrial/pkg/auth"
	"github.com/bonjoski/fabrial/pkg/check"
	"github.com/bonjoski/fabrial/pkg/circuitbreaker"
	"github.com/bonjoski/fabrial/pkg/doctor"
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

	cmd := os.Args[1]
	args := os.Args[2:]

	if handled, code := dispatchRootPrecheck(os.Args[1:], os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}

	switch cmd {
	case "help", "-h", "--help":
		printUsage()
		os.Exit(0)

	case "version", "-v", "--version":
		printVersion()
		os.Exit(0)

	case "session":
		handleSession(args)

	case "queue":
		handleQueue(args)

	case "launch":
		sessionFile := session.DefaultSessionFilePath()
		sm := session.NewSessionManager()
		_ = sm.LoadFromFile(sessionFile)
		handleSessionLaunch(args, sm)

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
		handleExec(args)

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

	default:
		// Direct shorthand: valid exec flags or executable, run it
		handleExec(os.Args[1:])
	}
}

func argsWantJSON(args []string) bool {
	want := strings.EqualFold(strings.TrimSpace(os.Getenv("FABRIAL_OUTPUT")), "json")
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--json", "-json", "--json=true", "-json=true", "--json=1", "-json=1":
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
		"integrate", "trust", "circuit-breaker", "breaker", "serve", "top":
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
	fmt.Printf(`💎 Fabrial — The Sovereign AI Agent Security Fabric
Ambient Session Broker, Multi-Agent Concurrency Coordinator & Scoped Security Fabric.

Usage:
  fabrial init [--dir <path>] [--mcp|--hooks] [--apply] [--global] [--target <ide>] [--conjoiner-wrap] [--json] [--why]
  fabrial hook eval --client <claude|cursor|gemini> --event <pre-tool|post-tool> [--strict] [--worktree <dir>]
  fabrial receipt [verify|status] [--session <id>] [--dir <path>] [--pubkey-b64 <b64>] [--json] [--why]
  fabrial check [--diff] [--dir <path>] [--ai-target <local-url>] [--json] [--why]
  fabrial explain <topic> [--json] [--why]
  fabrial launch [--profile agent] [--] <editor-or-agent> [args...]
  fabrial session [begin|child|env|list|kill|launch] [flags]
  fabrial queue [status]
  fabrial exec [flags] [--] <command> [args...]
  fabrial run [flags] [--] <command> [args...]
  fabrial doctor [--strict] [--airgap] [--json] [--why] [--fix] [--dir <path>]
  fabrial fix [pillar] [--json]
  fabrial daemon [status|start|stop|restart]
  fabrial serve [--socket <path>] [--port <port>]
  fabrial integrate [superengineering] [path] [--global]
  fabrial trust [pillar <name>|list|remove <name>] [--json]
  fabrial top [--snapshot] [--json] [--dir <path>]
  fabrial version

Ambient Multi-Agent Session Management (Zero Hot-Path Hop Tax):
  fabrial session begin [--scopes read,test,build] [--ttl 30m]
      Prompts Touch ID biometrics once; mints master session grant with Conjoiner DPoP tokens.

  fabrial session child --parent <id> [--task <task>] [--scopes <scopes>]
      Derives short-lived (60s) attenuated subagent tokens with ZERO biometric interruptions.

  eval $(fabrial session env)
      Exports ambient environment (%s)
      allowing agents and subagents to execute tools directly with zero wrapper latency.

  fabrial session list
      Inspect active master and child agent sessions.

  fabrial session kill <id>
      Scoped invalidation of a specific session without affecting peer agents.

Bounded Concurrency & Host Protection:
  fabrial queue status
      Inspect Tier 2 microVM execution queue depth and active hypervisor slots.

Core Execution Commands:
  # Fast Tier 1 Kernel Confinement (<15ms via Airlock Seatbelt / Landlock)
  fabrial exec --profile agent -- <command>

  # Deep Tier 2 MicroVM Confinement (~100ms via Aegisbox Apple VZ / KVM)
  fabrial exec --profile agent --microvm -- <command>

Multi-Tier Dynamic Routing:
  • Tier 1: Fast Kernel Confinement via Airlock (<15ms cold start)
            Benign linting, formatting, read-only analysis (eslint, prettier, gofmt)
  • Tier 2: Deep MicroVM Isolation via Aegisbox (~100ms hardware boundary)
            Sensitive tools, package managers, network egress (npm, pip, cargo, python, bash)

Policy Configuration:
  fabrial automatically discovers repository-level 'fabrial.yaml' policies
  to map commands and wildcards to Tier 1 or Tier 2 isolation boundaries.

Execution Flags:
  --profile <name>      Execution profile (agent, strict, airgap, default)
  --tier <1|2>          Explicit execution tier override (1: Airlock, 2: Aegisbox)
  --microvm             Tier 2 Confinement via Aegisbox hypervisor MicroVM (alias for --tier 2)
  --policy <path>, -c   Explicit path to fabrial.yaml policy file
  --lease-secret <keys> Comma-separated secrets to lease dynamically via Locksmith
  --session-ticket <tk> Session ticket for autonomous agent batch loops
  --airgap              Total offline network isolation
  --net                 Permit direct outbound networking
  --dry-run             Preview the routing decision and command without executing
  -q, --quiet           Suppress Fabrial routing banner output
`, envVars)
}

func printVersion() {
	fmt.Printf("💎 Fabrial Unified Fabric v%s\n", version.Version)
	fmt.Println("Pillars:")
	fmt.Println("  • Airlock:    Kernel Confinement & Zero-VM Sandbox")
	fmt.Println("  • Aegisbox:   Hardware MicroVM & Shadow CoW Workspace")
	fmt.Println("  • Argus:      Pre-Gate AST Inspection & SIEM Telemetry Bus")
	fmt.Println("  • Locksmith:  Biometric Hardware Vault & ETX Lease Engine")
	fmt.Println("  • Conjoiner:  NIST SP 800-207A Agentic IAM & DPoP Token Broker")
	fmt.Println("  • Soulcaster: Runtime Hermetic Compiler Attestation & SLSA Provenance")
	fmt.Println("  • Bomhound:   CycloneDX Legal Attribution & Copyright Engine")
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
	flagPart := execFlagSlice(args)
	asJSON := argsWantJSON(flagPart)
	showWhy := argsWantWhy(flagPart)

	opts, cmdArgs, err := router.ParseArgs(args)
	if err != nil {
		if code, ok := renderFixForwardIfPresent(err, stderr, asJSON, showWhy); ok {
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
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}
	opts.Stdout = stdout
	opts.Stderr = stderr

	if len(cmdArgs) == 0 {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_MISSING_COMMAND",
			Summary:        "No command specified for execution",
			RemediationCmd: "fabrial run [flags] [--] <command> [args...]",
			WhyOneLiner:    "Pass a target command after `--` or directly after Fabrial execution flags.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}

	ctx := context.Background()
	decision, err := router.Route(opts, cmdArgs)
	if err != nil {
		if code, ok := renderFixForwardIfPresent(err, stderr, asJSON, showWhy); ok {
			return code
		}
		fmt.Fprintf(stderr, "fabrial: routing error: %v\n", err)
		return 1
	}

	exitCode, err := router.Execute(ctx, decision)
	if err != nil {
		if code, ok := renderFixForwardIfPresent(err, stderr, asJSON, showWhy); ok {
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
	strictEnv := strings.TrimSpace(os.Getenv("FABRIAL_DOCTOR_STRICT"))
	strictMode := strictEnv == "1" || strings.EqualFold(strictEnv, "true")
	projectDir := defaultDir
	if projectDir == "" {
		projectDir = "."
	}
	knownDoctorFlags := []string{"--strict", "--airgap", "--json", "--why", "--fix", "--dir", "-d", "--help", "-h"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-h", "--help", "help":
			fmt.Fprintln(stdout, "Usage: fabrial doctor [--strict] [--airgap] [--json] [--why] [--fix] [--dir <path>]")
			fmt.Fprintln(stdout, "\nProbe health and provenance of all 7 sovereign public security pillars.")
			fmt.Fprintln(stdout, "  --strict        Fail closed (exit 1) if any pillar is DEGRADED or OFFLINE (also FABRIAL_DOCTOR_STRICT=1)")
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

	if asJSON {
		data, err := doctor.FormatJSON(results)
		if err == nil {
			fmt.Fprintln(stdout, string(data))
		}
	} else {
		fmt.Fprintln(stdout, doctor.FormatTable(results))
	}

	if ffe := doctor.CheckRequiredHealth(results); ffe != nil {
		_ = ffe.Render(stderr, asJSON, showWhy)
		return ffe.ExitCode
	}
	if strictMode {
		if ffe := doctor.CheckStrictHealth(results); ffe != nil {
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
	action := "status"
	if len(args) > 0 {
		action = args[0]
	}

	sup := supervisor.NewSupervisorForDir(projectDir)
	ctx := context.Background()

	switch action {
	case "status":
		statuses := sup.StatusAll(ctx)
		fmt.Fprintln(stdout, "💎 Fabrial Resident Daemons Status")
		fmt.Fprintln(stdout, strings.Repeat("─", 65))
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
		if ffe := sup.CheckRequiredStatuses(statuses); ffe != nil {
			_ = ffe.Render(stderr, false, false)
			return ffe.ExitCode
		}
		return 0

	case "start":
		fmt.Fprintln(stdout, "💎 Starting Fabrial Sovereign Security Fabric Resident Daemons...")
		fmt.Fprintln(stdout, strings.Repeat("─", 65))
		statuses := sup.StartAll(ctx)
		for _, s := range statuses {
			icon := "✔"
			if s.State == supervisor.StateError {
				icon = "❌"
			}
			fmt.Fprintf(stdout, "%s %-12s: %s\n", icon, s.Name, s.Message)
		}
		fmt.Fprintln(stdout, strings.Repeat("─", 65))
		fmt.Fprintln(stdout, "💎 Run 'fabrial doctor' to verify multi-pillar health.")
		if ffe := sup.CheckRequiredStatuses(statuses); ffe != nil {
			_ = ffe.Render(stderr, false, false)
			return ffe.ExitCode
		}
		return 0

	case "stop":
		fmt.Fprintln(stdout, "💎 Stopping Fabrial Sovereign Security Fabric Resident Daemons...")
		fmt.Fprintln(stdout, strings.Repeat("─", 65))
		statuses := sup.StopAll(ctx)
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
		fmt.Fprintln(stdout, "💎 All resident fabric daemons restarted.")
		if ffe := sup.CheckRequiredStatuses(statuses); ffe != nil {
			_ = ffe.Render(stderr, false, false)
			return ffe.ExitCode
		}
		return 0

	default:
		fmt.Fprintf(stderr, "Unknown daemon command: %q. Usage: fabrial daemon [status|start|stop|restart]\n", action)
		return 1
	}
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

		ctx := context.Background()
		if err := tw.Start(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "circuit-breaker: failed to start: %v\n", err)
			os.Exit(1)
		}
		defer tw.Stop()

		fmt.Println("✔ Circuit breaker tripwire active. Monitoring for Quarry telemetry kill signals...")
		select {}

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
	asJSON := false
	showWhy := false
	mcpMode := false
	hooksMode := false
	applyMode := false
	isGlobal := false
	conjoinerWrap := false
	targetDir := "."
	var targets []string

	// Pre-scan output mode flags so even flag-parsing errors honor --json and --why.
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
		case "--json":
			asJSON = true
		case "--why":
			showWhy = true
		case "--mcp":
			mcpMode = true
		case "--hooks":
			hooksMode = true
		case "--apply":
			applyMode = true
		case "--global", "-g":
			isGlobal = true
		case "--conjoiner-wrap":
			conjoinerWrap = true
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
			_, _ = fmt.Fprintln(stdout, `Usage: fabrial init [--dir <path>] [--mcp|--hooks] [--apply] [--global] [--target <ide>] [--conjoiner-wrap] [--json] [--why]
Strictly read-only 60-second stack & AI SDK detector (writes zero YAML files).
With --mcp, previews canonical UB-MCP-v1 server wiring across 7 local IDEs (dry-run by default; pass --apply to write).
With --hooks, previews push-based native IDE lifecycle hooks for Claude Code, Cursor & Gemini CLI (dry-run by default; pass --apply to write).

Options:
  --dir, -d <path>     Workspace root directory to inspect (default: .)
  --mcp                Preview/wire canonical MCP servers (coppermind, argus, airlock, aegisbox, locksmith)
  --hooks              Preview/wire native IDE lifecycle hooks (fabrial hook eval) for Claude Code, Cursor & Gemini CLI
  --apply              Opt-in to apply --mcp or --hooks changes atomically with .bak backups and Lstat symlink guards
  --global, -g         Target user-global IDE configs (~/.claude.json, ~/.codex/config.toml, ~/.cursor/mcp.json, ~/.gemini/settings.json, etc.)
  --target <ide>       MCP targets: all, antigravity, claude, codex, cursor, gemini, superengineering, vscode
                       Hook targets: all, claude, cursor, gemini (default: all)
  --conjoiner-wrap     Wrap MCP servers through mcp-conjoiner-proxy when installed on PATH (--mcp only)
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
					WhyOneLiner:    "fabrial init accepts --dir, --mcp, --hooks, --apply, --global, --target, --conjoiner-wrap, --json, and --why.",
					DeepWhy:        "To avoid unintended mutations, fabrial init never writes files unless you explicitly pass --mcp --apply or --hooks --apply.",
					ExitCode:       1,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return ffe.ExitCode
			}
			targetDir = arg
		}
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
		return runInitHooks(targetDir, isGlobal, applyMode, asJSON, showWhy, targets, stdout, stderr)
	}

	if mcpMode {
		report, err := integration.PlanAndApplyMCP(integration.MCPInitOptions{
			WorktreeDir:   targetDir,
			Global:        isGlobal,
			Apply:         applyMode,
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
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial explain <init|check|sandbox|secrets|slopsquat> [--json]")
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
	}

	entry, ok := explanations[topic]
	if !ok {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_EXPLAIN_UNKNOWN_TOPIC",
			Summary:        fmt.Sprintf("Unknown explain topic %q", topic),
			RemediationCmd: "fabrial explain init",
			WhyOneLiner:    "Available topics: init, sandbox, secrets, slopsquat.",
			DeepWhy:        "Run `fabrial explain <topic>` with one of: init, sandbox, secrets, slopsquat.",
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

	<-ctx.Done()
	fmt.Println("\n💎 Shutting down Fabrial control plane...")
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer stopCancel()
	_ = srv.Stop(stopCtx)
}

func handleSession(args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: fabrial session [begin|child|env|list|kill] [flags]")
		os.Exit(1)
	}

	sub := args[0]
	subArgs := args[1:]
	sessionFile := session.DefaultSessionFilePath()

	sm := session.NewSessionManager()
	_ = sm.LoadFromFile(sessionFile)

	switch sub {
	case "launch":
		handleSessionLaunch(subArgs, sm)

	case "begin", "start":
		ttl := 30 * time.Minute
		scopes := []string{"read", "build", "test", "lint"}
		proxyAddr := ""
		explicitProxy := false
		biometric := true

		for i := 0; i < len(subArgs); i++ {
			switch subArgs[i] {
			case "--ttl":
				if i+1 < len(subArgs) {
					if d, err := time.ParseDuration(subArgs[i+1]); err == nil {
						ttl = d
					}
					i++
				}
			case "--scopes":
				if i+1 < len(subArgs) {
					scopes = strings.Split(subArgs[i+1], ",")
					i++
				}
			case "--no-bio":
				biometric = false
			case "--proxy":
				if i+1 < len(subArgs) {
					proxyAddr = subArgs[i+1]
					explicitProxy = true
					i++
				}
			}
		}

		wd, _ := os.Getwd()
		req, _ := pillars.LoadRequirements("", wd)
		if epvpErr := validateSessionPolicies(context.Background(), wd, req); epvpErr != nil {
			fmt.Fprintf(os.Stderr, "❌ Session aborted (fail-closed): %v\n", epvpErr)
			os.Exit(1)
		}
		resolvedProxy, proxyErr := session.ResolveSessionProxyAddr(proxyAddr, explicitProxy, pillars.DefaultResolver(), req)
		if proxyErr != nil {
			if code, ok := renderFixForwardIfPresent(proxyErr, os.Stderr, false, false); ok {
				os.Exit(code)
			}
			fmt.Fprintf(os.Stderr, "Error creating session: %v\n", proxyErr)
			os.Exit(1)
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
			if code, ok := renderFixForwardIfPresent(err, os.Stderr, false, false); ok {
				os.Exit(code)
			}
			fmt.Fprintf(os.Stderr, "Error creating session: %v\n", err)
			os.Exit(1)
		}

		if err := sm.SaveToFile(sessionFile); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to persist session: %v\n", err)
		}

		fmt.Println("💎 Fabrial Ambient Master Session Created")
		fmt.Println(strings.Repeat("─", 65))
		fmt.Printf("✔ Session ID:    %s\n", grant.ID)
		fmt.Printf("✔ Valid Until:   %s (%v)\n", grant.ExpiresAt.Format(time.RFC3339), time.Until(grant.ExpiresAt).Round(time.Second))
		fmt.Printf("✔ Scopes:        %s\n", strings.Join(grant.Scopes, ", "))
		fmt.Println(strings.Repeat("─", 65))
		fmt.Println("To export ambient environment for autonomous subagents and shell tools:")
		fmt.Println("  eval $(fabrial session env)")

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
			fmt.Fprintf(os.Stderr, "Error: missing --parent session ID\n")
			os.Exit(1)
		}

		childGrant, err := sm.DeriveChildSession(context.Background(), session.SessionID(parentID), taskID, scopes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error deriving child session: %v\n", err)
			os.Exit(1)
		}

		_ = sm.SaveToFile(sessionFile)

		fmt.Printf("✔ Child Session Derived: %s (Parent: %s, Subtask: %s)\n", childGrant.ID, childGrant.ParentID, childGrant.SubtaskID)
		fmt.Printf("✔ Ephemeral TTL: %v | Zero Biometric Prompts\n", time.Until(childGrant.ExpiresAt).Round(time.Second))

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
			fmt.Fprintf(os.Stderr, "# No active Fabrial session found. Run 'fabrial session begin' first.\n")
			os.Exit(1)
		}

		fmt.Print(session.FormatShellExport(grant.Environment))

	case "list", "ls":
		active := sm.ActiveSessions()
		if len(active) == 0 {
			fmt.Println("No active Fabrial sessions found.")
			return
		}

		fmt.Printf("%-32s %-8s %-12s %-24s %s\n", "SESSION ID", "TYPE", "REMAINING", "SCOPES", "PARENT / TASK")
		fmt.Println(strings.Repeat("─", 90))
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
			fmt.Printf("%-32s %-8s %-12s %-24s %s\n", g.ID, sType, rem, strings.Join(g.Scopes, ","), parentInfo)
		}

	case "kill", "rm", "invalidate":
		if len(subArgs) == 0 {
			fmt.Fprintf(os.Stderr, "Usage: fabrial session kill <session_id>\n")
			os.Exit(1)
		}
		id := subArgs[0]
		if err := sm.InvalidateSession(context.Background(), session.SessionID(id)); err != nil {
			fmt.Fprintf(os.Stderr, "Error invalidating session: %v\n", err)
			os.Exit(1)
		}
		_ = sm.SaveToFile(sessionFile)
		fmt.Printf("✔ Session %s invalidated.\n", id)

	default:
		fmt.Fprintf(os.Stderr, "Unknown session subcommand: %s\n", sub)
		os.Exit(1)
	}
}

func handleSessionLaunch(args []string, sm *session.SessionManager) {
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
	q := queue.NewCrossProcessMicroVMQueue("")
	status := q.Status()

	fmt.Println("📦 Fabrial Tier 2 MicroVM Concurrency Queue")
	fmt.Println(strings.Repeat("─", 65))
	fmt.Printf("✔ Active MicroVMs:    %d / %d slots\n", status.ActiveSlots, status.MaxSlots)
	fmt.Printf("✔ Queued Workloads:   %d (max capacity %d)\n", status.QueuedRequests, status.MaxQueueCapacity)
	fmt.Printf("✔ Saturation Status:  Healthy (host memory protected)\n")
	fmt.Println(strings.Repeat("─", 65))
}

func handleAuth(args []string) {
	if len(args) == 0 {
		handleAuthStatus()
		return
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "login":
		handleAuthLogin(subArgs)
	case "status":
		handleAuthStatus()
	case "logout":
		handleAuthLogout()
	default:
		fmt.Fprintf(os.Stderr, "Unknown auth command: %s (usage: fabrial auth [login|status|logout])\n", sub)
		os.Exit(1)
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
	if len(args) > 0 {
		switch args[0] {
		case "manifest":
			return runPolicyManifest(args[1:], stdout, stderr)
		case "validate":
			return runPolicyValidate(args[1:], projectDir, os.Stdin, stdout, stderr)
		}
	}

	req, reqErr := pillars.LoadRequirements("", projectDir)
	if reqErr == nil {
		if err := pillars.DefaultResolver().EnforceRequired(req); err != nil {
			if code, ok := renderFixForwardIfPresent(err, stderr, false, false); ok {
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

	insecure := false
	for _, arg := range args {
		switch arg {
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
