package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/bonjoski/fabrial/pkg/initscan"
	"github.com/bonjoski/fabrial/pkg/integration"
	"github.com/bonjoski/fabrial/pkg/ux"
)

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
			if i+1 < len(args) {
				targets = append(targets, args[i+1])
				i++
			} else {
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
		case "--dir", "-d":
			if i+1 < len(args) {
				targetDir = args[i+1]
				i++
			} else {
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
				// #nosec G101 -- static FixForwardError diagnostic literal, not a credential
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
			if errors.As(err, &ffe) && ffe != nil {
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
		// #nosec G101 -- static FixForwardError diagnostic literal, not a credential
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
			if errors.As(err, &ffe) && ffe != nil {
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
		var ffe *ux.FixForwardError
		if errors.As(err, &ffe) && ffe != nil {
			_ = ffe.Render(stderr, asJSON, showWhy)
			if ffe.ExitCode != 0 {
				return ffe.ExitCode
			}
			return 1
		}
		fallback := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_INIT_SCAN_FAILED",
			Summary:        err.Error(),
			RemediationCmd: "fabrial init",
			WhyOneLiner:    "Ensure the target directory exists and is readable on your local workstation.",
			ExitCode:       1,
		}
		_ = fallback.Render(stderr, asJSON, showWhy)
		return 1
	}

	if err := res.Render(stdout, asJSON, showWhy); err != nil {
		_, _ = fmt.Fprintf(stderr, "fabrial: failed to render init output: %v\n", err)
		return 1
	}
	return 0
}
