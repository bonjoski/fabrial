package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/session"
	"github.com/bonjoski/fabrial/pkg/ux"
)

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
			"tool":             "fabrial",
			"dry_run":          dryRun,
			"pruned_sessions":  prunedSessions,
			"stale_temp_files": len(removedFiles),
			"removed_files":    removedFiles,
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
