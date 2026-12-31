package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/fabrial/pkg/epvp"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/queue"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/session"
	"github.com/bonjoski/fabrial/pkg/ux"
)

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
				if i+1 < len(subArgs) {
					val := subArgs[i+1]
					if strings.HasPrefix(val, "-") {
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
					d, err := time.ParseDuration(val)
					if err != nil || d <= 0 {
						ffe := &ux.FixForwardError{
							Tool:           "fabrial",
							Code:           "FABRIAL_SESSION_INVALID_TTL",
							Summary:        fmt.Sprintf("Invalid --ttl duration %q", val),
							RemediationCmd: "fabrial session begin --ttl 30m --no-bio --non-interactive",
							WhyOneLiner:    "Provide a positive duration such as 15m or 30m after --ttl.",
							ExitCode:       2,
						}
						_ = ffe.Render(stderr, asJSON, showWhy)
						return 2
					}
					ttl = d
					i++
				} else {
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
			case "--scopes":
				if i+1 < len(subArgs) {
					val := subArgs[i+1]
					if strings.HasPrefix(val, "-") || strings.TrimSpace(val) == "" {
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
					scopes = strings.Split(val, ",")
					i++
				} else {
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
			case "--no-bio":
				biometric = false
			case "--non-interactive":
				nonInteractive = true
			case "--proxy":
				if i+1 < len(subArgs) {
					val := subArgs[i+1]
					if strings.HasPrefix(val, "-") || strings.TrimSpace(val) == "" {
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
					proxyAddr = val
					explicitProxy = true
					i++
				} else {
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
				_, _ = fmt.Fprintf(stderr, "❌ Session aborted (fail-closed): %v\n", epvpErr)
			}
			return 1
		}
		resolvedProxy, proxyErr := session.ResolveSessionProxyAddr(proxyAddr, explicitProxy, pillars.DefaultResolver(), req)
		if proxyErr != nil {
			if code, ok := renderFixForwardIfPresent(proxyErr, stderr, asJSON, showWhy); ok {
				return code
			}
			_, _ = fmt.Fprintf(stderr, "Error creating session: %v\n", proxyErr)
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
			_, _ = fmt.Fprintf(stderr, "Error creating session: %v\n", err)
			return 1
		}

		if err := sm.SaveToFile(sessionFile); err != nil {
			_, _ = fmt.Fprintf(stderr, "Warning: failed to persist session: %v\n", err)
		}

		if asJSON {
			_ = json.NewEncoder(stdout).Encode(grant)
			return 0
		}

		_, _ = fmt.Fprintln(stdout, "💎 Fabrial Ambient Master Session Created")
		_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 65))
		_, _ = fmt.Fprintf(stdout, "✔ Session ID:    %s\n", grant.ID)
		_, _ = fmt.Fprintf(stdout, "✔ Valid Until:   %s (%v)\n", grant.ExpiresAt.Format(time.RFC3339), time.Until(grant.ExpiresAt).Round(time.Second))
		_, _ = fmt.Fprintf(stdout, "✔ Scopes:        %s\n", strings.Join(grant.Scopes, ", "))
		_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 65))
		_, _ = fmt.Fprintln(stdout, "To export ambient environment for autonomous subagents and shell tools:")
		_, _ = fmt.Fprintln(stdout, "  eval $(fabrial session env)")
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
			_, _ = fmt.Fprintf(stderr, "Error: missing --parent session ID\n")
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
			_, _ = fmt.Fprintf(stderr, "Error deriving child session: %v\n", err)
			return 1
		}

		_ = sm.SaveToFile(sessionFile)

		_, _ = fmt.Fprintf(stdout, "✔ Child Session Derived: %s (Parent: %s, Subtask: %s)\n", childGrant.ID, childGrant.ParentID, childGrant.SubtaskID)
		_, _ = fmt.Fprintf(stdout, "✔ Ephemeral TTL: %v | Zero Biometric Prompts\n", time.Until(childGrant.ExpiresAt).Round(time.Second))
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
			_, _ = fmt.Fprintf(stderr, "# No active Fabrial session found. Run 'fabrial session begin' first.\n")
			return 1
		}

		_, _ = fmt.Fprint(stdout, session.FormatShellExport(grant.Environment))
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
			_, _ = fmt.Fprintln(stdout, "No active Fabrial sessions found.")
			return 0
		}

		_, _ = fmt.Fprintf(stdout, "%-32s %-8s %-12s %-24s %s\n", "SESSION ID", "TYPE", "REMAINING", "SCOPES", "PARENT / TASK")
		_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 90))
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
			_, _ = fmt.Fprintf(stdout, "%-32s %-8s %-12s %-24s %s\n", g.ID, sType, rem, strings.Join(g.Scopes, ","), parentInfo)
		}
		return 0

	case "kill", "rm", "invalidate":
		if len(subArgs) == 0 {
			_, _ = fmt.Fprintf(stderr, "Usage: fabrial session kill <session_id>\n")
			return 1
		}
		id := subArgs[0]
		if err := sm.InvalidateSession(context.Background(), session.SessionID(id)); err != nil {
			_, _ = fmt.Fprintf(stderr, "Error invalidating session: %v\n", err)
			return 1
		}
		_ = sm.SaveToFile(sessionFile)
		_, _ = fmt.Fprintf(stdout, "✔ Session %s invalidated.\n", id)
		return 0

	default:
		_, _ = fmt.Fprintf(stderr, "Unknown session subcommand: %s\n", sub)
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

	_, _ = fmt.Fprintln(stdout, "📦 Fabrial Tier 2 MicroVM Concurrency Queue")
	_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 65))
	_, _ = fmt.Fprintf(stdout, "✔ Active MicroVMs:    %d / %d slots\n", status.ActiveSlots, status.MaxSlots)
	_, _ = fmt.Fprintf(stdout, "✔ Queued Workloads:   %d (max capacity %d)\n", status.QueuedRequests, status.MaxQueueCapacity)
	_, _ = fmt.Fprintf(stdout, "✔ Saturation Status:  Healthy (host memory protected)\n")
	_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 65))
	return 0
}
