package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/fabrial/pkg/epvp"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/ux"
)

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
