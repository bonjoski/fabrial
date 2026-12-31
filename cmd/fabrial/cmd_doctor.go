package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/fabrial/pkg/doctor"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/supervisor"
	"github.com/bonjoski/fabrial/pkg/ux"
)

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
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial doctor [--strict] [--summary] [--airgap] [--json] [--why] [--fix] [--dir <path>]")
			_, _ = fmt.Fprintln(stdout, "\nProbe health and provenance of all 7 sovereign public security pillars.")
			_, _ = fmt.Fprintln(stdout, "  --strict        Fail closed (exit 1) if any pillar is DEGRADED or OFFLINE (also FABRIAL_DOCTOR_STRICT=1)")
			_, _ = fmt.Fprintln(stdout, "  --summary       Include top-level overall_status and ~/.fabrial self_state in JSON/text output")
			_, _ = fmt.Fprintln(stdout, "  --airgap        Run offline air-gap hermeticity audit")
			_, _ = fmt.Fprintln(stdout, "  --json          Emit structured JSON report")
			_, _ = fmt.Fprintln(stdout, "  --why           Include progressive-disclosure diagnostics on errors")
			_, _ = fmt.Fprintln(stdout, "  --fix           Automatically remediate degraded components")
			_, _ = fmt.Fprintln(stdout, "  --dir, -d <dir> Workspace directory to evaluate fabrial.yaml pins")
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
			if i+1 < len(args) {
				val := args[i+1]
				if strings.TrimSpace(val) == "" || strings.HasPrefix(val, "-") {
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
				projectDir = val
				i++
			} else {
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
					_, _ = fmt.Fprintln(stdout, string(data))
				}
			} else {
				_, _ = fmt.Fprintln(stdout, doctor.FormatAirgapTable(report))
			}
		}
		if err != nil {
			if code, ok := renderFixForwardIfPresent(err, stderr, asJSON, showWhy); ok {
				return code
			}
			_, _ = fmt.Fprintf(stderr, "fabrial doctor --airgap: %v\n", err)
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
			_, _ = fmt.Fprintln(stdout, string(data))
		}
	} else {
		_, _ = fmt.Fprintln(stdout, doctor.FormatTable(results))
		if selfState.PolicyCache != nil {
			_, _ = fmt.Fprintf(stdout, "Policy Cache:  [%s] mode=%s — %s\n", selfState.PolicyCache.Status, selfState.PolicyCache.Mode, selfState.PolicyCache.Details)
			if selfState.PolicyCache.Status == "FAIL" && selfState.PolicyCache.RemediationCmd != "" {
				_, _ = fmt.Fprintf(stdout, "   Fix: %s\n", selfState.PolicyCache.RemediationCmd)
			}
			for _, w := range selfState.PolicyCache.Warnings {
				_, _ = fmt.Fprintf(stdout, "   Warning: %s\n", ux.SanitizeSingleLine(w))
			}
		}
		if doSummary {
			_, _ = fmt.Fprintf(stdout, "Self-State: [%s] %s\n", selfState.Status, selfState.Details)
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
			_, _ = fmt.Fprintf(stdout, "💎 Remediating degraded fabric component: %s...\n", targetPillar)
		}
		actions, updatedReport := fixer.FixPillar(ctx, doctor.PillarID(targetPillar))
		if asJSON {
			out := map[string]interface{}{
				"actions": actions,
				"health":  updatedReport,
			}
			data, _ := json.MarshalIndent(out, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(data))
		} else {
			_, _ = fmt.Fprintln(stdout, doctor.FormatFixTable(actions))
			_, _ = fmt.Fprintf(stdout, "✔ %-12s [%-8s] %s\n", updatedReport.Pillar, updatedReport.Status, updatedReport.Details)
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
		_, _ = fmt.Fprintln(stdout, "💎 Scanning and remediating degraded fabric components...")
	}
	actions, updatedReports := fixer.FixAll(ctx)

	if asJSON {
		out := map[string]interface{}{
			"actions": actions,
			"health":  updatedReports,
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(data))
	} else {
		if len(actions) > 0 {
			_, _ = fmt.Fprintln(stdout, doctor.FormatFixTable(actions))
			_, _ = fmt.Fprintln(stdout, "\nRe-evaluating fabric diagnostics...")
		}
		_, _ = fmt.Fprintln(stdout, doctor.FormatTable(updatedReports))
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
