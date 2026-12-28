package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/fabrial/pkg/doctor"
	"github.com/bonjoski/fabrial/pkg/epvp"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/ux"
)

func runPolicyManifest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fabrial policy manifest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	_ = fs.Bool("json", true, "Emit PPMS v1 manifest as JSON (default true)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw := policy.ManifestBytes()
	if _, err := stdout.Write(raw); err != nil {
		fmt.Fprintf(stderr, "Error writing policy manifest: %v\n", err)
		return 1
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		fmt.Fprintln(stdout)
	}
	return 0
}

func runPolicyValidate(args []string, projectDir string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fabrial policy validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useStdin := fs.Bool("stdin", false, "Validate a Fabrial EPVP v1 JSON envelope piped on stdin")
	configPath := fs.String("config", "", "Explicit path to fabrial.yaml for delegated EPVP validation")
	asJSON := fs.Bool("json", false, "Emit delegated validation summary as JSON")
	noCache := fs.Bool("no-cache", false, "Bypass ~/.fabrial/cache/epvp validation cache")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *useStdin {
		if fs.NArg() > 0 {
			fmt.Fprintln(stderr, "Error: fabrial policy validate --stdin accepts no positional arguments")
			return 2
		}
		resp := policy.ValidateFabrialEPVPReader(stdin)
		enc := json.NewEncoder(stdout)
		if err := enc.Encode(resp); err != nil {
			fmt.Fprintf(stderr, "Error encoding EPVP response: %v\n", err)
			return 1
		}
		if !resp.Valid {
			return 1
		}
		return 0
	}

	pol, loadedPath, err := policy.LoadPolicy(*configPath, projectDir)
	if err != nil {
		fmt.Fprintf(stderr, "Error loading policy: %v\n", err)
		return 1
	}

	req := pillars.RequirementsFromPolicy(pol)
	validator := policy.NewDelegatedValidator()
	validator.DisableCache = *noCache
	validator.BinaryResolver = doctor.NewProvenanceBinaryResolver(pillars.DefaultResolver(), req)

	summary, valErr := validator.ValidateAll(context.Background(), pol)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
	} else {
		source := loadedPath
		if source == "" {
			source = "(built-in defaults)"
		}
		fmt.Fprintf(stdout, "Fabrial EPVP v1 Validation (%s)\n", source)
		if len(summary.Results) == 0 {
			fmt.Fprintln(stdout, "  ✓ No downstream tool policy blocks configured.")
		}
		for _, r := range summary.Results {
			switch {
			case r.Skipped:
				fmt.Fprintf(stdout, "  - %s: SKIPPED (optional, not installed)\n", r.Tool)
			case r.Valid && r.Cached:
				fmt.Fprintf(stdout, "  ✓ %s: VALID (cached, %dms)\n", r.Tool, r.LatencyMs)
			case r.Valid:
				fmt.Fprintf(stdout, "  ✓ %s: VALID (%dms)\n", r.Tool, r.LatencyMs)
			default:
				fmt.Fprintf(stdout, "  ✗ %s: INVALID — %s\n", r.Tool, r.Error)
			}
		}
	}

	if valErr != nil {
		return 1
	}
	return 0
}

// validateSessionPolicies runs out-of-band EPVP v1 validation during `fabrial session begin`
// whenever fabrial.yaml defines opaque downstream `policies:` blocks. Fails closed on errors.
func validateSessionPolicies(ctx context.Context, projectDir string, req pillars.Requirements) error {
	pol, _, err := policy.LoadPolicy("", projectDir)
	if err != nil || pol == nil || len(pol.Policies) == 0 {
		return nil
	}
	validator := policy.NewDelegatedValidator()
	validator.BinaryResolver = doctor.NewProvenanceBinaryResolver(pillars.DefaultResolver(), req)
	summary, valErr := validator.ValidateAll(ctx, pol)
	if valErr != nil {
		for _, r := range summary.Results {
			if !r.Valid {
				return fmt.Errorf("EPVP policy validation failed for %s: %s", r.Tool, r.Error)
			}
		}
		return valErr
	}
	return nil
}

type effectivePolicyProvenance struct {
	Mode               string `json:"mode"` // "signed" | "standalone"
	PolicyCachePath    string `json:"policy_cache_path,omitempty"`
	LocalPolicyPath    string `json:"local_policy_path,omitempty"`
	AuthorityPinned    bool   `json:"authority_pinned"`
	AuthorityPinSource string `json:"authority_pin_source,omitempty"`
	TenantID           string `json:"tenant_id,omitempty"`
	BundleVersion      int64  `json:"bundle_version,omitempty"`
	ValidUntil         string `json:"valid_until,omitempty"`
	TotalEnvBytes      int    `json:"total_env_bytes"`
	MaxTotalEnvBytes   int    `json:"max_total_env_bytes"`
}

type effectivePolicyExplain struct {
	Precedence string                            `json:"precedence"`
	Tools      map[string]policy.ToolMergeDetail `json:"tools,omitempty"`
	Warnings   []string                          `json:"warnings,omitempty"`
}

type effectivePolicyReport struct {
	Tool       string                     `json:"tool"`
	Mode       string                     `json:"mode"`
	Provenance effectivePolicyProvenance  `json:"provenance"`
	Policies   map[string]json.RawMessage `json:"policies"`
	Sources    map[string]string          `json:"sources"`
	Warnings   []string                   `json:"warnings,omitempty"`
	Explain    *effectivePolicyExplain    `json:"explain,omitempty"`
}

func runPolicyEffective(args []string, defaultDir string, stdout, stderr io.Writer) int {
	asJSON := wantsJSONOutput(args, stderr)
	showWhy := argsWantWhy(args)
	explain := false
	dir := defaultDir
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	configPath := ""

	knownFlags := []string{"--dir", "-d", "--config", "-c", "--json", "--explain", "--why", "--help", "-h"}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h", a == "--help", a == "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial policy effective [--dir <path>] [--config <path>] [--json] [--explain] [--why]")
			_, _ = fmt.Fprintln(stdout, "\nInspect effective per-tool policies and signed-vs-standalone provenance.")
			return 0
		case a == "--json" || a == "-json" || a == "--json=true" || a == "-json=true" || a == "--json=1" || a == "-json=1" || a == "--error-format=json":
			asJSON = true
		case a == "--json=false" || a == "-json=false" || a == "--json=0" || a == "-json=0":
			asJSON = false
		case a == "--why" || a == "-why" || a == "--why=true" || a == "-why=true":
			showWhy = true
		case a == "--why=false" || a == "-why=false":
			showWhy = false
		case a == "--explain" || a == "-explain":
			explain = true
		case a == "--dir" || a == "-d":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        fmt.Sprintf("Missing directory argument for %s", a),
					RemediationCmd: "fabrial policy effective --dir <path> --json",
					WhyOneLiner:    "Provide a directory path after --dir.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			dir = args[i+1]
			i++
		case strings.HasPrefix(a, "--dir=") || strings.HasPrefix(a, "-d="):
			val := strings.TrimSpace(a[strings.IndexByte(a, '=')+1:])
			if val == "" {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        "Missing directory argument for --dir",
					RemediationCmd: "fabrial policy effective --dir <path> --json",
					WhyOneLiner:    "Provide a non-empty directory path with --dir=<path>.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			dir = val
		case a == "--config" || a == "-config" || a == "-c":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" || strings.HasPrefix(args[i+1], "-") {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        fmt.Sprintf("Missing policy path for %s", a),
					RemediationCmd: "fabrial policy effective --config <fabrial.yaml> --json",
					WhyOneLiner:    "Provide a fabrial.yaml file path after --config.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			configPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--config=") || strings.HasPrefix(a, "-config=") || strings.HasPrefix(a, "-c="):
			val := strings.TrimSpace(a[strings.IndexByte(a, '=')+1:])
			if val == "" {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        "Missing policy path for --config",
					RemediationCmd: "fabrial policy effective --config <fabrial.yaml> --json",
					WhyOneLiner:    "Provide a non-empty fabrial.yaml file path with --config=<path>.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			configPath = val
		case strings.HasPrefix(a, "-"):
			ffe := router.NewUnknownFlagError("fabrial policy effective", a, "fabrial policy effective --help", knownFlags)
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 2
		default:
			ffe := &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_UNEXPECTED_ARGS",
				Summary:        fmt.Sprintf("Unexpected positional argument %q for fabrial policy effective", ux.SanitizeSingleLine(a)),
				RemediationCmd: "fabrial policy effective --json --explain",
				WhyOneLiner:    "fabrial policy effective accepts only flags.",
				ExitCode:       2,
			}
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 2
		}
	}

	pol, loadedPath, err := policy.LoadPolicy(configPath, dir)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_POLICY_LOAD_FAILED",
			Summary:        fmt.Sprintf("Failed to load local fabrial policy: %v", err),
			RemediationCmd: "fabrial policy validate",
			WhyOneLiner:    "Verify local fabrial.yaml syntax before inspecting effective policies.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 1
	}

	effRes, err := router.ResolveEffectivePolicies(pol)
	if err != nil {
		if code, ok := renderFixForwardIfPresent(err, stderr, asJSON, showWhy); ok {
			return code
		}
		fmt.Fprintf(stderr, "Error resolving effective policies: %v\n", err)
		return router.ExitCacheVerifyFailed
	}

	totalBytes := 0
	for _, b := range effRes.EnvBindings {
		totalBytes += len(b)
	}

	prov := effectivePolicyProvenance{
		Mode:               effRes.Mode,
		LocalPolicyPath:    loadedPath,
		AuthorityPinned:    effRes.CacheReport.AuthorityPinned,
		AuthorityPinSource: effRes.CacheReport.PinSource,
		TotalEnvBytes:      totalBytes,
		MaxTotalEnvBytes:   policy.MaxTotalEnvPolicyBytes,
	}
	if effRes.Mode == "signed" && effRes.CacheReport.Bundle != nil {
		prov.PolicyCachePath = effRes.CacheReport.PolicyPath
		prov.TenantID = effRes.CacheReport.Bundle.TenantID
		prov.BundleVersion = effRes.CacheReport.Bundle.Version
		prov.ValidUntil = effRes.CacheReport.Bundle.ValidUntil.UTC().Format(time.RFC3339)
	}

	policiesOut := make(map[string]json.RawMessage)
	if effRes.Policy != nil && effRes.Policy.Policies != nil {
		for k, v := range effRes.Policy.Policies {
			policiesOut[k] = v
		}
	}
	sourcesOut := make(map[string]string)
	var warningsOut []string
	var detailsOut map[string]policy.ToolMergeDetail
	if effRes.MergeReport != nil {
		for k, v := range effRes.MergeReport.Sources {
			sourcesOut[k] = v
		}
		warningsOut = effRes.MergeReport.Warnings
		detailsOut = effRes.MergeReport.Details
	}

	envFabPol, envFabActive, envFabErr := epvp.LoadFromEnv()
	if envFabErr != nil {
		field := "$"
		var pe *epvp.PolicyError
		if errors.As(envFabErr, &pe) && pe.Field != "" {
			field = pe.Field
		}
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_POLICY_INVALID",
			EnvVar:         epvp.PolicyEnvVar,
			Field:          field,
			Summary:        ux.SanitizeSingleLine(envFabErr.Error()),
			RemediationCmd: "fabrial policy validate --stdin",
			WhyOneLiner:    "BONJOSKI_POLICY_FABRIAL failed fail-closed PPMS v1 schema validation.",
			ExitCode:       10,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 10
	}
	if envFabActive {
		mergedFab := envFabPol
		src := "env"
		if existingRaw, ok := policiesOut["fabrial"]; ok {
			existingFab, decErr := epvp.DecodePolicyBlock(existingRaw)
			if decErr == nil {
				mergedFab = epvp.MergeMostRestrictive(existingFab, envFabPol)
				if prevSrc := sourcesOut["fabrial"]; prevSrc != "" {
					src = "env+" + prevSrc
				}
			}
		}
		rawBytes, mErr := json.Marshal(mergedFab)
		if mErr == nil {
			var compact bytes.Buffer
			if cErr := json.Compact(&compact, rawBytes); cErr == nil {
				policiesOut["fabrial"] = json.RawMessage(compact.Bytes())
				sourcesOut["fabrial"] = src
			}
		}
	}

	rep := effectivePolicyReport{
		Tool:       "fabrial",
		Mode:       effRes.Mode,
		Provenance: prov,
		Policies:   policiesOut,
		Sources:    sourcesOut,
		Warnings:   warningsOut,
	}
	if explain {
		rep.Explain = &effectivePolicyExplain{
			Precedence: "signed_authoritative_whole_block_over_local_yaml",
			Tools:      detailsOut,
			Warnings:   warningsOut,
		}
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "Fabrial Effective Policy (mode=%s, env_bytes=%d/%d)\n", rep.Mode, prov.TotalEnvBytes, prov.MaxTotalEnvBytes)
	if prov.Mode == "signed" {
		_, _ = fmt.Fprintf(stdout, "  Signed Cache: %s (version=%d, pin=%s, valid_until=%s)\n",
			prov.PolicyCachePath, prov.BundleVersion, prov.AuthorityPinSource, prov.ValidUntil)
	}
	if loadedPath != "" {
		_, _ = fmt.Fprintf(stdout, "  Local Policy: %s\n", loadedPath)
	}
	tools := make([]string, 0, len(policiesOut))
	for k := range policiesOut {
		tools = append(tools, k)
	}
	sort.Strings(tools)
	for _, tName := range tools {
		src := sourcesOut[tName]
		_, _ = fmt.Fprintf(stdout, "  - %-14s source=%s (%d bytes)\n", tName, src, len(policiesOut[tName]))
	}
	if explain && len(warningsOut) > 0 {
		for _, w := range warningsOut {
			_, _ = fmt.Fprintf(stdout, "  ! warning: %s\n", ux.SanitizeSingleLine(w))
		}
	}
	return 0
}

// ensure os import stays referenced if needed
var _ = os.Stdin
