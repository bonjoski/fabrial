package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/fabrial/pkg/doctor"
	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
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

// ensure os import stays referenced if needed
var _ = os.Stdin
