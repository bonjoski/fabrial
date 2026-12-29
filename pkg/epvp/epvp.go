// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP 1.0 policy validation, and BONJOSKI_POLICY_FABRIAL
// startup enforcement for Fabrial via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Fabrial tool identifier.
	ToolName = "fabrial"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_FABRIAL"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_FABRIAL at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxMapEntries caps object map entries to prevent resource exhaustion.
	MaxMapEntries = kitepvp.MaxMapEntries
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_FABRIAL fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_FABRIAL policy")

// PolicyError wraps a redacted fail-closed validation failure including the failing JSON field name.
type PolicyError struct {
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: field %s (%s): %s", ErrPolicyInvalid.Error(), e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	return ErrPolicyInvalid
}

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP 1.0 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP 1.0 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Fabrial.
type Policy struct {
	DefaultTier                 string            `json:"default_tier"`
	RequiredTiers               map[string]string `json:"required_tiers"`
	BiometricPreflightAmortized bool              `json:"biometric_preflight_amortized"`
	CircuitBreakerEnabled       bool              `json:"circuit_breaker_enabled"`
	MaxSubagentWorkers          int               `json:"max_subagent_workers"`
	EscalateShellBuiltins       bool              `json:"escalate_shell_builtins"`
	FailClosedOnError           bool              `json:"fail_closed_on_error"`
}

// DefaultPolicy returns Fabrial's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		DefaultTier: "airlock",
		RequiredTiers: map[string]string{
			"npm install":  "aegisbox",
			"pip install":  "aegisbox",
			"cargo build":  "aegisbox",
			"docker build": "aegisbox",
			"git":          "airlock",
		},
		BiometricPreflightAmortized: true,
		CircuitBreakerEnabled:       true,
		MaxSubagentWorkers:          8,
		EscalateShellBuiltins:       true,
		FailClosedOnError:           true,
	}
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of Fabrial's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_FABRIAL if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) {
			field := pe.Field
			if pe.Code == "UNKNOWN_FIELD" {
				field = "$"
			}
			return Policy{}, true, &PolicyError{Field: field, Code: pe.Code, Message: pe.Message}
		}
		return Policy{}, true, &PolicyError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}
	}
	return pol, true, nil
}

// DecodePolicyBlock validates and decodes a raw Fabrial policy JSON block.
func DecodePolicyBlock(raw []byte) (Policy, error) {
	pol, _, err := LoadFromEnvValue(string(raw), true)
	return pol, err
}

// MergeMostRestrictive combines two validated Fabrial policies without allowing either to downgrade the other.
func MergeMostRestrictive(a, b Policy) Policy {
	out := a
	if b.DefaultTier == "aegisbox" {
		out.DefaultTier = "aegisbox"
	} else if out.DefaultTier == "" {
		out.DefaultTier = b.DefaultTier
	}

	mergedTiers := make(map[string]string, len(a.RequiredTiers)+len(b.RequiredTiers))
	for k, v := range a.RequiredTiers {
		mergedTiers[k] = v
	}
	for k, v := range b.RequiredTiers {
		if existing, ok := mergedTiers[k]; !ok || v == "aegisbox" {
			mergedTiers[k] = v
		} else {
			mergedTiers[k] = existing
		}
	}
	out.RequiredTiers = mergedTiers

	out.BiometricPreflightAmortized = a.BiometricPreflightAmortized && b.BiometricPreflightAmortized
	out.CircuitBreakerEnabled = a.CircuitBreakerEnabled || b.CircuitBreakerEnabled
	if b.MaxSubagentWorkers > 0 && (out.MaxSubagentWorkers <= 0 || b.MaxSubagentWorkers < out.MaxSubagentWorkers) {
		out.MaxSubagentWorkers = b.MaxSubagentWorkers
	}
	out.EscalateShellBuiltins = a.EscalateShellBuiltins || b.EscalateShellBuiltins
	out.FailClosedOnError = a.FailClosedOnError || b.FailClosedOnError
	return out
}

// ValidateReader reads an EPVP 1.0 JSON request from r and validates the Fabrial policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	redactUnknownFieldErrors(resp.Errors)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	errs, warnings := validator().ValidatePolicyBlock(rawPolicy)
	redactUnknownFieldErrors(errs)
	return errs, warnings
}

func redactUnknownFieldErrors(errs []ValidationError) {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "$"
		}
	}
}
