package ux

import (
	"io"

	kitux "github.com/bonjoski/kit/ux"
)

// FixForwardError enforces the UB-CLI-v2 "Teach, Don't Scold" error invariant via github.com/bonjoski/kit/ux.
type FixForwardError struct {
	Tool           string   `json:"tool"`
	Code           string   `json:"code"`            // Stable machine code, e.g. "FABRIAL_INIT_INVALID_WORKSPACE"
	EnvVar         string   `json:"env_var,omitempty"` // Failing policy env var name when applicable
	Field          string   `json:"field,omitempty"`   // Failing JSON key name (never raw policy value)
	Summary        string   `json:"summary"`         // Calm 1-line explanation of what paused
	RemediationCmd string   `json:"remediation_cmd"` // Immediate copy-pasteable fix
	WhyOneLiner    string   `json:"why"`             // Single non-blocking educational sentence
	DeepWhy        string   `json:"deep_why,omitempty"`
	References     []string `json:"references,omitempty"` // CWE / OWASP / docs links
	ExitCode       int      `json:"exit_code"`
}

func (e *FixForwardError) Error() string {
	if e == nil {
		return ""
	}
	return SanitizeSingleLine(e.Summary)
}

// Render writes machine-readable single-line JSON (--json), calm <=3-line default output,
// or progressive-disclosure output (--why), defaulting empty Tool to "fabrial".
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	tool := e.Tool
	if !asJSON && SanitizeSingleLine(tool) == "" {
		tool = "fabrial"
	}
	ke := kitux.FixForwardError{
		Tool:           tool,
		Code:           e.Code,
		EnvVar:         e.EnvVar,
		Field:          e.Field,
		Summary:        e.Summary,
		RemediationCmd: e.RemediationCmd,
		WhyOneLiner:    e.WhyOneLiner,
		DeepWhy:        e.DeepWhy,
		References:     e.References,
		ExitCode:       e.ExitCode,
	}
	return ke.Render(w, asJSON, showWhy)
}

// ValidateRemediationToken allowlists tokens interpolated into RemediationCmd.
func ValidateRemediationToken(token string) bool {
	return kitux.ValidateRemediationToken(token)
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/SOS/PM/APC, C0/C1 controls, DEL, and Unicode bidi overrides.
func SanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}

// SanitizeSingleLine strips terminal escape sequences and flattens newlines/tabs into spaces.
func SanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}
