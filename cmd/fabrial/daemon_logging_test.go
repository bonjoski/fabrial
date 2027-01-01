package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestRunDaemonLogFlagsValidation(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	validCases := []struct {
		name string
		args []string
	}{
		{name: "default", args: []string{"status"}},
		{name: "json_debug_split", args: []string{"status", "--log-format", "JSON", "--log-level", "DEBUG"}},
		{name: "text_warn_eq", args: []string{"status", "--log-format=text", "--log-level=Warn"}},
		{name: "json_error_eq", args: []string{"status", "--log-format=json", "--log-level=error"}},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runDaemon(tc.args, t.TempDir(), &stdout, &stderr)
			if code != 0 {
				t.Fatalf("runDaemon(%v) = %d, want 0; stderr=%s", tc.args, code, stderr.String())
			}
		})
	}

	invalidCases := []struct {
		name string
		args []string
	}{
		{name: "invalid_format", args: []string{"status", "--log-format", "yaml"}},
		{name: "invalid_format_eq", args: []string{"status", "--log-format=xml"}},
		{name: "missing_format_val", args: []string{"status", "--log-format"}},
		{name: "invalid_level", args: []string{"status", "--log-level", "trace"}},
		{name: "invalid_level_eq", args: []string{"status", "--log-level=fatal"}},
		{name: "missing_level_val", args: []string{"status", "--log-level"}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runDaemon(tc.args, t.TempDir(), &stdout, &stderr)
			if code != 2 {
				t.Fatalf("runDaemon(%v) = %d, want 2; stderr=%s", tc.args, code, stderr.String())
			}
		})
	}
}

func TestRunDaemonSetsRedactingDefaultLoggerOnStderr(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })

	var stdout, stderr bytes.Buffer
	code := runDaemon([]string{"status", "--log-format=json", "--log-level=debug"}, t.TempDir(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("runDaemon = %d, want 0; stderr=%s", code, stderr.String())
	}

	wantHidden := "sk-" + "test-" + "fabrial99"
	slog.Info("daemon diagnostic", "authorization", "Bearer "+wantHidden)
	out := stderr.String()
	if strings.Contains(out, wantHidden) {
		t.Fatalf("slog.Default() leaked synthetic secret on stderr: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("slog.Default() did not emit [REDACTED] on stderr: %s", out)
	}
	if strings.Contains(stdout.String(), wantHidden) {
		t.Fatalf("stdout leaked synthetic secret: %s", stdout.String())
	}
}
