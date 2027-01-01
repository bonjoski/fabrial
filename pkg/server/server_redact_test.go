package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/kit/redact"
)

func TestServerTokenAndConfigRedaction(t *testing.T) {
	wantHidden := "fabrial-" + "bearer-" + "dummy-9f8e7d6c5b4a3210"
	cfg := Config{
		SocketPath: filepath.Join(t.TempDir(), "fabrial.sock"),
		TokenPath:  filepath.Join(t.TempDir(), "server.token"),
		AuthToken:  wantHidden,
	}

	srv := NewServer(cfg)
	if got := srv.AuthToken(); got != wantHidden {
		t.Fatalf("AuthToken() = %q, want %q", got, wantHidden)
	}

	// Verify redact.Secret[string] redacts in fmt, json, and slog.
	sec := redact.NewSecret(wantHidden)
	if got := fmt.Sprintf("%s", any(sec)); got != "[REDACTED]" {
		t.Fatalf("%%s = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%v", sec); got != "[REDACTED]" {
		t.Fatalf("%%v = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%#v", sec); got != "[REDACTED]" {
		t.Fatalf("%%#v = %q, want [REDACTED]", got)
	}
	rawJSON, err := json.Marshal(sec)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(rawJSON) != `"[REDACTED]"` {
		t.Fatalf("json.Marshal = %s, want \"[REDACTED]\"", string(rawJSON))
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Level:  slog.LevelDebug,
			Writer: &buf,
		})
		logger.Info("server initialized",
			"config", cfg,
			"auth_token", srv.authToken,
			"authorization", "Bearer "+wantHidden,
		)
		out := buf.String()
		if strings.Contains(out, wantHidden) {
			t.Fatalf("format=%s leaked synthetic bearer token in log output: %s", format, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format=%s missing [REDACTED] marker in log output: %s", format, out)
		}
	}
}

func TestServerConfigRedactionAndClear(t *testing.T) {
	wantHidden := "fabrial-" + "cfg-" + "secret-123456"
	cfg := Config{
		SocketPath: filepath.Join(t.TempDir(), "fabrial.sock"),
		TokenPath:  filepath.Join(t.TempDir(), "server.token"),
		AuthToken:  wantHidden,
	}

	for _, formatted := range []string{
		fmt.Sprintf("%s", any(cfg)),
		fmt.Sprintf("%v", cfg),
		fmt.Sprintf("%#v", cfg),
		fmt.Sprintf("%+v", cfg),
	} {
		if strings.Contains(formatted, wantHidden) {
			t.Fatalf("Config formatting leaked AuthToken: %s", formatted)
		}
		if !strings.Contains(formatted, "[REDACTED]") {
			t.Fatalf("Config formatting missing [REDACTED]: %s", formatted)
		}
	}

	srv := NewServer(cfg)
	if srv.cfg.AuthToken != "" {
		t.Fatalf("NewServer did not clear s.cfg.AuthToken after wrapping")
	}
	if got := srv.AuthToken(); got != wantHidden {
		t.Fatalf("AuthToken() = %q, want %q", got, wantHidden)
	}
}
