package cliio

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/bonjoski/fabrial/pkg/ux"
)

func TestReadPasswordFrom_Terminal(t *testing.T) {
	var buf []byte
	readFn := func(int) ([]byte, error) {
		buf = []byte("example-input-value")
		return buf, nil
	}

	var out bytes.Buffer
	got, err := ReadPasswordFrom(strings.NewReader(""), 0, true, "Prompt: ", &out, readFn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "example-input-value" {
		t.Fatalf("got %q, want %q", got, "example-input-value")
	}
	if !strings.Contains(out.String(), "Prompt: ") {
		t.Fatalf("expected prompt in output, got %q", out.String())
	}
	for _, b := range buf {
		if b != 0 {
			t.Fatalf("expected buffer to be zeroed after return")
		}
	}
}

func TestReadPasswordFrom_NonTerminal(t *testing.T) {
	var out bytes.Buffer
	got, err := ReadPasswordFrom(strings.NewReader("piped-value\r\n"), 0, false, "Prompt: ", &out, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "piped-value" {
		t.Fatalf("got %q, want %q", got, "piped-value")
	}
}

func TestReadTextFrom(t *testing.T) {
	var out bytes.Buffer
	got, err := ReadTextFrom(strings.NewReader("  user@example.com \n"), "Email: ", &out)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "user@example.com" {
		t.Fatalf("got %q, want %q", got, "user@example.com")
	}
}

func TestRenderFixForwardIfPresent(t *testing.T) {
	var buf bytes.Buffer
	if code, ok := RenderFixForwardIfPresent(errors.New("plain"), &buf, true, false); ok || code != 0 {
		t.Fatalf("expected (0, false) for plain error, got (%d, %v)", code, ok)
	}

	ffe := &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_TEST",
		Summary:        "sample",
		RemediationCmd: "fabrial doctor",
		ExitCode:       10,
	}
	code, ok := RenderFixForwardIfPresent(ffe, &buf, true, false)
	if !ok || code != 10 {
		t.Fatalf("expected (10, true), got (%d, %v)", code, ok)
	}
	var decoded ux.FixForwardError
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("decode rendered JSON: %v", err)
	}
	if decoded.Code != "FABRIAL_TEST" {
		t.Fatalf("unexpected code: %q", decoded.Code)
	}
}

func TestJSONAndWhyFlags(t *testing.T) {
	t.Setenv("FABRIAL_OUTPUT", "")
	if !ArgsWantJSON([]string{"--json", "--", "--json=false"}) {
		t.Fatalf("expected ArgsWantJSON to stop at --")
	}
	if ArgsWantJSON([]string{"--json", "--json=false"}) {
		t.Fatalf("expected last flag to win")
	}
	if !ArgsWantWhy([]string{"--why", "--", "--why=false"}) {
		t.Fatalf("expected ArgsWantWhy to stop at --")
	}
	if !WantsJSONOutput([]string{"--error-format=json"}, &bytes.Buffer{}, func(int) bool { return true }) {
		t.Fatalf("expected WantsJSONOutput true for --error-format=json")
	}
}

func TestReadPasswordFrom_ZeroesBufferOnError(t *testing.T) {
	var buf []byte
	readFn := func(int) ([]byte, error) {
		buf = []byte("partial-input-bytes")
		return buf, errors.New("interrupted")
	}

	var out bytes.Buffer
	got, err := ReadPasswordFrom(strings.NewReader(""), 0, true, "Prompt: ", &out, readFn)
	if err == nil {
		t.Fatalf("expected error, got nil (val=%q)", got)
	}
	if got != "" {
		t.Fatalf("expected empty string on error, got %q", got)
	}
	for _, b := range buf {
		if b != 0 {
			t.Fatalf("expected partial buffer zeroed on error, found byte %d", b)
		}
	}
}
