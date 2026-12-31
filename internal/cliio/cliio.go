// Package cliio provides reusable terminal prompting, output-mode detection,
// and structured FixForwardError rendering helpers for the fabrial CLI.
package cliio

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/bonjoski/fabrial/pkg/ux"
)

// ReadPasswordFrom reads a password from fd using readFn when isTerm is true
// (zeroing the byte buffer before returning), or reads a line from r otherwise.
func ReadPasswordFrom(r io.Reader, fd int, isTerm bool, prompt string, out io.Writer, readFn func(int) ([]byte, error)) (string, error) {
	if prompt != "" && out != nil {
		_, _ = fmt.Fprint(out, prompt)
	}

	if isTerm {
		if readFn == nil {
			readFn = term.ReadPassword
		}
		passBytes, err := readFn(fd)
		defer func() {
			for i := range passBytes {
				passBytes[i] = 0
			}
		}()
		if out != nil {
			_, _ = fmt.Fprintln(out)
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(passBytes), "\r\n"), nil
	}

	// Non-terminal fallback (e.g. piped stdin)
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// ReadTextFrom prints prompt (when non-empty) and reads a trimmed line from r.
func ReadTextFrom(r io.Reader, prompt string, out io.Writer) (string, error) {
	if prompt != "" && out != nil {
		_, _ = fmt.Fprint(out, prompt)
	}
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// RenderFixForwardIfPresent renders err as a FixForwardError when present in the
// error chain and returns its non-zero exit code.
func RenderFixForwardIfPresent(err error, stderr io.Writer, asJSON, showWhy bool) (int, bool) {
	var ffe *ux.FixForwardError
	if errors.As(err, &ffe) && ffe != nil {
		_ = ffe.Render(stderr, asJSON, showWhy)
		code := ffe.ExitCode
		if code == 0 {
			code = 1
		}
		return code, true
	}
	return 0, false
}

// WantsJSONOutput determines whether CLI output should be rendered as JSON,
// checking FABRIAL_OUTPUT, explicit --json flags (before "--"), and whether
// stderr is a TTY.
func WantsJSONOutput(args []string, stderr io.Writer, isTerm func(int) bool) bool {
	if envOut := strings.TrimSpace(os.Getenv("FABRIAL_OUTPUT")); envOut != "" {
		return strings.EqualFold(envOut, "json")
	}
	explicit := false
	val := false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--json", "-json", "--json=true", "-json=true", "--json=1", "-json=1", "--error-format=json", "-error-format=json":
			explicit = true
			val = true
		case "--json=false", "-json=false", "--json=0", "-json=0":
			explicit = true
			val = false
		}
	}
	if explicit {
		return val
	}
	if isTerm == nil {
		isTerm = term.IsTerminal
	}
	if f, ok := stderr.(*os.File); ok && !isTerm(int(f.Fd())) {
		return true
	}
	return false
}

// ArgsWantJSON reports whether FABRIAL_OUTPUT or explicit --json flags (before "--")
// request JSON output.
func ArgsWantJSON(args []string) bool {
	want := strings.EqualFold(strings.TrimSpace(os.Getenv("FABRIAL_OUTPUT")), "json")
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--json", "-json", "--json=true", "-json=true", "--json=1", "-json=1", "--error-format=json", "-error-format=json":
			want = true
		case "--json=false", "-json=false", "--json=0", "-json=0":
			want = false
		}
	}
	return want
}

// ArgsWantWhy reports whether explicit --why flags (before "--") are enabled.
func ArgsWantWhy(args []string) bool {
	want := false
	for _, a := range args {
		if a == "--" {
			break
		}
		switch a {
		case "--why", "-why", "--why=true", "-why=true":
			want = true
		case "--why=false", "-why=false":
			want = false
		}
	}
	return want
}
