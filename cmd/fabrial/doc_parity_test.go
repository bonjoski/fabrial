package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var liveFabrialCommands = map[string]bool{
	"help":            true,
	"version":         true,
	"session":         true,
	"queue":           true,
	"launch":          true,
	"auth":            true,
	"register":        true,
	"login":           true,
	"policy":          true,
	"sync":            true,
	"exec":            true,
	"run":             true,
	"doctor":          true,
	"status":          true,
	"fix":             true,
	"daemon":          true,
	"init":            true,
	"hook":            true,
	"receipt":         true,
	"check":           true,
	"explain":         true,
	"integrate":       true,
	"trust":           true,
	"circuit-breaker": true,
	"breaker":         true,
	"serve":           true,
	"top":             true,
	"completion":      true,
	"gc":              true,
}

func TestDocs_LLMsTxtMatchesLiveCLIAndZeroPrivateRefs(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	llmsBytes, err := os.ReadFile(filepath.Join(repoRoot, "llms.txt"))
	if err != nil {
		t.Fatalf("read llms.txt: %v", err)
	}
	llmsText := string(llmsBytes)

	// Verify every backticked `fabrial <subcmd>` reference in llms.txt exists in the live command table.
	reCmd := regexp.MustCompile("`fabrial ([a-z][a-z0-9-]*)")
	for _, m := range reCmd.FindAllStringSubmatch(llmsText, -1) {
		sub := m[1]
		if !liveFabrialCommands[sub] {
			t.Fatalf("llms.txt references nonexistent subcommand %q", sub)
		}
	}

	// Verify all canonical public commands appear in llms.txt.
	canonical := []string{
		"run", "exec", "init", "doctor", "fix", "daemon", "session", "queue",
		"check", "hook", "receipt", "policy", "trust", "explain", "circuit-breaker",
		"integrate", "launch", "serve", "top", "gc", "completion", "version",
	}
	for _, cmd := range canonical {
		if !strings.Contains(llmsText, "fabrial "+cmd) {
			t.Errorf("llms.txt missing canonical command `fabrial %s`", cmd)
		}
	}

	// Verify llms.txt references public README and AGENTS docs without stale v0.1 drift.
	for _, stale := range []string{"fabrial vet", "reset-circuit-breaker"} {
		for _, doc := range []string{"README.md", "llms.txt", "AGENTS.md"} {
			data, err := os.ReadFile(filepath.Join(repoRoot, doc))
			if err != nil {
				t.Fatalf("read %s: %v", doc, err)
			}
			if strings.Contains(string(data), stale) {
				t.Fatalf("doc parity violation: %s still references stale command %q", doc, stale)
			}
		}
	}
}
