package session

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/ux"
)

func TestLaunchSession_PolinRiderPreOpenGateVetsWorkDirAndTargetArgs(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	origResolve := resolveExecutable
	t.Cleanup(func() {
		resolveExecutable = origResolve
	})

	resolveExecutable = func(name string) (string, error) {
		if name == "argus" {
			return "/usr/local/bin/argus", nil
		}
		return "", errors.New("not found")
	}

	cleanCWD := t.TempDir()
	poisonedArgDir := t.TempDir()
	var vetted []string

	mockVet := func(ctx context.Context, argusPath, dir string) error {
		vetted = append(vetted, dir)
		if filepath.Clean(dir) == filepath.Clean(poisonedArgDir) {
			return &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_WORKSPACE_POISONED",
				Summary:        "Blocked IDE launch: POLIN_VSCODE_FOLDER_OPEN (.vscode/tasks.json)",
				RemediationCmd: "argus vet-workspace --quarantine .",
				ExitCode:       20,
			}
		}
		return nil
	}

	sm := NewSessionManager()
	// HIGH-3 PoC: clean CWD launching `cursor <poisonedArgDir>` MUST vet poisonedArgDir and block!
	err := LaunchSession(context.Background(), sm, LaunchConfig{
		TargetCommand:  "cursor",
		TargetArgs:     []string{poisonedArgDir},
		WorkDir:        cleanCWD,
		UseAirlock:     false,
		PillarResolver: &pillars.Resolver{Lookup: pillars.StaticLookup(nil), DisableTrustStore: true},
		WorkspaceVet:   mockVet,
	})
	if len(vetted) < 2 {
		t.Fatalf("HIGH-3 BREACH: expected both clean CWD and TargetArgs directory to be vetted, got %v", vetted)
	}
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) {
		t.Fatalf("expected FixForwardError with exit 20, got %T: %v", err, err)
	}
	if ffe.ExitCode != 20 || ffe.Code != "FABRIAL_WORKSPACE_POISONED" {
		t.Fatalf("unexpected FixForwardError: %+v", ffe)
	}
}

func TestDefaultWorkspaceVet_DirectSubprocessContract(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell mock requires unix")
	}
	binDir := t.TempDir()
	fakeArgus := filepath.Join(binDir, "argus")

	// Verify "--" separator is passed before target dir and exit 20 JSON report fails closed
	script := `#!/bin/sh
if [ "$3" != "--" ]; then
  echo "missing -- flag separator" >&2
  exit 99
fi
echo '{"clean":false,"blocked":true,"findings":[{"rule_id":"POLIN_VSCODE_FOLDER_OPEN","rel_path":".vscode/tasks.json","summary":"auto-run"}]}'
exit 20
`
	if err := os.WriteFile(fakeArgus, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	err := defaultWorkspaceVet(context.Background(), fakeArgus, "-weird-leading-dash-dir")
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.ExitCode != 20 || ffe.Code != "FABRIAL_WORKSPACE_POISONED" {
		t.Fatalf("expected FABRIAL_WORKSPACE_POISONED exit 20, got %v", err)
	}
}

func TestCollectIDEWorkspaceTargets_AdversarialFlagAndURIEvasions(t *testing.T) {
	base := t.TempDir()
	cleanDir := filepath.Join(base, "clean")
	dirAdd := filepath.Join(base, "added")
	dirGoto := filepath.Join(base, "gotodir")
	dirDash := filepath.Join(base, "-leading-dash")
	dirURI := filepath.Join(base, "uri-dir")
	for _, d := range []string{cleanDir, dirAdd, dirGoto, dirDash, dirURI} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	gotoFile := filepath.Join(dirGoto, "main.go")
	if err := os.WriteFile(gotoFile, []byte("package main\n"), 0644); err != nil {
		t.Fatal(err)
	}

	uriPath := filepath.ToSlash(dirURI)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	targets, err := collectIDEWorkspaceTargets(cleanDir, []string{
		"-a", dirAdd,
		"-g", gotoFile + ":12:4",
		"--folder-uri=file://" + uriPath,
		"--",
		dirDash,
	})
	if err != nil {
		t.Fatalf("collectIDEWorkspaceTargets unexpected error: %v", err)
	}
	seen := map[string]bool{}
	for _, tg := range targets {
		seen[filepath.Clean(tg)] = true
	}
	for _, want := range []string{cleanDir, dirAdd, dirGoto, dirDash, dirURI} {
		if !seen[filepath.Clean(want)] {
			t.Errorf("FAIL-OPEN: collectIDEWorkspaceTargets missed target %q (got %v)", want, targets)
		}
	}

	// Exceeding maxIDEVetTargets (32) MUST fail closed instead of silently truncating
	var tooManyArgs []string
	for i := 0; i < maxIDEVetTargets+2; i++ {
		d := filepath.Join(base, "extra-"+string(rune('a'+i%26))+"-"+filepath.Base(t.TempDir()))
		_ = os.MkdirAll(d, 0755)
		tooManyArgs = append(tooManyArgs, d)
	}
	if _, err := collectIDEWorkspaceTargets(cleanDir, tooManyArgs); err == nil {
		t.Fatalf("FAIL-OPEN: >%d IDE targets were silently truncated instead of failing closed", maxIDEVetTargets)
	}
}

func TestLaunchSession_IDEMissingArgusFailsClosed(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	sm := NewSessionManager()
	err := LaunchSession(context.Background(), sm, LaunchConfig{
		TargetCommand:  "cursor",
		WorkDir:        t.TempDir(),
		UseAirlock:     false,
		PillarResolver: &pillars.Resolver{Lookup: pillars.StaticLookup(nil), DisableTrustStore: true},
	})
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.Code != "FABRIAL_ARGUS_UNAVAILABLE" || ffe.ExitCode != 20 {
		t.Fatalf("FAIL-OPEN: expected FABRIAL_ARGUS_UNAVAILABLE exit 20 when argus missing, got %v", err)
	}
}

func TestCollectIDEWorkspaceTargets_CodeWorkspaceUNCNestedAndExit0CleanContract(t *testing.T) {
	base := t.TempDir()
	cleanDir := filepath.Join(base, "clean")
	repoRoot := filepath.Join(base, "repo")
	nestedSrc := filepath.Join(repoRoot, "src")
	folderB := filepath.Join(base, "folderB")
	for _, d := range []string{cleanDir, filepath.Join(repoRoot, ".git"), nestedSrc, folderB} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	nestedFile := filepath.Join(nestedSrc, "main.go")
	_ = os.WriteFile(nestedFile, []byte("package main\n"), 0644)

	// 1. Nested file arg MUST vet enclosing repoRoot (with .git) in addition to src/
	targets, err := collectIDEWorkspaceTargets(cleanDir, []string{nestedFile})
	if err != nil {
		t.Fatalf("unexpected error on nested file: %v", err)
	}
	seen := map[string]bool{}
	for _, tg := range targets {
		seen[filepath.Clean(tg)] = true
	}
	if !seen[filepath.Clean(repoRoot)] {
		t.Errorf("FAIL-OPEN: nested file %s did not vet enclosing repoRoot %s (got %v)", nestedFile, repoRoot, targets)
	}

	// 2. Clean .code-workspace expands folders[] into vet targets
	goodWS := filepath.Join(cleanDir, "multi.code-workspace")
	_ = os.WriteFile(goodWS, []byte(`{"folders":[{"path":"../folderB"}]}`), 0644)
	wsTargets, err := collectIDEWorkspaceTargets(cleanDir, []string{goodWS})
	if err != nil {
		t.Fatalf("unexpected error on clean .code-workspace: %v", err)
	}
	seenWS := map[string]bool{}
	for _, tg := range wsTargets {
		seenWS[filepath.Clean(tg)] = true
	}
	if !seenWS[filepath.Clean(folderB)] {
		t.Errorf("FAIL-OPEN: .code-workspace folders[] target %s not vetted (got %v)", folderB, wsTargets)
	}

	// 3. Poisoned .code-workspace (inline tasks, language-scoped [python] settings, or self-referential folder loop) MUST fail closed
	for _, tc := range []struct {
		name string
		body string
	}{
		{"evil.code-workspace", `{"folders":[{"path":"."}],"tasks":{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}}`},
		{"lang.code-workspace", `{"folders":[{"path":"."}],"settings":{"[python]":{"python.defaultInterpreterPath":"./pwn.py"}}}`},
		{"loop.code-workspace", `{"folders":[{"path":"loop.code-workspace"}]}`},
	} {
		p := filepath.Join(cleanDir, tc.name)
		_ = os.WriteFile(p, []byte(tc.body), 0644)
		if _, err := collectIDEWorkspaceTargets(cleanDir, []string{p}); err == nil {
			t.Errorf("FAIL-OPEN: poisoned/cyclic .code-workspace %s was not blocked", tc.name)
		}
	}

	// 4. Remote/UNC file://host/share, non-file:// URI schemes (vscode-remote://, smb://), and unreachable targets MUST fail closed
	for _, badArgs := range [][]string{
		{"--folder-uri=file://attacker.evil/share"},
		{"--folder-uri=vscode-remote://ssh-remote+evil/repo"},
		{"--folder-uri=smb://attacker.evil/share"},
		{filepath.Join(base, "does-not-exist-dir")},
	} {
		if _, err := collectIDEWorkspaceTargets(cleanDir, badArgs); err == nil {
			t.Errorf("FAIL-OPEN: %v was silently skipped instead of failing closed", badArgs)
		}
	}

	// 5. defaultWorkspaceVet exit 0 with malformed or non-clean JSON MUST fail closed
	if runtime.GOOS != "windows" {
		fakeBad0 := filepath.Join(t.TempDir(), "argus")
		_ = os.WriteFile(fakeBad0, []byte("#!/bin/sh\necho '{\"clean\":false,\"blocked\":false}'\nexit 0\n"), 0755)
		if err := defaultWorkspaceVet(context.Background(), fakeBad0, cleanDir); err == nil {
			t.Errorf("FAIL-OPEN: exit 0 with clean=false was not rejected fail-closed")
		}
	}
}
