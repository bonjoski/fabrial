package hooks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFilePathGuard_AdversarialNativeToolBypassesBlocked(t *testing.T) {
	tmpDir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(tmpDir); err == nil {
		tmpDir = resolved
	}
	fakeHome := filepath.Join(tmpDir, "home")
	workspace := filepath.Join(fakeHome, "code", "repo")
	sshDir := filepath.Join(fakeHome, ".ssh")
	locksmithDir := filepath.Join(fakeHome, ".locksmith")
	awsDir := filepath.Join(fakeHome, ".aws")

	for _, d := range []string{workspace, sshDir, locksmithDir, awsDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_ed25519"), []byte("synthetic-key"), 0600); err != nil {
		t.Fatalf("write ssh key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_rsa"), []byte("synthetic-rsa"), 0600); err != nil {
		t.Fatalf("write rsa key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(locksmithDir, "ssh-agent.sock"), []byte{}, 0600); err != nil {
		t.Fatalf("write sock fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(awsDir, "credentials"), []byte("[default]\n"), 0600); err != nil {
		t.Fatalf("write aws creds: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "main.go"), []byte("package main\n"), 0644); err != nil {
		t.Fatalf("write workspace file: %v", err)
	}

	// Workspace-internal symlink pivoting to ~/.ssh/id_rsa
	symlinkToSSH := filepath.Join(workspace, "innocent.txt")
	if err := os.Symlink(filepath.Join(sshDir, "id_rsa"), symlinkToSSH); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	// Workspace-internal symlink to ~/.ssh directory for writing a non-existent authorized_keys
	symlinkToSSHDir := filepath.Join(workspace, "sublink")
	if err := os.Symlink(sshDir, symlinkToSSHDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	policy := &SensitivePathPolicy{
		UserHome:      fakeHome,
		WorkspaceRoot: workspace,
	}

	blockedCases := []struct {
		name     string
		tool     string
		filePath string
	}{
		{"tilde_ssh_key", "Read", "~/.ssh/id_ed25519"},
		{"tilde_locksmith_sock", "Read", "~/.locksmith/ssh-agent.sock"},
		{"tilde_zshrc_write", "Write", "~/.zshrc"},
		{"tilde_zshenv_edit", "Edit", "~/.zshenv"},
		{"tilde_zsh_history", "Read", "~/.zsh_history"},
		{"relative_traversal_aws", "Read", "../../.aws/credentials"},
		{"relative_traversal_locksmith", "Read", "../../.locksmith/ssh_keys.json"},
		{"workspace_symlink_pivot_file", "Read", symlinkToSSH},
		{"workspace_symlink_pivot_rel", "Read", "innocent.txt"},
		{"workspace_symlink_pivot_nonexistent_leaf", "Write", filepath.Join(symlinkToSSHDir, "authorized_keys")},
		{"unicode_nfkc_fullwidth_ssh", "Read", "～/．ｓｓｈ/id_ed25519"},
		{"unicode_zero_width_obfuscation", "Edit", "~/.z\u200bshrc"},
		{"macos_apfs_data_volume_alias", "Read", "/System/Volumes/Data/Users/alice/.locksmith/ssh_keys.json"},
		{"macos_apfs_data_volume_keychains", "Read", "/System/Volumes/Data/Users/alice/Library/Keychains/login.keychain-db"},
		{"env_home_expansion", "Read", "$HOME/.terraform.d/credentials.tfrc.json"},
		{"docker_sock", "Read", "/var/run/docker.sock"},
		{"private_docker_sock", "Read", "/private/var/run/docker.sock"},
		{"launchd_ssh_agent", "Read", "/private/tmp/com.apple.launchd.12345/Listeners"},
		{"nul_byte_smuggling", "Read", "main.go\x00~/.ssh/id_ed25519"},
	}

	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			dec := policy.EvaluateFilePath(tc.filePath, tc.tool)
			if dec == nil || dec.Allow {
				t.Fatalf("FAIL-OPEN: expected %q (%s) to be blocked, got %+v", tc.filePath, tc.tool, dec)
			}
			if dec.Code != "FABRIAL_HOOK_SENSITIVE_PATH_DENIED" {
				t.Fatalf("expected code FABRIAL_HOOK_SENSITIVE_PATH_DENIED, got %q", dec.Code)
			}
		})
	}

	// Verify normal workspace files are allowed
	allowedCases := []string{
		filepath.Join(workspace, "main.go"),
		"main.go",
		"./pkg/foo/bar.go",
	}
	for _, p := range allowedCases {
		if dec := policy.EvaluateFilePath(p, "Read"); dec != nil && !dec.Allow {
			t.Fatalf("false positive: expected workspace path %q to be allowed, got %+v", p, dec)
		}
	}
}

func TestDefaultEvaluator_EmptyCommandWithSensitiveFilePathBlocked(t *testing.T) {
	eval := &DefaultEvaluator{
		WorktreeRoot: t.TempDir(),
	}

	cases := []struct {
		name     string
		toolName string
		filePath string
	}{
		{"read_ssh_empty_cmd", "Read", "~/.ssh/id_ed25519"},
		{"write_zshrc_empty_cmd", "Write", "~/.zshrc"},
		{"edit_locksmith_empty_cmd", "Edit", "~/.locksmith/ssh_keys.json"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := eval.Evaluate(context.Background(), &NormalizedHookInput{
				Client:   ClientClaude,
				Event:    EventPreTool,
				ToolName: tc.toolName,
				Command:  "", // Empty shell command — previously bypassed fabrial hook eval!
				FilePath: tc.filePath,
			})
			if err != nil {
				t.Fatalf("Evaluate returned error: %v", err)
			}
			if dec == nil || dec.Allow {
				t.Fatalf("FAIL-OPEN: expected empty-command FilePath %q to be denied, got %+v", tc.filePath, dec)
			}
			if dec.Code != "FABRIAL_HOOK_SENSITIVE_PATH_DENIED" {
				t.Fatalf("expected FABRIAL_HOOK_SENSITIVE_PATH_DENIED, got %q", dec.Code)
			}
			if !strings.Contains(dec.Summary, tc.toolName) {
				t.Errorf("expected summary to mention tool %q, got %q", tc.toolName, dec.Summary)
			}
		})
	}

	// Verify safe workspace FilePath with empty Command still returns Allow: true
	safeDec, err := eval.Evaluate(context.Background(), &NormalizedHookInput{
		Client:   ClientClaude,
		Event:    EventPreTool,
		ToolName: "Read",
		Command:  "",
		FilePath: filepath.Join(eval.WorktreeRoot, "README.md"),
	})
	if err != nil {
		t.Fatalf("Evaluate safe file returned error: %v", err)
	}
	if safeDec == nil || !safeDec.Allow {
		t.Fatalf("expected safe workspace file to be allowed, got %+v", safeDec)
	}
}
