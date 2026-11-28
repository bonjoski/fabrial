package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SensitivePathPolicy evaluates native IDE Read/Write/Edit tool file paths
// even when NormalizedHookInput.Command is empty (RFC-2026-11-28-72).
type SensitivePathPolicy struct {
	UserHome      string
	WorkspaceRoot string
}

// sensitiveHomeDirs are subdirectories inside $HOME (or /Users/<user>, /home/<user>)
// that hold host credentials, keys, shell/AI stores, keychains, or browser profiles.
var sensitiveHomeDirs = []string{
	".ssh",
	".aws",
	".gnupg",
	".kube",
	".docker",
	".fabrial",
	".locksmith",
	".azure",
	".terraform.d",
	".oci",
	".claude",
	".codex",
	".cursor",
	".gemini/antigravity",
	".config/gh",
	".config/gcloud",
	".config/opencode",
	".config/acli",
	".config/glab-cli",
	".config/anthropic",
	".config/openai",
	".config/gemini",
	"library/keychains",
	"library/cookies",
	"library/safari",
	"library/launchagents",
	"library/application support/google/chrome",
	"library/application support/bravesoftware",
	"library/application support/arc",
	"library/application support/firefox",
	"library/application support/claude",
	"library/application support/cursor/user",
	"library/application support/code/user",
}

// sensitiveHomeFiles are sensitive dotfiles directly inside $HOME (or nested config files)
// containing tokens, passwords, shell histories, or shell startup persistence hooks.
var sensitiveHomeFiles = []string{
	".npmrc",
	".pypirc",
	".netrc",
	".git-credentials",
	".vault-token",
	".pgpass",
	".my.cnf",
	".s3cfg",
	".boto",
	".cargo/credentials",
	".cargo/credentials.toml",
	".gem/credentials",
	".zsh_history",
	".bash_history",
	".psql_history",
	".rediscli_history",
	".zshenv",
	".zprofile",
	".zshrc",
	".bashrc",
	".bash_profile",
	".profile",
	".claude.json",
}

// EvaluateFilePath inspects rawPath (after NFKC normalization, ~/$HOME expansion,
// lexical cleaning, and ancestor-aware symlink resolution via filepath.EvalSymlinks).
// Fails closed with FABRIAL_HOOK_SENSITIVE_PATH_DENIED on any sensitive host dotfile,
// shell rc/history, credential directory, keychain/browser store, or ~/.locksmith path.
func (p *SensitivePathPolicy) EvaluateFilePath(rawPath, toolName string) *Decision {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return nil
	}

	if strings.ContainsRune(trimmed, 0) {
		return sensitivePathDenyDecision(toolName, "NUL byte in file path")
	}

	normPath, _ := normalizeNFKCAndStripInvisible(trimmed)
	normPath = strings.TrimSpace(normPath)
	if normPath == "" {
		return nil
	}

	userHome := strings.TrimSpace(p.UserHome)
	if userHome == "" {
		if h, err := os.UserHomeDir(); err == nil {
			userHome = h
		}
	}
	userHome = canonicalizeHomeForMatch(userHome)

	wsRoot := strings.TrimSpace(p.WorkspaceRoot)
	if wsRoot == "" {
		if cwd, err := os.Getwd(); err == nil {
			wsRoot = cwd
		}
	}

	expanded := expandUserHomePrefix(normPath, userHome)
	expanded = strings.ReplaceAll(expanded, "\\", "/")

	var absCandidate string
	if filepath.IsAbs(expanded) || strings.HasPrefix(expanded, "/") {
		absCandidate = filepath.Clean(expanded)
	} else if wsRoot != "" {
		absCandidate = filepath.Clean(filepath.Join(wsRoot, expanded))
	} else {
		absCandidate = filepath.Clean(expanded)
	}

	// Collect both lexical and symlink-resolved candidate paths so workspace-internal
	// symlinks pointing to ~/.ssh, ~/.locksmith, or ~/.zshrc cannot evade detection.
	candidates := []string{absCandidate}
	if resolved := resolveSymlinksAncestorAware(absCandidate); resolved != "" && resolved != absCandidate {
		candidates = append(candidates, resolved)
	}
	// If the path itself is a dangling symlink, also inspect its raw link target.
	if target, err := os.Readlink(absCandidate); err == nil && strings.TrimSpace(target) != "" {
		tNorm, _ := normalizeNFKCAndStripInvisible(strings.TrimSpace(target))
		tExpanded := expandUserHomePrefix(tNorm, userHome)
		if !filepath.IsAbs(tExpanded) {
			tExpanded = filepath.Join(filepath.Dir(absCandidate), tExpanded)
		}
		tClean := filepath.Clean(tExpanded)
		candidates = append(candidates, tClean)
		if tRes := resolveSymlinksAncestorAware(tClean); tRes != "" && tRes != tClean {
			candidates = append(candidates, tRes)
		}
	}

	for _, cand := range candidates {
		if matchedRule, blocked := matchSensitiveHostPath(cand, userHome); blocked {
			return sensitivePathDenyDecision(toolName, matchedRule)
		}
	}

	return nil
}

func sensitivePathDenyDecision(toolName, matchedRule string) *Decision {
	tool := sanitizeSingleLineText(toolName)
	if tool == "" {
		tool = "file_tool"
	}
	return &Decision{
		Allow:          false,
		Code:           "FABRIAL_HOOK_SENSITIVE_PATH_DENIED",
		Summary:        fmt.Sprintf("Blocked native %s access to sensitive host path (%s).", tool, matchedRule),
		RemediationCmd: "locksmith run -- <command>  # or keep file operations scoped inside the workspace",
		Why:            "Native IDE Read/Write/Edit tools cannot access host credential stores, ~/.locksmith, shell histories/rc files, or keychains.",
	}
}

func canonicalizeHomeForMatch(home string) string {
	home = strings.TrimSpace(home)
	if home == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(home); err == nil && resolved != "" {
		home = resolved
	}
	return normalizeDarwinVolumeAlias(filepath.ToSlash(filepath.Clean(home)))
}

func expandUserHomePrefix(p, userHome string) string {
	slash := strings.ReplaceAll(p, "\\", "/")
	switch {
	case slash == "~" && userHome != "":
		return userHome
	case strings.HasPrefix(slash, "~/") && userHome != "":
		return userHome + slash[1:]
	case strings.HasPrefix(slash, "$HOME/") && userHome != "":
		return userHome + slash[len("$HOME"):]
	case strings.HasPrefix(slash, "${HOME}/") && userHome != "":
		return userHome + slash[len("${HOME}"):]
	case slash == "$HOME" || slash == "${HOME}":
		if userHome != "" {
			return userHome
		}
	}
	return p
}

// normalizeDarwinVolumeAlias folds macOS APFS data volume aliases (/System/Volumes/Data/...)
// and /private/var|/private/etc|/private/tmp into canonical slash-separated paths.
func normalizeDarwinVolumeAlias(p string) string {
	slash := filepath.ToSlash(filepath.Clean(p))
	for strings.HasPrefix(slash, "/System/Volumes/Data/") {
		slash = strings.TrimPrefix(slash, "/System/Volumes/Data")
	}
	if strings.EqualFold(slash, "/System/Volumes/Data") {
		slash = "/"
	}
	if strings.HasPrefix(slash, "/private/var/") ||
		strings.HasPrefix(slash, "/private/etc/") ||
		strings.HasPrefix(slash, "/private/tmp/") {
		slash = strings.TrimPrefix(slash, "/private")
	}
	return slash
}

// resolveSymlinksAncestorAware resolves symlinks even when the leaf file or intermediate
// directories do not exist yet (e.g. Write/Edit creating a new file through a symlinked dir).
func resolveSymlinksAncestorAware(absPath string) string {
	if resolved, err := filepath.EvalSymlinks(absPath); err == nil && resolved != "" {
		return filepath.Clean(resolved)
	}

	cur := absPath
	var tail []string
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			return absPath
		}
		tail = append([]string{base}, tail...)
		cur = parent

		if resolvedParent, err := filepath.EvalSymlinks(cur); err == nil && resolvedParent != "" {
			parts := append([]string{resolvedParent}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func matchSensitiveHostPath(candidate, userHome string) (string, bool) {
	norm := normalizeDarwinVolumeAlias(candidate)
	lower := strings.ToLower(norm)

	// 1. Host-global sensitive sockets, persistence daemons, and system credential files
	globalExactOrPrefix := []string{
		"/var/run/docker.sock",
		"/etc/crontab",
		"/etc/cron.d",
		"/etc/cron.daily",
		"/etc/cron.hourly",
		"/etc/cron.weekly",
		"/etc/cron.monthly",
		"/etc/shadow",
		"/etc/sudoers",
		"/library/launchdaemons",
		"/library/launchagents",
	}
	for _, g := range globalExactOrPrefix {
		if lower == g || strings.HasPrefix(lower, g+"/") {
			return g, true
		}
	}
	if strings.HasPrefix(lower, "/tmp/com.apple.launchd.") {
		return "/tmp/com.apple.launchd.*", true
	}

	// 2. Extract relative path under configured userHome OR any /Users/<u|home>/<u> prefix
	relCandidates := make([]string, 0, 2)
	if userHome != "" {
		lowerHome := strings.ToLower(strings.TrimSuffix(userHome, "/"))
		if lowerHome != "" && strings.HasPrefix(lower, lowerHome+"/") {
			relCandidates = append(relCandidates, strings.TrimPrefix(lower, lowerHome+"/"))
		}
	}
	if rel, ok := extractGenericUserHomeRel(lower); ok {
		relCandidates = append(relCandidates, rel)
	}

	for _, rel := range relCandidates {
		for _, dir := range sensitiveHomeDirs {
			if rel == dir || strings.HasPrefix(rel, dir+"/") {
				return "~/" + dir, true
			}
		}
		for _, file := range sensitiveHomeFiles {
			if rel == file || strings.HasPrefix(rel, file+"/") {
				return "~/" + file, true
			}
		}
	}

	return "", false
}

func extractGenericUserHomeRel(lowerNorm string) (string, bool) {
	for _, prefix := range []string{"/users/", "/home/"} {
		if strings.HasPrefix(lowerNorm, prefix) {
			rest := strings.TrimPrefix(lowerNorm, prefix)
			idx := strings.IndexByte(rest, '/')
			if idx > 0 && idx+1 < len(rest) {
				return rest[idx+1:], true
			}
		}
	}
	return "", false
}
