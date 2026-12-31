package hooks

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var reGitEnvOverride = regexp.MustCompile(`(?i)(?:^|[\s;|&('"` + "`" + `])(?:GIT_DIR|GIT_WORK_TREE|GIT_COMMON_DIR|GIT_INDEX_FILE)\s*=`)

func unsafePushRedirectDecision(kind PushTargetKind, detail, remediation string) *Decision {
	return &Decision{
		Allow:          false,
		Code:           "FABRIAL_PUSH_GATE_UNSAFE_REDIRECT",
		Summary:        fmt.Sprintf("Blocked %s: %s (fail-closed).", kind, detail),
		RemediationCmd: remediation,
		Why:            "Shell directory or GIT_* environment redirection can divert pre-push secret scanning to a clean decoy directory.",
		HardBlock:      true,
		ExitCode:       ExitCodePushSecretBlocked,
	}
}

func normalizeShellVerb(tok string) string {
	return strings.ToLower(strings.TrimSuffix(filepath.Base(strings.TrimSpace(tok)), ".exe"))
}

func isGitOverrideEnvKey(k string) bool {
	switch strings.ToUpper(strings.TrimSpace(k)) {
	case "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE":
		return true
	}
	return false
}

const maxRecursiveShellSegments = 256

// collectRecursiveShellSegments gathers every dequoted command segment across top-level
// segments and nested `sh -c`, `eval`, and `env -S` payloads WITHOUT stripping env vars,
// wrappers, or builtins so default-deny redirect checks see every original token.
// Enforces a strict total-segment budget (maxRecursiveShellSegments) to prevent O(2^depth) eval DoS.
func collectRecursiveShellSegments(segments [][]string, depth int, total *int) ([][]string, bool) {
	if depth > 16 {
		return nil, true
	}
	var out [][]string
	for _, seg := range segments {
		if len(seg) == 0 {
			continue
		}
		*total++
		if *total > maxRecursiveShellSegments {
			return nil, true
		}
		out = append(out, seg)
		for i := 0; i < len(seg); i++ {
			verb := normalizeShellVerb(seg[i])
			switch verb {
			case "sh", "bash", "zsh", "dash", "ksh":
				matchedC := false
				for j := i + 1; j < len(seg)-1; j++ {
					t := seg[j]
					if t == "--" {
						break
					}
					if t == "-c" || (strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t[1:], 'c')) {
						nested, exceeded := collectRecursiveShellSegments(splitShellSegments(seg[j+1]), depth+1, total)
						if exceeded {
							return nil, true
						}
						out = append(out, nested...)
						matchedC = true
						break
					}
				}
				if matchedC {
					i = len(seg) // remainder of seg already handled
				}
			case "eval":
				if i+1 < len(seg) {
					nested, exceeded := collectRecursiveShellSegments(splitShellSegments(strings.Join(seg[i+1:], " ")), depth+1, total)
					if exceeded {
						return nil, true
					}
					out = append(out, nested...)
				}
				i = len(seg) // eval consumes the rest of the segment; prevents O(2^N) amplification
			case "env":
				matchedS := false
				for j := i + 1; j < len(seg); j++ {
					t := seg[j]
					if t == "--" {
						break
					}
					if t == "-S" || t == "--split-string" {
						if j+1 < len(seg) {
							nested, exceeded := collectRecursiveShellSegments(splitShellSegments(seg[j+1]), depth+1, total)
							if exceeded {
								return nil, true
							}
							out = append(out, nested...)
						}
						matchedS = true
						break
					}
					if strings.HasPrefix(t, "--split-string=") {
						nested, exceeded := collectRecursiveShellSegments(splitShellSegments(strings.TrimPrefix(t, "--split-string=")), depth+1, total)
						if exceeded {
							return nil, true
						}
						out = append(out, nested...)
						matchedS = true
						break
					}
				}
				if matchedS {
					i = len(seg)
				}
			}
		}
	}
	return out, false
}

// inspectSegmentForUnsafeRedirects enforces strict default-deny on a single dequoted segment:
//   - Rejects `cd`, `pushd`, `popd`, and `builtin` command verbs (zero fragile shell cd simulation).
//   - Rejects dequoted `GIT_DIR=`, `GIT_WORK_TREE=`, `GIT_COMMON_DIR=`, `GIT_INDEX_FILE=` on git pushes.
//   - Rejects `env -C/--chdir/-S/--split-string` and `sudo`/`doas -D/--chdir/-R/--chroot` across
//     all wrapper positions (including preceding `FOO=1`, `nohup`, `command`, `-u <arg>`, and bundled flags).
func inspectSegmentForUnsafeRedirects(seg []string, firstKind PushTargetKind, hasGitPush bool) *Decision {
	if hasGitPush {
		for _, tok := range seg {
			if k, _, hasEq := strings.Cut(tok, "="); hasEq && isGitOverrideEnvKey(k) {
				return unsafePushRedirectDecision(
					PushKindGit,
					"GIT_DIR/GIT_WORK_TREE/GIT_COMMON_DIR/GIT_INDEX_FILE environment override is disallowed on push commands",
					"Use explicit 'git -C <repo> push' instead of GIT_* environment overrides.",
				)
			}
		}
	}

	// Walk command-position prefixes (env assignments, nohup, command, time, !, env, sudo, doas, etc.)
	i := 0
	for i < len(seg) {
		tok := seg[i]
		// Skip leading KEY=VAL env assignments
		if k, _, hasEq := strings.Cut(tok, "="); hasEq && k != "" && !strings.HasPrefix(tok, "-") {
			i++
			continue
		}
		low := strings.ToLower(strings.TrimSpace(tok))
		verb := normalizeShellVerb(tok)
		switch low {
		case "cd", "pushd", "popd", "builtin":
			return unsafePushRedirectDecision(
				firstKind,
				"shell cd/pushd/popd/builtin redirection is disallowed in compound push commands",
				"Invoke the push directly from the target directory or pass explicit 'git -C <repo> push' / build context path.",
			)
		case "!", "if", "while", "until", "then", "do", "else", "elif", "{", "(":
			i++
			continue
		}
		if verb == "xargs" {
			return unsafePushRedirectDecision(
				firstKind,
				"xargs wrapper is disallowed on push commands",
				"Invoke the push command directly without xargs.",
			)
		}
		switch verb {
		case "nohup", "command", "time", "exec", "timeout", "nice", "stdbuf", "ionice":
			i = skipGenericCommandWrapper(seg, i, verb)
			continue
		case "env":
			next, dec := inspectEnvWrapperArgs(seg, i, firstKind)
			if dec != nil {
				return dec
			}
			i = next
			continue
		case "sudo", "doas":
			next, dec := inspectPrivilegeWrapperArgs(seg, i, firstKind)
			if dec != nil {
				return dec
			}
			i = next
			continue
		}
		break
	}
	return nil
}

func skipGenericCommandWrapper(seg []string, i int, verb string) int {
	i++
	for i < len(seg) && strings.HasPrefix(seg[i], "-") {
		f := seg[i]
		i++
		if f == "--" {
			break
		}
		if (verb == "exec" && f == "-a") ||
			(verb == "nice" && (f == "-n" || f == "--adjustment")) ||
			(verb == "timeout" && (f == "-k" || f == "--kill-after" || f == "-s" || f == "--signal")) ||
			(verb == "stdbuf" && (f == "-i" || f == "-o" || f == "-e")) ||
			(verb == "ionice" && (f == "-c" || f == "-n")) {
			if i < len(seg) {
				i++
			}
		}
	}
	// `timeout <duration> <cmd>` has one positional duration argument before the wrapped command.
	if verb == "timeout" && i < len(seg) {
		i++
	}
	return i
}

func inspectEnvWrapperArgs(seg []string, i int, firstKind PushTargetKind) (int, *Decision) {
	i++
	for i < len(seg) {
		f := seg[i]
		if f == "--" {
			i++
			break
		}
		if !strings.HasPrefix(f, "-") {
			break
		}
		if f == "--chdir" || strings.HasPrefix(f, "--chdir=") || f == "--split-string" || strings.HasPrefix(f, "--split-string=") {
			return i, unsafePushRedirectDecision(firstKind, "env --chdir/--split-string redirection is disallowed on push commands", "Invoke the push directly from the target working directory.")
		}
		if f == "--unset" || f == "--default-signal" || f == "--ignore-signal" || f == "--block-signal" {
			i += 2
			continue
		}
		if strings.HasPrefix(f, "--") {
			i++
			continue
		}
		// POSIX short-flag cluster walk for `env` (`-u` consumes rest or next arg; `C`/`S` fail closed)
		flags := f[1:]
		consumedNext := false
		for idx := 0; idx < len(flags); idx++ {
			ch := flags[idx]
			if ch == 'C' || ch == 'S' {
				return i, unsafePushRedirectDecision(firstKind, "env -C/-S redirection is disallowed on push commands", "Invoke the push directly from the target working directory.")
			}
			if ch == 'u' {
				if idx == len(flags)-1 {
					consumedNext = true
				}
				break
			}
		}
		i++
		if consumedNext && i < len(seg) {
			i++
		}
	}
	return i, nil
}

func inspectPrivilegeWrapperArgs(seg []string, i int, firstKind PushTargetKind) (int, *Decision) {
	i++
	for i < len(seg) {
		f := seg[i]
		if f == "--" {
			i++
			break
		}
		if !strings.HasPrefix(f, "-") {
			break
		}
		if f == "--chdir" || strings.HasPrefix(f, "--chdir=") || f == "--chroot" || strings.HasPrefix(f, "--chroot=") {
			return i, unsafePushRedirectDecision(firstKind, "sudo/doas --chdir/--chroot redirection is disallowed on push commands", "Invoke the push directly from the target working directory.")
		}
		if f == "--user" || f == "--group" || f == "--close-from" || f == "--host" || f == "--prompt" || f == "--role" || f == "--type" || f == "--command-timeout" || f == "--other-user" {
			i += 2
			continue
		}
		if strings.HasPrefix(f, "--") {
			i++
			continue
		}
		flags := f[1:]
		consumedNext := false
		for idx := 0; idx < len(flags); idx++ {
			ch := flags[idx]
			if ch == 'D' || ch == 'R' {
				return i, unsafePushRedirectDecision(firstKind, "sudo/doas -D/-R redirection is disallowed on push commands", "Invoke the push directly from the target working directory.")
			}
			if ch == 'u' || ch == 'g' || ch == 'C' || ch == 'h' || ch == 'p' || ch == 'r' || ch == 't' || ch == 'T' || ch == 'U' {
				if idx == len(flags)-1 {
					consumedNext = true
				}
				break
			}
		}
		i++
		if consumedNext && i < len(seg) {
			i++
		}
	}
	return i, nil
}
