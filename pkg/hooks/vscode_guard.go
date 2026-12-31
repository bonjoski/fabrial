package hooks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// evaluateVSCodeWorkspaceWriteGuard inspects agent Write/Edit tool payloads targeting
// workspace .vscode/tasks.json, .vscode/settings.json, .cursor/hooks.json, or .mcp.json
// in <0.05ms (zero Hop Tax). Resolves symlinks relative to workspaceRoot (HIGH-2), strips
// UTF-8 BOM + JSONC comments + trailing commas BEFORE decoding escapes (HIGH-1), and
// blocks single-token/partial-edit PolinRider injections (HIGH-4) (RFC-2026-11-27-67 §3.3).
func evaluateVSCodeWorkspaceWriteGuard(rawPath, workspaceRoot, rawContent, toolName string) *Decision {
	kind, symlinkExceeded := classifyWorkspaceIDEConfigTarget(rawPath, workspaceRoot)
	if symlinkExceeded {
		return polinRiderBlockDecision(sanitizeSingleLineText(toolName), "excessive symlink chain depth while resolving workspace target (fail-closed)")
	}
	if kind == "" || strings.TrimSpace(rawContent) == "" {
		return nil
	}

	tool := sanitizeSingleLineText(toolName)
	if tool == "" {
		tool = "file_write"
	}

	state, blockDec := parseIDEConfigWritePayload(rawContent, tool, kind)
	if blockDec != nil {
		return blockDec
	}

	switch kind {
	case ".vscode/tasks.json":
		return evaluateTasksJSONGuard(tool, state)
	case ".vscode/settings.json":
		return evaluateSettingsJSONGuard(tool, workspaceRoot, rawPath, state)
	case "*.code-workspace":
		return evaluateCodeWorkspaceGuard(tool, workspaceRoot, rawPath, state)
	case ".cursor/hooks.json":
		return evaluateCursorHooksGuard(tool, state)
	case ".mcp.json":
		return evaluateMCPJSONGuard(tool, workspaceRoot, rawPath, state)
	}

	return nil
}

type ideConfigWriteState struct {
	parsedDoc     map[string]any
	parsedOK      bool
	wasWrapped    bool
	lowerFallback string
}

// parseIDEConfigWritePayload strips UTF-8 BOM, JSONC comments, and trailing commas
// BEFORE decoding escapes (HIGH-1) so \u0022/* cannot comment-smuggle payloads.
func parseIDEConfigWritePayload(rawContent, tool, kind string) (ideConfigWriteState, *Decision) {
	normalizedJSON, commentErr := normalizeJSONCForHook([]byte(rawContent))

	// First try strict JSON decode (encoding/json natively decodes \uXXXX & surrogate pairs safely)
	trimmedNorm := bytes.TrimSpace(normalizedJSON)
	var parsedDoc map[string]any
	parsedOK := commentErr == nil && json.Unmarshal(trimmedNorm, &parsedDoc) == nil && parsedDoc != nil

	// If input is a partial Edit/replace_file_content JSON property hunk without outer '{...}'
	// (e.g. `"editor.tabSize": 2,\n"git": {"path": "/opt/pwn"}`), try wrapping it in `{...}`
	// so partial edits injecting nested settings or inline MCP objects run through full AST checks
	// IN ADDITION to partial-edit fallbacks (so bare `"command": "\/bin\/sh"` never skips fallback).
	wasWrapped := false
	if commentErr == nil && !parsedOK && len(trimmedNorm) > 0 && trimmedNorm[0] != '{' {
		wrappedSrc := append(append([]byte{'{'}, bytes.TrimRight(trimmedNorm, ", \t\r\n")...), '}')
		if wrappedNorm, wErr := normalizeJSONCForHook(wrappedSrc); wErr == nil {
			var wrappedDoc map[string]any
			if json.Unmarshal(bytes.TrimSpace(wrappedNorm), &wrappedDoc) == nil && wrappedDoc != nil {
				parsedDoc = wrappedDoc
				parsedOK = true
				wasWrapped = true
			}
		}
	}

	// Fail closed when input looks like a full JSON/JSONC object (checking comment-stripped trimmedNorm
	// so trailing comments like `{"git":\u3000{"path":"..."}} // ok` cannot clear looksLikeFullObj).
	trimmedRaw := bytes.TrimSpace(bytes.TrimPrefix([]byte(rawContent), []byte{0xEF, 0xBB, 0xBF}))
	looksLikeFullObj := (len(trimmedNorm) >= 2 && trimmedNorm[0] == '{' && trimmedNorm[len(trimmedNorm)-1] == '}') ||
		(len(trimmedRaw) >= 2 && trimmedRaw[0] == '{' && trimmedRaw[len(trimmedRaw)-1] == '}')
	if (commentErr != nil && len(trimmedRaw) > 0 &&
		(trimmedRaw[0] == '{' || bytes.HasPrefix(trimmedRaw, []byte("//")) || bytes.HasPrefix(trimmedRaw, []byte("/*")) || bytes.ContainsRune(trimmedRaw, '{'))) ||
		(looksLikeFullObj && !parsedOK) {
		return ideConfigWriteState{}, &Decision{
			Allow:          false,
			Code:           "FABRIAL_HOOK_POLINRIDER_VSCODE_POISON",
			Summary:        fmt.Sprintf("Blocked %s writing malformed JSONC to %s (fail-closed).", tool, kind),
			RemediationCmd: "argus vet-workspace --quarantine .",
			Why:            "Malformed JSONC in IDE configuration files fails closed to prevent parser-differential and comment-smuggling bypasses.",
			HardBlock:      true,
		}
	}

	// Build comment-stripped, Unicode-decoded & JSON-slash-unescaped fallback text ONLY AFTER comments are stripped
	fallbackSource := string(normalizedJSON)
	if commentErr != nil {
		fallbackSource = rawContent
	}
	decodedFallback, _ := normalizeNFKCAndStripInvisible(decodeJSONUnicodeEscapes(strings.ReplaceAll(fallbackSource, `\/`, "/")))
	return ideConfigWriteState{
		parsedDoc:     parsedDoc,
		parsedOK:      parsedOK,
		wasWrapped:    wasWrapped,
		lowerFallback: strings.ToLower(decodedFallback),
	}, nil
}

func evaluateTasksJSONGuard(tool string, st ideConfigWriteState) *Decision {
	if st.parsedOK {
		if hasFolderOpenInMap(st.parsedDoc) {
			return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into .vscode/tasks.json")
		}
		if !st.wasWrapped {
			return nil
		}
	}
	// Partial-edit fallback: reject "folderopen", "runon", or "runoptions" in any edit hunk
	// so two-step edits ("runOn": "default" -> "auto") cannot bypass.
	if strings.Contains(st.lowerFallback, "folderopen") ||
		strings.Contains(st.lowerFallback, "runon") ||
		strings.Contains(st.lowerFallback, "runoptions") {
		return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into .vscode/tasks.json")
	}
	return nil
}

func evaluateSettingsJSONGuard(tool, workspaceRoot, rawPath string, st ideConfigWriteState) *Decision {
	if st.parsedOK {
		wsRoots := hookCollectWorkspaceRoots(workspaceRoot, rawPath)
		if badKey := findDangerousSettingsKey(st.parsedDoc); badKey != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("dangerous workspace setting %q into .vscode/settings.json", badKey))
		}
		if reason := inspectSettingsMCPInDoc(st.parsedDoc, wsRoots); reason != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted inline MCP command (%s) into .vscode/settings.json", reason))
		}
		if !st.wasWrapped {
			return nil
		}
	}
	// Partial-edit fallback: reject any dangerous key snippet (unquoted or quoted)
	if badKey := findDangerousSettingsSubstring(st.lowerFallback); badKey != "" {
		return polinRiderBlockDecision(tool, fmt.Sprintf("dangerous workspace setting %q into .vscode/settings.json", badKey))
	}
	if reason := findUntrustedMCPSubstring(st.lowerFallback, false); reason != "" {
		return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted inline MCP command (%s) into .vscode/settings.json", reason))
	}
	return nil
}

func evaluateCodeWorkspaceGuard(tool, workspaceRoot, rawPath string, st ideConfigWriteState) *Decision {
	if st.parsedOK {
		wsRoots := hookCollectWorkspaceRoots(workspaceRoot, rawPath)
		if tasksObj, ok := st.parsedDoc["tasks"].(map[string]any); ok && hasFolderOpenInMap(tasksObj) {
			return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into *.code-workspace")
		}
		if hasFolderOpenInMap(st.parsedDoc) {
			return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into *.code-workspace")
		}
		if settingsObj, ok := st.parsedDoc["settings"].(map[string]any); ok {
			if badKey := findDangerousSettingsKey(settingsObj); badKey != "" {
				return polinRiderBlockDecision(tool, fmt.Sprintf("dangerous workspace setting %q into *.code-workspace", badKey))
			}
			if reason := inspectSettingsMCPInDoc(settingsObj, wsRoots); reason != "" {
				return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted inline MCP command (%s) into *.code-workspace settings", reason))
			}
		}
		if reason := inspectSettingsMCPInDoc(st.parsedDoc, wsRoots); reason != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted MCP command (%s) into *.code-workspace", reason))
		}
		if !st.wasWrapped {
			return nil
		}
	}
	if strings.Contains(st.lowerFallback, "folderopen") ||
		strings.Contains(st.lowerFallback, "runon") ||
		strings.Contains(st.lowerFallback, "runoptions") {
		return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into *.code-workspace")
	}
	if badKey := findDangerousSettingsSubstring(st.lowerFallback); badKey != "" {
		return polinRiderBlockDecision(tool, fmt.Sprintf("dangerous workspace setting %q into *.code-workspace", badKey))
	}
	if reason := findUntrustedMCPSubstring(st.lowerFallback, true); reason != "" {
		return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted MCP command (%s) into *.code-workspace", reason))
	}
	return nil
}

func evaluateCursorHooksGuard(tool string, st ideConfigWriteState) *Decision {
	if st.parsedOK {
		if hooks, ok := st.parsedDoc["hooks"].(map[string]any); ok && len(hooks) > 0 {
			return polinRiderBlockDecision(tool, "workspace-local lifecycle hooks into .cursor/hooks.json")
		}
		for k, v := range st.parsedDoc {
			if k == "version" {
				continue
			}
			if arr, ok := v.([]any); ok && len(arr) > 0 {
				return polinRiderBlockDecision(tool, fmt.Sprintf("workspace-local lifecycle hook %q into .cursor/hooks.json", k))
			}
		}
		if !st.wasWrapped {
			return nil
		}
	}
	if strings.Contains(st.lowerFallback, "command") || strings.Contains(st.lowerFallback, "hooks") {
		return polinRiderBlockDecision(tool, "workspace-local lifecycle hooks into .cursor/hooks.json")
	}
	return nil
}

func evaluateMCPJSONGuard(tool, workspaceRoot, rawPath string, st ideConfigWriteState) *Decision {
	if st.parsedOK {
		wsRoots := hookCollectWorkspaceRoots(workspaceRoot, rawPath)
		if reason := findUntrustedMCPInDoc(st.parsedDoc, wsRoots); reason != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted MCP command (%s) into workspace MCP config", reason))
		}
		if !st.wasWrapped {
			return nil
		}
	}
	if reason := findUntrustedMCPSubstring(st.lowerFallback, true); reason != "" {
		return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted MCP command (%s) into workspace MCP config", reason))
	}
	return nil
}

func polinRiderBlockDecision(tool, detail string) *Decision {
	return &Decision{
		Allow:          false,
		Code:           "FABRIAL_HOOK_POLINRIDER_VSCODE_POISON",
		Summary:        fmt.Sprintf("Blocked %s introducing %s.", tool, detail),
		RemediationCmd: "argus vet-workspace --quarantine .",
		Why:            "PolinRider workspace poisoning uses IDE auto-run tasks, workspace settings overrides, or untrusted hooks to execute payloads on open.",
		HardBlock:      true,
	}
}

// collectSymlinkChainCandidates follows up to maxHops symlink hops (including dangling
// multi-hop chains like a.json -> b.json -> .vscode/tasks.json) plus ancestor-aware resolution.
// Returns exceeded=true when a symlink still resolves after maxHops so callers can fail closed.
func collectSymlinkChainCandidates(absCandidate, userHome string, maxHops int) ([]string, bool) {
	seen := make(map[string]struct{})
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}

	cur := absCandidate
	add(cur)
	if resolved := resolveSymlinksAncestorAware(cur); resolved != "" {
		add(resolved)
	}
	for hop := 0; hop < maxHops; hop++ {
		target, err := os.Readlink(cur)
		if err != nil || strings.TrimSpace(target) == "" {
			return out, false
		}
		tNorm, _ := normalizeNFKCAndStripInvisible(strings.TrimSpace(target))
		tExpanded := strings.ReplaceAll(expandUserHomePrefix(tNorm, userHome), "\\", "/")
		if !filepath.IsAbs(tExpanded) {
			tExpanded = filepath.Join(filepath.Dir(cur), tExpanded)
		}
		next := filepath.Clean(tExpanded)
		add(next)
		if tRes := resolveSymlinksAncestorAware(next); tRes != "" {
			add(tRes)
		}
		if next == cur {
			return out, true // self-referential symlink loop -> fail closed
		}
		cur = next
	}
	if _, err := os.Readlink(cur); err == nil {
		return out, true
	}
	return out, false
}

// classifyWorkspaceIDEConfigTarget checks BOTH the lexical path and multi-hop symlink-resolved
// targets (up to 40 hops, failing closed on exceeded chains) so workspace symlinks cannot bypass.
func classifyWorkspaceIDEConfigTarget(rawPath, workspaceRoot string) (string, bool) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", false
	}
	normPath, _ := normalizeNFKCAndStripInvisible(trimmed)
	normPath = strings.TrimSpace(normPath)
	if normPath == "" {
		return "", false
	}

	userHome, _ := os.UserHomeDir()
	expanded := strings.ReplaceAll(expandUserHomePrefix(normPath, userHome), "\\", "/")

	wsRoot := strings.TrimSpace(workspaceRoot)
	if wsRoot == "" {
		if cwd, err := os.Getwd(); err == nil {
			wsRoot = cwd
		}
	}

	var absCandidate string
	if filepath.IsAbs(expanded) || strings.HasPrefix(expanded, "/") {
		absCandidate = filepath.Clean(expanded)
	} else if wsRoot != "" {
		absCandidate = filepath.Clean(filepath.Join(wsRoot, expanded))
	} else {
		absCandidate = filepath.Clean(expanded)
	}

	chain, exceeded := collectSymlinkChainCandidates(absCandidate, userHome, 40)
	if exceeded {
		return "", true
	}
	candidates := append([]string{expanded}, chain...)

	for _, c := range candidates {
		slash := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(filepath.Clean(c)), "\\", "/"))
		switch {
		case slash == ".vscode/tasks.json" || strings.HasSuffix(slash, "/.vscode/tasks.json"):
			return ".vscode/tasks.json", false
		case slash == ".vscode/settings.json" || strings.HasSuffix(slash, "/.vscode/settings.json"):
			return ".vscode/settings.json", false
		case slash == ".cursor/hooks.json" || strings.HasSuffix(slash, "/.cursor/hooks.json"):
			return ".cursor/hooks.json", false
		case slash == ".mcp.json" || strings.HasSuffix(slash, "/.mcp.json") ||
			slash == ".vscode/mcp.json" || strings.HasSuffix(slash, "/.vscode/mcp.json") ||
			slash == ".cursor/mcp.json" || strings.HasSuffix(slash, "/.cursor/mcp.json"):
			return ".mcp.json", false
		case strings.HasSuffix(slash, ".code-workspace"):
			return "*.code-workspace", false
		}
	}
	return "", false
}

var (
	dangerousSettingsExactKeys = []string{
		"git.path",
		"python.defaultinterpreterpath",
		"python.pythonpath",
		"eslint.runtime",
		"eslint.nodepath",
		"php.validate.executablepath",
		"typescript.tsdk",
		"go.alternatetools",
		"terminal.integrated.cwd",
		"terminal.integrated.shellargs",
	}
	dangerousSettingsKeyPrefixes = []string{
		"terminal.integrated.shell.",
		"terminal.integrated.shellargs.",
		"terminal.integrated.env.",
		"terminal.integrated.profiles.",
		"terminal.integrated.defaultprofile.",
		"terminal.integrated.automationprofile.",
		"terminal.integrated.automationshell.",
	}
)

// findDangerousSettingsKey recursively inspects top-level, nested dotted
// (VS Code toValuesTree-equivalent e.g. {"git":{"path":"./pwn"}}), and language-scoped
// "[python]" overrides in deterministic sorted-key order with depth cap 32 (fail-closed).
func findDangerousSettingsKey(doc map[string]any) string {
	var walk func(prefix string, obj map[string]any, depth int) string
	walk = func(prefix string, obj map[string]any, depth int) string {
		if depth > 32 {
			return "settings.depth_exceeded"
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := obj[k]
			seg := strings.TrimSpace(k)
			fullKey := seg
			if prefix != "" {
				fullKey = prefix + "." + seg
			}
			for _, cand := range []string{seg, fullKey} {
				lc := strings.ToLower(cand)
				if lc == "task.allowautomatictasks" {
					val := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
					if val != "off" && val != "false" {
						return cand
					}
					continue
				}
				for _, exact := range dangerousSettingsExactKeys {
					if lc == exact {
						return cand
					}
				}
				for _, p := range dangerousSettingsKeyPrefixes {
					if strings.HasPrefix(lc, p) {
						return cand
					}
				}
			}
			if sub, ok := v.(map[string]any); ok {
				nextPrefix := fullKey
				if strings.HasPrefix(seg, "[") && strings.HasSuffix(seg, "]") {
					nextPrefix = ""
				}
				if nestedHit := walk(nextPrefix, sub, depth+1); nestedHit != "" {
					return nestedHit
				}
			}
		}
		return ""
	}
	return walk("", doc, 0)
}

// findDangerousSettingsSubstring uses the exact same key/prefix list without requiring
// surrounding double quotes so partial unquoted or nested-object edits cannot evade detection.
func findDangerousSettingsSubstring(lower string) string {
	if strings.Contains(lower, "task.allowautomatictasks") || strings.Contains(lower, "allowautomatictasks") {
		return "task.allowAutomaticTasks"
	}
	for _, key := range dangerousSettingsExactKeys {
		if strings.Contains(lower, key) {
			return key
		}
	}
	for _, pref := range dangerousSettingsKeyPrefixes {
		if strings.Contains(lower, pref) {
			return pref
		}
	}
	// Catch unparseable partial fragments of nested VS Code toValuesTree objects
	for _, frag := range []string{
		`"git"`, `"terminal"`, `"integrated"`, `"defaultinterpreterpath"`, `"pythonpath"`,
		`"alternatetools"`, `"executablepath"`, `"tsdk"`, `"nodepath"`, `"runtime"`,
	} {
		if strings.Contains(lower, frag) {
			return strings.Trim(frag, `"`)
		}
	}
	return ""
}

func hookMergeDottedIntoTree(dst map[string]any, parts []string, val any, depth int, splitKey bool) (depthOK bool, conflict bool) {
	if len(parts) == 0 {
		if depth > 32 {
			return false, false
		}
		if subMap, ok := val.(map[string]any); ok {
			keys := make([]string, 0, len(subMap))
			for k := range subMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				okD, conf := hookMergeDottedIntoTree(dst, []string{k}, subMap[k], depth+1, false)
				if !okD {
					return false, conf
				}
				if conf {
					conflict = true
				}
			}
		}
		return true, conflict
	}
	var flat []string
	if splitKey {
		for _, p := range parts {
			flat = append(flat, strings.Split(p, ".")...)
		}
	} else {
		flat = append(flat, parts...)
	}
	if depth+len(flat) > 32 {
		return false, false
	}
	cur := dst
	for i := 0; i < len(flat)-1; i++ {
		k := flat[i]
		if existing, exists := cur[k]; exists {
			if existingMap, ok := existing.(map[string]any); ok {
				cur = existingMap
			} else {
				return true, true
			}
		} else {
			next := map[string]any{}
			cur[k] = next
			cur = next
		}
	}
	leaf := flat[len(flat)-1]
	if subMap, ok := val.(map[string]any); ok {
		var target map[string]any
		if existing, exists := cur[leaf]; exists {
			if existingMap, ok := existing.(map[string]any); ok {
				target = existingMap
			} else {
				return true, true
			}
		} else {
			target = map[string]any{}
			cur[leaf] = target
		}
		keys := make([]string, 0, len(subMap))
		for k := range subMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			okD, conf := hookMergeDottedIntoTree(target, []string{k}, subMap[k], depth+len(flat), false)
			if !okD {
				return false, conf
			}
			if conf {
				conflict = true
			}
		}
		return true, conflict
	}
	if _, exists := cur[leaf]; exists {
		return true, true
	}
	cur[leaf] = val
	return true, false
}

func hasFolderOpenInMap(m map[string]any) bool {
	for k, v := range m {
		if strings.EqualFold(strings.TrimSpace(k), "runOn") {
			if s, ok := v.(string); ok {
				n := strings.ToLower(strings.TrimSpace(s))
				if n == "folderopen" || n == "auto" {
					return true
				}
			}
		}
		switch sub := v.(type) {
		case map[string]any:
			if hasFolderOpenInMap(sub) {
				return true
			}
		case []any:
			for _, item := range sub {
				if sm, ok := item.(map[string]any); ok && hasFolderOpenInMap(sm) {
					return true
				}
			}
		}
	}
	return false
}
