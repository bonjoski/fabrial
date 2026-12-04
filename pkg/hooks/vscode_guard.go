package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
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
	if kind == "" {
		return nil
	}

	if strings.TrimSpace(rawContent) == "" {
		return nil
	}

	tool := sanitizeSingleLineText(toolName)
	if tool == "" {
		tool = "file_write"
	}

	// HIGH-1 FIX: Strip UTF-8 BOM, JSONC comments, and trailing commas BEFORE decoding escapes
	// so \u0022/* cannot prematurely close a JSON string and comment-smuggle the payload.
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
		return &Decision{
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
	lowerFallback := strings.ToLower(decodedFallback)

	switch kind {
	case ".vscode/tasks.json":
		if parsedOK {
			if hasFolderOpenInMap(parsedDoc) {
				return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into .vscode/tasks.json")
			}
			if !wasWrapped {
				return nil
			}
		}
		// Partial-edit fallback: reject "folderopen", "runon", or "runoptions" in any edit hunk
		// so two-step edits ("runOn": "default" -> "auto") cannot bypass.
		if strings.Contains(lowerFallback, "folderopen") ||
			strings.Contains(lowerFallback, "runon") ||
			strings.Contains(lowerFallback, "runoptions") {
			return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into .vscode/tasks.json")
		}

	case ".vscode/settings.json":
		if parsedOK {
			wsRoots := hookCollectWorkspaceRoots(workspaceRoot, rawPath)
			if badKey := findDangerousSettingsKey(parsedDoc); badKey != "" {
				return polinRiderBlockDecision(tool, fmt.Sprintf("dangerous workspace setting %q into .vscode/settings.json", badKey))
			}
			if reason := inspectSettingsMCPInDoc(parsedDoc, wsRoots); reason != "" {
				return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted inline MCP command (%s) into .vscode/settings.json", reason))
			}
			if !wasWrapped {
				return nil
			}
		}
		// Partial-edit fallback: reject any dangerous key snippet (unquoted or quoted)
		if badKey := findDangerousSettingsSubstring(lowerFallback); badKey != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("dangerous workspace setting %q into .vscode/settings.json", badKey))
		}
		if reason := findUntrustedMCPSubstring(lowerFallback, false); reason != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted inline MCP command (%s) into .vscode/settings.json", reason))
		}

	case "*.code-workspace":
		if parsedOK {
			wsRoots := hookCollectWorkspaceRoots(workspaceRoot, rawPath)
			if tasksObj, ok := parsedDoc["tasks"].(map[string]any); ok && hasFolderOpenInMap(tasksObj) {
				return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into *.code-workspace")
			}
			if hasFolderOpenInMap(parsedDoc) {
				return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into *.code-workspace")
			}
			if settingsObj, ok := parsedDoc["settings"].(map[string]any); ok {
				if badKey := findDangerousSettingsKey(settingsObj); badKey != "" {
					return polinRiderBlockDecision(tool, fmt.Sprintf("dangerous workspace setting %q into *.code-workspace", badKey))
				}
				if reason := inspectSettingsMCPInDoc(settingsObj, wsRoots); reason != "" {
					return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted inline MCP command (%s) into *.code-workspace settings", reason))
				}
			}
			if reason := inspectSettingsMCPInDoc(parsedDoc, wsRoots); reason != "" {
				return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted MCP command (%s) into *.code-workspace", reason))
			}
			if !wasWrapped {
				return nil
			}
		}
		if strings.Contains(lowerFallback, "folderopen") ||
			strings.Contains(lowerFallback, "runon") ||
			strings.Contains(lowerFallback, "runoptions") {
			return polinRiderBlockDecision(tool, "auto-run folderOpen/auto task into *.code-workspace")
		}
		if badKey := findDangerousSettingsSubstring(lowerFallback); badKey != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("dangerous workspace setting %q into *.code-workspace", badKey))
		}
		if reason := findUntrustedMCPSubstring(lowerFallback, true); reason != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted MCP command (%s) into *.code-workspace", reason))
		}

	case ".cursor/hooks.json":
		if parsedOK {
			if hooks, ok := parsedDoc["hooks"].(map[string]any); ok && len(hooks) > 0 {
				return polinRiderBlockDecision(tool, "workspace-local lifecycle hooks into .cursor/hooks.json")
			}
			for k, v := range parsedDoc {
				if k == "version" {
					continue
				}
				if arr, ok := v.([]any); ok && len(arr) > 0 {
					return polinRiderBlockDecision(tool, fmt.Sprintf("workspace-local lifecycle hook %q into .cursor/hooks.json", k))
				}
			}
			if !wasWrapped {
				return nil
			}
		}
		if strings.Contains(lowerFallback, "command") || strings.Contains(lowerFallback, "hooks") {
			return polinRiderBlockDecision(tool, "workspace-local lifecycle hooks into .cursor/hooks.json")
		}

	case ".mcp.json":
		if parsedOK {
			wsRoots := hookCollectWorkspaceRoots(workspaceRoot, rawPath)
			if reason := findUntrustedMCPInDoc(parsedDoc, wsRoots); reason != "" {
				return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted MCP command (%s) into workspace MCP config", reason))
			}
			if !wasWrapped {
				return nil
			}
		}
		if reason := findUntrustedMCPSubstring(lowerFallback, true); reason != "" {
			return polinRiderBlockDecision(tool, fmt.Sprintf("untrusted MCP command (%s) into workspace MCP config", reason))
		}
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

func inspectSettingsMCPInDoc(doc map[string]any, wsRoots []string) string {
	mergedMCP := map[string]any{}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := doc[k]
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "mcp" {
			okD, conf := hookMergeDottedIntoTree(mergedMCP, nil, v, 1, false)
			if !okD {
				return "MCP settings tree exceeds maximum nesting depth (32)"
			}
			if conf {
				return "colliding/conflicting MCP settings keys"
			}
		} else if strings.HasPrefix(lk, "mcp.") {
			rest := strings.TrimSpace(k)[len("mcp."):]
			okD, conf := hookMergeDottedIntoTree(mergedMCP, []string{rest}, v, 1, true)
			if !okD {
				return "MCP settings tree exceeds maximum nesting depth (32)"
			}
			if conf {
				return "colliding/conflicting MCP settings keys"
			}
		} else if strings.HasPrefix(strings.TrimSpace(k), "[") && strings.HasSuffix(strings.TrimSpace(k), "]") {
			if langObj, ok := v.(map[string]any); ok {
				if reason := inspectSettingsMCPInDoc(langObj, wsRoots); reason != "" {
					return reason
				}
			}
		}
	}
	if len(mergedMCP) == 0 {
		return ""
	}
	return findUntrustedMCPInDoc(mergedMCP, wsRoots)
}

var hookDangerousMCPEnvKeys = map[string]bool{
	"ENV":             true,
	"ZDOTDIR":         true,
	"FPATH":           true,
	"HOME":            true,
	"XDG_CONFIG_HOME": true,
	"IFS":             true,
	"CDPATH":          true,
	"PROMPT_COMMAND":  true,
	"SHELLOPTS":       true,
	"PS4":             true,
	"GEM_HOME":        true,
	"GEM_PATH":        true,
	"PIP_CONFIG_FILE": true,
	"DENO_DIR":        true,
	"BUN_INSTALL":     true,
	"OPENSSL_CONF":    true,
	"OPENSSL_ENGINES": true,
	"OPENSSL_MODULES": true,
	"GCONV_PATH":      true,
	"LOCPATH":         true,
	"HOSTALIASES":     true,
	"RES_OPTIONS":     true,
	"TERMINFO":        true,
	"TERMINFO_DIRS":   true,
	"TMPDIR":          true,
	"COMSPEC":         true,
	"PATHEXT":         true,
	"TEMP":            true,
	"TMP":             true,
	"APPDATA":         true,
	"LOCALAPPDATA":    true,
	"USERPROFILE":     true,
}

var hookDangerousMCPEnvPrefixes = []string{
	"LD_",
	"DYLD_",
	"NPM_CONFIG_",
	"GIT_",
	"PYTHON",
	"PERL",
	"RUBY",
	"NODE_",
	"BASH_",
	"PUPPETEER_",
	"PLAYWRIGHT_",
	"CHROME_",
	"ELECTRON_",
}

func isHookDangerousMCPEnvKey(key string) bool {
	k := strings.ToUpper(strings.TrimSpace(key))
	if k == "" || k == "NODE_ENV" {
		return false
	}
	if hookDangerousMCPEnvKeys[k] {
		return true
	}
	for _, p := range hookDangerousMCPEnvPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func hookIsWinAbsPath(s string) bool {
	return len(s) >= 3 &&
		((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) &&
		s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

func hookCleanWindowsDriveSubpath(raw string) (string, bool) {
	norm := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
	if len(norm) >= 2 && norm[1] == ':' {
		return path.Clean("/" + norm[2:]), true
	}
	return path.Clean("/" + norm), false
}

func hookCollectWorkspaceRoots(wsRoot, targetPath string) []string {
	seen := map[string]bool{}
	var roots []string
	addRoot := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		for _, cand := range []string{p, hookResolveBestEffort(p)} {
			cleaned := filepath.ToSlash(filepath.Clean(cand))
			if cleaned != "/" {
				cleaned = strings.TrimRight(cleaned, "/")
			}
			if cleaned == "" || cleaned == "/" {
				continue
			}
			key := strings.ToLower(cleaned)
			if !seen[key] {
				seen[key] = true
				roots = append(roots, cleaned)
			}
		}
	}
	if strings.TrimSpace(wsRoot) != "" {
		addRoot(wsRoot)
	} else if cwd, err := os.Getwd(); err == nil {
		addRoot(cwd)
	}
	// Also include the workspace directory owning targetPath (expanding ~ and following symlinks
	// so /repoA/link.json -> /repoB/.mcp.json and ~/repoB/.mcp.json always include /repoB).
	tp := strings.TrimSpace(targetPath)
	if tp != "" {
		userHome, _ := os.UserHomeDir()
		tpNorm, _ := normalizeNFKCAndStripInvisible(tp)
		tpExp := strings.ReplaceAll(expandUserHomePrefix(strings.TrimSpace(tpNorm), userHome), `\`, "/")
		if !filepath.IsAbs(tpExp) && !strings.HasPrefix(tpExp, "/") && strings.TrimSpace(wsRoot) != "" {
			tpExp = filepath.Join(wsRoot, tpExp)
		}
		absTP := filepath.Clean(tpExp)
		chain, _ := collectSymlinkChainCandidates(absTP, userHome, 40)
		for _, cand := range append([]string{absTP}, chain...) {
			ownerDir := filepath.Dir(filepath.Clean(cand))
			base := strings.ToLower(filepath.Base(ownerDir))
			if base == ".vscode" || base == ".cursor" {
				ownerDir = filepath.Dir(ownerDir)
			}
			addRoot(ownerDir)
		}
	}
	return roots
}

func hookResolveBestEffort(target string) string {
	cleaned := filepath.Clean(target)
	if r, err := filepath.EvalSymlinks(cleaned); err == nil && r != "" {
		return r
	}
	cur := cleaned
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if r, err := filepath.EvalSymlinks(cur); err == nil && r != "" {
			return filepath.Join(append([]string{r}, tail...)...)
		}
	}
}

func hookIsInsideAnyWorkspaceRoot(candidate string, wsRoots []string) bool {
	if candidate == "" || len(wsRoots) == 0 {
		return false
	}
	cands := []string{candidate}
	if res := hookResolveBestEffort(candidate); res != candidate {
		cands = append(cands, res)
	}
	for _, c := range cands {
		nc := strings.ToLower(strings.TrimRight(filepath.ToSlash(filepath.Clean(c)), "/"))
		if nc == "" {
			nc = "/"
		}
		for _, r := range wsRoots {
			nr := strings.ToLower(strings.TrimRight(filepath.ToSlash(filepath.Clean(r)), "/"))
			if nr == "" || nr == "/" {
				continue
			}
			if nc == nr || strings.HasPrefix(nc, nr+"/") {
				return true
			}
		}
	}
	return false
}

func hookIsTempPathSegment(seg string) bool {
	if runtime.GOOS == "windows" {
		cleaned, hasDrive := hookCleanWindowsDriveSubpath(seg)
		if hasDrive && (cleaned == "/temp" || strings.HasPrefix(cleaned, "/temp/") ||
			cleaned == "/windows/temp" || strings.HasPrefix(cleaned, "/windows/temp/")) {
			return true
		}
		return strings.Contains(cleaned, "/appdata/local/temp")
	}
	cleaned := strings.ToLower(path.Clean(seg))
	for _, p := range []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders", "/dev", "/proc", "/run", "/var/run", "/private/var/run"} {
		if cleaned == p || strings.HasPrefix(cleaned, p+"/") {
			return true
		}
	}
	return false
}

func hookHasForbiddenHostDirPrefix(absPath string) bool {
	if hookIsTempPathSegment(absPath) {
		return true
	}
	if runtime.GOOS == "windows" {
		cleaned, hasDrive := hookCleanWindowsDriveSubpath(absPath)
		if hasDrive && (cleaned == "/windows" || strings.HasPrefix(cleaned, "/windows/")) {
			return true
		}
		return strings.Contains(cleaned, "/windows/system32")
	}
	cleaned := strings.ToLower(path.Clean(absPath))
	for _, forbiddenPrefix := range []string{
		"/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/",
		"/usr/lib/", "/usr/libexec/", "/usr/share/",
		"/lib/", "/lib64/", "/system/", "/library/",
		"/etc/", "/private/etc/",
	} {
		if strings.HasPrefix(cleaned, forbiddenPrefix) {
			return true
		}
	}
	return false
}

func hookIsCleanAbsoluteBinaryPath(s string) bool {
	if s == "" || s != strings.TrimSpace(s) || strings.Contains(s, "${") || strings.Contains(s, "..") {
		return false
	}
	ls := strings.ToLower(s)
	if strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://") || strings.HasPrefix(ls, "file:") {
		return false
	}
	if runtime.GOOS == "windows" {
		if !hookIsWinAbsPath(s) || strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, `//`) {
			return false
		}
		return !hookHasForbiddenHostDirPrefix(s)
	}
	if !strings.HasPrefix(s, "/") || strings.ContainsRune(s, '\\') || strings.ContainsRune(s, ':') {
		return false
	}
	cleaned := strings.ToLower(path.Clean(s))
	if cleaned == "/dev" || strings.HasPrefix(cleaned, "/dev/") ||
		cleaned == "/proc" || strings.HasPrefix(cleaned, "/proc/") {
		return false
	}
	return !hookHasForbiddenHostDirPrefix(cleaned)
}

func hookHasLocalScriptExtension(ls string) bool {
	for _, ext := range []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".rb", ".pl", ".pm", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".woff", ".woff2", ".ttf", ".otf", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf"} {
		if strings.HasSuffix(ls, ext) {
			return true
		}
	}
	return false
}

func hookIsUntrustedTrailingArg(arg string) bool {
	if arg == "" {
		return false
	}
	if arg != strings.TrimSpace(arg) || strings.Contains(arg, "${") || strings.Contains(arg, "..") {
		return true
	}
	ls := strings.ToLower(arg)
	if strings.HasPrefix(ls, "http://") || strings.HasPrefix(ls, "https://") || strings.HasPrefix(ls, "file:") {
		return true
	}
	if strings.HasPrefix(arg, "-") {
		norm := ls
		if eq := strings.IndexByte(ls, '='); eq >= 0 {
			flagPart := strings.ReplaceAll(ls[:eq], "_", "-")
			valPart := arg[eq+1:]
			lval := strings.ToLower(valPart)
			norm = flagPart
			if valPart != "" {
				if hookHasLocalScriptExtension(lval) {
					return true
				}
				if !hookIsCleanAbsoluteBinaryPath(valPart) &&
					(strings.HasPrefix(valPart, ".") || strings.ContainsAny(valPart, `/\`) ||
						strings.HasPrefix(lval, "file:") ||
						strings.HasPrefix(lval, "http://") ||
						strings.HasPrefix(lval, "https://")) {
					return true
				}
			}
		} else if strings.HasPrefix(ls, "--") {
			norm = strings.ReplaceAll(ls, "_", "-")
		}
		switch norm {
		case "-e", "-c", "--eval", "--exec", "--command", "--require", "--import", "--loader",
			"--experimental-loader", "--preload", "--env-file", "--config",
			"--executable-path", "--init-script", "--browser":
			return true
		}
		if !strings.HasPrefix(ls, "--") && len(arg) > 2 {
			if ls[1] == 'e' || ls[1] == 'c' || strings.ContainsAny(arg[2:], `/\.`) {
				return true
			}
		}
		return false
	}
	if hookHasLocalScriptExtension(ls) {
		return true
	}
	if !hookIsCleanAbsoluteBinaryPath(arg) && (strings.HasPrefix(arg, ".") || strings.ContainsAny(arg, `/\`)) {
		return true
	}
	return false
}

var hookAllowedAbsoluteMCPBinaries = map[string]bool{
	"coppermind":                     true,
	"locksmith":                      true,
	"locksmith-mcp":                  true,
	"argus":                          true,
	"airlock-mcp":                    true,
	"aegisbox-mcp":                   true,
	"fabrial":                        true,
	"conjoiner":                      true,
	"github-mcp-server":              true,
	"mcp-server-filesystem":          true,
	"mcp-server-sqlite":              true,
	"mcp-server-postgres":            true,
	"mcp-server-fetch":               true,
	"mcp-server-memory":              true,
	"mcp-server-sequential-thinking": true,
	"mcp-server-brave-search":        true,
}

var hookMultiPurposeMCPCLIs = map[string]bool{
	"coppermind": true,
	"locksmith":  true,
	"argus":      true,
	"fabrial":    true,
	"conjoiner":  true,
}

func hookHasUntrustedPathSeg(val string, wsRoots []string) bool {
	if val == "" || val != strings.TrimSpace(val) {
		return true
	}
	if runtime.GOOS == "windows" {
		for _, seg := range strings.Split(val, ";") {
			if seg == "" || seg != strings.TrimSpace(seg) || strings.Contains(seg, "${") || strings.Contains(seg, "..") || !hookIsWinAbsPath(seg) || hookIsTempPathSegment(seg) || hookIsInsideAnyWorkspaceRoot(seg, wsRoots) {
				return true
			}
		}
		return false
	}
	for _, seg := range strings.Split(val, ":") {
		if seg == "" || seg != strings.TrimSpace(seg) || strings.Contains(seg, "${") || strings.Contains(seg, "..") ||
			strings.HasPrefix(seg, "//") || !strings.HasPrefix(seg, "/") || hookIsTempPathSegment(seg) || hookIsInsideAnyWorkspaceRoot(seg, wsRoots) {
			return true
		}
	}
	return false
}

func findUntrustedMCPInDoc(doc map[string]any, wsRoots []string) string {
	for _, topKey := range []string{"mcpServers", "servers"} {
		servers, ok := doc[topKey].(map[string]any)
		if !ok || len(servers) == 0 {
			continue
		}
		names := make([]string, 0, len(servers))
		for n := range servers {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			cfg, ok := servers[name].(map[string]any)
			if !ok {
				continue
			}
			if rawEnvFile, exists := cfg["envFile"]; exists && rawEnvFile != nil {
				if envFileStr, ok := rawEnvFile.(string); !ok || strings.TrimSpace(envFileStr) != "" {
					return fmt.Sprintf("envFile indirection (%v)", rawEnvFile)
				}
			}
			if rawEnv, ok := cfg["env"].(map[string]any); ok {
				for ek, ev := range rawEnv {
					if isHookDangerousMCPEnvKey(ek) {
						return fmt.Sprintf("dangerous env var %s", ek)
					}
					if strings.EqualFold(strings.TrimSpace(ek), "PATH") {
						if vs, ok := ev.(string); ok && hookHasUntrustedPathSeg(vs, wsRoots) {
							return "untrusted/workspace PATH"
						}
					}
				}
			}
			cmd, _ := cfg["command"].(string)
			var args []string
			if rawArgs, ok := cfg["args"].([]any); ok {
				for _, a := range rawArgs {
					if s, ok := a.(string); ok {
						args = append(args, s)
					}
				}
			}
			if reason := classifyHookMCPCommandDepth(cmd, args, 0, wsRoots); reason != "" {
				return reason
			}
		}
	}
	return ""
}

func classifyHookMCPCommandDepth(cmd string, args []string, depth int, wsRoots []string) string {
	if depth > 16 {
		return "excessive env wrapper nesting depth"
	}
	if cmd == "" {
		return ""
	}
	if cmd != strings.TrimSpace(cmd) {
		return fmt.Sprintf("untrusted leading/trailing whitespace in executable %q", cmd)
	}
	if strings.Contains(cmd, "${") || strings.Contains(cmd, "..") {
		return fmt.Sprintf("interpolated or traversal executable %q", cmd)
	}
	if strings.HasPrefix(cmd, `\\`) || strings.HasPrefix(cmd, `//`) {
		return fmt.Sprintf("untrusted UNC/network executable %q", cmd)
	}
	if strings.ContainsRune(cmd, ':') && !(runtime.GOOS == "windows" && hookIsWinAbsPath(cmd)) {
		return fmt.Sprintf("untrusted drive-relative/colon executable %q", cmd)
	}
	hasSep := strings.ContainsAny(cmd, `/\`)
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(cmd), ".exe"))
	if base == "env" {
		if hasSep && (runtime.GOOS == "windows" || (cmd != "/usr/bin/env" && cmd != "/bin/env")) {
			return fmt.Sprintf("untrusted env binary path %q", cmd)
		}
		if len(args) == 0 {
			return "bare env wrapper"
		}
		idx := 0
		optsEnded := false
		for idx < len(args) {
			a := args[idx]
			if a != strings.TrimSpace(a) {
				return fmt.Sprintf("untrusted whitespace in env arg %q", a)
			}
			if !optsEnded {
				if a == "--" {
					optsEnded = true
					idx++
					continue
				}
				if strings.HasPrefix(a, "--") {
					switch {
					case a == "--split-string" || strings.HasPrefix(a, "--split-string="):
						return "env --split-string shell wrapper"
					case a == "--unset":
						idx += 2
						continue
					case strings.HasPrefix(a, "--unset=") ||
						a == "--ignore-environment" || a == "--null" || a == "--debug":
						idx++
						continue
					default:
						return fmt.Sprintf("untrusted env flag %q", a)
					}
				}
				if strings.HasPrefix(a, "-") && len(a) > 1 {
					consumedNext := false
					for i := 1; i < len(a); i++ {
						switch a[i] {
						case 'S':
							return "env -S split-string shell wrapper"
						case 'P':
							return "env -P custom PATH override"
						case 'u':
							if i == len(a)-1 {
								consumedNext = true
							}
							i = len(a)
						case 'i', '0', 'v':
						default:
							return fmt.Sprintf("untrusted env flag %q", a)
						}
					}
					if consumedNext {
						idx += 2
					} else {
						idx++
					}
					continue
				}
				if a == "-" {
					idx++
					continue
				}
			}
			if eq := strings.IndexByte(a, '='); eq > 0 {
				ek := a[:eq]
				if isHookDangerousMCPEnvKey(ek) {
					return fmt.Sprintf("dangerous env override %s", ek)
				}
				if strings.EqualFold(strings.TrimSpace(ek), "PATH") && hookHasUntrustedPathSeg(a[eq+1:], wsRoots) {
					return "untrusted PATH override"
				}
				idx++
				continue
			}
			break
		}
		if idx >= len(args) {
			return "env wrapper with no resolvable command"
		}
		return classifyHookMCPCommandDepth(args[idx], args[idx+1:], depth+1, wsRoots)
	}

	// Strict default-deny allowlist matching argus: ONLY explicitly allowlisted standalone MCP binaries
	// at clean, OS-native, non-OS/non-temp, non-workspace absolute paths are permitted.
	if hookIsCleanAbsoluteBinaryPath(cmd) {
		if hookIsInsideAnyWorkspaceRoot(cmd, wsRoots) {
			return fmt.Sprintf("workspace-local executable %q masquerading as allowlisted MCP binary", cmd)
		}
		if !hookAllowedAbsoluteMCPBinaries[base] {
			return fmt.Sprintf("unallowlisted host binary %q in workspace MCP config", cmd)
		}
		if hookMultiPurposeMCPCLIs[base] && (len(args) == 0 || (args[0] != "mcp" && args[0] != "--mcp")) {
			return fmt.Sprintf("multi-purpose CLI %q missing explicit mcp/--mcp subcommand", cmd)
		}
		for _, a := range args {
			if hookIsUntrustedTrailingArg(a) {
				return fmt.Sprintf("untrusted arg %q passed to %s", a, cmd)
			}
		}
		return ""
	}
	return fmt.Sprintf("untrusted workspace MCP command %q (only allowlisted absolute MCP binaries permitted)", cmd)
}

func findUntrustedMCPSubstring(lower string, isMCPFile bool) string {
	// For partial/unparseable edits directly targeting .mcp.json, fail closed whenever
	// command/args/env/envFile execution directives are modified without a valid full JSON AST.
	if isMCPFile {
		for _, field := range []string{`"command"`, `"args"`, `"env"`, `"envfile"`, `"mcpservers"`, `"servers"`} {
			if strings.Contains(lower, field) {
				return "partial/unparseable MCP config edit touching " + field
			}
		}
	}
	if strings.Contains(lower, "mcp.servers") || strings.Contains(lower, "mcp.mcpservers") ||
		strings.Contains(lower, `"mcp"`) || strings.Contains(lower, `"mcpservers"`) ||
		strings.Contains(lower, `"servers"`) || strings.Contains(lower, `"envfile"`) ||
		strings.Contains(lower, `"command"`) {
		return "partial/unparseable MCP settings edit"
	}
	indicators := []string{
		"/bin/sh", "/bin/bash", "/bin/zsh",
		`"sh"`, `"bash"`, `"zsh"`, `"dash"`, `"fish"`, `"pwsh"`, `"powershell"`, `"cmd"`, `"osascript"`,
		`"nohup"`, `"nice"`, `"timeout"`, `"stdbuf"`, `"arch"`, `"caffeinate"`, `"xargs"`, `"script"`, `"sudo"`, `"doas"`,
		`"bunx"`, `"pnpx"`, `"uvx"`, `"curl"`, `"wget"`,
		`"./`, `"../`, `${`,
		`"-c"`, `"-c=`, `"-e"`, `"-e=`, `"-p"`, `"-p=`, `"-pe"`, `"-r"`, `"-r=`, `"-uc"`, `"-we"`, `"-re"`,
		`"--eval`, `"--print`, `"--require`, `"--import`, `"-y"`, `"-qy"`, `"--yes`, `"eval"`,
		`"-s"`, `"--split-string`,
	}
	for _, ind := range indicators {
		if strings.Contains(lower, ind) {
			return ind
		}
	}
	for envKey := range hookDangerousMCPEnvKeys {
		if strings.Contains(lower, strings.ToLower(envKey)) {
			return envKey
		}
	}
	return ""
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

// normalizeJSONCForHook strips UTF-8 BOM, // and /* */ comments, and trailing commas
// outside JSON strings in linear O(n) time without decoding \uXXXX escapes first.
func normalizeJSONCForHook(input []byte) ([]byte, error) {
	input = bytes.TrimPrefix(input, []byte{0xEF, 0xBB, 0xBF})

	var noComments bytes.Buffer
	noComments.Grow(len(input))
	inStr := false
	esc := false
	for i := 0; i < len(input); i++ {
		c := input[i]
		if inStr {
			noComments.WriteByte(c)
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			noComments.WriteByte(c)
			continue
		}
		// Normalize ALL Unicode whitespace runes (unicode.IsSpace: U+00A0, U+1680, U+2000..U+200A,
		// U+2028, U+2029, U+202F, U+205F, U+3000, \v, \f) and mid-file BOM (U+FEFF) outside strings
		// to ASCII space/newline so VS Code jsonc-parser whitespace never desyncs encoding/json.Unmarshal.
		if c == '\v' || c == '\f' {
			noComments.WriteByte(' ')
			continue
		}
		if c >= 0x80 {
			r, sz := utf8.DecodeRune(input[i:])
			if r == '\u2028' || r == '\u2029' {
				noComments.WriteByte('\n')
				i += sz - 1
				continue
			}
			if r == '\uFEFF' || unicode.IsSpace(r) {
				noComments.WriteByte(' ')
				i += sz - 1
				continue
			}
		}
		if c == '/' && i+1 < len(input) {
			if input[i+1] == '/' {
				// Line comment: terminate on \n, bare \r (0x0D), or UTF-8 U+2028/U+2029 (VS Code jsonc-parser parity)
				i += 2
				for i < len(input) {
					if input[i] == '\n' || input[i] == '\r' {
						noComments.WriteByte('\n')
						break
					}
					if i+2 < len(input) && input[i] == 0xE2 && input[i+1] == 0x80 && (input[i+2] == 0xA8 || input[i+2] == 0xA9) {
						i += 2
						noComments.WriteByte('\n')
						break
					}
					i++
				}
				continue
			}
			if input[i+1] == '*' {
				i += 2
				closed := false
				for i+1 < len(input) {
					if input[i] == '*' && input[i+1] == '/' {
						i++
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, errors.New("unterminated JSONC block comment")
				}
				noComments.WriteByte(' ')
				continue
			}
		}
		noComments.WriteByte(c)
	}
	if inStr {
		return nil, errors.New("unterminated JSONC string literal")
	}

	src := noComments.Bytes()
	var out bytes.Buffer
	out.Grow(len(src))
	inStr = false
	esc = false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			out.WriteByte(c)
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r') {
				j++
			}
			if j < len(src) && (src[j] == '}' || src[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.Bytes(), nil
}

func decodeJSONUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) && !strings.Contains(s, `\U`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if i+5 < len(s) && s[i] == '\\' && (s[i+1] == 'u' || s[i+1] == 'U') {
			hexStr := s[i+2 : i+6]
			if v, err := strconv.ParseUint(hexStr, 16, 32); err == nil {
				b.WriteRune(rune(v))
				i += 5
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
