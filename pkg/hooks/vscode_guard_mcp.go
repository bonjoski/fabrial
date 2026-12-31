package hooks

import (
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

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
	if strings.ContainsRune(cmd, ':') && (runtime.GOOS != "windows" || !hookIsWinAbsPath(cmd)) {
		return fmt.Sprintf("untrusted drive-relative/colon executable %q", cmd)
	}
	hasSep := strings.ContainsAny(cmd, `/\`)
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(cmd), ".exe"))
	if base == "env" {
		return classifyHookMCPEnvWrapper(cmd, hasSep, args, depth, wsRoots)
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

func classifyHookMCPEnvWrapper(cmd string, hasSep bool, args []string, depth int, wsRoots []string) string {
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
				nextIdx, errMsg := parseHookMCPEnvShortFlags(a, idx)
				if errMsg != "" {
					return errMsg
				}
				idx = nextIdx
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

func parseHookMCPEnvShortFlags(flag string, idx int) (int, string) {
	consumedNext := false
	for i := 1; i < len(flag); i++ {
		switch flag[i] {
		case 'S':
			return idx, "env -S split-string shell wrapper"
		case 'P':
			return idx, "env -P custom PATH override"
		case 'u':
			if i == len(flag)-1 {
				consumedNext = true
			}
			i = len(flag)
		case 'i', '0', 'v':
		default:
			return idx, fmt.Sprintf("untrusted env flag %q", flag)
		}
	}
	if consumedNext {
		return idx + 2, ""
	}
	return idx + 1, ""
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
