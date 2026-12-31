package hooks

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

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
