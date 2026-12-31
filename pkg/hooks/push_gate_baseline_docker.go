package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// resolveBestContextDir resolves build context candidates strictly relative to baseDir (in.CWD),
// never relying on the hook process's CWD. Falls back to baseDir when positional args are
// compose service names or buildx bake targets rather than directories.
func resolveBestContextDir(pc *PushCommand, baseDir string) string {
	if len(pc.ContextCands) > 0 {
		// Prefer the last positional candidate that resolves to an existing directory under baseDir.
		for i := len(pc.ContextCands) - 1; i >= 0; i-- {
			cand := resolveContextDir(pc.ContextCands[i], baseDir)
			if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
				return cand
			}
		}
	}
	cand := resolveContextDir(pc.ContextDir, baseDir)
	if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
		return cand
	}
	if strings.TrimSpace(baseDir) != "" {
		return filepath.Clean(baseDir)
	}
	return cand
}

func resolveContextDir(ctxArg, baseDir string) string {
	if ctxArg == "" || ctxArg == "." {
		return baseDir
	}
	if filepath.IsAbs(ctxArg) {
		return filepath.Clean(ctxArg)
	}
	if baseDir != "" {
		return filepath.Clean(filepath.Join(baseDir, ctxArg))
	}
	return filepath.Clean(ctxArg)
}

func runBaselineDockerContextCheck(ctxDir, baseDir, dockerfilePath string, kind PushTargetKind) *Decision {
	absCtx, err := filepath.Abs(ctxDir)
	if err != nil {
		return nil
	}
	canonCtx, err := filepath.EvalSymlinks(absCtx)
	if err != nil {
		return nil
	}
	root, err := os.OpenRoot(canonCtx)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()

	hasBroadCopy := false
	dfPath, dfLabel, isSymlink := resolveBaselineDockerfile(canonCtx, baseDir, dockerfilePath)
	if isSymlink {
		return &Decision{
			Allow:          false,
			Code:           "FABRIAL_PUSH_GATE_SYMLINK_ESCAPE",
			Summary:        fmt.Sprintf("Blocked %s: Dockerfile %q is a symlink (fail-closed).", kind, sanitizeSingleLineText(dfLabel)),
			RemediationCmd: "Replace symlinked Dockerfile with a regular file.",
			Why:            "Symlinked Dockerfiles can escape build context confinement.",
			HardBlock:      true,
			ExitCode:       ExitCodePushSecretBlocked,
		}
	}
	if dfPath != "" {
		dfBytes, readErr := readBoundedRegularFile(dfPath, maxBaselineFileBytes)
		if readErr != nil {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_DOCKERFILE_LIMIT",
				Summary:        fmt.Sprintf("Blocked %s: Dockerfile %q exceeded safe baseline scan size or could not be read (fail-closed).", kind, sanitizeSingleLineText(dfLabel)),
				RemediationCmd: "Keep Dockerfile concise and free of embedded credentials.",
				Why:            "Oversized or unreadable Dockerfiles fail closed to prevent padding-based scanner bypasses.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
		ruleID, hint, broad := inspectBaselineDockerfile(string(dfBytes))
		clear(dfBytes)
		if ruleID != "" {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET",
				Summary:        fmt.Sprintf("Blocked %s: %s in %s (%s).", kind, ruleID, sanitizeSingleLineText(dfLabel), hint),
				RemediationCmd: "Replace Dockerfile ARG/ENV secrets with BuildKit `RUN --mount=type=secret,id=...` via `locksmith docker-build`.",
				Why:            "Dockerfile ARG/ENV credentials persist permanently in OCI image config.Env and history[].created_by.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
		hasBroadCopy = broad
	}

	var ignoreRules []baselineIgnoreRule
	if di, err := root.Lstat(".dockerignore"); err == nil {
		if di.Mode()&os.ModeSymlink != 0 && isEscapingSymlink(canonCtx, ".dockerignore") {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_SYMLINK_ESCAPE",
				Summary:        fmt.Sprintf("Blocked %s: .dockerignore symlink escapes Docker build context root.", kind),
				RemediationCmd: "Replace symlinked .dockerignore with a regular file.",
				Why:            "Escaping symlinks in Docker build contexts fail closed.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
		if di.Mode().IsRegular() {
			if rawDI, rErr := readBoundedRoot(root, ".dockerignore", 256<<10); rErr == nil {
				ignoreRules = parseBaselineIgnoreRules(string(rawDI))
				clear(rawDI)
			}
		}
	}

	entriesScanned := 0
	var walkErr error
	var blockDec *Decision

	var walk func(relDir string, depth int)
	walk = func(relDir string, depth int) {
		if blockDec != nil || walkErr != nil {
			return
		}
		if depth > maxBaselineWalkDepth {
			walkErr = fmt.Errorf("build context exceeded baseline directory depth limit (%d)", maxBaselineWalkDepth)
			return
		}
		openTarget := relDir
		if openTarget == "" {
			openTarget = "."
		}
		d, err := root.Open(openTarget)
		if err != nil {
			return
		}
		entries, err := d.ReadDir(-1)
		_ = d.Close()
		if err != nil {
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

		for _, entry := range entries {
			if blockDec != nil || walkErr != nil {
				return
			}
			name := entry.Name()
			rel := name
			if relDir != "" {
				rel = path.Join(relDir, name)
			}
			if rel == ".git" || rel == ".git/objects" || rel == ".git/logs" {
				continue
			}

			ignored := matchBaselineIgnore(rel, ignoreRules)
			lfi, lerr := root.Lstat(rel)
			if lerr != nil {
				continue
			}

			if lfi.Mode()&os.ModeSymlink != 0 {
				if ignored {
					continue
				}
				if isEscapingSymlink(canonCtx, rel) {
					blockDec = &Decision{
						Allow:          false,
						Code:           "FABRIAL_PUSH_GATE_SYMLINK_ESCAPE",
						Summary:        fmt.Sprintf("Blocked %s: symlink %q escapes Docker build context root.", kind, sanitizeSingleLineText(rel)),
						RemediationCmd: "Remove escaping symlinks or exclude them in .dockerignore.",
						Why:            "Symlinks pointing outside the build context can leak host credentials (e.g. ~/.aws/credentials).",
						HardBlock:      true,
						ExitCode:       ExitCodePushSecretBlocked,
					}
					return
				}
				continue
			}

			if lfi.IsDir() {
				if ignored && !hasNegatedBaselineIgnore(ignoreRules) {
					continue
				}
				walk(rel, depth+1)
				continue
			}

			if ignored || !lfi.Mode().IsRegular() {
				continue
			}

			entriesScanned++
			if entriesScanned > maxBaselineWalkEntries {
				walkErr = fmt.Errorf("build context exceeded baseline file limit (%d)", maxBaselineWalkEntries)
				return
			}

			if isBaselineSecretDotfile(rel) {
				if hasBroadCopy {
					blockDec = &Decision{
						Allow:          false,
						Code:           "FABRIAL_PUSH_GATE_MISSING_DOCKERIGNORE",
						Summary:        fmt.Sprintf("Blocked %s: Dockerfile uses broad COPY/ADD while unignored sensitive file %q exists in context.", kind, sanitizeSingleLineText(rel)),
						RemediationCmd: "Exclude .env, .env.*, *.pem, *.key, and .aws/ in .dockerignore before building or pushing.",
						Why:            "Broad COPY/ADD without excluding sensitive dotfiles in .dockerignore embeds credentials into pushed OCI image layers.",
						HardBlock:      true,
						ExitCode:       ExitCodePushSecretBlocked,
					}
					return
				}
				buf, rErr := readBoundedRoot(root, rel, maxBaselineFileBytes)
				if rErr != nil {
					blockDec = &Decision{
						Allow:          false,
						Code:           "FABRIAL_PUSH_GATE_SECRET_DETECTED",
						Summary:        fmt.Sprintf("Blocked %s: unignored sensitive file %q exceeded safe baseline scan size (fail-closed).", kind, sanitizeSingleLineText(rel)),
						RemediationCmd: "Exclude sensitive credential files in .dockerignore.",
						Why:            "Oversized unignored sensitive files fail closed to prevent padding-based scanner bypasses.",
						HardBlock:      true,
						ExitCode:       ExitCodePushSecretBlocked,
					}
					return
				}
				ruleID, hint := scanHighConfidencePrefixes(string(buf))
				clear(buf)
				if ruleID != "" {
					blockDec = &Decision{
						Allow:          false,
						Code:           "FABRIAL_PUSH_GATE_SECRET_DETECTED",
						Summary:        fmt.Sprintf("Blocked %s: %s detected in unignored context file %q (%s).", kind, ruleID, sanitizeSingleLineText(rel), hint),
						RemediationCmd: "Add credential files to .dockerignore and inject build secrets ephemerally with BuildKit --mount=type=secret.",
						Why:            "Unignored secret files in the Docker build context can be embedded in pushed container layers.",
						HardBlock:      true,
						ExitCode:       ExitCodePushSecretBlocked,
					}
					return
				}
			}
		}
	}

	walk("", 0)
	if blockDec != nil {
		return blockDec
	}
	if walkErr != nil {
		return &Decision{
			Allow:          false,
			Code:           "FABRIAL_PUSH_GATE_CONTEXT_LIMIT",
			Summary:        fmt.Sprintf("Blocked %s: %s (fail-closed).", kind, sanitizeSingleLineText(walkErr.Error())),
			RemediationCmd: "Add large/generated directories (node_modules, dist, .git) to .dockerignore so build context stays bounded.",
			Why:            "Unbounded build contexts fail closed so thousands of padding files or deep directories cannot hide secrets from pre-push scanning.",
			HardBlock:      true,
			ExitCode:       ExitCodePushSecretBlocked,
		}
	}
	return nil
}

func resolveBaselineDockerfile(canonCtx, baseDir, dockerfilePath string) (absPath string, label string, isSymlink bool) {
	var cand string
	if strings.TrimSpace(dockerfilePath) == "" {
		cand = filepath.Join(canonCtx, "Dockerfile")
		label = "Dockerfile"
	} else {
		label = dockerfilePath
		if filepath.IsAbs(dockerfilePath) {
			cand = filepath.Clean(dockerfilePath)
		} else {
			if baseDir != "" {
				c1 := filepath.Clean(filepath.Join(baseDir, dockerfilePath))
				if _, err := os.Lstat(c1); err == nil {
					cand = c1
				}
			}
			if cand == "" {
				cand = filepath.Clean(filepath.Join(canonCtx, dockerfilePath))
			}
		}
	}
	fi, err := os.Lstat(cand)
	if err != nil {
		return "", label, false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", label, true
	}
	if !fi.Mode().IsRegular() {
		return "", label, false
	}
	return cand, label, false
}

func inspectBaselineDockerfile(content string) (ruleID string, hint string, hasBroadCopy bool) {
	content = strings.TrimPrefix(content, "\uFEFF")
	// 1. Always scan full raw buffer first (catches heredocs & comments).
	if r, h := scanHighConfidencePrefixes(content); r != "" {
		return r, h, false
	}

	lines := strings.Split(content, "\n")
	escapeChar := `\`
	escapeSeen := false
	for _, raw := range lines {
		t := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if t == "" || !strings.HasPrefix(t, "#") {
			break
		}
		dir := strings.TrimSpace(strings.TrimPrefix(t, "#"))
		k, v, ok := strings.Cut(dir, "=")
		if !ok {
			break
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl != "escape" && kl != "syntax" && kl != "check" {
			break
		}
		if kl == "escape" && !escapeSeen {
			v = strings.TrimSpace(v)
			if v == "`" || v == `\` {
				escapeChar = v
				escapeSeen = true
			}
		}
	}

	var current strings.Builder
	inCont := false

	process := func(stmt string) (string, string, bool) {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" || strings.HasPrefix(stmt, "#") {
			return "", "", false
		}
		if r, h := scanHighConfidencePrefixes(stmt); r != "" {
			return r, h, false
		}
		fields := strings.Fields(stmt)
		if len(fields) == 0 {
			return "", "", false
		}
		kw := strings.ToUpper(fields[0])
		rest := strings.TrimSpace(stmt[len(fields[0]):])
		if kw == "ONBUILD" && rest != "" {
			inner := strings.Fields(rest)
			if len(inner) > 0 {
				kw = strings.ToUpper(inner[0])
				rest = strings.TrimSpace(rest[len(inner[0]):])
				fields = inner
			}
		}
		switch kw {
		case "ARG":
			for _, tok := range splitQuotedDockerfileTokens(rest, rune(escapeChar[0])) {
				k, v, _ := strings.Cut(tok, "=")
				if rePushSensitiveVarName.MatchString(strings.TrimSpace(k)) {
					return "DOCKER_ARG_SECRET", redactSecretPrefix(strings.Trim(v, `"'`)), false
				}
			}
		case "ENV":
			toks := splitQuotedDockerfileTokens(rest, rune(escapeChar[0]))
			if len(toks) >= 2 && !strings.Contains(toks[0], "=") {
				val := strings.Trim(strings.Join(toks[1:], " "), `"'`)
				if rePushSensitiveVarName.MatchString(toks[0]) && isHardcodedEnvSecretValue(val) {
					return "DOCKER_ENV_SECRET", redactSecretPrefix(val), false
				}
			} else {
				for _, tok := range toks {
					if k, v, ok := strings.Cut(tok, "="); ok {
						val := strings.Trim(v, `"'`)
						if rePushSensitiveVarName.MatchString(strings.TrimSpace(k)) && isHardcodedEnvSecretValue(val) {
							return "DOCKER_ENV_SECRET", redactSecretPrefix(val), false
						}
					}
				}
			}
		case "COPY", "ADD":
			if baselineIsBroadCopy(rest) {
				return "", "", true
			}
		}
		return "", "", false
	}

	for _, raw := range lines {
		noCR := strings.TrimSuffix(raw, "\r")
		t := strings.TrimSpace(noCR)
		if !inCont && (t == "" || strings.HasPrefix(t, "#")) {
			continue
		}
		if inCont && (t == "" || strings.HasPrefix(t, "#")) {
			continue
		}
		if strings.HasSuffix(t, escapeChar) {
			rawTrimRight := strings.TrimRight(noCR, " \t")
			piece := strings.TrimSuffix(rawTrimRight, escapeChar)
			if !inCont {
				piece = strings.TrimLeft(piece, " \t")
			}
			current.WriteString(piece)
			inCont = true
			continue
		}
		if inCont {
			current.WriteString(noCR)
		} else {
			current.WriteString(t)
		}
		r, h, broad := process(current.String())
		current.Reset()
		inCont = false
		if r != "" {
			return r, h, hasBroadCopy
		}
		if broad {
			hasBroadCopy = true
		}
	}
	if current.Len() > 0 {
		r, h, broad := process(current.String())
		if r != "" {
			return r, h, hasBroadCopy
		}
		if broad {
			hasBroadCopy = true
		}
	}
	return "", "", hasBroadCopy
}

func splitQuotedDockerfileTokens(s string, escapeRune rune) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	escaped := false
	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == escapeRune && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		if r == '"' || r == '\'' {
			quote = r
			continue
		}
		if r == ' ' || r == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func isHardcodedEnvSecretValue(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return false
	}
	if rePushStrictVarRef.MatchString(v) {
		return false
	}
	return true
}

func baselineIsBroadCopy(rest string) bool {
	trimmed := strings.TrimSpace(rest)
	for strings.HasPrefix(trimmed, "--") {
		sp := strings.IndexAny(trimmed, " \t")
		if sp == -1 {
			return false
		}
		flagTok := trimmed[:sp]
		if strings.HasPrefix(strings.ToLower(flagTok), "--from=") {
			return false
		}
		trimmed = strings.TrimSpace(trimmed[sp:])
	}

	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		var arr []string
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil && len(arr) >= 2 {
			for _, src := range arr[:len(arr)-1] {
				if isBroadCopySource(src) {
					return true
				}
			}
			return false
		}
		parts := strings.Split(strings.Trim(trimmed, "[]"), ",")
		if len(parts) < 2 {
			return false
		}
		for _, p := range parts[:len(parts)-1] {
			if isBroadCopySource(strings.Trim(strings.TrimSpace(p), `"'`)) {
				return true
			}
		}
		return false
	}

	pos := strings.Fields(trimmed)
	if len(pos) < 2 {
		return false
	}
	for _, src := range pos[:len(pos)-1] {
		if isBroadCopySource(src) {
			return true
		}
	}
	return false
}

func isBroadCopySource(src string) bool {
	s := strings.TrimSpace(src)
	if s == "" {
		return false
	}
	cleaned := path.Clean(s)
	switch cleaned {
	case ".", "/", "*", "**", "**/*":
		return true
	}
	return false
}
