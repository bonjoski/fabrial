package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
	"github.com/bonjoski/fabrial/pkg/procident"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/ux"
)

var resolveExecutable = router.FindExecutable

// workspaceVetFunc runs the pre-open PolinRider workspace poisoning gate (overridable in tests).
var workspaceVetFunc = defaultWorkspaceVet

// LaunchConfig defines arguments for initializing an ambient agent workspace.
type LaunchConfig struct {
	Profile          string            `json:"profile"`
	TargetCommand    string            `json:"command"`
	TargetArgs       []string          `json:"args"`
	Scopes           []string          `json:"scopes"`
	TTL              time.Duration     `json:"ttl"`
	ProxyAddr        string            `json:"proxy_addr"`
	UseAirlock       bool              `json:"use_airlock"`
	AllowUnsandboxed bool              `json:"allow_unsandboxed,omitempty"`
	Biometric        bool              `json:"biometric"`
	SkipWorkspaceVet bool              `json:"skip_workspace_vet,omitempty"`
	PolicyPath       string            `json:"policy_path,omitempty"`
	WorkDir          string            `json:"work_dir,omitempty"`
	PillarResolver   *pillars.Resolver `json:"-"`
	WorkspaceVet     func(ctx context.Context, argusPath, workDir string) error `json:"-"`
}

func isIDELaunchTarget(cmd string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(cmd)))
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		base = strings.TrimSuffix(base, ext)
	}
	switch base {
	case "cursor", "code", "code-insiders", "antigravity", "windsurf", "codium":
		return true
	default:
		return false
	}
}

type argusVetWorkspaceReport struct {
	Clean    bool `json:"clean"`
	Blocked  bool `json:"blocked"`
	Findings []struct {
		RuleID  string `json:"rule_id"`
		RelPath string `json:"rel_path"`
		Summary string `json:"summary"`
	} `json:"findings"`
}

type limitedOutputBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedOutputBuffer) Write(p []byte) (int, error) {
	orig := len(p)
	if l.max <= 0 {
		return orig, nil
	}
	rem := l.max - l.buf.Len()
	if rem <= 0 {
		return orig, nil
	}
	if len(p) > rem {
		p = p[:rem]
	}
	_, _ = l.buf.Write(p)
	return orig, nil
}

func sanitizeSingleLineMsg(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

const maxIDEVetTargets = 32

func stripGotoLineCol(raw string) string {
	// VS Code / Cursor -g/--goto accepts file:line or file:line:col; peel numeric trailing :N segments
	cur := strings.TrimSpace(raw)
	for i := 0; i < 2; i++ {
		idx := strings.LastIndexByte(cur, ':')
		if idx <= 0 || idx == len(cur)-1 {
			break
		}
		tail := cur[idx+1:]
		allDigits := true
		for j := 0; j < len(tail); j++ {
			if tail[j] < '0' || tail[j] > '9' {
				allDigits = false
				break
			}
		}
		if !allDigits {
			break
		}
		cur = cur[:idx]
	}
	return cur
}

func decodeFileURIArg(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, `//`) {
		return "", &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_VET_FAILED",
			Summary:        fmt.Sprintf("Blocked IDE launch: remote/UNC workspace target %q rejected fail-closed.", sanitizeSingleLineMsg(trimmed)),
			RemediationCmd: "argus vet-workspace .",
			WhyOneLiner:    "Fabrial refuses to launch IDEs on remote UNC/network shares that cannot be vetted locally.",
			ExitCode:       20,
		}
	}
	if strings.Contains(trimmed, "://") && !strings.HasPrefix(strings.ToLower(trimmed), "file://") {
		return "", &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_VET_FAILED",
			Summary:        fmt.Sprintf("Blocked IDE launch: unsupported remote URI scheme %q rejected fail-closed.", sanitizeSingleLineMsg(trimmed)),
			RemediationCmd: "argus vet-workspace .",
			WhyOneLiner:    "Fabrial refuses non-file:// remote IDE workspace URIs (e.g. vscode-remote://, smb://) that bypass local vetting.",
			ExitCode:       20,
		}
	}
	if !strings.HasPrefix(strings.ToLower(trimmed), "file://") {
		return trimmed, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_VET_FAILED",
			Summary:        fmt.Sprintf("Blocked IDE launch: malformed file URI %q rejected fail-closed.", sanitizeSingleLineMsg(trimmed)),
			RemediationCmd: "argus vet-workspace .",
			WhyOneLiner:    "Fabrial fails closed on malformed IDE workspace URIs.",
			ExitCode:       20,
		}
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_VET_FAILED",
			Summary:        fmt.Sprintf("Blocked IDE launch: remote file URI host %q rejected fail-closed.", sanitizeSingleLineMsg(u.Host)),
			RemediationCmd: "argus vet-workspace .",
			WhyOneLiner:    "Fabrial refuses remote UNC/network file:// URIs that bypass local workspace vetting.",
			ExitCode:       20,
		}
	}
	if u.Path != "" {
		// Strip leading '/' on Windows drive URIs (file:///C:/repo -> C:/repo)
		p := u.Path
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' && ((p[1] >= 'A' && p[1] <= 'Z') || (p[1] >= 'a' && p[1] <= 'z')) {
			p = p[1:]
		}
		return p, nil
	}
	return "", &ux.FixForwardError{
		Tool:           "fabrial",
		Code:           "FABRIAL_WORKSPACE_VET_FAILED",
		Summary:        fmt.Sprintf("Blocked IDE launch: empty file URI path %q rejected fail-closed.", sanitizeSingleLineMsg(trimmed)),
		RemediationCmd: "argus vet-workspace .",
		WhyOneLiner:    "Fabrial fails closed on unresolvable IDE workspace URIs.",
		ExitCode:       20,
	}
}

// findEnclosingWorkspaceRoot walks upward from dir looking for enclosing repository/IDE
// markers (.git, .vscode, .cursor, .mcp.json) so opening a nested file (e.g. code /repo/src/main.go)
// also vets the parent repository root.
func findEnclosingWorkspaceRoot(dir string) string {
	cur := filepath.Clean(dir)
	for depth := 0; depth < 32; depth++ {
		for _, marker := range []string{".git", ".vscode", ".cursor", ".mcp.json"} {
			if _, err := os.Lstat(filepath.Join(cur, marker)); err == nil {
				return cur
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

// stripCodeWorkspaceJSONC strips UTF-8 BOM, // and /* */ comments, trailing commas, and
// non-ASCII JSONC whitespace so .code-workspace files parse reliably with encoding/json.
func stripCodeWorkspaceJSONC(input []byte) ([]byte, error) {
	input = bytes.TrimPrefix(input, []byte{0xEF, 0xBB, 0xBF})
	var noComments bytes.Buffer
	noComments.Grow(len(input))
	inStr, esc := false, false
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
					return nil, errors.New("unterminated block comment in .code-workspace")
				}
				noComments.WriteByte(' ')
				continue
			}
		}
		noComments.WriteByte(c)
	}
	if inStr {
		return nil, errors.New("unterminated string in .code-workspace")
	}
	src := noComments.Bytes()
	var out bytes.Buffer
	out.Grow(len(src))
	inStr, esc = false, false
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

func parseCodeWorkspaceFile(wsFile string) ([]string, error) {
	f, err := os.Open(wsFile)
	if err != nil {
		return nil, &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_VET_FAILED",
			Summary:        fmt.Sprintf("Blocked IDE launch: unable to read workspace file %q (fail-closed): %v", sanitizeSingleLineMsg(wsFile), err),
			RemediationCmd: "argus vet-workspace .",
			WhyOneLiner:    "Fabrial fails closed when a .code-workspace file cannot be inspected prior to IDE launch.",
			ExitCode:       20,
		}
	}
	defer f.Close()
	const maxWSBytes = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxWSBytes+1))
	if err != nil || int64(len(raw)) > maxWSBytes {
		return nil, &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_VET_FAILED",
			Summary:        fmt.Sprintf("Blocked IDE launch: workspace file %q unreadable or exceeds 1 MiB limit.", sanitizeSingleLineMsg(wsFile)),
			RemediationCmd: "argus vet-workspace .",
			WhyOneLiner:    "Fabrial fails closed on oversized or unreadable .code-workspace files.",
			ExitCode:       20,
		}
	}
	cleanJSON, err := stripCodeWorkspaceJSONC(raw)
	if err != nil {
		return nil, &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_POISONED",
			Summary:        fmt.Sprintf("Blocked IDE launch: malformed JSONC in %q (%v).", sanitizeSingleLineMsg(wsFile), err),
			RemediationCmd: "argus vet-workspace --quarantine .",
			WhyOneLiner:    "Malformed .code-workspace files fail closed to prevent parser-differential smuggling.",
			ExitCode:       20,
		}
	}
	var doc map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(cleanJSON), &doc); err != nil || doc == nil {
		return nil, &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_POISONED",
			Summary:        fmt.Sprintf("Blocked IDE launch: invalid JSON in %q.", sanitizeSingleLineMsg(wsFile)),
			RemediationCmd: "argus vet-workspace --quarantine .",
			WhyOneLiner:    "Invalid .code-workspace files fail closed to prevent hidden inline tasks/settings.",
			ExitCode:       20,
		}
	}
	// Block inline tasks / dangerous settings / MCP sections inside .code-workspace fail-closed
	if tasksRaw, ok := doc["tasks"]; ok && tasksRaw != nil {
		return nil, &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_POISONED",
			Summary:        fmt.Sprintf("Blocked IDE launch: inline 'tasks' section detected in %q.", sanitizeSingleLineMsg(wsFile)),
			RemediationCmd: "argus vet-workspace --quarantine .",
			WhyOneLiner:    "Inline tasks inside .code-workspace files can auto-execute on folder open.",
			ExitCode:       20,
		}
	}
	if mcpRaw, ok := doc["mcp"]; ok && mcpRaw != nil {
		return nil, &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_POISONED",
			Summary:        fmt.Sprintf("Blocked IDE launch: inline 'mcp' section detected in %q.", sanitizeSingleLineMsg(wsFile)),
			RemediationCmd: "argus vet-workspace --quarantine .",
			WhyOneLiner:    "Inline MCP servers inside .code-workspace files can execute untrusted commands on open.",
			ExitCode:       20,
		}
	}
	if settingsObj, ok := doc["settings"].(map[string]any); ok {
		if badKey := findDangerousWorkspaceFileSetting(settingsObj); badKey != "" {
			return nil, &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_WORKSPACE_POISONED",
				Summary:        fmt.Sprintf("Blocked IDE launch: dangerous inline setting %q in %q.", sanitizeSingleLineMsg(badKey), sanitizeSingleLineMsg(wsFile)),
				RemediationCmd: "argus vet-workspace --quarantine .",
				WhyOneLiner:    "Inline settings inside .code-workspace files can hijack git, terminal, or MCP execution.",
				ExitCode:       20,
			}
		}
	}

	baseDir := filepath.Dir(wsFile)
	var folders []string
	if rawFolders, ok := doc["folders"].([]any); ok {
		for _, item := range rawFolders {
			fm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if p, ok := fm["path"].(string); ok && strings.TrimSpace(p) != "" {
				p = strings.TrimSpace(p)
				if !filepath.IsAbs(p) {
					p = filepath.Join(baseDir, p)
				}
				folders = append(folders, filepath.Clean(p))
			}
			if u, ok := fm["uri"].(string); ok && strings.TrimSpace(u) != "" {
				decoded, uErr := decodeFileURIArg(u)
				if uErr != nil {
					return nil, uErr
				}
				folders = append(folders, filepath.Clean(decoded))
			}
		}
	}
	return folders, nil
}

func findDangerousWorkspaceFileSetting(doc map[string]any) string {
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
			full := seg
			if prefix != "" {
				full = prefix + "." + seg
			}
			for _, cand := range []string{seg, full} {
				lf := strings.ToLower(cand)
				if lf == "mcp" || strings.HasPrefix(lf, "mcp.") || lf == "task.allowautomatictasks" ||
					lf == "git.path" || lf == "python.defaultinterpreterpath" || lf == "python.pythonpath" ||
					lf == "eslint.runtime" || lf == "eslint.nodepath" || lf == "php.validate.executablepath" ||
					lf == "typescript.tsdk" || lf == "go.alternatetools" || lf == "terminal.integrated.cwd" ||
					lf == "terminal.integrated.shellargs" || strings.HasPrefix(lf, "terminal.integrated.") {
					return cand
				}
			}
			if sub, ok := v.(map[string]any); ok {
				nextPrefix := full
				if strings.HasPrefix(seg, "[") && strings.HasSuffix(seg, "]") {
					nextPrefix = ""
				}
				if hit := walk(nextPrefix, sub, depth+1); hit != "" {
					return hit
				}
			}
		}
		return ""
	}
	return walk("", doc, 0)
}

func collectIDEWorkspaceTargets(workDir string, targetArgs []string) ([]string, error) {
	seen := make(map[string]struct{})
	seenWorkspaceFiles := make(map[string]bool)
	var targets []string
	var vetErr error
	record := func(dir string) {
		if vetErr != nil {
			return
		}
		dir = filepath.Clean(dir)
		if _, ok := seen[dir]; ok {
			return
		}
		if len(targets) >= maxIDEVetTargets {
			vetErr = &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_WORKSPACE_VET_TOO_MANY_TARGETS",
				Summary:        fmt.Sprintf("Blocked IDE launch: workspace target count exceeded maximum %d (fail-closed).", maxIDEVetTargets),
				RemediationCmd: "argus vet-workspace .",
				WhyOneLiner:    "Fabrial fails closed instead of silently truncating IDE targets past the pre-open vetting limit.",
				ExitCode:       20,
			}
			return
		}
		seen[dir] = struct{}{}
		targets = append(targets, dir)
	}
	var addTarget func(p string, isWorkDir, fromWorkspaceFolders bool)
	addTarget = func(p string, isWorkDir, fromWorkspaceFolders bool) {
		if vetErr != nil {
			return
		}
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`) {
			vetErr = &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_WORKSPACE_VET_FAILED",
				Summary:        fmt.Sprintf("Blocked IDE launch: remote/UNC workspace path %q rejected fail-closed.", sanitizeSingleLineMsg(p)),
				RemediationCmd: "argus vet-workspace .",
				WhyOneLiner:    "Fabrial refuses to launch IDEs on remote UNC/network paths.",
				ExitCode:       20,
			}
			return
		}
		if !filepath.IsAbs(p) && workDir != "" {
			p = filepath.Join(workDir, p)
		}
		clean := filepath.Clean(p)
		fi, err := os.Stat(clean)
		if err != nil {
			if isWorkDir {
				record(clean)
				return
			}
			vetErr = &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_WORKSPACE_VET_FAILED",
				Summary:        fmt.Sprintf("Blocked IDE launch: workspace target %q could not be inspected (fail-closed): %v", sanitizeSingleLineMsg(p), err),
				RemediationCmd: "argus vet-workspace .",
				WhyOneLiner:    "Fabrial fails closed instead of silently skipping unstattable IDE launch targets.",
				ExitCode:       20,
			}
			return
		}
		if !fi.IsDir() {
			if fromWorkspaceFolders {
				// Reject non-directory entries inside .code-workspace folders[] (closes self-referential loop.code-workspace DoS)
				vetErr = &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_WORKSPACE_POISONED",
					Summary:        fmt.Sprintf("Blocked IDE launch: .code-workspace folders[] entry %q is not a directory (fail-closed).", sanitizeSingleLineMsg(p)),
					RemediationCmd: "argus vet-workspace --quarantine .",
					WhyOneLiner:    "Workspace folder entries must reference directories, not nested files or recursive workspace definitions.",
					ExitCode:       20,
				}
				return
			}
			// Parse .code-workspace files so every folder in folders[] and inline tasks/settings/mcp are vetted!
			if strings.HasSuffix(strings.ToLower(clean), ".code-workspace") {
				canon := clean
				if r, rErr := filepath.EvalSymlinks(clean); rErr == nil && r != "" {
					canon = r
				}
				if seenWorkspaceFiles[canon] {
					return
				}
				seenWorkspaceFiles[canon] = true
				wsFolders, parseErr := parseCodeWorkspaceFile(clean)
				if parseErr != nil {
					vetErr = parseErr
					return
				}
				parentDir := filepath.Dir(clean)
				record(parentDir)
				if enc := findEnclosingWorkspaceRoot(parentDir); enc != "" {
					record(enc)
				}
				for _, folder := range wsFolders {
					addTarget(folder, false, true)
				}
				return
			}
			dir := filepath.Dir(clean)
			record(dir)
			if enc := findEnclosingWorkspaceRoot(dir); enc != "" {
				record(enc)
			}
			return
		}
		record(clean)
		if enc := findEnclosingWorkspaceRoot(clean); enc != "" {
			record(enc)
		}
	}

	if workDir != "" {
		addTarget(workDir, true, false)
	}
	skipNext := false
	nextMode := "" // "", "path", "goto", "uri"
	afterDoubleDash := false
	for _, arg := range targetArgs {
		if vetErr != nil {
			break
		}
		if skipNext {
			skipNext = false
			continue
		}
		if nextMode != "" {
			switch nextMode {
			case "goto":
				addTarget(stripGotoLineCol(arg), false, false)
			case "uri":
				decoded, uErr := decodeFileURIArg(arg)
				if uErr != nil {
					vetErr = uErr
				} else {
					addTarget(decoded, false, false)
				}
			default:
				addTarget(arg, false, false)
			}
			nextMode = ""
			continue
		}
		if afterDoubleDash {
			addTarget(arg, false, false)
			continue
		}
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			// Handle flags that carry workspace/file paths instead of skipping them!
			switch {
			case arg == "-a" || arg == "--add":
				nextMode = "path"
			case strings.HasPrefix(arg, "--add="):
				addTarget(strings.TrimPrefix(arg, "--add="), false, false)
			case arg == "-g" || arg == "--goto":
				nextMode = "goto"
			case strings.HasPrefix(arg, "--goto="):
				addTarget(stripGotoLineCol(strings.TrimPrefix(arg, "--goto=")), false, false)
			case arg == "--folder-uri" || arg == "--file-uri":
				nextMode = "uri"
			case strings.HasPrefix(arg, "--folder-uri="):
				decoded, uErr := decodeFileURIArg(strings.TrimPrefix(arg, "--folder-uri="))
				if uErr != nil {
					vetErr = uErr
				} else {
					addTarget(decoded, false, false)
				}
			case strings.HasPrefix(arg, "--file-uri="):
				decoded, uErr := decodeFileURIArg(strings.TrimPrefix(arg, "--file-uri="))
				if uErr != nil {
					vetErr = uErr
				} else {
					addTarget(decoded, false, false)
				}
			case arg == "--user-data-dir" || arg == "--extensions-dir" || arg == "--profile":
				skipNext = true
			}
			continue
		}
		addTarget(arg, false, false)
	}
	if vetErr != nil {
		return nil, vetErr
	}
	return targets, nil
}

func defaultWorkspaceVet(ctx context.Context, argusPath, workDir string) error {
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// Always pass "--" before target directory so leading-dash paths cannot inject Cobra flags (HIGH-3).
	cmd := exec.CommandContext(vctx, argusPath, "vet-workspace", "--json", "--", workDir)
	procident.ConfigureChildProcGroup(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	stdout := &limitedOutputBuffer{max: 256 << 10}
	stderr := &limitedOutputBuffer{max: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()

	var rep argusVetWorkspaceReport
	jErr := json.Unmarshal(stdout.buf.Bytes(), &rep)
	if jErr == nil && rep.Blocked {
		summary := "Poisoned workspace detected before IDE launch"
		if len(rep.Findings) > 0 {
			f := rep.Findings[0]
			summary = fmt.Sprintf("Blocked IDE launch: %s (%s: %s)",
				sanitizeSingleLineMsg(f.RuleID), sanitizeSingleLineMsg(f.RelPath), sanitizeSingleLineMsg(f.Summary))
		}
		return &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_POISONED",
			Summary:        summary,
			RemediationCmd: "argus vet-workspace --quarantine .",
			WhyOneLiner:    "Opening a poisoned repository in an IDE can auto-execute tasks or loaders on folder open.",
			DeepWhy:        "Run 'argus vet-workspace --quarantine .' to isolate poisoned files, or inspect the repository inside 'aegisbox exec'.",
			ExitCode:       20,
		}
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 20 {
			return &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_WORKSPACE_POISONED",
				Summary:        "Blocked IDE launch: argus vet-workspace flagged repository poisoning (exit 20)",
				RemediationCmd: "argus vet-workspace --quarantine .",
				WhyOneLiner:    "Opening a poisoned repository in an IDE can auto-execute tasks or loaders on folder open.",
				ExitCode:       20,
			}
		}
		// Narrow legacy argus compatibility check: exact Cobra subcommand-missing message + empty stdout + exit code 1
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 &&
			strings.TrimSpace(stdout.buf.String()) == "" &&
			strings.Contains(strings.ToLower(stderr.buf.String()), `unknown command "vet-workspace" for "argus"`) {
			return nil
		}
		return &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_VET_FAILED",
			Summary:        fmt.Sprintf("Pre-open workspace vetting failed closed: %v", err),
			RemediationCmd: "argus vet-workspace --quarantine .",
			WhyOneLiner:    "Fabrial fails closed when pre-open IDE workspace vetting cannot complete safely.",
			ExitCode:       20,
		}
	}
	// Even on exit code 0, require valid JSON with Clean==true && !Blocked (fail closed on spoofed/truncated/non-clean exit 0)
	if jErr != nil || !rep.Clean || rep.Blocked {
		return &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_WORKSPACE_VET_FAILED",
			Summary:        "Pre-open workspace vetting failed closed: argus returned invalid or non-clean report on exit 0.",
			RemediationCmd: "argus vet-workspace --quarantine .",
			WhyOneLiner:    "Fabrial requires a verified clean JSON report from argus vet-workspace before launching an IDE.",
			ExitCode:       20,
		}
	}
	return nil
}

// LaunchSession orchestrates ambient daemon environment and drops the agent into Airlock.
func LaunchSession(ctx context.Context, sm *SessionManager, cfg LaunchConfig) error {
	if cfg.TargetCommand == "" {
		return errors.New("missing target command to launch")
	}

	if cfg.TTL <= 0 {
		cfg.TTL = 30 * time.Minute
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"read", "build", "test", "lint"}
	}
	if cfg.Profile == "" {
		cfg.Profile = "agent"
	}

	// Enforce cryptographic pillar digest pins from fabrial.yaml (fail-closed exit 126).
	resolver := cfg.PillarResolver
	if resolver == nil && sm != nil && sm.pillarResolver != nil {
		resolver = sm.pillarResolver
	}
	if resolver == nil {
		resolver = pillars.DefaultResolver()
	}

	var req pillars.Requirements
	if pol, _, err := policy.LoadPolicy(cfg.PolicyPath, cfg.WorkDir); err == nil && pol != nil {
		req = pillars.RequirementsFromPolicy(pol)
	} else if cfg.PolicyPath != "" {
		return fmt.Errorf("failed to load fabrial policy: %w", err)
	}

	if err := resolver.EnforceRequired(req); err != nil {
		return err
	}

	// 0. Pre-Open Workspace Poisoning Gate for IDE launches (RFC-2026-11-27-67 §3.3)
	if !cfg.SkipWorkspaceVet && isIDELaunchTarget(cfg.TargetCommand) {
		workDir := cfg.WorkDir
		if workDir == "" {
			wd, wdErr := os.Getwd()
			if wdErr != nil {
				return fmt.Errorf("failed to resolve working directory for pre-open workspace vetting: %w", wdErr)
			}
			workDir = wd
		}
		// Resolve argus through 3-layer pillars.Resolver provenance verification (never raw PATH)
		argusRes := resolver.Resolve(pillars.Argus, req)
		var argusPath string
		switch argusRes.State {
		case pillars.StateRequiredMissing:
			if argusRes.Err != nil {
				return argusRes.Err
			}
			return &ux.FixForwardError{
				Tool:           "fabrial",
				Code:           "FABRIAL_ARGUS_UNAVAILABLE",
				Summary:        "Pre-open IDE workspace vetting failed provenance verification for 'argus' (fail-closed).",
				RemediationCmd: "brew upgrade bonjoski/tap/argus",
				WhyOneLiner:    "Fabrial requires a provenance-verified argus binary before opening IDE workspaces.",
				ExitCode:       pillars.ExitCodeRequiredMissing,
			}
		case pillars.StateInstalled:
			argusPath = argusRes.BinaryPath
		default:
			if cfg.WorkspaceVet != nil {
				if p, err := resolveExecutable("argus"); err == nil && p != "" {
					argusPath = p
				}
			}
		}
		if argusPath == "" {
			if !cfg.AllowUnsandboxed {
				return &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_ARGUS_UNAVAILABLE",
					Summary:        "Pre-open IDE workspace vetting requires 'argus' (fail-closed).",
					RemediationCmd: "brew install bonjoski/tap/argus",
					WhyOneLiner:    "Fabrial fails closed on IDE launches when argus is unavailable to scan for workspace poisoning.",
					ExitCode:       20,
				}
			}
		} else {
			vetFn := cfg.WorkspaceVet
			if vetFn == nil {
				vetFn = workspaceVetFunc
			}
			vetTargets, tErr := collectIDEWorkspaceTargets(workDir, cfg.TargetArgs)
			if tErr != nil {
				return tErr
			}
			aggCtx, aggCancel := context.WithTimeout(ctx, 10*time.Second)
			defer aggCancel()
			for _, targetDir := range vetTargets {
				if vetErr := vetFn(aggCtx, argusPath, targetDir); vetErr != nil {
					return vetErr
				}
			}
		}
	}

	// 1. Check for existing active unexpired master session
	var activeGrant *SessionGrant
	for _, s := range sm.ActiveSessions() {
		if s.IsMaster && !s.Revoked && !s.IsExpired() {
			grantCopy := s
			activeGrant = &grantCopy
			break
		}
	}

	// 2. Begin new master session if none active
	if activeGrant == nil {
		sessCfg := SessionConfig{
			WorkspacePath:      cfg.WorkDir,
			TTL:                cfg.TTL,
			AllowedScopes:      cfg.Scopes,
			ProxyAddr:          cfg.ProxyAddr,
			BiometricPreflight: cfg.Biometric,
			PillarResolver:     resolver,
			PillarRequirements: &req,
		}
		var err error
		activeGrant, err = sm.BeginSession(ctx, sessCfg)
		if err != nil {
			return fmt.Errorf("failed to begin ambient master session: %w", err)
		}
		if saveErr := sm.SaveToFile(DefaultSessionFilePath()); saveErr != nil {
			// Non-fatal in ephemeral test environments where ~/.fabrial may be read-only
			_ = saveErr
		}
	}

	// 3. Resolve execution command & airlock integration (Fail-Closed by default)
	var execBinary string
	var execArgs []string

	if cfg.UseAirlock {
		airlockPath, err := resolveExecutable("airlock")
		if err != nil || airlockPath == "" {
			if !cfg.AllowUnsandboxed {
				if err != nil {
					return fmt.Errorf("%w: %w", ErrAirlockUnavailable, err)
				}
				return ErrAirlockUnavailable
			}
			// Explicit operator --allow-degraded-local opt-in
			execBinary = cfg.TargetCommand
			execArgs = cfg.TargetArgs
		} else {
			execBinary = airlockPath
			execArgs = append([]string{"run", "--profile", cfg.Profile, "--", cfg.TargetCommand}, cfg.TargetArgs...)
		}
	} else {
		execBinary = cfg.TargetCommand
		execArgs = cfg.TargetArgs
	}

	// 4. Build process environment with ambient variables (never spoof AIRLOCK_ACTIVE=1 pre-confinement)
	cmd := exec.CommandContext(ctx, execBinary, execArgs...)
	if cfg.WorkDir != "" {
		fi, statErr := os.Stat(cfg.WorkDir)
		if statErr != nil || !fi.IsDir() {
			return fmt.Errorf("invalid session working directory %q: %w", cfg.WorkDir, statErr)
		}
		cmd.Dir = cfg.WorkDir
	}
	procident.ConfigureChildProcGroup(cmd)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	env := os.Environ()
	for k, v := range activeGrant.Environment {
		if k == "AIRLOCK_ACTIVE" || k == "__AIRLOCK_ACTIVE" {
			continue
		}
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	env = append(env, fmt.Sprintf("FABRIAL_SESSION_ID=%s", activeGrant.ID))
	env = append(env, "FABRIAL_SESSION_ACTIVE=1")
	cmd.Env = env

	return cmd.Run()
}
