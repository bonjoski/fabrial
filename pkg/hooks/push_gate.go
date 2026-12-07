package hooks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
)

// PushTargetKind identifies a container registry or git push operation intercepted
// by Fabrial's pre-push secret gate.
type PushTargetKind string

const (
	PushKindDockerImage PushTargetKind = "docker_image"
	PushKindBuildxPush  PushTargetKind = "buildx_push"
	PushKindPodmanImage PushTargetKind = "podman_image"
	PushKindORAS        PushTargetKind = "oras_push"
	PushKindSkopeo      PushTargetKind = "skopeo_copy"
	PushKindCrane       PushTargetKind = "crane_push"
	PushKindGit         PushTargetKind = "git_push"
)

const (
	// ExitCodePushSecretBlocked is the semantic fail-closed code recorded when the pre-push gate blocks a secret leak.
	ExitCodePushSecretBlocked = 20

	defaultExternalScannerTimeout = 15 * time.Second
	maxBaselineFileBytes          = 1 << 20  // 1 MiB cap per baseline file scan
	maxBaselineDiffStreamBytes    = 16 << 20 // 16 MiB streaming git diff scan cap
	maxExternalScannerOutBytes    = 2 << 20  // 2 MiB cap for external scanner JSON output
	maxBaselineWalkDepth          = 8
	maxBaselineWalkEntries        = 4096
)

// PushCommand captures the parsed metadata for an intercepted container or git push command.
type PushCommand struct {
	Kind           PushTargetKind
	ImageRef       string
	ContextDir     string
	ContextCands   []string // All positional build-context candidates (resolved against baseDir)
	DockerfilePath string
	GitChangeDir   string   // Optional -C path(s) (git chdir()s here BEFORE resolving relative --git-dir / --work-tree)
	GitWorkTree    string   // Optional --work-tree path
	GitDir         string   // Optional --git-dir path
	GitRefs        []string // Optional explicit branch/refspec args passed to `git push`
	GitAllRefs     bool     // True when --all/--branches/--mirror/--tags, `:`, or glob refspec is passed
	RawArgs        []string // Normalized tokenized command args for --build-arg inspection
}

type baselineSecretPattern struct {
	ruleID string
	re     *regexp.Regexp
}

var (
	baselineSecretPatterns = []baselineSecretPattern{
		{ruleID: "AWS_ACCESS_KEY_ID", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{ruleID: "GITHUB_PAT", re: regexp.MustCompile(`\b(?:gh[pousr]_[a-zA-Z0-9]{36,255}|github_pat_[a-zA-Z0-9_]{22,255})\b`)},
		{ruleID: "ANTHROPIC_API_KEY", re: regexp.MustCompile(`\bsk-ant-[a-zA-Z0-9_\-]{20,}\b`)},
		{ruleID: "OPENAI_API_KEY", re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)[a-zA-Z0-9_\-]{20,}\b`)},
		{ruleID: "GOOGLE_API_KEY", re: regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
		{ruleID: "PRIVATE_KEY", re: regexp.MustCompile(`-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|ED25519) )?PRIVATE KEY-----`)},
	}

	rePushSensitiveVarName = regexp.MustCompile(`(?i)(?:SECRET|TOKEN|PASS(?:WORD|WD)?|(?:^|[_-])PWD(?:$|[_-])|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH|CRED(?:ENTIAL)?|(?:^|[_-])PAT(?:$|[_-])|BEARER|JWT|COOKIE|DSN|DATABASE[_-]?URL|SIGNING[_-]?KEY)`)
	rePushStrictVarRef     = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$`)
	rePushURLCreds         = regexp.MustCompile(`(?i)\bhttps?://[^/\s:@]+(?::[^/\s@]{4,}|)@[^\s"']+`)
	reSafeOCIImageRef      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,511}$`)
)

// ParsePushCommand inspects an argument vector for container registry or git push
// invocations (`docker push`, `docker image push`, `docker buildx build --push`,
// `docker buildx bake --push`, `docker compose push|build --push`, `podman push`,
// `oras push|cp|attach`, `skopeo copy`, `crane push|cp`, `git push`).
//
// Returns (nil, false) on the fast path (<0.02ms, 0 subprocesses) for non-push commands.
func ParsePushCommand(args []string) (*PushCommand, bool) {
	if len(args) == 0 {
		return nil, false
	}
	if cmd, ok := parseDirectPushCommand(args); ok {
		return cmd, true
	}
	cands, _ := unwrapHookCommand(args, 0)
	for _, cand := range cands {
		if cmd, ok := parseDirectPushCommand(cand); ok {
			return cmd, true
		}
	}
	return nil, false
}

func parseDirectPushCommand(args []string) (*PushCommand, bool) {
	if len(args) < 2 {
		return nil, false
	}
	bin := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.TrimSpace(args[0])), ".exe"))
	var (
		pc *PushCommand
		ok bool
	)
	switch bin {
	case "docker", "docker.io", "nerdctl":
		pc, ok = parseDockerOrPodmanPush(args[1:], false)
	case "docker-compose":
		pc, ok = parseComposePush(args[1:])
	case "podman":
		pc, ok = parseDockerOrPodmanPush(args[1:], true)
	case "oras":
		pc, ok = parseOrasPush(args[1:])
	case "skopeo":
		pc, ok = parseSkopeoCopy(args[1:])
	case "crane":
		pc, ok = parseCranePush(args[1:])
	case "git":
		pc, ok = parseGitPush(args[1:])
	default:
		return nil, false
	}
	if ok && pc != nil {
		pc.RawArgs = args
	}
	return pc, ok
}

func findSubcommand(args []string, targets map[string]bool, flagTakesVal func(string) bool) (string, int, bool) {
	i := 0
	for i < len(args) {
		tok := args[i]
		if tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "-") {
			if !strings.Contains(tok, "=") && flagTakesVal != nil && flagTakesVal(tok) {
				i += 2
				continue
			}
			i++
			continue
		}
		low := strings.ToLower(tok)
		if targets[low] {
			return low, i, true
		}
		return "", -1, false
	}
	return "", -1, false
}

func parseComposePush(args []string) (*PushCommand, bool) {
	sub, idx, ok := findSubcommand(args, map[string]bool{"push": true, "build": true}, composeGlobalFlagTakesValue)
	if !ok {
		return nil, false
	}
	if sub == "push" {
		return &PushCommand{Kind: PushKindBuildxPush, ContextDir: "."}, true
	}
	// `docker compose build --push`
	return parseBuildWithPush(args[idx+1:])
}

func parseDockerOrPodmanPush(args []string, isPodman bool) (*PushCommand, bool) {
	kind := PushKindDockerImage
	if isPodman {
		kind = PushKindPodmanImage
	}

	sub, idx, ok := findSubcommand(args, map[string]bool{
		"push":     true,
		"image":    true,
		"manifest": true,
		"buildx":   true,
		"builder":  true,
		"build":    true,
		"compose":  true,
	}, dockerGlobalFlagTakesValue)
	if !ok {
		return nil, false
	}
	rest := args[idx+1:]

	switch sub {
	case "push":
		ref := firstPositionalArg(rest, dockerPushFlagTakesValue)
		return &PushCommand{Kind: kind, ImageRef: ref}, true

	case "image", "manifest":
		if _, pIdx, found := findSubcommand(rest, map[string]bool{"push": true}, dockerGlobalFlagTakesValue); found {
			ref := firstPositionalArg(rest[pIdx+1:], dockerPushFlagTakesValue)
			return &PushCommand{Kind: kind, ImageRef: ref}, true
		}
		return nil, false

	case "compose":
		return parseComposePush(rest)

	case "buildx", "builder":
		_, bIdx, found := findSubcommand(rest, map[string]bool{"build": true, "b": true, "bake": true}, dockerGlobalFlagTakesValue)
		if !found {
			return nil, false
		}
		return parseBuildWithPush(rest[bIdx+1:])

	case "build":
		return parseBuildWithPush(rest)
	}
	return nil, false
}

func parseBoolFlagVal(val string) bool {
	cleaned := strings.Trim(strings.TrimSpace(val), `"'`)
	b, err := strconv.ParseBool(cleaned)
	if err == nil {
		return b
	}
	switch strings.ToLower(cleaned) {
	case "yes", "on":
		return true
	}
	return false
}

func parseBuildWithPush(args []string) (*PushCommand, bool) {
	hasPush := false
	dockerfilePath := ""
	var imageRef string
	var positionals []string

	for i := 0; i < len(args); i++ {
		tok := args[i]
		switch {
		case tok == "--push":
			hasPush = true
		case strings.HasPrefix(tok, "--push="):
			if parseBoolFlagVal(strings.TrimPrefix(tok, "--push=")) {
				hasPush = true
			}
		case tok == "-f" || tok == "--file":
			if i+1 < len(args) {
				dockerfilePath = args[i+1]
				i++
			}
		case strings.HasPrefix(tok, "--file="):
			dockerfilePath = strings.TrimPrefix(tok, "--file=")
		case strings.HasPrefix(tok, "-f="):
			dockerfilePath = strings.TrimPrefix(tok, "-f=")
		case strings.HasPrefix(tok, "-f") && len(tok) > 2:
			dockerfilePath = tok[2:]
		case tok == "-t" || tok == "--tag":
			if i+1 < len(args) {
				if imageRef == "" {
					imageRef = args[i+1]
				}
				i++
			}
		case strings.HasPrefix(tok, "--tag="):
			if imageRef == "" {
				imageRef = strings.TrimPrefix(tok, "--tag=")
			}
		case strings.HasPrefix(tok, "-t="):
			if imageRef == "" {
				imageRef = strings.TrimPrefix(tok, "-t=")
			}
		case strings.HasPrefix(tok, "-t") && len(tok) > 2:
			if imageRef == "" {
				imageRef = tok[2:]
			}
		case tok == "-o" || tok == "--output":
			if i+1 < len(args) {
				if outputTargetsRegistry(args[i+1]) {
					hasPush = true
				}
				i++
			}
		case strings.HasPrefix(tok, "--output="):
			if outputTargetsRegistry(strings.TrimPrefix(tok, "--output=")) {
				hasPush = true
			}
		case strings.HasPrefix(tok, "-o="):
			if outputTargetsRegistry(strings.TrimPrefix(tok, "-o=")) {
				hasPush = true
			}
		case strings.HasPrefix(tok, "-o") && len(tok) > 2:
			if outputTargetsRegistry(tok[2:]) {
				hasPush = true
			}
		case tok == "--":
			positionals = append(positionals, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(tok, "-"):
			if !strings.Contains(tok, "=") && buildFlagTakesValue(tok) {
				i++
			}
		default:
			positionals = append(positionals, tok)
		}
	}

	if !hasPush {
		return nil, false
	}

	contextDir := "."
	if len(positionals) > 0 {
		contextDir = positionals[len(positionals)-1]
	}

	return &PushCommand{
		Kind:           PushKindBuildxPush,
		ImageRef:       imageRef,
		ContextDir:     contextDir,
		ContextCands:   positionals,
		DockerfilePath: dockerfilePath,
	}, true
}

// outputTargetsRegistry parses BuildKit CSV `--output` specs using encoding/csv
// so quoted forms like `type="registry"` and `type=image,push="true"` match identically to BuildKit.
func outputTargetsRegistry(spec string) bool {
	cr := csv.NewReader(strings.NewReader(spec))
	cr.LazyQuotes = true
	fields, err := cr.Read()
	if err != nil || len(fields) == 0 {
		fields = strings.Split(spec, ",")
	}
	for _, part := range fields {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		kl := strings.ToLower(strings.Trim(strings.TrimSpace(k), `"'`))
		vl := strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`))
		if kl == "type" && vl == "registry" {
			return true
		}
		if kl == "push" && parseBoolFlagVal(vl) {
			return true
		}
	}
	return false
}

func parseOrasPush(args []string) (*PushCommand, bool) {
	sub, idx, ok := findSubcommand(args, map[string]bool{"push": true, "cp": true, "copy": true, "attach": true, "blob": true}, genericPushFlagTakesValue)
	if !ok {
		return nil, false
	}
	rest := args[idx+1:]
	if sub == "blob" {
		if _, pIdx, found := findSubcommand(rest, map[string]bool{"push": true}, genericPushFlagTakesValue); found {
			ref := firstPositionalArg(rest[pIdx+1:], genericPushFlagTakesValue)
			return &PushCommand{Kind: PushKindORAS, ImageRef: ref}, true
		}
		return nil, false
	}
	ref := firstPositionalArg(rest, genericPushFlagTakesValue)
	return &PushCommand{Kind: PushKindORAS, ImageRef: ref}, true
}

func parseSkopeoCopy(args []string) (*PushCommand, bool) {
	_, idx, ok := findSubcommand(args, map[string]bool{"copy": true}, genericPushFlagTakesValue)
	if !ok {
		return nil, false
	}
	pos := allPositionalArgs(args[idx+1:], genericPushFlagTakesValue)
	ref := ""
	// Prefer a positional explicitly carrying a local skopeo transport prefix so an
	// unrecognized preceding flag value can never shadow the actual source image.
	for _, p := range pos {
		if stripped, hadPrefix := stripSkopeoTransportPrefix(p); hadPrefix {
			ref = stripped
			break
		}
	}
	if ref == "" && len(pos) > 0 {
		ref, _ = stripSkopeoTransportPrefix(pos[0])
	}
	return &PushCommand{Kind: PushKindSkopeo, ImageRef: ref}, true
}

func stripSkopeoTransportPrefix(s string) (string, bool) {
	for _, pfx := range []string{"docker-daemon:", "containers-storage:", "oci-archive:", "docker-archive:", "oci:"} {
		if strings.HasPrefix(s, pfx) {
			return strings.TrimPrefix(s, pfx), true
		}
	}
	return s, false
}

func parseCranePush(args []string) (*PushCommand, bool) {
	_, idx, ok := findSubcommand(args, map[string]bool{"push": true, "cp": true, "copy": true}, genericPushFlagTakesValue)
	if !ok {
		return nil, false
	}
	pos := allPositionalArgs(args[idx+1:], genericPushFlagTakesValue)
	ref := ""
	if len(pos) > 0 {
		ref = pos[0]
	}
	return &PushCommand{Kind: PushKindCrane, ImageRef: ref}, true
}

func parseGitPush(args []string) (*PushCommand, bool) {
	gitChangeDir := ""
	gitWorkTree := ""
	gitDir := ""
	pushIdx := -1
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			break
		}
		if tok == "-C" && i+1 < len(args) {
			gitChangeDir = joinGitDir(gitChangeDir, args[i+1])
			i++
			continue
		}
		if strings.HasPrefix(tok, "-C") && len(tok) > 2 {
			gitChangeDir = joinGitDir(gitChangeDir, tok[2:])
			continue
		}
		if tok == "--work-tree" && i+1 < len(args) {
			gitWorkTree = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(tok, "--work-tree=") {
			gitWorkTree = strings.TrimPrefix(tok, "--work-tree=")
			continue
		}
		if tok == "--git-dir" && i+1 < len(args) {
			gitDir = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(tok, "--git-dir=") {
			gitDir = strings.TrimPrefix(tok, "--git-dir=")
			continue
		}
		if !strings.HasPrefix(tok, "-") {
			if strings.ToLower(tok) == "push" {
				pushIdx = i
				break
			}
			return nil, false
		}
		if strings.HasPrefix(tok, "-") && !strings.Contains(tok, "=") && gitGlobalFlagTakesValue(tok) {
			i++
		}
	}
	if pushIdx == -1 {
		return nil, false
	}
	// Collect explicit refspecs and detect multi-ref flags (`--all`, `--branches`, `--mirror`, `--tags`).
	hasRepoFlag := false
	allRefs := false
	for _, a := range args[pushIdx+1:] {
		if a == "--" {
			break
		}
		if a == "--repo" || strings.HasPrefix(a, "--repo=") {
			hasRepoFlag = true
		}
		switch a {
		case "--all", "--branches", "--mirror", "--tags":
			allRefs = true
		}
	}
	pos := allPositionalArgs(args[pushIdx+1:], gitPushFlagTakesValue)
	var refs []string
	startRefIdx := 1
	if hasRepoFlag {
		startRefIdx = 0
	}
	if len(pos) > startRefIdx {
		for _, r := range pos[startRefIdx:] {
			trimmed := strings.TrimPrefix(strings.TrimSpace(r), "+")
			if trimmed == ":" {
				allRefs = true
				continue
			}
			src, _, _ := strings.Cut(trimmed, ":")
			src = strings.TrimSpace(src)
			if src != "" && !strings.HasPrefix(src, "-") {
				if strings.ContainsAny(src, "*?[") {
					allRefs = true
				} else {
					refs = append(refs, src)
				}
			}
		}
	}
	return &PushCommand{Kind: PushKindGit, GitChangeDir: gitChangeDir, GitWorkTree: gitWorkTree, GitDir: gitDir, GitRefs: refs, GitAllRefs: allRefs}, true
}

func joinGitDir(base, next string) string {
	if base == "" || filepath.IsAbs(next) {
		return next
	}
	return filepath.Join(base, next)
}

func dockerGlobalFlagTakesValue(f string) bool {
	switch f {
	case "-H", "--host", "--context", "--config", "-l", "--log-level",
		"--tlscacert", "--tlscert", "--tlskey", "-c", "--connection",
		"--url", "--root", "--runroot", "--storage-driver", "--storage-opt",
		"--identity", "--runtime", "--runtime-flag", "--tmpdir", "--cgroup-manager",
		"--events-backend", "--network-config-dir", "--builder", "-f", "--file", "--project-directory",
		"--hooks-dir", "--module", "--imagestore", "--cdi-spec-dir", "--volumepath":
		return true
	}
	return false
}

func composeGlobalFlagTakesValue(f string) bool {
	if dockerGlobalFlagTakesValue(f) {
		return true
	}
	switch f {
	case "-p", "--project-name", "--env-file", "--profile", "--ansi", "--progress", "--parallel":
		return true
	}
	return false
}

func dockerPushFlagTakesValue(f string) bool {
	switch f {
	case "--platform", "--creds", "--authfile", "--cert-dir", "--digestfile",
		"--format", "-f", "--sign-by", "--encryption-key", "--compression-format", "--compression-level":
		return true
	}
	return false
}

func buildFlagTakesValue(f string) bool {
	switch f {
	case "--build-arg", "--target", "--platform", "--secret", "--ssh", "--label",
		"--cache-from", "--cache-to", "--network", "--progress", "--provenance",
		"--sbom", "--builder", "--add-host", "--ulimit", "--memory", "-m",
		"--memory-swap", "--shm-size", "--cpus", "--cpu-shares", "--cpu-period",
		"--cpu-quota", "--cpuset-cpus", "--cpuset-mems", "--cgroup-parent",
		"--isolation", "--security-opt", "--build-context", "--metadata-file",
		"--iidfile", "--attest", "--annotation", "--allow", "--call",
		"--no-cache-filter", "--load-from", "--set", "--print":
		return true
	}
	return false
}

func genericPushFlagTakesValue(f string) bool {
	switch f {
	case "-u", "--username", "-p", "--password", "--registry-config", "--artifact-type",
		"--annotation", "--authfile", "--src-creds", "--dest-creds", "--platform",
		"--override-arch", "--override-os", "--format", "-f", "--tmpdir", "--policy",
		"--registries.d", "--sign-by", "--encryption-key", "--decryption-key",
		"--dest-username", "--dest-password", "--src-username", "--src-password",
		"--src-cert-dir", "--dest-cert-dir", "--src-authfile", "--dest-authfile",
		"--identity-token", "--config", "--src-registry-token", "--dest-registry-token":
		return true
	}
	return false
}

func gitGlobalFlagTakesValue(f string) bool {
	switch f {
	case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source":
		return true
	}
	return false
}

func gitPushFlagTakesValue(f string) bool {
	// Note: --force-with-lease and --signed are git OPTARG (`=`-only), NOT space-separated value flags.
	switch f {
	case "-o", "--push-option", "--receive-pack", "--exec", "--repo":
		return true
	}
	return false
}

func firstPositionalArg(args []string, flagTakesVal func(string) bool) string {
	pos := allPositionalArgs(args, flagTakesVal)
	if len(pos) == 0 {
		return ""
	}
	return pos[0]
}

func allPositionalArgs(args []string, flagTakesVal func(string) bool) []string {
	var out []string
	afterDoubleDash := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if afterDoubleDash {
			out = append(out, tok)
			continue
		}
		if tok == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if !strings.Contains(tok, "=") && flagTakesVal != nil && flagTakesVal(tok) {
				i++
			}
			continue
		}
		out = append(out, tok)
	}
	return out
}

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
			continue
		case "env":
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
					return unsafePushRedirectDecision(firstKind, "env --chdir/--split-string redirection is disallowed on push commands", "Invoke the push directly from the target working directory.")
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
						return unsafePushRedirectDecision(firstKind, "env -C/-S redirection is disallowed on push commands", "Invoke the push directly from the target working directory.")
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
			continue
		case "sudo", "doas":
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
					return unsafePushRedirectDecision(firstKind, "sudo/doas --chdir/--chroot redirection is disallowed on push commands", "Invoke the push directly from the target working directory.")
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
						return unsafePushRedirectDecision(firstKind, "sudo/doas -D/-R redirection is disallowed on push commands", "Invoke the push directly from the target working directory.")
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
			continue
		}
		break
	}
	return nil
}

// evaluatePrePushSecretGate executes the sub-8-second pre-push defense gate
// (RFC-2026-11-27-68).
func (e *DefaultEvaluator) evaluatePrePushSecretGate(ctx context.Context, in *NormalizedHookInput, normCmd string, segments [][]string, unwrapped [][]string) *Decision {
	// Fast path (<0.02ms): verify at least one unwrapped command is a push operation.
	var matched []*PushCommand
	hasGitPush := false
	for _, cand := range unwrapped {
		if pc, ok := parseDirectPushCommand(cand); ok {
			matched = append(matched, pc)
			if pc.Kind == PushKindGit {
				hasGitPush = true
			}
		}
	}
	if len(matched) == 0 {
		return nil
	}
	firstKind := matched[0].Kind

	// Default-deny: reject raw OR dequoted GIT_* env overrides, cd/pushd/popd/builtin,
	// and env/sudo chdir flags across all top-level and nested shell segments.
	if hasGitPush && reGitEnvOverride.MatchString(normCmd) {
		return unsafePushRedirectDecision(
			PushKindGit,
			"GIT_DIR/GIT_WORK_TREE/GIT_COMMON_DIR/GIT_INDEX_FILE environment override is disallowed on push commands",
			"Use explicit 'git -C <repo> push' instead of GIT_* environment overrides.",
		)
	}
	segBudget := 0
	allSegs, depthExceeded := collectRecursiveShellSegments(segments, 0, &segBudget)
	if depthExceeded {
		return unsafePushRedirectDecision(
			firstKind,
			"nested shell wrapper depth exceeded safe analysis limit on push command",
			"Invoke the push command directly without deeply nested shell wrappers.",
		)
	}
	for _, seg := range allSegs {
		if dec := inspectSegmentForUnsafeRedirects(seg, firstKind, hasGitPush); dec != nil {
			return dec
		}
	}

	worktree := e.resolveWorktreeRoot(in.CWD)
	baseDir := worktree
	if strings.TrimSpace(in.CWD) != "" {
		baseDir = in.CWD
	}

	// 1. Always run zero-dependency public baseline across every matched push command,
	//    AND inspect --build-arg smuggling across ALL compound unwrapped segments
	//    (catches `docker build --build-arg "AWS_SECRET_ACCESS_KEY=..." ./sub && docker push app:v1`).
	for _, cand := range unwrapped {
		if dec := inspectTokenizedBuildArgs(firstKind, cand); dec != nil {
			return dec
		}
	}
	for _, pc := range matched {
		if dec := runPublicBaselinePushGate(ctx, pc, baseDir, normCmd); dec != nil {
			return dec
		}
	}

	// 2. Load optional fabrial.yaml push_gate external scanner policy.
	pol := e.PushGatePolicy
	if pol == nil {
		loaded, _, err := policy.LoadPolicy("", worktree)
		if err != nil {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_POLICY_INVALID",
				Summary:        "Blocked push: fabrial.yaml push_gate configuration is invalid (fail-closed).",
				RemediationCmd: "fabrial policy validate",
				Why:            "Pre-push secret gates fail closed when workspace policy cannot be parsed safely.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
		pol = loaded
	}

	if pol == nil || pol.PushGate == nil || strings.TrimSpace(pol.PushGate.Scanner) == "" {
		return nil
	}

	scannerName := strings.ToLower(strings.TrimSpace(pol.PushGate.Scanner))
	if err := policy.ValidateToolName(scannerName); err != nil {
		return &Decision{
			Allow:          false,
			Code:           "FABRIAL_PUSH_GATE_POLICY_INVALID",
			Summary:        "Blocked push: invalid external push_gate.scanner name in fabrial.yaml.",
			RemediationCmd: "fabrial policy validate",
			Why:            "External scanner identifiers must be simple lowercase tool names without path separators.",
			HardBlock:      true,
			ExitCode:       ExitCodePushSecretBlocked,
		}
	}

	resolver := e.PushGateResolver
	if resolver == nil {
		resolver = pillars.DefaultResolver()
	}

	reqs := pillars.RequirementsFromPolicy(pol)
	res := resolver.Resolve(pillars.Pillar(scannerName), reqs)

	switch res.State {
	case pillars.StateRequiredMissing:
		return requiredMissingPushDecision(scannerName, res.Err)
	case pillars.StateAbsent:
		if pol.PushGate.Required {
			return requiredMissingPushDecision(scannerName, pillars.NewRequiredMissingError(pillars.Pillar(scannerName), "push_gate.required=true in fabrial.yaml"))
		}
		return nil
	case pillars.StateInstalled:
		if _, isKnown := pillars.KnownBinaryIdentity(scannerName); !isKnown {
			trustStorePath := resolver.TrustStorePath
			if trustStorePath == "" && !resolver.DisableTrustStore {
				trustStorePath = pillars.DefaultTrustStorePath()
			}
			if _, pinErr := pillars.VerifyUserTrustStorePin(scannerName, res.BinaryPath, trustStorePath); pinErr != nil {
				if pol.PushGate.Required || reqs.HasPolicyPin(pillars.Pillar(scannerName)) {
					return requiredMissingPushDecision(scannerName, pinErr)
				}
				return nil
			}
		}

		timeout := defaultExternalScannerTimeout
		if strings.TrimSpace(pol.PushGate.Timeout) != "" {
			if d, err := time.ParseDuration(strings.TrimSpace(pol.PushGate.Timeout)); err == nil && d > 0 && d <= 60*time.Second {
				timeout = d
			}
		}
		for _, pc := range matched {
			if dec := invokeExternalPushScanner(ctx, res.BinaryPath, scannerName, pc, baseDir, timeout); dec != nil {
				return dec
			}
		}
	}

	return nil
}

func requiredMissingPushDecision(scannerName string, err error) *Decision {
	detail := "required external pre-push scanner is missing or failed provenance verification"
	if err != nil {
		detail = sanitizeSingleLineText(err.Error())
	}
	return &Decision{
		Allow:          false,
		Code:           "FABRIAL_PILLAR_REQUIRED_MISSING",
		Summary:        fmt.Sprintf("Blocked push: required scanner %q unavailable (%s).", scannerName, detail),
		RemediationCmd: fmt.Sprintf("fabrial trust external %s", scannerName),
		Why:            "Workspace policy requires this pre-push secret scanner to be cryptographically pinned in your local trust store.",
		HardBlock:      true,
		ExitCode:       pillars.ExitCodeRequiredMissing,
	}
}

func runPublicBaselinePushGate(ctx context.Context, pc *PushCommand, baseDir string, normCommand string) *Decision {
	// Inspect both normalized command string and shell-dequoted tokenized args!
	for _, txt := range append([]string{normCommand}, pc.RawArgs...) {
		if ruleID, hint := scanHighConfidencePrefixes(txt); ruleID != "" {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_SECRET_DETECTED",
				Summary:        fmt.Sprintf("Blocked %s: %s detected in push command arguments (%s).", pc.Kind, ruleID, hint),
				RemediationCmd: "Use ephemeral BuildKit --mount=type=secret (locksmith docker-build) or credential helpers instead of inline secrets.",
				Why:            "Secrets embedded in push commands or build arguments persist in shell history and OCI config history.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
		if rePushURLCreds.MatchString(txt) {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_SECRET_DETECTED",
				Summary:        fmt.Sprintf("Blocked %s: embedded URL credential detected in push command (****).", pc.Kind),
				RemediationCmd: "Configure git/registry credential helpers instead of embedding tokens in URLs.",
				Why:            "Embedded URL tokens leak into process arguments, logs, and remote configs.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
	}

	// Inspect shell-tokenized --build-arg arguments directly (handles quoted `--build-arg "AWS_SECRET_ACCESS_KEY=..."` cleanly!).
	if dec := inspectTokenizedBuildArgs(pc.Kind, pc.RawArgs); dec != nil {
		return dec
	}

	if pc.Kind == PushKindGit {
		return runBaselineGitPushCheck(ctx, baseDir, pc.GitChangeDir, pc.GitWorkTree, pc.GitDir, pc.GitRefs, pc.GitAllRefs)
	}

	ctxDir := resolveBestContextDir(pc, baseDir)
	if strings.TrimSpace(ctxDir) == "" {
		return nil
	}
	return runBaselineDockerContextCheck(ctxDir, baseDir, pc.DockerfilePath, pc.Kind)
}

func inspectTokenizedBuildArgs(kind PushTargetKind, args []string) *Decision {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		var spec string
		switch {
		case tok == "--build-arg" && i+1 < len(args):
			spec = args[i+1]
			i++
		case strings.HasPrefix(tok, "--build-arg="):
			spec = strings.TrimPrefix(tok, "--build-arg=")
		default:
			continue
		}
		spec = strings.Trim(strings.TrimSpace(spec), `"'`)
		k, v, hasVal := strings.Cut(spec, "=")
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if rePushSensitiveVarName.MatchString(k) && (!hasVal || v != "") {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET",
				Summary:        fmt.Sprintf("Blocked %s: sensitive --build-arg %q detected (%s).", kind, sanitizeSingleLineText(k), redactSecretPrefix(v)),
				RemediationCmd: "Replace --build-arg credentials with BuildKit --mount=type=secret via `locksmith docker-build`.",
				Why:            "Build arguments persist verbatim in OCI image history[].created_by.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}
		}
	}
	return nil
}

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

// resolveGitTargetPaths mirrors Git's exact flag precedence: `-C` changes directory FIRST,
// and relative `--work-tree` and `--git-dir` are resolved relative to the post-`-C` directory.
func resolveGitTargetPaths(baseDir, gitChangeDir, gitWorkTree, gitDirArg string) (gitCWD, resolvedWorkTree, resolvedGitDir string) {
	gitCWD = baseDir
	if strings.TrimSpace(gitChangeDir) != "" {
		gitCWD = joinGitDir(baseDir, gitChangeDir)
	}
	if gitCWD != "" {
		gitCWD = filepath.Clean(gitCWD)
	}
	if strings.TrimSpace(gitWorkTree) != "" {
		resolvedWorkTree = filepath.Clean(joinGitDir(gitCWD, gitWorkTree))
	}
	if strings.TrimSpace(gitDirArg) != "" {
		resolvedGitDir = filepath.Clean(joinGitDir(gitCWD, gitDirArg))
	}
	return gitCWD, resolvedWorkTree, resolvedGitDir
}

func cleanGitSubprocessEnv(extraGitDir string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		k, _, _ := strings.Cut(entry, "=")
		if isGitOverrideEnvKey(k) {
			continue
		}
		out = append(out, entry)
	}
	if extraGitDir != "" {
		out = append(out, "GIT_DIR="+extraGitDir)
	}
	return out
}

func resolveGitRepoDir(ctx context.Context, gitChangeDir, gitWorkTree, gitDirArg, baseDir string) string {
	// In real Git, `--work-tree` NEVER changes `.git` discovery: Git always discovers
	// `.git` from `--git-dir` (if set) or CWD/`-C` (`gitCWD`).
	gitCWD, _, resolvedGitDir := resolveGitTargetPaths(baseDir, gitChangeDir, gitWorkTree, gitDirArg)
	if resolvedGitDir != "" {
		if filepath.Base(resolvedGitDir) == ".git" {
			return filepath.Dir(resolvedGitDir)
		}
		return resolvedGitDir
	}
	if strings.TrimSpace(gitCWD) == "" {
		return ""
	}
	absTarget, err := filepath.Abs(gitCWD)
	if err != nil {
		return ""
	}
	if gitBin, err := exec.LookPath("git"); err == nil {
		gctx, cancel := context.WithTimeout(ctx, 1*time.Second)
		defer cancel()
		gargs := []string{"-C", absTarget, "rev-parse", "--show-toplevel"}
		cmd := exec.CommandContext(gctx, gitBin, gargs...)
		cmd.Env = cleanGitSubprocessEnv("")
		configureIsolatedSubprocess(cmd)
		var out bytes.Buffer
		cmd.Stdout = &boundedWriter{buf: &out, max: 4096}
		if cmd.Run() == nil {
			if top := strings.TrimSpace(out.String()); top != "" {
				return top
			}
		}
	}
	return absTarget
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

func readBoundedRegularFile(filePath string, maxBytes int64) ([]byte, error) {
	parentDir := filepath.Dir(filePath)
	baseName := filepath.Base(filePath)
	parentRoot, err := os.OpenRoot(parentDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parentRoot.Close() }()
	return readBoundedRoot(parentRoot, baseName, maxBytes)
}

func statExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func isBareGitRepoDir(dir string) bool {
	return statExists(filepath.Join(dir, "HEAD")) &&
		statExists(filepath.Join(dir, "objects")) &&
		statExists(filepath.Join(dir, "refs"))
}

func isInsideGitRepo(ctx context.Context, gitBin, dir string) bool {
	gctx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	cmd := exec.CommandContext(gctx, gitBin, "-C", dir, "rev-parse", "--git-dir")
	cmd.Env = cleanGitSubprocessEnv("")
	configureIsolatedSubprocess(cmd)
	return cmd.Run() == nil
}

func runBaselineGitPushCheck(ctx context.Context, baseDir, gitChangeDir, gitWorkTree, gitDirArg string, explicitRefs []string, scanAllRefs bool) *Decision {
	gitCWD, resolvedWorkTree, resolvedGitDir := resolveGitTargetPaths(baseDir, gitChangeDir, gitWorkTree, gitDirArg)
	if strings.TrimSpace(gitCWD) == "" && strings.TrimSpace(resolvedWorkTree) == "" && strings.TrimSpace(resolvedGitDir) == "" {
		return nil
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return nil
	}

	// Bound total baseline git-scan latency across all checks under a single shared deadline.
	gitCtx, gitCancel := context.WithTimeout(ctx, 4*time.Second)
	defer gitCancel()

	var baseGitArgs []string
	if resolvedGitDir != "" {
		if _, statErr := os.Stat(resolvedGitDir); statErr != nil {
			return invalidPushTargetDecision(PushKindGit, "baseline")
		}
		if resolvedWorkTree != "" {
			if absWT, aErr := filepath.Abs(resolvedWorkTree); aErr == nil {
				baseGitArgs = append(baseGitArgs, "--work-tree", absWT)
			}
		}
		baseGitArgs = append(baseGitArgs, "--git-dir", resolvedGitDir)
	} else {
		// In real Git, `--work-tree` never redirects `.git` discovery; always discover `.git` from gitCWD.
		if gitCWD == "" {
			return nil
		}
		absDir, aErr := filepath.Abs(gitCWD)
		if aErr != nil {
			return nil
		}
		if !statExists(filepath.Join(absDir, ".git")) && !isBareGitRepoDir(absDir) {
			// Support worktrees, submodules, and bare git repositories (including subdirs inside them).
			topDir := resolveGitRepoDir(gitCtx, gitChangeDir, "", "", baseDir)
			if topDir != "" && (statExists(filepath.Join(topDir, ".git")) || isBareGitRepoDir(topDir)) {
				absDir = topDir
			} else if !isInsideGitRepo(gitCtx, gitBin, absDir) {
				return nil
			}
		}
		baseGitArgs = append(baseGitArgs, "-C", absDir)
	}
	baseGitArgs = append(baseGitArgs, "-c", "core.fsmonitor=false")

	checkStream := func(extraArgs []string) (*Decision, bool) {
		args := append(append([]string(nil), baseGitArgs...), extraArgs...)
		ruleID, hint, truncated, ok := streamScanGitDiffForSecrets(gitCtx, gitBin, args)
		if ruleID != "" {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_SECRET_DETECTED",
				Summary:        fmt.Sprintf("Blocked git_push: %s detected in unpushed/staged git diff (%s).", ruleID, hint),
				RemediationCmd: "Remove the secret from staged changes or amend/squash unpushed commits before pushing.",
				Why:            "Automated scanners harvest credentials from pushed git commits in seconds.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}, true
		}
		if truncated {
			return &Decision{
				Allow:          false,
				Code:           "FABRIAL_PUSH_GATE_DIFF_LIMIT",
				Summary:        "Blocked git_push: unpushed/staged git diff exceeded safe 16 MiB streaming scan cap (fail-closed).",
				RemediationCmd: "Push smaller commits or scan large changesets explicitly with an external scanner before pushing.",
				Why:            "Oversized git diffs fail closed so multi-megabyte padding files cannot hide credentials from pre-push scanning.",
				HardBlock:      true,
				ExitCode:       ExitCodePushSecretBlocked,
			}, true
		}
		return nil, ok
	}

	// 1. Scan unpushed commits on HEAD (`@{u}..HEAD`, fallback last 10 commits when no upstream),
	//    passing `--cc` so merge commits with conflict-resolution or injected secrets are scanned!
	if dec, ok := checkStream([]string{"log", "@{u}..HEAD", "-p", "--cc", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"}); dec != nil {
		return dec
	} else if !ok {
		if dec2, _ := checkStream([]string{"log", "-n", "10", "-p", "--cc", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"}); dec2 != nil {
			return dec2
		}
	}

	// 2. Scan deduplicated explicit refspecs per-ref with `--not --remotes` (prevents chronological
	//    starvation of older branches under multi-ref pushes, capped at 8 refs under the shared 4s deadline).
	var uniqueRefs []string
	seenRef := make(map[string]struct{}, len(explicitRefs))
	for _, r := range explicitRefs {
		if _, dup := seenRef[r]; !dup {
			seenRef[r] = struct{}{}
			uniqueRefs = append(uniqueRefs, r)
		}
	}
	if len(uniqueRefs) > 8 {
		return unsafePushRedirectDecision(
			PushKindGit,
			fmt.Sprintf("pushing %d explicit refspecs in one command exceeds safe per-ref baseline scan cap (max 8)", len(uniqueRefs)),
			"Push at most 8 explicit refspecs per command or use 'git push --all'.",
		)
	}
	for _, ref := range uniqueRefs {
		if dec, ok := checkStream([]string{"log", "-n", "10", ref, "--not", "--remotes", "-p", "--cc", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"}); dec != nil {
			return dec
		} else if !ok {
			if dec2, _ := checkStream([]string{"log", "-n", "10", ref, "-p", "--cc", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"}); dec2 != nil {
				return dec2
			}
		}
	}

	// 3. When --all/--branches/--mirror/--tags, bare `:`, or glob refspec triggers,
	//    scan all local unpushed refs in one bounded call.
	if scanAllRefs {
		if dec, ok := checkStream([]string{"log", "--all", "--not", "--remotes", "-n", "50", "-p", "--cc", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"}); dec != nil {
			return dec
		} else if !ok {
			if dec2, _ := checkStream([]string{"log", "--all", "-n", "20", "-p", "--cc", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"}); dec2 != nil {
				return dec2
			}
		}
	}

	// 4. Scan staged index (`git diff --cached`)
	if dec, _ := checkStream([]string{"diff", "--cached", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "-U0"}); dec != nil {
		return dec
	}

	return nil
}

// streamScanGitDiffForSecrets streams git diff/log output bounded by io.LimitReader
// (zero unbounded single-line allocation, zero pipe deadlock), cancelling immediately on
// first secret hit and failing closed on cap breach OR timeout!
func streamScanGitDiffForSecrets(ctx context.Context, gitBin string, args []string) (ruleID string, hint string, truncated bool, ok bool) {
	gctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	if errors.Is(gctx.Err(), context.DeadlineExceeded) {
		return "", "", true, true
	}
	cmd := exec.CommandContext(gctx, gitBin, args...)
	cmd.Env = cleanGitSubprocessEnv("")
	configureIsolatedSubprocess(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		if errors.Is(gctx.Err(), context.DeadlineExceeded) {
			return "", "", true, true
		}
		return "", "", false, false
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(gctx.Err(), context.DeadlineExceeded) {
			return "", "", true, true
		}
		return "", "", false, false
	}

	// Bound reader BEFORE bufio.Reader.ReadBytes so a single newline-free 100 MiB line
	// can never allocate more than maxBaselineDiffStreamBytes+1 bytes!
	lr := io.LimitReader(stdout, maxBaselineDiffStreamBytes+1)
	br := bufio.NewReaderSize(lr, 64*1024)
	var totalBytes int64
	for {
		lineBytes, readErr := br.ReadBytes('\n')
		if len(lineBytes) > 0 {
			totalBytes += int64(len(lineBytes))
			if totalBytes > maxBaselineDiffStreamBytes {
				clear(lineBytes)
				cancel()
				_ = stdout.Close()
				_ = cmd.Wait()
				return "", "", true, true
			}
			if lineBytes[0] == '+' && !bytes.HasPrefix(lineBytes, []byte("+++ b/")) && !bytes.HasPrefix(lineBytes, []byte("+++ /dev/null")) {
				r, h := scanHighConfidencePrefixes(string(lineBytes[1:]))
				clear(lineBytes)
				if r != "" {
					cancel()
					_ = stdout.Close()
					_ = cmd.Wait()
					return r, h, false, true
				}
			} else {
				clear(lineBytes)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			timedOut := errors.Is(gctx.Err(), context.DeadlineExceeded)
			cancel()
			_ = stdout.Close()
			_ = cmd.Wait()
			if timedOut {
				return "", "", true, true
			}
			return "", "", false, false
		}
	}

	waitErr := cmd.Wait()
	if waitErr != nil {
		if errors.Is(gctx.Err(), context.DeadlineExceeded) {
			return "", "", true, true
		}
		return "", "", false, false
	}
	return "", "", false, true
}

type externalScannerFinding struct {
	RuleID             string `json:"rule_id"`
	Path               string `json:"path"`
	Redacted           string `json:"redacted"`
	ShadowedByWhiteout bool   `json:"shadowed_by_whiteout"`
}

type externalScannerReport struct {
	Clean    bool                     `json:"clean"`
	Blocked  bool                     `json:"blocked"`
	Findings []externalScannerFinding `json:"findings"`
	Error    string                   `json:"error"`
}

func validateSafeFSArg(p string) (string, error) {
	if strings.ContainsAny(p, "\x00\r\n") {
		return "", errors.New("path contains control characters")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(abs, "-") {
		return "", errors.New("path starts with '-'")
	}
	return abs, nil
}

func invokeExternalPushScanner(ctx context.Context, binPath, scannerName string, pc *PushCommand, baseDir string, timeout time.Duration) *Decision {
	var args []string
	switch pc.Kind {
	case PushKindBuildxPush:
		ctxDir := resolveBestContextDir(pc, baseDir)
		if ctxDir == "" {
			ctxDir = "."
		}
		safeCtx, err := validateSafeFSArg(ctxDir)
		if err != nil {
			return invalidPushTargetDecision(pc.Kind, scannerName)
		}
		args = []string{"scan", "--docker-context", safeCtx, "--json"}
		if strings.TrimSpace(pc.DockerfilePath) != "" {
			dfArg := pc.DockerfilePath
			if !filepath.IsAbs(dfArg) && baseDir != "" {
				dfArg = filepath.Join(baseDir, dfArg)
			}
			safeDF, dfErr := validateSafeFSArg(dfArg)
			if dfErr != nil {
				return invalidPushTargetDecision(pc.Kind, scannerName)
			}
			args = append(args, "--dockerfile", safeDF)
		}
	case PushKindGit:
		repo := resolveGitRepoDir(ctx, pc.GitChangeDir, pc.GitWorkTree, pc.GitDir, baseDir)
		if repo == "" {
			repo = "."
		}
		safeRepo, err := validateSafeFSArg(repo)
		if err != nil {
			return invalidPushTargetDecision(pc.Kind, scannerName)
		}
		args = []string{"scan", "--staged", "--repo", safeRepo, "--json"}
	default:
		ref := strings.TrimSpace(pc.ImageRef)
		if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\x00\r\n") {
			return invalidPushTargetDecision(pc.Kind, scannerName)
		}
		// Resolve relative local tar paths against baseDir (in.CWD) rather than process CWD.
		localCand := ref
		if !filepath.IsAbs(localCand) && baseDir != "" {
			localCand = filepath.Join(baseDir, localCand)
		}
		if fi, statErr := os.Lstat(localCand); statErr == nil && fi.Mode().IsRegular() {
			safeTar, tErr := validateSafeFSArg(localCand)
			if tErr != nil {
				return invalidPushTargetDecision(pc.Kind, scannerName)
			}
			ref = safeTar
		} else if !reSafeOCIImageRef.MatchString(ref) {
			return invalidPushTargetDecision(pc.Kind, scannerName)
		}
		args = []string{"scan", "--oci", ref, "--json"}
	}

	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(sctx, binPath, args...)
	configureIsolatedSubprocess(cmd)
	if pc.Kind == PushKindGit {
		if strings.TrimSpace(pc.GitDir) != "" {
			_, _, resolvedGD := resolveGitTargetPaths(baseDir, pc.GitChangeDir, pc.GitWorkTree, pc.GitDir)
			if safeGD, gdErr := validateSafeFSArg(resolvedGD); gdErr == nil {
				cmd.Env = cleanGitSubprocessEnv(safeGD)
			} else {
				return invalidPushTargetDecision(pc.Kind, scannerName)
			}
		} else {
			cmd.Env = cleanGitSubprocessEnv("")
		}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &boundedWriter{buf: &stdout, max: maxExternalScannerOutBytes}
	cmd.Stderr = &boundedWriter{buf: &stderr, max: 8192}

	runErr := cmd.Run()
	rawOut := strings.TrimSpace(stdout.String())

	var rep externalScannerReport
	parseErr := json.Unmarshal([]byte(rawOut), &rep)

	if runErr != nil || parseErr != nil || rep.Blocked || !rep.Clean || len(rep.Findings) > 0 {
		summary := fmt.Sprintf("Blocked %s by external pre-push scanner %q.", pc.Kind, scannerName)
		if parseErr == nil && len(rep.Findings) > 0 {
			f := rep.Findings[0]
			whiteoutNote := ""
			if f.ShadowedByWhiteout {
				whiteoutNote = " (shadowed by upper whiteout layer)"
			}
			summary = fmt.Sprintf("Blocked %s by %s: %d finding(s), first [%s] at %s (%s)%s.",
				pc.Kind, scannerName, len(rep.Findings),
				sanitizeSingleLineText(f.RuleID),
				sanitizeSingleLineText(f.Path),
				safeRedactedHint(f.Redacted),
				whiteoutNote,
			)
		} else if parseErr == nil && rep.Error != "" {
			summary = fmt.Sprintf("Blocked %s by %s (fail-closed): %s", pc.Kind, scannerName, sanitizeSingleLineText(rep.Error))
		} else if sctx.Err() != nil {
			summary = fmt.Sprintf("Blocked %s: external scanner %q timed out after %s (fail-closed).", pc.Kind, scannerName, timeout)
		} else if parseErr != nil {
			summary = fmt.Sprintf("Blocked %s: external scanner %q returned invalid JSON (fail-closed).", pc.Kind, scannerName)
		}

		return &Decision{
			Allow:          false,
			Code:           "FABRIAL_PUSH_GATE_SCANNER_BLOCKED",
			Summary:        summary,
			RemediationCmd: fmt.Sprintf("Run `%s scan --json` locally, remove embedded secrets, and rebuild clean layers.", scannerName),
			Why:            "Pre-push container/context secret scanning blocks credentials before sub-8-second registry harvesting.",
			HardBlock:      true,
			ExitCode:       ExitCodePushSecretBlocked,
		}
	}

	return nil
}

func invalidPushTargetDecision(kind PushTargetKind, scannerName string) *Decision {
	return &Decision{
		Allow:          false,
		Code:           "FABRIAL_PUSH_GATE_INVALID_TARGET",
		Summary:        fmt.Sprintf("Blocked %s: invalid or unsafe target argument for scanner %q.", kind, scannerName),
		RemediationCmd: "Verify the container image reference or build path and retry.",
		Why:            "Malformed or flag-like target arguments fail closed to prevent option injection.",
		HardBlock:      true,
		ExitCode:       ExitCodePushSecretBlocked,
	}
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

func scanHighConfidencePrefixes(s string) (string, string) {
	if s == "" {
		return "", ""
	}
	for _, p := range baselineSecretPatterns {
		if match := p.re.FindString(s); match != "" {
			return p.ruleID, redactSecretPrefix(match)
		}
	}
	return "", ""
}

func redactSecretPrefix(s string) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	runes := []rune(clean)
	if len(runes) < 12 {
		return "****"
	}
	return string(runes[:4]) + "****"
}

func safeRedactedHint(hint string) string {
	clean := sanitizeSingleLineText(hint)
	if strings.HasSuffix(clean, "****") && len([]rune(clean)) <= 8 {
		return clean
	}
	return "****"
}

func isBaselineSecretDotfile(relPath string) bool {
	norm := strings.ToLower(strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(relPath, "\\", "/")), "/"))
	base := path.Base(norm)
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		switch base {
		case ".env.example", ".env.sample", ".env.template", ".env.dist":
			return false
		}
		return true
	}
	switch base {
	case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".npmrc", ".netrc", ".pypirc", ".git-credentials", "credentials.json", "service-account.json":
		return true
	}
	if strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") {
		return true
	}
	if strings.HasPrefix(norm, ".aws/") || strings.Contains(norm, "/.aws/") ||
		strings.HasPrefix(norm, ".ssh/") || strings.Contains(norm, "/.ssh/") {
		return true
	}
	return false
}

type baselineIgnoreRule struct {
	segments []string
	negated  bool
}

func parseBaselineIgnoreRules(raw string) []baselineIgnoreRule {
	var out []baselineIgnoreRule
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		neg := false
		if strings.HasPrefix(t, "!") {
			neg = true
			t = strings.TrimSpace(t[1:])
		}
		t = strings.Trim(strings.ReplaceAll(t, "\\", "/"), "/")
		if t == "" || t == "." {
			continue
		}
		segs := strings.Split(t, "/")
		out = append(out, baselineIgnoreRule{segments: segs, negated: neg})
	}
	return out
}

func hasNegatedBaselineIgnore(rules []baselineIgnoreRule) bool {
	for _, r := range rules {
		if r.negated {
			return true
		}
	}
	return false
}

func matchBaselineIgnore(relPath string, rules []baselineIgnoreRule) bool {
	if len(rules) == 0 {
		return false
	}
	norm := strings.Trim(path.Clean("/"+strings.ReplaceAll(relPath, "\\", "/")), "/")
	if norm == "" || norm == "." {
		return false
	}
	pathSegs := strings.Split(norm, "/")
	ignored := false
	for _, r := range rules {
		for prefixLen := 1; prefixLen <= len(pathSegs); prefixLen++ {
			if matchSegsDP(r.segments, pathSegs[:prefixLen]) {
				ignored = !r.negated
				break
			}
		}
	}
	return ignored
}

func matchSegsDP(pat, target []string) bool {
	m, n := len(pat), len(target)
	prev := make([]bool, n+1)
	curr := make([]bool, n+1)
	prev[0] = true
	for i := 1; i <= m; i++ {
		p := pat[i-1]
		clear(curr)
		if p == "**" {
			curr[0] = prev[0]
			for j := 1; j <= n; j++ {
				curr[j] = prev[j] || curr[j-1]
			}
		} else {
			for j := 1; j <= n; j++ {
				if prev[j-1] {
					if ok, err := path.Match(p, target[j-1]); (err == nil && ok) || p == target[j-1] {
						curr[j] = true
					}
				}
			}
		}
		prev, curr = curr, prev
	}
	return prev[n]
}

// isEscapingSymlink resolves symlink chains component-by-component using a bounded
// 32-hop worklist, rejecting absolute targets containing '..' or leaving canonRoot.
func isEscapingSymlink(canonRoot, relName string) bool {
	cleanRel := strings.TrimPrefix(filepath.ToSlash(relName), "/")
	queue := splitSlashNonEmptyPush(cleanRel)
	acc := canonRoot
	totalHops := 0
	const maxTotalHops = 32

	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if acc == canonRoot {
				return true
			}
			acc = filepath.Dir(acc)
			if !isWithinCanonRoot(canonRoot, acc) {
				return true
			}
			continue
		}
		cand := filepath.Join(acc, seg)
		target, err := os.Readlink(cand)
		if err != nil {
			acc = cand
			continue
		}
		totalHops++
		if totalHops > maxTotalHops {
			return true
		}
		if filepath.IsAbs(target) {
			for _, s := range strings.Split(filepath.ToSlash(target), "/") {
				if s == ".." {
					return true
				}
			}
			prefix := canonRoot + string(filepath.Separator)
			if target != canonRoot && !strings.HasPrefix(target, prefix) {
				return true
			}
			subRel := strings.TrimPrefix(target, prefix)
			if target == canonRoot {
				subRel = ""
			}
			acc = canonRoot
			queue = append(splitSlashNonEmptyPush(filepath.ToSlash(subRel)), queue...)
		} else {
			if filepath.VolumeName(target) != "" || strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
				return true
			}
			queue = append(splitSlashNonEmptyPush(filepath.ToSlash(target)), queue...)
		}
	}
	return !isWithinCanonRoot(canonRoot, acc)
}

func splitSlashNonEmptyPush(s string) []string {
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

func isWithinCanonRoot(canonRoot, candidate string) bool {
	rel, err := filepath.Rel(canonRoot, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func readBoundedRoot(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	preStat, err := root.Stat(rel)
	if err != nil {
		return nil, err
	}
	if !preStat.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		clear(buf)
		return nil, err
	}
	if int64(len(buf)) > maxBytes {
		clear(buf)
		return nil, errors.New("baseline file exceeds byte limit")
	}
	return buf, nil
}

type boundedWriter struct {
	buf *bytes.Buffer
	max int
}

func (bw *boundedWriter) Write(p []byte) (int, error) {
	if bw.buf.Len() < bw.max {
		rem := bw.max - bw.buf.Len()
		if len(p) > rem {
			bw.buf.Write(p[:rem])
		} else {
			bw.buf.Write(p)
		}
	}
	return len(p), nil
}
