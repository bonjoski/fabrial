package hooks

import (
	"encoding/csv"
	"path/filepath"
	"strconv"
	"strings"
)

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
