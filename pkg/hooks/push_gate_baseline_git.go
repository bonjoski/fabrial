package hooks

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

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
		// #nosec G204 -- gitBin from exec.LookPath("git"); repo-dir env overrides stripped; 1s timeout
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

func isBareGitRepoDir(dir string) bool {
	return statExists(filepath.Join(dir, "HEAD")) &&
		statExists(filepath.Join(dir, "objects")) &&
		statExists(filepath.Join(dir, "refs"))
}

func isInsideGitRepo(ctx context.Context, gitBin, dir string) bool {
	gctx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	// #nosec G204 -- gitBin passed from runBaselineGitPushCheck exec.LookPath("git"); repo-dir env overrides stripped; 1s timeout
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
	// #nosec G204 -- gitBin passed from runBaselineGitPushCheck exec.LookPath("git") with -c core.fsmonitor=false and 2s timeout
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
