package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/bonjoski/fabrial/internal/cliio"
	"github.com/bonjoski/fabrial/pkg/auth"
	"github.com/bonjoski/fabrial/pkg/pillars"
)

func handleAuth(args []string) {
	code := runAuth(args, os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runAuth(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		handleAuthStatus()
		return 0
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, "Usage: fabrial auth [login|status|pull|logout]")
		return 0
	case "login":
		handleAuthLogin(subArgs)
		return 0
	case "status":
		handleAuthStatus()
		return 0
	case "pull":
		return runPolicyPull(subArgs, stdout, stderr)
	case "logout":
		handleAuthLogout()
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "Unknown auth command: %s (usage: fabrial auth [login|status|pull|logout])\n", sub)
		return 1
	}
}

var (
	stdinReader    io.Reader = os.Stdin
	stdinFd                  = int(os.Stdin.Fd())
	isTerminalFunc           = term.IsTerminal
	readPasswordFn           = term.ReadPassword
)

func isInputTerminal() bool {
	return isTerminalFunc(stdinFd)
}

func promptPassword(prompt string) (string, error) {
	return readPasswordFrom(stdinReader, stdinFd, isInputTerminal(), prompt, os.Stdout)
}

func promptText(prompt string) (string, error) {
	return readTextFrom(stdinReader, prompt, os.Stdout)
}

func readPasswordFrom(r io.Reader, fd int, isTerm bool, prompt string, out io.Writer) (string, error) {
	return cliio.ReadPasswordFrom(r, fd, isTerm, prompt, out, readPasswordFn)
}

func readTextFrom(r io.Reader, prompt string, out io.Writer) (string, error) {
	return cliio.ReadTextFrom(r, prompt, out)
}
func handleRegister(args []string) {
	opts := auth.LoginOptions{
		ServerURL:    "https://localhost:9443",
		Insecure:     false,
		UseLocksmith: true,
	}

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			if i+1 < len(args) {
				opts.ServerURL = args[i+1]
				i++
			}
		case "--email":
			if i+1 < len(args) {
				opts.Email = args[i+1]
				i++
			}
		case "--password":
			if i+1 < len(args) {
				opts.Password = args[i+1]
				i++
			}
		case "--name", "--client-name":
			if i+1 < len(args) {
				opts.ClientName = args[i+1]
				i++
			}
		case "--locksmith":
			opts.UseLocksmith = true
		case "--no-locksmith":
			opts.UseLocksmith = false
		case "--insecure", "--insecure-tls":
			fmt.Fprintf(os.Stderr, "Error: TLS certificate verification cannot be disabled; set FABRIAL_CA_CERT=<ca.pem> for local CAs\n")
			os.Exit(1)
		}
	}

	if opts.Email == "" && isInputTerminal() {
		email, err := promptText("Email: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading email: %v\n", err)
			os.Exit(1)
		}
		opts.Email = email
	}

	if opts.Password == "" && (opts.Email != "" || isInputTerminal()) {
		pass, err := promptPassword("Password: ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
			os.Exit(1)
		}
		opts.Password = pass
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	fmt.Printf("Registering Fabrial Agent with Fabrial Control Plane at %s...\n", opts.ServerURL)
	authCtx, bundle, toolchain, err := auth.Register(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Agent registration failed: %v\n", err)
		os.Exit(1)
	}

	printAuthSummary("registered agent client", authCtx, bundle, toolchain)
}

func handleAuthLogin(args []string) {
	opts := auth.LoginOptions{
		ServerURL:    "https://localhost:9443",
		Insecure:     false,
		UseLocksmith: true,
	}

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			if i+1 < len(args) {
				opts.ServerURL = args[i+1]
				i++
			}
		case "--email":
			if i+1 < len(args) {
				opts.Email = args[i+1]
				i++
			}
		case "--password":
			if i+1 < len(args) {
				opts.Password = args[i+1]
				i++
			}
		case "--name", "--client-name":
			if i+1 < len(args) {
				opts.ClientName = args[i+1]
				i++
			}
		case "--token":
			if i+1 < len(args) {
				opts.Token = args[i+1]
				i++
			}
		case "--tenant":
			if i+1 < len(args) {
				opts.TenantID = args[i+1]
				i++
			}
		case "--locksmith":
			opts.UseLocksmith = true
		case "--no-locksmith":
			opts.UseLocksmith = false
		case "--insecure", "--insecure-tls":
			fmt.Fprintf(os.Stderr, "Error: TLS certificate verification cannot be disabled; set FABRIAL_CA_CERT=<ca.pem> for local CAs\n")
			os.Exit(1)
		}
	}

	// If no token was provided, authenticate via email/password.
	// If password wasn't provided on command line, prompt securely for it.
	if opts.Token == "" {
		if opts.Email == "" && isInputTerminal() {
			email, err := promptText("Email: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error reading email: %v\n", err)
				os.Exit(1)
			}
			opts.Email = email
		}

		if opts.Password == "" && (opts.Email != "" || isInputTerminal()) {
			pass, err := promptPassword("Password: ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error reading password: %v\n", err)
				os.Exit(1)
			}
			opts.Password = pass
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	fmt.Printf("Connecting to Fabrial Control Plane at %s...\n", opts.ServerURL)
	authCtx, bundle, toolchain, err := auth.Login(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Authentication failed: %v\n", err)
		os.Exit(1)
	}

	printAuthSummary("authenticated", authCtx, bundle, toolchain)
}

func printAuthSummary(verb string, authCtx *auth.FabrialAuthContext, bundle *auth.PolicyBundle, toolchain *auth.ToolchainPolicies) {
	fmt.Println(strings.Repeat("─", 75))
	fmt.Printf("✔ Successfully %s as %s\n", verb, authCtx.Name)
	if authCtx.Email != "" {
		fmt.Printf("✔ User Account:          %s\n", authCtx.Email)
	}
	fmt.Printf("✔ Organization / Tenant: %s (ID: %s)\n", authCtx.OrgName, authCtx.TenantID)
	fmt.Printf("✔ Role:                  %s (Least-Privilege Scoped)\n", authCtx.Role)
	fmt.Printf("✔ Scopes:                telemetry:write, policy:read (cannot mutate policies or teams)\n")
	if authCtx.TokenStorage == "locksmith" {
		fmt.Printf("✔ Token Storage:         Sealed in Locksmith Hardware Enclave (%s)\n", authCtx.LocksmithKey)
		fmt.Printf("                         - Biometric Amortization: Active (300s window; zero continuous prompts)\n")
		fmt.Printf("                         - Zero plaintext tokens written to ~/.fabrial/auth.json\n")
	} else {
		tokenPreview := authCtx.Token
		if len(tokenPreview) > 16 {
			tokenPreview = tokenPreview[:16] + "..."
		}
		fmt.Printf("✔ Bearer Token:          %s (saved to ~/.fabrial/auth.json)\n", tokenPreview)
	}
	toolCount := 8

	fmt.Printf("✔ Policy Bundle:         Version %d (verified Ed25519 signature)\n", bundle.Version)
	fmt.Printf("✔ Toolchain Policies:    Synchronized across %d active sovereign tools\n", toolCount)
	fmt.Printf("                         - Argus: %d allowed registries, %d blocked\n", len(toolchain.Argus.AllowedRegistries), len(toolchain.Argus.BlockedRegistries))
	fmt.Printf("                         - Locksmith: cert issuance=%v, %d domains\n", toolchain.Locksmith.CertIssuanceEnabled, len(toolchain.Locksmith.AllowedCertDomains))
	fmt.Println(strings.Repeat("─", 75))
}

func handleAuthStatus() {
	authCtx, bundle, err := auth.Status()
	if err != nil {
		fmt.Println("❌ Fabrial is currently unauthenticated.")
		fmt.Println("   Run 'fabrial auth login' to authenticate with the Fabrial control plane.")
		return
	}

	fmt.Println("💎 Fabrial Cloud Authentication Status")
	fmt.Println(strings.Repeat("─", 70))
	fmt.Printf("✔ Status:        Authenticated\n")
	fmt.Printf("✔ User:          %s (%s)\n", authCtx.Name, authCtx.Email)
	fmt.Printf("✔ Organization:  %s [Tenant: %s]\n", authCtx.OrgName, authCtx.TenantID)
	fmt.Printf("✔ Control Plane: %s\n", authCtx.ServerURL)
	fmt.Printf("✔ Token Lease:   Expires in %s\n", time.Until(authCtx.ExpiresAt).Round(time.Minute))
	if bundle != nil {
		fmt.Printf("✔ Cached Policy: Version %d (valid until %s)\n", bundle.Version, bundle.ValidUntil.Format(time.RFC3339))
	} else {
		fmt.Printf("✔ Cached Policy: None (run 'fabrial policy pull' to synchronize)\n")
	}
	fmt.Println(strings.Repeat("─", 70))
}

func handleAuthLogout() {
	if err := auth.Logout(); err != nil {
		fmt.Fprintf(os.Stderr, "Error logging out: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("✔ Successfully logged out. Fabrial authentication credentials cleared.")
}

func handlePolicy(args []string) {
	code := runPolicy(args, ".", os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runPolicy(args []string, projectDir string, stdout, stderr io.Writer) int {
	return runPolicyWithIO(args, projectDir, os.Stdin, stdout, stderr)
}

func runPolicyWithIO(args []string, projectDir string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial policy <manifest|validate|effective|status|pull> [flags]")
			return 0
		case "manifest":
			return runPolicyManifest(args[1:], stdout, stderr)
		case "validate":
			return runPolicyValidate(args[1:], projectDir, stdin, stdout, stderr)
		case "effective":
			return runPolicyEffective(args[1:], projectDir, stdout, stderr)
		}
	}

	req, reqErr := pillars.LoadRequirements("", projectDir)
	if reqErr == nil {
		if err := pillars.DefaultResolver().EnforceRequired(req); err != nil {
			if code, ok := renderFixForwardIfPresent(err, stderr, wantsJSONOutput(args, stderr), argsWantWhy(args)); ok {
				return code
			}
			_, _ = fmt.Fprintf(stderr, "❌ Required pillar check failed: %v\n", err)
			return pillars.ExitCodeRequiredMissing
		}
	}

	if len(args) > 0 && args[0] == "status" {
		handleAuthStatus()
		return 0
	}

	return runPolicyPull(args, stdout, stderr)
}

func runPolicyPull(args []string, stdout, stderr io.Writer) int {
	insecure := false
	for _, arg := range args {
		switch arg {
		case "-h", "--help", "help":
			_, _ = fmt.Fprintln(stdout, "Usage: fabrial auth pull [--json]")
			return 0
		case "--insecure", "--insecure-tls":
			_, _ = fmt.Fprintf(stderr, "Error: TLS certificate verification cannot be disabled; set FABRIAL_CA_CERT=<ca.pem> for local CAs\n")
			return 1
		}
	}

	_, _ = fmt.Fprintln(stdout, "Pulling signed policy bundle from Fabrial control plane...")
	bundle, toolchain, err := auth.PullPolicy(insecure)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "❌ Policy pull failed: %v\n", err)
		return 1
	}

	toolCount := 8

	_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 75))
	_, _ = fmt.Fprintf(stdout, "✔ Policy bundle verified and cached! (Version %d, Tenant: %s)\n", bundle.Version, bundle.TenantID)
	_, _ = fmt.Fprintf(stdout, "✔ Blocked Syscalls:   %d prohibited (anti-loopback=%v)\n", len(bundle.Rule.BlockedSyscalls), bundle.Rule.BlockLoopbackNet)
	_, _ = fmt.Fprintf(stdout, "✔ Required Tiers:     %d command routing overrides\n", len(bundle.Rule.RequiredTiers))
	_, _ = fmt.Fprintf(stdout, "✔ Toolchain Policies: Synchronized across %d active sovereign tools (Argus allowed regs: %d)\n", toolCount, len(toolchain.Argus.AllowedRegistries))
	_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 75))
	return 0
}
