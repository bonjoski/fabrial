//go:debug tlskex=no256ecc

// Command fabrial is the unified orchestrator for the Sovereign AI Agent Security Fabric:
// Airlock (sandbox), Locksmith (secrets), Aegisbox (microVM), and Argus (telemetry).
package main

import (
	"os"

	"github.com/bonjoski/fabrial/pkg/session"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	allArgs := os.Args[1:]
	cmd := allArgs[0]
	args := allArgs[1:]

	if handled, code := dispatchRootPrecheck(allArgs, os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}

	activePolicy, policyActive, preCode := startupPolicyPreflight(allArgs, os.Stderr)
	if preCode != 0 {
		os.Exit(preCode)
	}

	switch cmd {
	case "help", "-h", "--help":
		printUsage()
		os.Exit(0)

	case "version", "-v", "--version":
		os.Exit(runVersion(args, os.Stdout, os.Stderr))

	case "session":
		handleSessionWithPolicy(args, activePolicy, policyActive)

	case "queue":
		handleQueue(args)

	case "launch":
		sessionFile := session.DefaultSessionFilePath()
		sm := session.NewSessionManager()
		_ = sm.LoadFromFile(sessionFile)
		handleSessionLaunchWithPolicy(args, sm, activePolicy, policyActive)

	case "auth":
		handleAuth(args)

	case "register":
		handleRegister(args)

	case "login":
		handleAuth(append([]string{"login"}, args...))

	case "policy":
		handlePolicy(args)

	case "sync":
		handlePolicy(append([]string{"pull"}, args...))

	case "exec", "run":
		os.Exit(runExecWithPolicy(args, os.Stdout, os.Stderr, activePolicy, policyActive))

	case "doctor":
		handleDoctor(args)

	case "status":
		handleDaemon([]string{"status"})
		os.Exit(0)

	case "fix":
		handleFix(args)

	case "daemon":
		handleDaemon(args)

	case "init":
		handleInit(args)

	case "hook":
		handleHook(args)

	case "receipt":
		handleReceipt(args)

	case "check":
		handleCheck(args)

	case "explain":
		handleExplain(args)

	case "integrate":
		handleIntegrate(args)

	case "trust":
		handleTrust(args)

	case "circuit-breaker", "breaker":
		handleCircuitBreaker(args)

	case "serve":
		handleServe(args)

	case "top":
		handleTop(args)

	case "completion":
		os.Exit(runCompletion(args, os.Stdout, os.Stderr))

	case "gc":
		os.Exit(runGC(args, os.Stdout, os.Stderr))

	default:
		// Direct shorthand: valid exec flags or executable, run it
		os.Exit(runExecWithPolicy(allArgs, os.Stdout, os.Stderr, activePolicy, policyActive))
	}
}
