package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/fabrial/pkg/circuitbreaker"
	"github.com/bonjoski/fabrial/pkg/doctor"
	"github.com/bonjoski/fabrial/pkg/router"
	"github.com/bonjoski/fabrial/pkg/supervisor"
	"github.com/bonjoski/fabrial/pkg/ux"
	"github.com/bonjoski/kit/logging"
)

func parseDaemonLogFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "json":
		return "json", nil
	case "text":
		return "text", nil
	default:
		return "", fmt.Errorf("invalid --log-format %q (must be json or text)", raw)
	}
}

func parseDaemonLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid --log-level %q (must be debug, info, warn, or error)", raw)
	}
}

func handleDaemon(args []string) {
	code := runDaemon(args, ".", os.Stdout, os.Stderr)
	if code != 0 {
		os.Exit(code)
	}
}

func runDaemon(args []string, projectDir string, stdout, stderr io.Writer) int {
	asJSON := argsWantJSON(args)
	showWhy := argsWantWhy(args)
	waitReady := false
	waitTimeout := 10 * time.Second
	logFormat := "json"
	logLevelRaw := "info"
	action := "status"
	actionSet := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help" || a == "help":
			_, _ = fmt.Fprintln(stdout, `Usage: fabrial daemon [status|start|stop|restart] [--wait] [--timeout <dur>] [--log-format json|text] [--log-level debug|info|warn|error] [--json]

Manage resident local security fabric daemons (Locksmith, Argus, Aegisbox).

Flags:
  --wait                Poll until started daemons report ready (for 'start' / 'restart')
  --timeout <dur>       Wait deadline for --wait (default: 10s)
  --log-format <fmt>    Structured log format on stderr: json or text (default: json)
  --log-level <lvl>     Minimum log level: debug, info, warn, error (default: info)
  --json                Emit machine-readable JSON status array
  --why                 Include progressive-disclosure errors`)
			return 0
		case a == "--json" || a == "-json" || a == "--json=true" || a == "--json=1" || a == "--json=false" || a == "--json=0":
		case a == "--why" || a == "-why" || a == "--why=true" || a == "--why=false":
		case a == "--wait":
			waitReady = true
		case a == "--timeout":
			if i+1 < len(args) {
				val := args[i+1]
				d, err := time.ParseDuration(val)
				if err != nil || d <= 0 {
					ffe := &ux.FixForwardError{
						Tool:           "fabrial",
						Code:           "FABRIAL_INVALID_TIMEOUT",
						Summary:        fmt.Sprintf("Invalid --timeout duration %q", val),
						RemediationCmd: "fabrial daemon start --wait --timeout 10s",
						WhyOneLiner:    "Provide a positive duration such as 5s or 10s.",
						ExitCode:       2,
					}
					_ = ffe.Render(stderr, asJSON, showWhy)
					return 2
				}
				waitTimeout = d
				i++
			} else {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        "Flag --timeout requires a duration argument (e.g. 10s)",
					RemediationCmd: "fabrial daemon start --wait --timeout 10s",
					WhyOneLiner:    "Provide a Go duration like 5s or 10s after --timeout.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
		case strings.HasPrefix(a, "--timeout="):
			val := a[len("--timeout="):]
			d, err := time.ParseDuration(val)
			if err != nil || d <= 0 {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_INVALID_TIMEOUT",
					Summary:        fmt.Sprintf("Invalid --timeout duration %q", val),
					RemediationCmd: "fabrial daemon start --wait --timeout 10s",
					WhyOneLiner:    "Provide a positive duration such as 5s or 10s.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
			waitTimeout = d
		case a == "--log-format":
			if i+1 < len(args) {
				logFormat = args[i+1]
				i++
			} else {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        "Flag --log-format requires a value (json or text)",
					RemediationCmd: "fabrial daemon status --log-format json",
					WhyOneLiner:    "Provide json or text after --log-format.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
		case strings.HasPrefix(a, "--log-format="):
			logFormat = a[len("--log-format="):]
		case a == "--log-level":
			if i+1 < len(args) {
				logLevelRaw = args[i+1]
				i++
			} else {
				ffe := &ux.FixForwardError{
					Tool:           "fabrial",
					Code:           "FABRIAL_MISSING_FLAG_VALUE",
					Summary:        "Flag --log-level requires a value (debug, info, warn, or error)",
					RemediationCmd: "fabrial daemon status --log-level info",
					WhyOneLiner:    "Provide debug, info, warn, or error after --log-level.",
					ExitCode:       2,
				}
				_ = ffe.Render(stderr, asJSON, showWhy)
				return 2
			}
		case strings.HasPrefix(a, "--log-level="):
			logLevelRaw = a[len("--log-level="):]
		case strings.HasPrefix(a, "-"):
			ffe := router.NewUnknownFlagError("fabrial daemon", a, "fabrial daemon --help", []string{"--wait", "--timeout", "--log-format", "--log-level", "--json", "--why", "--help"})
			_ = ffe.Render(stderr, asJSON, showWhy)
			return 2
		default:
			if !actionSet {
				action = a
				actionSet = true
			}
		}
	}

	parsedFormat, err := parseDaemonLogFormat(logFormat)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_INVALID_LOG_FORMAT",
			Summary:        err.Error(),
			RemediationCmd: "fabrial daemon status --log-format json",
			WhyOneLiner:    "Supported log formats are json and text.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}
	parsedLevel, err := parseDaemonLogLevel(logLevelRaw)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_INVALID_LOG_LEVEL",
			Summary:        err.Error(),
			RemediationCmd: "fabrial daemon status --log-level info",
			WhyOneLiner:    "Supported log levels are debug, info, warn, and error.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}
	slog.SetDefault(logging.NewLogger(logging.Config{
		Format: parsedFormat,
		Level:  parsedLevel,
		Writer: stderr,
	}))

	sup := supervisor.NewSupervisorForDir(projectDir)
	ctx := context.Background()

	renderDaemonStatuses := func(header, footer string, statuses []supervisor.ServiceStatus) int {
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"action":   action,
				"statuses": statuses,
			})
		} else {
			if header != "" {
				_, _ = fmt.Fprintln(stdout, header)
				_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 65))
			}
			for _, s := range statuses {
				icon := "✅"
				if s.State != supervisor.StateRunning {
					icon = "⚠️ "
				}
				pidStr := ""
				if s.PID > 0 {
					pidStr = fmt.Sprintf(" (PID %d)", s.PID)
				}
				_, _ = fmt.Fprintf(stdout, "%s %-12s [%-7s] %s%s\n", icon, s.Name, s.State, s.Message, pidStr)
			}
			_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 65))
			if footer != "" {
				_, _ = fmt.Fprintln(stdout, footer)
			}
		}
		if ffe := sup.CheckRequiredStatuses(statuses); ffe != nil {
			_ = ffe.Render(stderr, asJSON, showWhy)
			return ffe.ExitCode
		}
		return 0
	}

	switch action {
	case "status":
		statuses := sup.StatusAll(ctx)
		return renderDaemonStatuses("💎 Fabrial Resident Daemons Status", "", statuses)

	case "start":
		statuses := sup.StartAll(ctx)
		if waitReady {
			var waitCode int
			statuses, waitCode = waitForDaemonsReady(sup, ctx, statuses, action, waitTimeout, asJSON, showWhy, stdout, stderr)
			if waitCode != 0 {
				return waitCode
			}
		}
		return renderDaemonStatuses("💎 Starting Fabrial Sovereign Security Fabric Resident Daemons...", "💎 Run 'fabrial doctor' to verify multi-pillar health.", statuses)

	case "stop":
		statuses := sup.StopAll(ctx)
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"action":   "stop",
				"statuses": statuses,
			})
			return 0
		}
		_, _ = fmt.Fprintln(stdout, "💎 Stopping Fabrial Sovereign Security Fabric Resident Daemons...")
		_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 65))
		for _, s := range statuses {
			_, _ = fmt.Fprintf(stdout, "✔ %-12s: %s\n", s.Name, s.Message)
		}
		_, _ = fmt.Fprintln(stdout, strings.Repeat("─", 65))
		_, _ = fmt.Fprintln(stdout, "💎 All resident fabric daemons stopped.")
		return 0

	case "restart":
		_ = sup.StopAll(ctx)
		time.Sleep(500 * time.Millisecond)
		statuses := sup.StartAll(ctx)
		if waitReady {
			var waitCode int
			statuses, waitCode = waitForDaemonsReady(sup, ctx, statuses, action, waitTimeout, asJSON, showWhy, stdout, stderr)
			if waitCode != 0 {
				return waitCode
			}
		}
		return renderDaemonStatuses("💎 All resident fabric daemons restarted.", "", statuses)

	default:
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_DAEMON_UNKNOWN_ACTION",
			Summary:        fmt.Sprintf("Unknown daemon command %q", action),
			RemediationCmd: "fabrial daemon status",
			WhyOneLiner:    "Supported daemon actions: status, start, stop, restart.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}
}

func waitForDaemonsReady(sup *supervisor.Supervisor, ctx context.Context, statuses []supervisor.ServiceStatus, action string, waitTimeout time.Duration, asJSON, showWhy bool, stdout, stderr io.Writer) ([]supervisor.ServiceStatus, int) {
	deadline := time.Now().Add(waitTimeout)
	needWait := make(map[string]bool)
	for _, s := range statuses {
		if s.BinaryPath != "" && !s.Ready {
			needWait[s.Name] = true
		}
	}
	for len(needWait) > 0 && time.Now().Before(deadline) {
		failedFast := false
		pending := false
		for _, s := range statuses {
			if !needWait[s.Name] {
				continue
			}
			if s.State == supervisor.StateError {
				failedFast = true
				break
			}
			if !s.Ready {
				pending = true
			}
		}
		if failedFast || !pending {
			break
		}
		time.Sleep(100 * time.Millisecond)
		statuses = sup.StatusAll(ctx)
	}
	var notReady []string
	for _, s := range statuses {
		if needWait[s.Name] && !s.Ready {
			notReady = append(notReady, s.Name)
		}
	}
	if len(notReady) > 0 {
		if asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{
				"action":    action,
				"statuses":  statuses,
				"timed_out": notReady,
			})
		}
		ffe := &ux.FixForwardError{
			Tool:           "fabrial",
			Code:           "FABRIAL_DAEMON_WAIT_TIMEOUT",
			Summary:        fmt.Sprintf("Timed out or failed waiting %s for daemon(s): %s", waitTimeout, strings.Join(notReady, ", ")),
			RemediationCmd: "fabrial doctor --strict --json",
			WhyOneLiner:    "One or more resident daemons did not pass readiness probe before --timeout expired or exited with error.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return statuses, 1
	}
	return statuses, 0
}

func handleCircuitBreaker(args []string) {
	sockPath := doctor.ResolveArgusSocketPath()
	for i := 0; i < len(args); i++ {
		if (args[i] == "--socket" || args[i] == "-socket") && i+1 < len(args) {
			sockPath = args[i+1]
			i++
		}
	}

	subcmd := "listen"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subcmd = args[0]
	}

	switch subcmd {
	case "listen", "start", "run":
		slog.SetDefault(logging.NewLogger(logging.Config{
			Format: "json",
			Level:  slog.LevelInfo,
			Writer: os.Stderr,
		}))
		fmt.Printf("💎 Starting Fabrial Circuit Breaker tripwire on %s...\n", sockPath)
		tw := circuitbreaker.NewTripwire(circuitbreaker.TripwireOptions{
			SocketPath: sockPath,
			OnTrip: func(res *circuitbreaker.TripResult) {
				fmt.Printf("⚡ [CIRCUIT BREAKER TRIPPED] PID %d FROZEN in %v (method: %s, rule: %s)\n",
					res.TargetPID, res.FreezeLatency, res.FreezeMethod, res.Alert.RuleName)
			},
		})

		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := tw.Start(ctx); err != nil {
			slog.Error("circuit-breaker: failed to start", "error", err)
			os.Exit(1)
		}
		defer func() { _ = tw.Stop() }()

		fmt.Println("✔ Circuit breaker tripwire active. Monitoring for Quarry telemetry kill signals...")
		select {
		case <-ctx.Done():
			fmt.Println("\n💎 Shutting down circuit breaker tripwire...")
		case err := <-tw.Errors():
			slog.Error("circuit-breaker: fatal listener error", "error", err)
			_ = tw.Stop()
			os.Exit(1)
		}

	case "status":
		fmt.Println("💎 Fabrial Circuit Breaker Status:")
		fmt.Printf("   Socket: %s\n", sockPath)
		dialer := net.Dialer{Timeout: 200 * time.Millisecond}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		// #nosec G704 -- local Unix domain socket status probe (non-HTTP)
		if conn, err := dialer.DialContext(ctx, "unix", sockPath); err == nil {
			_ = conn.Close()
			fmt.Println("   State:  ● Active")
		} else {
			fmt.Println("   State:  ○ Inactive")
		}

	default:
		fmt.Println("Usage: fabrial circuit-breaker [listen|status] [--socket <path>]")
	}
}
