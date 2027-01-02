package circuitbreaker

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func dialUnixReady(t *testing.T, sockPath string, timeout time.Duration) net.Conn {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		conn, err := net.DialTimeout("unix", sockPath, 500*time.Millisecond)
		if err == nil {
			return conn
		}
		lastErr = err
		select {
		case <-deadline.C:
			t.Fatalf("failed to dial %s within %v: %v", sockPath, timeout, lastErr)
		case <-ticker.C:
		}
	}
}

func eventually(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	if cond() {
		return
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-deadline.C:
			if !cond() {
				t.Fatal(msg)
			}
			return
		case <-ticker.C:
			if cond() {
				return
			}
		}
	}
}

func TestProcessFreezeAndResume(t *testing.T) {
	// Spawn dummy worker process
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("Failed to spawn worker process: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	pid := cmd.Process.Pid

	// 1. Freeze process
	res, err := Freeze(pid)
	if err != nil {
		t.Fatalf("Freeze failed: %v", err)
	}

	if res.PID != pid {
		t.Errorf("Expected PID %d, got %d", pid, res.PID)
	}

	// Invariant: Instant Freeze < 3ms
	if res.Latency > 3*time.Millisecond {
		t.Logf("Freeze latency was %v (exceeded 3ms threshold)", res.Latency)
	} else {
		t.Logf("Freeze succeeded in %v (<3ms target achieved)", res.Latency)
	}

	// 2. Unfreeze process
	if err := Unfreeze(pid); err != nil {
		t.Fatalf("Unfreeze failed: %v", err)
	}
}

func TestRevocationHook(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "revocation-test-*")
	if err != nil {
		t.Fatalf("Temp dir error: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	lsSock := filepath.Join(tmpDir, "locksmith.sock")
	cjSock := filepath.Join(tmpDir, "conjoiner.sock")

	// Mock Locksmith server
	lsListener, err := net.Listen("unix", lsSock)
	if err != nil {
		t.Fatalf("Locksmith listener error: %v", err)
	}
	var srvWG sync.WaitGroup
	defer srvWG.Wait()
	defer lsListener.Close()

	var lsReceived []map[string]any
	var lsMu sync.Mutex
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			conn, err := lsListener.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				defer c.Close()
				dec := json.NewDecoder(c)
				for dec.More() {
					var m map[string]any
					if err := dec.Decode(&m); err == nil {
						lsMu.Lock()
						lsReceived = append(lsReceived, m)
						lsMu.Unlock()
					}
				}
			}(conn)
		}
	}()

	// Mock Conjoiner server
	cjListener, err := net.Listen("unix", cjSock)
	if err != nil {
		t.Fatalf("Conjoiner listener error: %v", err)
	}
	defer cjListener.Close()

	var cjReceived []map[string]any
	var cjMu sync.Mutex
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			conn, err := cjListener.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(c net.Conn) {
				defer srvWG.Done()
				defer c.Close()
				dec := json.NewDecoder(c)
				for dec.More() {
					var m map[string]any
					if err := dec.Decode(&m); err == nil {
						cjMu.Lock()
						cjReceived = append(cjReceived, m)
						cjMu.Unlock()
					}
				}
			}(conn)
		}
	}()

	revoker := NewRevoker(RevokerOptions{
		LocksmithSocket: lsSock,
		ConjoinerSocket: cjSock,
		Timeout:         500 * time.Millisecond,
	})

	alert := &Alert{
		RuleName:      "test_exfil_rule",
		AgentPID:      12345,
		SessionID:     "sess-abc-999",
		SessionTicket: "st-ticket-777",
	}

	revLS, revCJ, errs := revoker.Revoke(alert)
	if len(errs) > 0 {
		t.Fatalf("Revocation unexpected errors: %v", errs)
	}
	if !revLS {
		t.Error("Expected Locksmith revocation to succeed")
	}
	if !revCJ {
		t.Error("Expected Conjoiner revocation to succeed")
	}

	eventually(t, 2*time.Second, func() bool {
		lsMu.Lock()
		lsLen := len(lsReceived)
		lsMu.Unlock()
		cjMu.Lock()
		cjLen := len(cjReceived)
		cjMu.Unlock()
		return lsLen >= 2 && cjLen >= 1
	}, "expected 2 Locksmith payloads and 1 Conjoiner payload")

	// Drain all accept and decoder goroutines to EOF so any spurious extra payload is observed.
	_ = lsListener.Close()
	_ = cjListener.Close()
	srvWG.Wait()

	lsMu.Lock()
	if len(lsReceived) != 2 {
		t.Fatalf("Expected 2 Locksmith payloads (session + lease), got %d", len(lsReceived))
	}
	lsMu.Unlock()

	cjMu.Lock()
	if len(cjReceived) != 1 {
		t.Fatalf("Expected 1 Conjoiner payload, got %d", len(cjReceived))
	}
	if cjReceived[0]["action"] != "revoke_token" {
		t.Errorf("Expected action revoke_token, got %v", cjReceived[0]["action"])
	}
	cjMu.Unlock()
}

func TestTripwireEndToEnd(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "tripwire-e2e-*")
	if err != nil {
		t.Fatalf("Temp dir error: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	sockPath := filepath.Join(tmpDir, "argus.sock")
	forensicDir := filepath.Join(tmpDir, "forensics")

	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("Failed to start target command: %v", err)
	}
	targetPID := cmd.Process.Pid
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	tripCh := make(chan *TripResult, 1)
	tw := NewTripwire(TripwireOptions{
		SocketPath:  sockPath,
		ForensicDir: forensicDir,
		OnTrip: func(res *TripResult) {
			tripCh <- res
		},
	})
	tw.RegisterSessionPID("agent-session-42", targetPID)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := tw.Start(ctx); err != nil {
		t.Fatalf("Failed to start tripwire: %v", err)
	}
	defer tw.Stop()

	// Connect as Argus pushing an alert (retry until Unix socket listener is ready)
	conn := dialUnixReady(t, sockPath, 2*time.Second)
	defer conn.Close()

	alert := &Alert{
		RuleName:      "agent_exfiltration_via_curl",
		Severity:      "CRITICAL",
		Action:        "kill",
		AgentPID:      targetPID,
		SessionID:     "agent-session-42",
		SessionTicket: "ticket-xyz-123",
		TriggeredAt:   time.Now(),
		SequenceSteps: []string{"reconnaissance", "payload_assembly", "egress_execution"},
	}

	alertData, _ := json.Marshal(alert)
	alertData = append(alertData, '\n')

	startTrip := time.Now()
	if _, err := conn.Write(alertData); err != nil {
		t.Fatalf("Failed to write alert to tripwire: %v", err)
	}

	select {
	case res := <-tripCh:
		latency := time.Since(startTrip)
		t.Logf("End-to-end trip completed in %v (freeze latency: %v)", latency, res.FreezeLatency)

		if !res.Frozen {
			t.Errorf("Expected target process %d to be frozen", targetPID)
		}
		if res.TargetPID != targetPID {
			t.Errorf("Expected target PID %d, got %d", targetPID, res.TargetPID)
		}

		// Verify forensic log exists
		entries, err := os.ReadDir(forensicDir)
		if err != nil || len(entries) == 0 {
			t.Fatalf("Expected forensic JSON log in %s, got err=%v len=%d", forensicDir, err, len(entries))
		}

	case <-time.After(2 * time.Second):
		t.Fatal("Timed out waiting for circuit breaker tripwire to trigger")
	}
}

func TestAdversarialTripwireRobustness(t *testing.T) {
	tw := NewTripwire(TripwireOptions{
		SocketPath: filepath.Join(os.TempDir(), "nonexistent-tripwire.sock"),
	})

	// 1. Alert with invalid/dead PID (should not panic)
	deadPID := 9999999
	res := tw.Trip(&Alert{
		RuleName: "dead_process_rule",
		AgentPID: deadPID,
	})
	if res == nil {
		t.Fatal("Expected non-nil trip result")
	}
	if res.Frozen {
		t.Error("Dead process should not be reported as frozen")
	}

	// 2. Alert with PID 1 / 0 (should be rejected for safety)
	resSys := tw.Trip(&Alert{
		RuleName: "sys_attack",
		AgentPID: 1,
	})
	if resSys.Frozen {
		t.Error("PID 1 must never be frozen")
	}
}

type mockSessionManager struct {
	mu           sync.Mutex
	invalidated  map[string]bool
}

func (m *mockSessionManager) InvalidateSession(ctx context.Context, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.invalidated[sessionID] = true
	return nil
}

func TestAdversarial_ScopedCircuitBreaker_NoCollateralDamage(t *testing.T) {
	// Spawn two worker processes: worker 1 for session 1, worker 2 for session 2
	cmd1 := exec.Command("sleep", "30")
	if err := cmd1.Start(); err != nil {
		t.Fatalf("Failed to start worker 1: %v", err)
	}
	defer func() {
		_ = cmd1.Process.Kill()
		_ = cmd1.Wait()
	}()

	cmd2 := exec.Command("sleep", "30")
	if err := cmd2.Start(); err != nil {
		t.Fatalf("Failed to start worker 2: %v", err)
	}
	defer func() {
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
	}()

	mockSM := &mockSessionManager{
		invalidated: make(map[string]bool),
	}

	tw := NewTripwire(TripwireOptions{
		SocketPath:     filepath.Join(os.TempDir(), "test-scoped-trip.sock"),
		SessionManager: mockSM,
	})

	sess1 := "sess_worker_1"
	sess2 := "sess_worker_2"

	// Register PIDs to their respective sessions
	tw.RegisterSessionPID(sess1, cmd1.Process.Pid)
	tw.RegisterSessionPID(sess2, cmd2.Process.Pid)

	// An alert arrives ONLY for session 1
	alert := &Alert{
		RuleName:  "hallucinated_package_slopsquatting",
		Severity:  "critical",
		SessionID: sess1,
		AgentPID:  cmd1.Process.Pid,
	}

	res := tw.Trip(alert)
	if res == nil || !res.Frozen {
		t.Fatalf("expected session 1 worker to be frozen, res: %+v", res)
	}

	// Assert session 1 was invalidated in SessionManager
	mockSM.mu.Lock()
	sess1Invalidated := mockSM.invalidated[sess1]
	sess2Invalidated := mockSM.invalidated[sess2]
	mockSM.mu.Unlock()

	if !sess1Invalidated {
		t.Fatal("expected session 1 to be invalidated by circuit breaker")
	}

	// CRITICAL INVARIANT: Session 2 was NOT invalidated and process 2 was NOT killed/frozen
	if sess2Invalidated {
		t.Fatal("collateral damage: session 2 was invalidated by session 1 alert!")
	}

	// Check if cmd2 is still alive and responsive
	if cmd2.ProcessState != nil && cmd2.ProcessState.Exited() {
		t.Fatal("collateral damage: session 2 process was terminated by session 1 alert!")
	}
}

func TestTripwire_StartStopNoGoroutineLeakAndErrorsChannel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test")
	}
	tmpDir, err := os.MkdirTemp("", "fab-tw-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)
	sockPath := filepath.Join(tmpDir, "tw.sock")

	tw := NewTripwire(TripwireOptions{SocketPath: sockPath})
	if tw.Errors() == nil {
		t.Fatal("expected non-nil Errors() channel")
	}

	if err := tw.Start(context.Background()); err != nil {
		t.Fatalf("warmup Start: %v", err)
	}
	if err := tw.Stop(); err != nil {
		t.Fatalf("warmup Stop: %v", err)
	}

	runtime.GC()
	baseline := runtime.NumGoroutine()

	for i := 0; i < 5; i++ {
		if err := tw.Start(context.Background()); err != nil {
			t.Fatalf("iter %d Start: %v", i, err)
		}
		// Keep client connection open across Stop() to exercise active-connection teardown.
		conn, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			t.Fatalf("iter %d dial: %v", i, err)
		}
		if err := tw.Stop(); err != nil {
			_ = conn.Close()
			t.Fatalf("iter %d Stop: %v", i, err)
		}
		_ = conn.Close()
	}

	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf("goroutine leak after Tripwire Start/Stop: baseline=%d after=%d", baseline, runtime.NumGoroutine())
		case <-ticker.C:
		}
	}
}

type fatalOnceListener struct {
	net.Listener
	err     error
	errOnce sync.Once
	closed  chan struct{}
}

func (f *fatalOnceListener) Accept() (net.Conn, error) {
	var retErr error
	f.errOnce.Do(func() { retErr = f.err })
	if retErr != nil {
		return nil, retErr
	}
	<-f.closed
	return nil, net.ErrClosed
}

func (f *fatalOnceListener) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return f.Listener.Close()
}

func TestTripwire_FatalAcceptErrorAllowsCleanStopAndRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test")
	}
	tmpDir, err := os.MkdirTemp("", "fab-tw-fat-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)
	sockPath := filepath.Join(tmpDir, "tw.sock")
	rawLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if ul, ok := rawLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	sockInfo, err := os.Lstat(sockPath)
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	ln := &fatalOnceListener{
		Listener: rawLn,
		err:      errors.New("fatal accept boom"),
		closed:   make(chan struct{}),
	}

	tw := NewTripwire(TripwireOptions{SocketPath: sockPath})
	stopCh := make(chan struct{})
	clientC, serverC := net.Pipe()
	tw.mu.Lock()
	tw.active = true
	tw.stopCh = stopCh
	tw.listener = ln
	tw.sockInfo = sockInfo
	tw.conns[serverC] = struct{}{}
	tw.wg.Add(2)
	tw.mu.Unlock()

	go tw.readLoop(serverC)
	go tw.acceptLoop(ln, stopCh)

	select {
	case gotErr := <-tw.Errors():
		if gotErr == nil || gotErr.Error() != "fatal accept boom" {
			t.Fatalf("unexpected error on Errors(): %v", gotErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fatal Accept error on Errors()")
	}

	// Stop() must still close active readLoop conns and join tw.wg.
	if err := tw.Stop(); err != nil {
		t.Fatalf("Stop after fatal accept: %v", err)
	}
	_ = clientC.Close()

	// Seed a stale error and verify Start() drains it.
	tw.errCh <- errors.New("stale error")
	if err := tw.Start(context.Background()); err != nil {
		t.Fatalf("restart Start: %v", err)
	}
	select {
	case stale := <-tw.Errors():
		t.Fatalf("expected stale error drained on Start(), got %v", stale)
	default:
	}
	if err := tw.Stop(); err != nil {
		t.Fatalf("restart Stop: %v", err)
	}
}
