package supervisor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/bonjoski/fabrial/pkg/pillars"
	"github.com/bonjoski/fabrial/pkg/procident"
	"github.com/bonjoski/fabrial/pkg/ux"
)

func createFakeDaemonBin(t *testing.T, dir, name string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		p += ".exe"
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("write fake binary %s: %v", name, err)
	}
}

func TestSupervisor_DefaultServicesDefined(t *testing.T) {
	emptyBin := t.TempDir()
	sup := NewSupervisor(&pillars.Resolver{Lookup: pillars.LookupInPATH(emptyBin), DisableTrustStore: true}, pillars.Requirements{})
	if len(sup.Services) != 3 {
		t.Fatalf("expected 3 core public daemons, got %d", len(sup.Services))
	}
	coreNames := []string{"Locksmith", "Argus", "Aegisbox"}
	for i, name := range coreNames {
		if sup.Services[i].Name != name {
			t.Errorf("at index %d: expected %s, got %s", i, name, sup.Services[i].Name)
		}
	}

	// Pinned daemon with missing binary -> Argus registered as Required and Start fails closed (exit 126)
	supPinned := NewSupervisor(
		&pillars.Resolver{Lookup: pillars.LookupInPATH(emptyBin), DisableTrustStore: true},
		pillars.Requirements{
			PillarDigests: map[string]string{
				"argus": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
		},
	)
	def, ok := supPinned.GetService("Argus")
	if !ok || !def.Required {
		t.Fatalf("expected Argus registered with Required=true, got ok=%v def=%+v", ok, def)
	}
	err := supPinned.Start(context.Background(), "Argus")
	if err == nil {
		t.Fatal("FAIL-OPEN: expected Start(Argus) to fail closed when pinned binary is missing")
	}
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.ExitCode != pillars.ExitCodeRequiredMissing {
		t.Fatalf("expected FixForwardError exit 126, got %v", err)
	}
}

func TestSupervisor_StopService_CleansPIDAndSocket(t *testing.T) {
	tempDir := t.TempDir()
	pidFile := filepath.Join(tempDir, "test.pid")
	sockFile := filepath.Join(tempDir, "test.sock")

	// Write mock dead PID
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(999999)), 0600)
	_ = os.WriteFile(sockFile, []byte("mock"), 0600)

	sup := &Supervisor{}
	def := ServiceDef{
		Name:       "MockService",
		BinaryName: "mock",
		PIDFile:    pidFile,
		SocketPath: sockFile,
	}

	res := sup.StopService(context.Background(), def)
	if res.State != StateStopped {
		t.Errorf("expected StateStopped, got %v", res.State)
	}

	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Errorf("expected PID file to be removed after stop")
	}
	if _, err := os.Stat(sockFile); !os.IsNotExist(err) {
		t.Errorf("expected socket file to be removed after stop")
	}
}

func TestSupervisor_QueryStatus_ReportsOfflineWhenInactive(t *testing.T) {
	sup := &Supervisor{}
	def := ServiceDef{
		Name: "MockInactive",
		HealthProbe: func(_ context.Context) bool {
			return false
		},
	}

	st := sup.QueryStatus(context.Background(), def)
	if st.State != StateStopped {
		t.Errorf("expected StateStopped for inactive service, got %v", st.State)
	}
}

func TestSupervisor_QueryStatus_ReportsRunningWhenHealthy(t *testing.T) {
	sup := &Supervisor{}
	def := ServiceDef{
		Name: "MockActive",
		HealthProbe: func(_ context.Context) bool {
			return true
		},
	}

	st := sup.QueryStatus(context.Background(), def)
	if st.State != StateRunning {
		t.Errorf("expected StateRunning for healthy service, got %v", st.State)
	}
}

func TestRunCommand_ExecutesViaKitProc(t *testing.T) {
	eng := osExecEngine{}
	if runtime.GOOS != "windows" {
		if err := eng.RunCommand("/usr/bin/true", nil); err != nil {
			t.Fatalf("expected /usr/bin/true to succeed, got %v", err)
		}
	}
	if err := eng.RunCommand(filepath.Join(t.TempDir(), "nonexistent-bin"), nil); err == nil {
		t.Fatal("expected error on missing binary")
	}
}

func TestStartProcess_DetachedAndCancelHelper(t *testing.T) {
	if err := cancelProcess(nil); err != nil {
		t.Fatalf("cancelProcess(nil) returned unexpected error: %v", err)
	}
	if err := cancelProcess(&exec.Cmd{}); err != nil {
		t.Fatalf("cancelProcess(empty) returned unexpected error: %v", err)
	}

	if runtime.GOOS != "windows" {
		eng := osExecEngine{}
		logFile := filepath.Join(t.TempDir(), "daemon.log")
		pid, _, err := eng.StartProcess("/bin/sleep", []string{"30"}, logFile)
		if err != nil {
			t.Fatalf("StartProcess failed: %v", err)
		}
		t.Cleanup(func() {
			_ = signalDaemonGroup(pid, true)
		})
		if pid <= 0 {
			t.Fatalf("expected positive pid, got %d", pid)
		}
		// Real-OS subprocess liveness check: give OS scheduler a brief moment and confirm detached child outlives StartProcess return.
		time.Sleep(50 * time.Millisecond)
		if !isProcessAlive(pid) {
			t.Fatalf("expected detached process %d to remain alive after StartProcess returned", pid)
		}
		if err := signalDaemonGroup(pid, true); err != nil {
			t.Fatalf("cleanup signalDaemonGroup failed: %v", err)
		}
	}
}

func TestCancelProcess_ExitedAndProtectedPID(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	for _, protected := range []int{1, os.Getpid()} {
		cmd := &exec.Cmd{Process: &os.Process{Pid: protected}}
		if err := cancelProcess(cmd); err == nil {
			t.Fatalf("expected error refusing protected pid %d", protected)
		}
	}

	exited := exec.Command("/bin/sh", "-c", "exit 0")
	if err := exited.Run(); err != nil {
		t.Fatalf("run exited helper: %v", err)
	}
	if err := cancelProcess(exited); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("expected os.ErrProcessDone for already-exited process, got %v", err)
	}
}

func TestCancelProcess_TerminatesLiveGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	cmd := exec.Command("/bin/sh", "-c", "exec sleep 10")
	procident.ConfigureChildProcGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start group helper: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = signalDaemonGroup(cmd.Process.Pid, true)
		}
	})

	start := time.Now()
	if err := cancelProcess(cmd); err != nil {
		t.Fatalf("cancelProcess failed: %v", err)
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()
	select {
	case waitErr := <-waitCh:
		if waitErr == nil {
			t.Fatal("expected cancelled process group to exit with non-nil error")
		}
		if elapsed := time.Since(start); elapsed >= 2*time.Second {
			t.Fatalf("expected process group reap in < 2s, took %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cancelled process group to terminate")
	}
}
