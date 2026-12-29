package supervisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/bonjoski/fabrial/pkg/pillars"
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
