package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/bonjoski/fabrial/pkg/doctor"
	"github.com/bonjoski/fabrial/pkg/supervisor"
)

type mockDoctorInspector struct {
	mu      sync.Mutex
	calls   int
	lastDir string
	reports []doctor.PillarHealth
}

func (m *mockDoctorInspector) InspectAll(_ context.Context, projectDir string) []doctor.PillarHealth {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.lastDir = projectDir
	out := make([]doctor.PillarHealth, len(m.reports))
	copy(out, m.reports)
	return out
}

type mockServiceSupervisor struct {
	mu       sync.Mutex
	services map[string]supervisor.ServiceDef
	statuses map[string]supervisor.ServiceStatus
	actions  []string
}

func (m *mockServiceSupervisor) Start(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, "dm-start:"+name)
	return nil
}

func (m *mockServiceSupervisor) Stop(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, "dm-stop:"+name)
	return nil
}

func (m *mockServiceSupervisor) Status(_ context.Context, name string) (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.statuses[name]
	if !ok {
		return false, "unknown"
	}
	return st.State == supervisor.StateRunning, string(st.State)
}

func (m *mockServiceSupervisor) StatusAll(_ context.Context) []supervisor.ServiceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]supervisor.ServiceStatus, 0, len(m.statuses))
	for _, st := range m.statuses {
		out = append(out, st)
	}
	return out
}

func (m *mockServiceSupervisor) GetService(name string) (supervisor.ServiceDef, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	def, ok := m.services[name]
	return def, ok
}

func (m *mockServiceSupervisor) StartService(_ context.Context, def supervisor.ServiceDef) supervisor.ServiceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, "start:"+def.Name)
	st := supervisor.ServiceStatus{Name: def.Name, State: supervisor.StateRunning}
	m.statuses[def.Name] = st
	return st
}

func (m *mockServiceSupervisor) StopService(_ context.Context, def supervisor.ServiceDef) supervisor.ServiceStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.actions = append(m.actions, "stop:"+def.Name)
	st := supervisor.ServiceStatus{Name: def.Name, State: supervisor.StateStopped}
	m.statuses[def.Name] = st
	return st
}

func TestServer_MockDependencyInjection(t *testing.T) {
	mockDoc := &mockDoctorInspector{
		reports: []doctor.PillarHealth{
			{Pillar: doctor.PillarAirlock, Status: doctor.StatusReady},
			{Pillar: doctor.PillarArgus, Status: doctor.StatusReady},
		},
	}
	mockSup := &mockServiceSupervisor{
		services: map[string]supervisor.ServiceDef{
			"argus": {Name: "argus"},
		},
		statuses: map[string]supervisor.ServiceStatus{
			"argus": {Name: "argus", State: supervisor.StateStopped},
		},
	}

	const testAuthHeader = "mock-control-plane-bearer-value-0123456789"
	srv := NewServer(Config{
		AuthToken:  testAuthHeader,
		Doctor:     mockDoc,
		Supervisor: mockSup,
	})

	// 1. GET /api/v1/doctor uses injected DoctorInspector
	req := httptest.NewRequest(http.MethodGet, "/api/v1/doctor?path=/tmp/ws", nil)
	req.Host = "127.0.0.1"
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/doctor: got %d, want 200", w.Code)
	}
	var reports []doctor.PillarHealth
	if err := json.Unmarshal(w.Body.Bytes(), &reports); err != nil {
		t.Fatalf("decode doctor reports: %v", err)
	}
	if len(reports) != 2 || mockDoc.lastDir != "/tmp/ws" {
		t.Fatalf("unexpected doctor result: reports=%+v lastDir=%q", reports, mockDoc.lastDir)
	}

	// 2. POST /api/v1/doctor/fix uses both injected interfaces via doctor.NewFixer
	req = httptest.NewRequest(http.MethodPost, "/api/v1/doctor/fix", nil)
	req.Host = "127.0.0.1"
	req.Header.Set("Authorization", "Bearer "+testAuthHeader)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/doctor/fix: got %d, want 200", w.Code)
	}
	if mockDoc.calls < 3 {
		t.Fatalf("expected InspectAll called by doctor + fix (initial+updated), got %d", mockDoc.calls)
	}

	// 3. GET /api/v1/daemons uses injected ServiceSupervisor
	req = httptest.NewRequest(http.MethodGet, "/api/v1/daemons", nil)
	req.Host = "127.0.0.1"
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/daemons: got %d, want 200", w.Code)
	}
	var statuses []supervisor.ServiceStatus
	if err := json.Unmarshal(w.Body.Bytes(), &statuses); err != nil {
		t.Fatalf("decode daemons: %v", err)
	}
	if len(statuses) != 1 || statuses[0].Name != "argus" {
		t.Fatalf("unexpected daemons result: %+v", statuses)
	}

	// 4. POST /api/v1/daemons/argus/start delegates to mock StartService
	req = httptest.NewRequest(http.MethodPost, "/api/v1/daemons/argus/start", nil)
	req.Host = "127.0.0.1"
	req.Header.Set("Authorization", "Bearer "+testAuthHeader)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/daemons/argus/start: got %d, want 200", w.Code)
	}
	var started supervisor.ServiceStatus
	if err := json.Unmarshal(w.Body.Bytes(), &started); err != nil {
		t.Fatalf("decode start status: %v", err)
	}
	if started.State != supervisor.StateRunning {
		t.Fatalf("expected running state, got %q", started.State)
	}

	// 5. Typed-nil pointers fall back to defaults instead of panicking
	var nilDoc *doctor.Inspector
	var nilSup *supervisor.Supervisor
	fallbackSrv := NewServer(Config{Doctor: nilDoc, Supervisor: nilSup})
	if fallbackSrv.cfg.Doctor == nil || fallbackSrv.cfg.Supervisor == nil {
		t.Fatalf("expected typed-nil dependencies to fall back to defaults")
	}
}

func TestServer_CustomTypedNilFallback(t *testing.T) {
	var nilCustomDoc *mockDoctorInspector
	var nilCustomSup *mockServiceSupervisor
	srv := NewServer(Config{Doctor: nilCustomDoc, Supervisor: nilCustomSup})
	if _, ok := srv.cfg.Doctor.(*doctor.Inspector); !ok {
		t.Fatalf("expected custom typed-nil Doctor to fall back to *doctor.Inspector, got %T", srv.cfg.Doctor)
	}
	if _, ok := srv.cfg.Supervisor.(*supervisor.Supervisor); !ok {
		t.Fatalf("expected custom typed-nil Supervisor to fall back to *supervisor.Supervisor, got %T", srv.cfg.Supervisor)
	}
}
