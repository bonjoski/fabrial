// Package server provides the local IPC and HTTP control plane API server for Fabrial,
// powering the Cockpit companion UI, IDE sidecars, and background telemetry.
package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/fabrial/pkg/doctor"
	"github.com/bonjoski/fabrial/pkg/supervisor"
	"github.com/bonjoski/fabrial/pkg/version"
	"github.com/bonjoski/kit/redact"
)

const (
	// maxSSEClients defines the maximum concurrent SSE telemetry subscribers to prevent DoS.
	maxSSEClients = 32
	// maxRequestBodyBytes bounds HTTP request payloads on control plane endpoints (1 MiB).
	maxRequestBodyBytes = 1 << 20
)

// DoctorInspector abstracts pillar health inspection for the control plane server.
type DoctorInspector interface {
	InspectAll(ctx context.Context, projectDir string) []doctor.PillarHealth
}

// ServiceSupervisor abstracts daemon supervision for the control plane server.
type ServiceSupervisor interface {
	doctor.DaemonManager
	StatusAll(ctx context.Context) []supervisor.ServiceStatus
	GetService(name string) (supervisor.ServiceDef, bool)
	StartService(ctx context.Context, def supervisor.ServiceDef) supervisor.ServiceStatus
	StopService(ctx context.Context, def supervisor.ServiceDef) supervisor.ServiceStatus
}

// Config holds runtime configuration for the Fabrial API server.
type Config struct {
	SocketPath string
	TCPAddr    string
	TokenPath  string
	AuthToken  string
	Doctor     DoctorInspector
	Supervisor ServiceSupervisor
}

// LogValue implements slog.LogValuer, redacting AuthToken so Config can be safely logged.
func (c Config) LogValue() slog.Value {
	tok := "[EMPTY]"
	if strings.TrimSpace(c.AuthToken) != "" {
		tok = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("socket_path", c.SocketPath),
		slog.String("tcp_addr", c.TCPAddr),
		slog.String("token_path", c.TokenPath),
		slog.String("auth_token", tok),
	)
}

// String implements fmt.Stringer, redacting AuthToken.
func (c Config) String() string {
	tok := "[EMPTY]"
	if strings.TrimSpace(c.AuthToken) != "" {
		tok = "[REDACTED]"
	}
	return fmt.Sprintf("Config{SocketPath:%q, TCPAddr:%q, TokenPath:%q, AuthToken:%s}", c.SocketPath, c.TCPAddr, c.TokenPath, tok)
}

// GoString implements fmt.GoStringer, redacting AuthToken.
func (c Config) GoString() string {
	return c.String()
}

// DefaultSocketPath returns the standard location for ~/.fabrial/fabrial.sock.
func DefaultSocketPath() string {
	if s := os.Getenv("FABRIAL_SOCKET"); s != "" {
		return s
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".fabrial", "fabrial.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("fabrial-%d", os.Getuid()), "fabrial.sock")
}

// DefaultTokenPath returns the standard location for the 0600 ~/.fabrial/server.token file.
func DefaultTokenPath() string {
	if p := os.Getenv("FABRIAL_SERVER_TOKEN_FILE"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".fabrial", "server.token")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("fabrial-%d", os.Getuid()), "server.token")
}

type serverDoneCtxKey struct{}

type serverRun struct {
	srv       *http.Server
	done      chan struct{}
	doneOnce  sync.Once
	wg        sync.WaitGroup
	sockPath  string
	sockInfo  os.FileInfo
	unixBound bool
}

// Server serves the Fabrial control plane over Unix socket and/or TCP.
type Server struct {
	cfg         Config
	authToken   redact.Secret[string]
	tokenErr    error
	mux         *http.ServeMux
	lifecycleMu sync.Mutex
	mu          sync.Mutex
	run         *serverRun
	sseClients  map[chan string]struct{}
	sseMu       sync.RWMutex
	errCh       chan error
}

func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}

// NewServer initializes a new Fabrial control plane server with a 0600 bearer token.
func NewServer(cfg Config) *Server {
	if cfg.SocketPath == "" {
		cfg.SocketPath = DefaultSocketPath()
	}
	if cfg.TokenPath == "" {
		cfg.TokenPath = DefaultTokenPath()
	}
	if isNilInterface(cfg.Doctor) {
		cfg.Doctor = doctor.NewInspector(500 * time.Millisecond)
	}
	if isNilInterface(cfg.Supervisor) {
		cfg.Supervisor = supervisor.NewDefaultSupervisor()
	}

	var tok redact.Secret[string]
	var tokErr error
	if strings.TrimSpace(cfg.AuthToken) != "" {
		tok = redact.NewSecret(strings.TrimSpace(cfg.AuthToken))
		cfg.AuthToken = ""
	} else {
		tok, tokErr = loadOrCreateServerToken(cfg.TokenPath)
		if tok.IsEmpty() {
			tok = redact.NewSecret(generateRandomToken())
		}
	}

	s := &Server{
		cfg:        cfg,
		authToken:  tok,
		tokenErr:   tokErr,
		mux:        http.NewServeMux(),
		sseClients: make(map[chan string]struct{}),
		errCh:      make(chan error, 4),
	}

	s.setupRoutes()
	return s
}

// AuthToken returns the active bearer token required for mutating /api/v1/* endpoints.
func (s *Server) AuthToken() string {
	return s.authToken.Reveal()
}

func generateRandomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func loadOrCreateServerToken(tokenPath string) (redact.Secret[string], error) {
	if fi, err := os.Lstat(tokenPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return redact.Secret[string]{}, fmt.Errorf("refusing symlinked server token file %s", tokenPath)
		}
		if !fi.Mode().IsRegular() {
			return redact.Secret[string]{}, fmt.Errorf("refusing non-regular server token file %s", tokenPath)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
			return redact.Secret[string]{}, fmt.Errorf("insecure permissions %04o on server token file %s (expected 0600)", fi.Mode().Perm(), tokenPath)
		}
		data, readErr := os.ReadFile(tokenPath)
		if readErr != nil {
			return redact.Secret[string]{}, fmt.Errorf("read server token file %s: %w", tokenPath, readErr)
		}
		trimmed := strings.TrimSpace(string(data))
		if len(trimmed) >= 32 {
			return redact.NewSecret(trimmed), nil
		}
	} else if !os.IsNotExist(err) {
		return redact.Secret[string]{}, fmt.Errorf("stat server token file %s: %w", tokenPath, err)
	}

	dir := filepath.Dir(tokenPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return redact.Secret[string]{}, fmt.Errorf("create token directory %s: %w", dir, err)
	}

	tok := generateRandomToken()
	tmpPath := fmt.Sprintf("%s.tmp.%d", tokenPath, os.Getpid())
	if err := os.WriteFile(tmpPath, []byte(tok+"\n"), 0600); err != nil {
		return redact.Secret[string]{}, fmt.Errorf("write temporary token %s: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		if rmErr := os.Remove(tmpPath); rmErr != nil && !os.IsNotExist(rmErr) {
			// best-effort cleanup
		}
		return redact.Secret[string]{}, fmt.Errorf("chmod temporary token %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, tokenPath); err != nil {
		if rmErr := os.Remove(tmpPath); rmErr != nil && !os.IsNotExist(rmErr) {
			// best-effort cleanup
		}
		return redact.Secret[string]{}, fmt.Errorf("rename token file %s: %w", tokenPath, err)
	}
	return redact.NewSecret(tok), nil
}

// setupRoutes registers all control plane endpoints with DNS rebinding and bearer auth defenses.
func (s *Server) setupRoutes() {
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/doctor", s.handleDoctor)
	s.mux.HandleFunc("/api/v1/doctor/fix", s.handleDoctorFix)
	s.mux.HandleFunc("/api/v1/daemons", s.handleDaemons)
	s.mux.HandleFunc("/api/v1/daemons/", s.handleDaemonAction)
	s.mux.HandleFunc("/api/v1/events", s.handleEvents)
	s.mux.HandleFunc("/", s.handleRoot)
}

func isMutatingAPIRequest(r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
		return false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func (s *Server) checkBearerAuth(r *http.Request) bool {
	if s.tokenErr != nil || s.authToken.IsEmpty() {
		return false
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(hdr) <= len(prefix) || !strings.EqualFold(hdr[:len(prefix)], prefix) {
		return false
	}
	supplied := strings.TrimSpace(hdr[len(prefix):])
	expected := s.authToken.Reveal()
	if len(supplied) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(supplied), []byte(expected)) == 1
}

// Handler returns the HTTP handler with host/origin validation, request body cap, and bearer auth.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Invariant: Path traversal strictly rejected (fail-closed)
		if strings.Contains(r.URL.RawPath, "..") || strings.Contains(r.URL.Path, "..") {
			http.Error(w, "Bad Request: Path traversal forbidden", http.StatusBadRequest)
			return
		}

		// Invariant: For TCP requests, reject foreign origins to prevent CSRF / DNS rebinding
		if r.TLS == nil && r.Host != "" && !isLocalHost(r.Host) {
			http.Error(w, "Forbidden: Invalid Host header for local control plane", http.StatusForbidden)
			return
		}

		origin := r.Header.Get("Origin")
		if origin != "" && !isLocalOrigin(origin) {
			http.Error(w, "Forbidden: Cross-origin access disallowed", http.StatusForbidden)
			return
		}

		// Cap request body size to prevent memory exhaustion
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		}

		// Require 0600 ~/.fabrial/server.token Bearer header on mutating /api/v1/* endpoints
		if isMutatingAPIRequest(r) && !s.checkBearerAuth(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="fabrial-control-plane"`)
			http.Error(w, "Unauthorized: valid Authorization Bearer token required", http.StatusUnauthorized)
			return
		}

		s.mux.ServeHTTP(w, r)
	})
}

func isLocalHost(host string) bool {
	h := host
	if strings.Contains(h, ":") {
		var err error
		h, _, err = net.SplitHostPort(host)
		if err != nil {
			h = strings.Trim(host, "[]")
		}
	}
	return h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "unix" || h == ""
}

func isLocalOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme == "tauri" || u.Scheme == "wails" {
		return true
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return false
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":    "ok",
		"version":   version.Version,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	targetPath := r.URL.Query().Get("path")
	if targetPath == "" {
		targetPath = "."
	}
	w.Header().Set("Content-Type", "application/json")
	reports := s.cfg.Doctor.InspectAll(r.Context(), targetPath)
	_ = json.NewEncoder(w).Encode(reports)
}

func (s *Server) handleDoctorFix(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fixer := doctor.NewFixer(s.cfg.Doctor, s.cfg.Supervisor, ".")
	actions, updatedReports := fixer.FixAll(r.Context())
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"actions": actions,
		"health":  updatedReports,
	})
}

func (s *Server) handleDaemons(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	statuses := s.cfg.Supervisor.StatusAll(r.Context())
	_ = json.NewEncoder(w).Encode(statuses)
}

func (s *Server) handleDaemonAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	// Path format: /api/v1/daemons/{name}/{action}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 5 {
		http.Error(w, "Invalid path: expected /api/v1/daemons/{name}/{start|stop|restart}", http.StatusBadRequest)
		return
	}

	name := parts[3]
	action := parts[4]

	allowedActions := map[string]bool{"start": true, "stop": true, "restart": true}
	if !allowedActions[action] {
		http.Error(w, fmt.Sprintf("Unsupported action %q (allowed: start, stop, restart)", action), http.StatusBadRequest)
		return
	}

	def, ok := s.cfg.Supervisor.GetService(name)
	if !ok {
		http.Error(w, fmt.Sprintf("Unknown daemon: %q", name), http.StatusNotFound)
		return
	}

	var status supervisor.ServiceStatus
	ctx := r.Context()

	switch action {
	case "start":
		status = s.cfg.Supervisor.StartService(ctx, def)
	case "stop":
		status = s.cfg.Supervisor.StopService(ctx, def)
	case "restart":
		s.cfg.Supervisor.StopService(ctx, def)
		time.Sleep(200 * time.Millisecond)
		status = s.cfg.Supervisor.StartService(ctx, def)
	}

	s.BroadcastEvent(fmt.Sprintf(`{"type":"daemon_state_change","service":%q,"state":%q}`, name, status.State))
	_ = json.NewEncoder(w).Encode(status)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	s.sseMu.Lock()
	if len(s.sseClients) >= maxSSEClients {
		s.sseMu.Unlock()
		http.Error(w, "Too Many Requests: SSE client pool capacity reached", http.StatusTooManyRequests)
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	msgChan := make(chan string, 16)
	s.sseClients[msgChan] = struct{}{}
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, msgChan)
		close(msgChan)
		s.sseMu.Unlock()
	}()

	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"version\":%q}\n\n", version.Version)
	flusher.Flush()

	ctx := r.Context()
	done, _ := ctx.Value(serverDoneCtxKey{}).(<-chan struct{})
	if done == nil {
		done = s.currentDone()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case msg := <-msgChan:
			_, _ = fmt.Fprintf(w, "event: update\ndata: %s\n\n", msg)
			flusher.Flush()
		}
	}
}

func (s *Server) currentDone() <-chan struct{} {
	s.mu.Lock()
	run := s.run
	s.mu.Unlock()
	if run == nil {
		return nil
	}
	return run.done
}

// Errors returns a buffered channel receiving unexpected Serve errors.
func (s *Server) Errors() <-chan error {
	return s.errCh
}

// BroadcastEvent pushes a telemetry payload to all active SSE subscribers.
func (s *Server) BroadcastEvent(payload string) {
	s.sseMu.RLock()
	defer s.sseMu.RUnlock()

	for ch := range s.sseClients {
		select {
		case ch <- payload:
		default:
		}
	}
}

// Start begins serving on configured endpoints with strict HTTP timeouts and 0600 socket/token hygiene.
func (s *Server) Start(_ context.Context) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()

	s.mu.Lock()
	if s.run != nil {
		s.mu.Unlock()
		return errors.New("server already started")
	}
	s.mu.Unlock()

	if s.tokenErr != nil {
		return fmt.Errorf("control plane bearer token initialization failed: %w", s.tokenErr)
	}

	var (
		listeners []net.Listener
		sockInfo  os.FileInfo
		unixBound bool
	)
	rollback := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
		if unixBound && s.cfg.SocketPath != "" {
			if fi, err := os.Lstat(s.cfg.SocketPath); err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode()&os.ModeSocket != 0 && os.SameFile(fi, sockInfo) {
				_ = os.Remove(s.cfg.SocketPath)
			}
		}
	}

	// 1. Setup Unix socket listener
	if s.cfg.SocketPath != "" {
		if err := os.MkdirAll(filepath.Dir(s.cfg.SocketPath), 0700); err != nil {
			return fmt.Errorf("failed to create socket directory: %w", err)
		}
		if fi, statErr := os.Lstat(s.cfg.SocketPath); statErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlinked server socket path %s", s.cfg.SocketPath)
			}
			if fi.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("refusing non-socket path %s", s.cfg.SocketPath)
			}
			if rmErr := os.Remove(s.cfg.SocketPath); rmErr != nil && !os.IsNotExist(rmErr) {
				return fmt.Errorf("failed to unlink pre-existing socket %s: %w", s.cfg.SocketPath, rmErr)
			}
		}

		ln, err := net.Listen("unix", s.cfg.SocketPath)
		if err != nil {
			return fmt.Errorf("failed to bind unix socket %s: %w", s.cfg.SocketPath, err)
		}
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
		if chmodErr := os.Chmod(s.cfg.SocketPath, 0600); chmodErr != nil {
			_ = ln.Close()
			if fi, lErr := os.Lstat(s.cfg.SocketPath); lErr == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode()&os.ModeSocket != 0 {
				_ = os.Remove(s.cfg.SocketPath)
			}
			return fmt.Errorf("failed to set 0600 permissions on unix socket %s: %w", s.cfg.SocketPath, chmodErr)
		}
		fi, statErr := os.Lstat(s.cfg.SocketPath)
		if statErr != nil {
			_ = ln.Close()
			return fmt.Errorf("failed to stat unix socket %s: %w", s.cfg.SocketPath, statErr)
		}
		sockInfo = fi
		unixBound = true
		listeners = append(listeners, ln)
	}

	// 2. Setup TCP listener if requested
	if s.cfg.TCPAddr != "" {
		ln, err := net.Listen("tcp", s.cfg.TCPAddr)
		if err != nil {
			rollback()
			return fmt.Errorf("failed to bind TCP addr %s: %w", s.cfg.TCPAddr, err)
		}
		listeners = append(listeners, ln)
	}

	// Drain stale errors from any previous run.
	for {
		select {
		case <-s.errCh:
		default:
			goto drained
		}
	}
drained:

	run := &serverRun{
		done:      make(chan struct{}),
		sockPath:  s.cfg.SocketPath,
		sockInfo:  sockInfo,
		unixBound: unixBound,
	}
	run.srv = &http.Server{
		Handler: s.Handler(),
		BaseContext: func(net.Listener) context.Context {
			return context.WithValue(context.Background(), serverDoneCtxKey{}, (<-chan struct{})(run.done))
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	run.srv.RegisterOnShutdown(func() {
		run.doneOnce.Do(func() { close(run.done) })
	})

	s.mu.Lock()
	s.run = run
	s.mu.Unlock()

	for _, ln := range listeners {
		run.wg.Add(1)
		go func(l net.Listener) {
			defer run.wg.Done()
			if err := run.srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				select {
				case s.errCh <- err:
				default:
				}
			}
		}(ln)
	}

	return nil
}

// Stop gracefully shuts down the server and removes only its owned socket file without holding s.mu across blocking I/O.
func (s *Server) Stop(ctx context.Context) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()

	s.mu.Lock()
	run := s.run
	s.run = nil
	s.mu.Unlock()

	if run == nil {
		return nil
	}

	run.doneOnce.Do(func() { close(run.done) })

	err := run.srv.Shutdown(ctx)
	if err != nil {
		if closeErr := run.srv.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}
	run.wg.Wait()

	if run.unixBound && run.sockPath != "" && run.sockInfo != nil {
		if fi, statErr := os.Lstat(run.sockPath); statErr == nil &&
			fi.Mode()&os.ModeSymlink == 0 &&
			fi.Mode()&os.ModeSocket != 0 &&
			os.SameFile(fi, run.sockInfo) {
			if rmErr := os.Remove(run.sockPath); rmErr != nil && !os.IsNotExist(rmErr) {
				// Cleaned or non-fatal
			}
		}
	}

	return err
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"service": "fabrial-control-plane",
		"version": version.Version,
		"endpoints": []string{
			"/api/v1/health",
			"/api/v1/doctor",
			"/api/v1/doctor/fix",
			"/api/v1/daemons",
			"/api/v1/events",
		},
	})
}
