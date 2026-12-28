package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrCredentialsRequired = errors.New("either email and password or an API token is required for authentication")
)

// LoginOptions encapsulates flags passed to fabrial auth login or fabrial register.
type LoginOptions struct {
	ServerURL    string
	Email        string
	Password     string
	Token        string
	TenantID     string
	ClientName   string
	UseLocksmith bool
	Insecure     bool
}

const maxCACertFileBytes int64 = 1 << 20 // 1 MiB

// NewTLSConfig returns the CNSA 2.0 TLS client configuration for Fabrial control plane connections.
// Strict X.509 verification, TLS 1.3 minimum, and SecP384r1MLKEM1024 key exchange are unconditionally enforced.
// For local development CAs, supply FABRIAL_CA_CERT pointing to a regular PEM file (symlinks refused; fails closed on error).
func NewTLSConfig(_ bool) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.SecP384r1MLKEM1024,
		},
		InsecureSkipVerify: false,
	}
	if caPath := strings.TrimSpace(os.Getenv("FABRIAL_CA_CERT")); caPath != "" {
		pemBytes, err := readBoundedCertFile(caPath)
		if err != nil {
			// Fail closed: explicit FABRIAL_CA_CERT was requested but unreadable/symlinked/oversized.
			cfg.RootCAs = x509.NewCertPool()
			return cfg
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			// Fail closed on invalid PEM bundle.
			cfg.RootCAs = x509.NewCertPool()
			return cfg
		}
		cfg.RootCAs = pool
	}
	return cfg
}

func readBoundedCertFile(certPath string) ([]byte, error) {
	absPath, err := filepath.Abs(certPath)
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular or symlinked CA cert %q", certPath)
	}
	if fi.Size() > maxCACertFileBytes {
		return nil, fmt.Errorf("CA cert %q exceeds %d byte cap", certPath, maxCACertFileBytes)
	}
	root, err := os.OpenRoot(filepath.Dir(absPath))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(absPath))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fdInfo, err := f.Stat()
	if err != nil || !fdInfo.Mode().IsRegular() || fdInfo.Size() > maxCACertFileBytes {
		return nil, fmt.Errorf("CA cert %q failed post-open regular/size verification", certPath)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCACertFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxCACertFileBytes {
		return nil, fmt.Errorf("CA cert %q exceeded %d byte cap", certPath, maxCACertFileBytes)
	}
	return raw, nil
}

// Login authenticates Fabrial against the control plane,
// pulls down the latest signed policy bundle, and persists credentials.
func Login(ctx context.Context, opts LoginOptions) (*FabrialAuthContext, *PolicyBundle, *ToolchainPolicies, error) {
	serverURL := strings.TrimRight(opts.ServerURL, "/")
	if serverURL == "" {
		serverURL = "https://localhost:9443"
	}

	var authCtx FabrialAuthContext
	authCtx.ServerURL = serverURL

	tr := &http.Transport{
		TLSClientConfig: NewTLSConfig(opts.Insecure),
	}
	httpClient := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}

	var rawToken string
	if opts.Token != "" {
		// Use directly provided API token
		rawToken = opts.Token
		authCtx.Token = opts.Token
		authCtx.TenantID = opts.TenantID
		if authCtx.TenantID == "" {
			authCtx.TenantID = "bonjo-prod"
		}
		authCtx.CreatedAt = time.Now().UTC()
		authCtx.ExpiresAt = time.Now().UTC().Add(30 * 24 * time.Hour) // 30 day token lease
	} else if opts.Email != "" && opts.Password != "" {
		// Authenticate via email & password against /v1/auth/login requesting an agent client token
		clientName := opts.ClientName
		if clientName == "" {
			clientName = "Fabrial Workstation"
		}

		loginPayload, _ := json.Marshal(map[string]interface{}{
			"email":       opts.Email,
			"password":    opts.Password,
			"client_type": "agent",
			"client_name": clientName,
		})

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/v1/auth/login", bytes.NewReader(loginPayload))
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed to create login request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("connection to control plane failed: %w", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			var errResp map[string]string
			_ = json.NewDecoder(resp.Body).Decode(&errResp)
			msg := errResp["message"]
			if msg == "" {
				msg = errResp["error"]
			}
			if msg == "" {
				msg = fmt.Sprintf("status code %d", resp.StatusCode)
			}
			return nil, nil, nil, fmt.Errorf("authentication failed: %s", msg)
		}

		var loginResult struct {
			Status string `json:"status"`
			Token  string `json:"token"`
			User   struct {
				UserID   string   `json:"user_id"`
				TenantID string   `json:"tenant_id"`
				OrgName  string   `json:"org_name"`
				Email    string   `json:"email"`
				Name     string   `json:"name"`
				Role     string   `json:"role"`
				Scopes   []string `json:"scopes"`
			} `json:"user"`
		}

		if err := json.NewDecoder(resp.Body).Decode(&loginResult); err != nil {
			return nil, nil, nil, fmt.Errorf("invalid login response: %w", err)
		}

		rawToken = loginResult.Token
		authCtx.TenantID = loginResult.User.TenantID
		authCtx.UserID = loginResult.User.UserID
		authCtx.OrgName = loginResult.User.OrgName
		authCtx.Email = loginResult.User.Email
		authCtx.Name = loginResult.User.Name
		authCtx.Role = loginResult.User.Role
		authCtx.Scopes = loginResult.User.Scopes
		authCtx.CreatedAt = time.Now().UTC()
		authCtx.ExpiresAt = time.Now().UTC().Add(30 * 24 * time.Hour)
	} else {
		return nil, nil, nil, ErrCredentialsRequired
	}

	// 2. Locksmith Hardware Enclave Storage with Biometric Amortization
	if opts.UseLocksmith {
		lockKey := "fabrial_agent_token"
		if err := StoreLocksmithSecret(lockKey, rawToken); err == nil {
			authCtx.TokenStorage = "locksmith"
			authCtx.LocksmithKey = lockKey
			authCtx.Token = "" // Zero plaintext token before serializing to disk
		} else {
			authCtx.Token = rawToken
			authCtx.TokenStorage = "file"
		}
	} else {
		authCtx.Token = rawToken
		authCtx.TokenStorage = "file"
	}
	SetCachedToken(rawToken, 5*time.Minute)

	// 3. Pull down and cryptographically verify the policy bundle
	bundle, toolchain, err := PullAndVerifyPolicy(serverURL, rawToken, authCtx.TenantID, opts.Insecure)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to synchronize policy bundle: %w", err)
	}
	if bundle != nil && len(bundle.SignerPublicKey) > 0 && strings.TrimSpace(authCtx.AuthorityPublicKey) == "" {
		authCtx.AuthorityPublicKey = hex.EncodeToString(bundle.SignerPublicKey)
	}

	// 4. Persist authenticated session
	if err := SaveFabrialAuth(&authCtx); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to persist auth credentials: %w", err)
	}

	return &authCtx, bundle, toolchain, nil
}

// Register dynamically registers a new Fabrial agent client, issues an agent token,
// seals it in Locksmith, and synchronizes the latest signed policy bundle.
func Register(ctx context.Context, opts LoginOptions) (*FabrialAuthContext, *PolicyBundle, *ToolchainPolicies, error) {
	serverURL := strings.TrimRight(opts.ServerURL, "/")
	if serverURL == "" {
		serverURL = "https://localhost:9443"
	}

	if opts.Email == "" || opts.Password == "" {
		return nil, nil, nil, ErrCredentialsRequired
	}

	clientName := opts.ClientName
	if clientName == "" {
		clientName = "Fabrial Workstation"
	}

	var authCtx FabrialAuthContext
	authCtx.ServerURL = serverURL

	tr := &http.Transport{
		TLSClientConfig: NewTLSConfig(opts.Insecure),
	}
	httpClient := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}

	regPayload, _ := json.Marshal(map[string]interface{}{
		"email":       opts.Email,
		"password":    opts.Password,
		"client_name": clientName,
		"client_type": "agent",
		"scopes":      []string{"telemetry:write", "policy:read"},
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/v1/auth/register-client", bytes.NewReader(regPayload))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to build registration request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("connection to control plane failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		var errResp map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		msg := errResp["message"]
		if msg == "" {
			msg = errResp["error"]
		}
		if msg == "" {
			msg = fmt.Sprintf("status code %d", resp.StatusCode)
		}
		return nil, nil, nil, fmt.Errorf("registration failed: %s", msg)
	}

	var regResult struct {
		Status   string   `json:"status"`
		Token    string   `json:"token"`
		ClientID string   `json:"client_id"`
		TenantID string   `json:"tenant_id"`
		OrgName  string   `json:"org_name"`
		Role     string   `json:"role"`
		Scopes   []string `json:"scopes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&regResult); err != nil {
		return nil, nil, nil, fmt.Errorf("invalid registration response: %w", err)
	}

	rawToken := regResult.Token
	authCtx.TenantID = regResult.TenantID
	authCtx.UserID = regResult.ClientID
	authCtx.OrgName = regResult.OrgName
	authCtx.Email = opts.Email
	authCtx.Name = clientName
	authCtx.Role = regResult.Role
	authCtx.Scopes = regResult.Scopes
	authCtx.CreatedAt = time.Now().UTC()
	authCtx.ExpiresAt = time.Now().UTC().Add(30 * 24 * time.Hour)

	// Locksmith Hardware Enclave Storage with Biometric Amortization
	if opts.UseLocksmith {
		lockKey := "fabrial_agent_token"
		if err := StoreLocksmithSecret(lockKey, rawToken); err == nil {
			authCtx.TokenStorage = "locksmith"
			authCtx.LocksmithKey = lockKey
			authCtx.Token = "" // Zero plaintext token before serializing
		} else {
			authCtx.Token = rawToken
			authCtx.TokenStorage = "file"
		}
	} else {
		authCtx.Token = rawToken
		authCtx.TokenStorage = "file"
	}
	SetCachedToken(rawToken, 5*time.Minute)

	bundle, toolchain, err := PullAndVerifyPolicy(serverURL, rawToken, authCtx.TenantID, opts.Insecure)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to synchronize policy bundle: %w", err)
	}
	if bundle != nil && len(bundle.SignerPublicKey) > 0 && strings.TrimSpace(authCtx.AuthorityPublicKey) == "" {
		authCtx.AuthorityPublicKey = hex.EncodeToString(bundle.SignerPublicKey)
	}

	if err := SaveFabrialAuth(&authCtx); err != nil {
		return nil, nil, nil, fmt.Errorf("failed to persist auth credentials: %w", err)
	}

	return &authCtx, bundle, toolchain, nil
}

// Status returns current authentication context and cached policy status.
func Status() (*FabrialAuthContext, *PolicyBundle, error) {
	authCtx, err := LoadFabrialAuth()
	if err != nil {
		return nil, nil, err
	}

	bundle, _, _ := LoadCachedPolicy()
	return authCtx, bundle, nil
}

// Logout revokes and clears local authentication state.
func Logout() error {
	return ClearFabrialAuth()
}

// PullPolicy synchronizes the latest signed policy bundle using the active authentication token.
func PullPolicy(insecure bool) (*PolicyBundle, *ToolchainPolicies, error) {
	authCtx, err := LoadFabrialAuth()
	if err != nil {
		return nil, nil, fmt.Errorf("cannot pull policy: %w", err)
	}

	tok, err := authCtx.ResolveToken()
	if err != nil {
		return nil, nil, fmt.Errorf("cannot resolve token: %w", err)
	}

	return PullAndVerifyPolicy(authCtx.ServerURL, tok, authCtx.TenantID, insecure)
}
