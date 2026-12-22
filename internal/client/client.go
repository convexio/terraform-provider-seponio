// Package client implements a typed HTTP client for the Seponio Control Plane REST API (/api/v1/*).
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ErrNotFound is returned when the Seponio API responds with HTTP 404.
var ErrNotFound = errors.New("seponio: resource not found")

// APIError captures an RFC 9457 Problem Details error returned by Seponio.
type APIError struct {
	Status    int
	Code      string
	Title     string
	Detail    string
	RequestID string
}

func (e *APIError) Error() string {
	var msg string
	if e.Detail != "" {
		msg = fmt.Sprintf("seponio API %d (%s): %s", e.Status, e.Code, e.Detail)
	} else {
		msg = fmt.Sprintf("seponio API %d (%s): %s", e.Status, e.Code, e.Title)
	}
	if e.RequestID != "" {
		msg += fmt.Sprintf(" [request %s]", e.RequestID)
	}
	return msg
}

// Client talks to a single Seponio control plane endpoint using a Bearer API token.
type Client struct {
	endpoint      string
	token         string
	tenant        string
	approverToken string
	userAgent     string
	http          *http.Client
	Backoff       time.Duration
	Attempts      int
}

// New constructs a validated Seponio REST client.
func New(endpoint, token, tenant, approverToken, userAgent string) (*Client, error) {
	return NewWithCA(endpoint, token, tenant, approverToken, userAgent, "")
}

// NewWithCA constructs a validated Seponio REST client with an optional PEM CA
// certificate bundle appended to system roots for self-hosted PKI.
func NewWithCA(endpoint, token, tenant, approverToken, userAgent, caCertFile string) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("endpoint must be an http(s) URL, got %q", endpoint)
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("token must be non-empty")
	}
	transport, err := TransportWithCA(caCertFile)
	if err != nil {
		return nil, err
	}
	return &Client{
		endpoint:      strings.TrimRight(u.String(), "/"),
		token:         strings.TrimSpace(token),
		tenant:        strings.TrimSpace(tenant),
		approverToken: strings.TrimSpace(approverToken),
		userAgent:     userAgent,
		http:          &http.Client{Transport: transport, Timeout: 60 * time.Second},
		Backoff:       time.Second,
		Attempts:      6,
	}, nil
}

// TransportWithCA clones http.DefaultTransport with RFC 6761 .localhost
// loopback resolution and an optional PEM CA certificate file.
func TransportWithCA(caCertFile string) (http.RoundTripper, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err == nil && strings.HasSuffix(strings.ToLower(host), ".localhost") {
			addr = net.JoinHostPort("127.0.0.1", port)
		}
		return dialer.DialContext(ctx, network, addr)
	}
	if strings.TrimSpace(caCertFile) != "" {
		pemBytes, err := os.ReadFile(strings.TrimSpace(caCertFile))
		if err != nil {
			return nil, fmt.Errorf("read ca_cert_file %q: %w", caCertFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("ca_cert_file %q contains no valid PEM certificates", caCertFile)
		}
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return transport, nil
}

func newIdempotencyKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "tf-" + hex.EncodeToString(b[:])
}

// HasApproverToken reports whether a distinct second-admin approver token is configured.
func (c *Client) HasApproverToken() bool {
	return c.approverToken != ""
}

func (c *Client) doWithToken(ctx context.Context, token, method, path string, reqBody, out any) error {
	var rawBody []byte
	if reqBody != nil {
		var err error
		rawBody, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
	}
	idempotencyKey := ""
	if method != http.MethodGet {
		idempotencyKey = newIdempotencyKey()
	}
	attempts := c.Attempts
	if attempts <= 0 {
		attempts = 1
	}
	wait := c.Backoff
	if wait <= 0 {
		wait = time.Second
	}

	for attempt := 1; ; attempt++ {
		var bodyReader io.Reader
		if rawBody != nil {
			bodyReader = bytes.NewReader(rawBody)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, bodyReader)
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		if c.userAgent != "" {
			req.Header.Set("User-Agent", c.userAgent)
		}
		if c.tenant != "" {
			req.Header.Set("X-Seponio-Tenant", c.tenant)
		}
		if idempotencyKey != "" {
			req.Header.Set("Idempotency-Key", idempotencyKey)
		}
		if rawBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.http.Do(req)
		retry := false
		var respBytes []byte
		if err != nil {
			retry = ctx.Err() == nil
			err = fmt.Errorf("%s %s: %w", method, path, err)
		} else {
			var rerr error
			respBytes, rerr = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			_ = resp.Body.Close()
			if rerr != nil {
				err = fmt.Errorf("read response: %w", rerr)
				retry = ctx.Err() == nil
			} else if resp.StatusCode == http.StatusNotFound {
				return ErrNotFound
			} else if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				apiErr := &APIError{
					Status:    resp.StatusCode,
					RequestID: resp.Header.Get("X-Request-Id"),
				}
				var prob struct {
					Code      string `json:"code"`
					Title     string `json:"title"`
					Detail    string `json:"detail"`
					RequestID string `json:"request_id"`
				}
				if json.Unmarshal(respBytes, &prob) == nil {
					apiErr.Code = prob.Code
					apiErr.Title = prob.Title
					apiErr.Detail = prob.Detail
					if prob.RequestID != "" {
						apiErr.RequestID = prob.RequestID
					}
				}
				if apiErr.Detail == "" {
					apiErr.Detail = strings.TrimSpace(string(respBytes))
				}
				err = apiErr
				retry = resp.StatusCode == http.StatusTooManyRequests ||
					resp.StatusCode == http.StatusServiceUnavailable ||
					(resp.StatusCode == http.StatusConflict && apiErr.Code == "idempotency.in_progress")
				if retry {
					if s, perr := strconv.Atoi(resp.Header.Get("Retry-After")); perr == nil && s > 0 {
						wait = time.Duration(s) * time.Second
					}
				}
			}
		}

		if err == nil {
			if out != nil && len(respBytes) > 0 {
				if derr := json.Unmarshal(respBytes, out); derr != nil {
					return fmt.Errorf("decode response for %s %s: %w", method, path, derr)
				}
			}
			return nil
		}
		if !retry || attempt >= attempts {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		wait = min(wait*2, 8*time.Second)
	}
}

func (c *Client) do(ctx context.Context, method, path string, reqBody, out any) error {
	return c.doWithToken(ctx, c.token, method, path, reqBody, out)
}

// ---------------------------------------------------------------------------
// Domain models matching seponio-store::models
// ---------------------------------------------------------------------------

// Tenant represents GET /api/v1/tenant and PUT /api/v1/tenant/settings responses.
type Tenant struct {
	ID                string   `json:"id"`
	Slug              string   `json:"slug"`
	DisplayName       string   `json:"display_name"`
	AgeRecipients     []string `json:"age_recipients"`
	ExcubioWebhookURL *string  `json:"excubio_webhook_url"`
	SingleAdminMode   bool     `json:"single_admin_mode"`
	ExternalID        *string  `json:"external_id,omitempty"`
	CreatedAtUnix     int64    `json:"created_at_unix"`
}

// UpdateTenantSettingsRequest is the body for PUT /api/v1/tenant/settings.
type UpdateTenantSettingsRequest struct {
	AgeRecipients     []string `json:"age_recipients"`
	ExcubioWebhookURL *string  `json:"excubio_webhook_url"`
	SingleAdminMode   *bool    `json:"single_admin_mode,omitempty"`
}

// BackupPolicySpec is the declarative backup policy payload.
type BackupPolicySpec struct {
	Paths                []string `json:"paths"`
	Excludes             []string `json:"excludes"`
	IntervalSeconds      *int64   `json:"interval_seconds,omitempty"`
	KeepDaily            *int64   `json:"keep_daily,omitempty"`
	KeepWeekly           *int64   `json:"keep_weekly,omitempty"`
	KeepMonthly          *int64   `json:"keep_monthly,omitempty"`
	KeepYearly           *int64   `json:"keep_yearly,omitempty"`
	SkipOnBattery        *bool    `json:"skip_on_battery,omitempty"`
	SkipOnMeteredNetwork *bool    `json:"skip_on_metered_network,omitempty"`
	ApfsSnapshot         *bool    `json:"apfs_snapshot,omitempty"`
	StaleAfterSecs       *int64   `json:"stale_after_secs,omitempty"`
}

// Equal reports whether two BackupPolicySpec values are semantically identical.
func (s BackupPolicySpec) Equal(other BackupPolicySpec) bool {
	if !stringSliceEqual(s.Paths, other.Paths) || !stringSliceEqual(s.Excludes, other.Excludes) {
		return false
	}
	return int64PtrEqual(s.IntervalSeconds, other.IntervalSeconds) &&
		int64PtrEqual(s.KeepDaily, other.KeepDaily) &&
		int64PtrEqual(s.KeepWeekly, other.KeepWeekly) &&
		int64PtrEqual(s.KeepMonthly, other.KeepMonthly) &&
		int64PtrEqual(s.KeepYearly, other.KeepYearly) &&
		boolPtrEqual(s.SkipOnBattery, other.SkipOnBattery) &&
		boolPtrEqual(s.SkipOnMeteredNetwork, other.SkipOnMeteredNetwork) &&
		boolPtrEqual(s.ApfsSnapshot, other.ApfsSnapshot) &&
		int64PtrEqual(s.StaleAfterSecs, other.StaleAfterSecs)
}

func stringSliceEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func int64PtrEqual(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func boolPtrEqual(a, b *bool) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

// BackupPolicyRecord represents an active persisted backup policy.
type BackupPolicyRecord struct {
	ID            string           `json:"id"`
	TenantID      string           `json:"tenant_id"`
	ScopeKind     string           `json:"scope_kind"`
	ScopeKey      string           `json:"scope_key"`
	Revision      int64            `json:"revision"`
	Spec          BackupPolicySpec `json:"spec"`
	UpdatedBy     string           `json:"updated_by"`
	UpdatedAtUnix int64            `json:"updated_at_unix"`
}

// PolicyChangeSetRecord represents a pending or decided backup policy change set.
type PolicyChangeSetRecord struct {
	ID               string           `json:"id"`
	TenantID         string           `json:"tenant_id"`
	ScopeKind        string           `json:"scope_kind"`
	ScopeKey         string           `json:"scope_key"`
	ProposedSpec     BackupPolicySpec `json:"proposed_spec"`
	Summary          string           `json:"summary"`
	RequiresFourEyes bool             `json:"requires_four_eyes"`
	State            string           `json:"state"`
	ProposerID       string           `json:"proposer_id"`
	ApproverID       *string          `json:"approver_id"`
	DecisionNote     *string          `json:"decision_note"`
	CreatedAtUnix    int64            `json:"created_at_unix"`
	DecidedAtUnix    *int64           `json:"decided_at_unix"`
}

// ProposePolicyChangeRequest is the body for POST /api/v1/policy-changes.
type ProposePolicyChangeRequest struct {
	ScopeKind    string           `json:"scope_kind"`
	ScopeKey     string           `json:"scope_key"`
	ProposedSpec BackupPolicySpec `json:"proposed_spec"`
	Summary      string           `json:"summary"`
}

// DecidePolicyChangeRequest is the body for POST /api/v1/policy-changes/{id}/approve.
type DecidePolicyChangeRequest struct {
	Note *string `json:"note"`
}

// ApprovePolicyChangeResponse is returned by POST /api/v1/policy-changes/{id}/approve.
type ApprovePolicyChangeResponse struct {
	ChangeSet PolicyChangeSetRecord `json:"change_set"`
	Policy    BackupPolicyRecord    `json:"policy"`
}

// VaultMcpPolicyRecord represents an active approved Vault MCP Cedar policy.
type VaultMcpPolicyRecord struct {
	ID            string `json:"id"`
	TenantID      string `json:"tenant_id"`
	Version       int64  `json:"version"`
	CedarSource   string `json:"cedar_source"`
	SHA256        string `json:"sha256"`
	Summary       string `json:"summary"`
	ApprovedBy    string `json:"approved_by"`
	CreatedAtUnix int64  `json:"created_at_unix"`
}

// VaultMcpPolicyChangeSetRecord represents a pending or decided Vault MCP policy change set.
type VaultMcpPolicyChangeSetRecord struct {
	ID                  string  `json:"id"`
	TenantID            string  `json:"tenant_id"`
	ProposedCedarSource string  `json:"proposed_cedar_source"`
	ProposedSHA256      string  `json:"proposed_sha256"`
	Summary             string  `json:"summary"`
	ProposerID          string  `json:"proposer_id"`
	RequiresFourEyes    bool    `json:"requires_four_eyes"`
	State               string  `json:"state"`
	DeciderID           *string `json:"decider_id"`
	DecisionReason      string  `json:"decision_reason"`
	CreatedAtUnix       int64   `json:"created_at_unix"`
	DecidedAtUnix       *int64  `json:"decided_at_unix"`
}

// ProposeVaultMcpPolicyRequest is the body for POST /api/v1/vault/policy-changes.
type ProposeVaultMcpPolicyRequest struct {
	CedarSource string `json:"cedar_source"`
	Summary     string `json:"summary"`
}

// VaultMcpDecisionRequest is the body for POST /api/v1/vault/policy-changes/{id}/approve.
type VaultMcpDecisionRequest struct {
	Reason string `json:"reason"`
}

// VaultMcpPolicyDecisionResponse is returned by POST /api/v1/vault/policy-changes/{id}/approve.
type VaultMcpPolicyDecisionResponse struct {
	ChangeSet       VaultMcpPolicyChangeSetRecord `json:"change_set"`
	ActivatedPolicy *VaultMcpPolicyRecord         `json:"activated_policy"`
}

// ApiTokenRecord represents metadata for a control-plane API token.
type ApiTokenRecord struct {
	ID            string `json:"id"`
	TenantID      string `json:"tenant_id"`
	PrincipalID   string `json:"principal_id"`
	DisplayName   string `json:"display_name"`
	Role          string `json:"role"`
	CreatedAtUnix int64  `json:"created_at_unix"`
	ExpiresAtUnix *int64 `json:"expires_at_unix"`
	RevokedAtUnix *int64 `json:"revoked_at_unix"`
}

// CreateApiTokenRequest is the body for POST /api/v1/api-tokens.
type CreateApiTokenRequest struct {
	PrincipalID string `json:"principal_id"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	TTLSeconds  *int64 `json:"ttl_seconds,omitempty"`
}

// CreateApiTokenResponse is returned by POST /api/v1/api-tokens.
type CreateApiTokenResponse struct {
	Record         ApiTokenRecord `json:"record"`
	PlaintextToken string         `json:"plaintext_token"`
}

// AgentRecord represents an enrolled Seponio endpoint agent.
type AgentRecord struct {
	ID                   string `json:"id"`
	TenantID             string `json:"tenant_id"`
	HostID               string `json:"host_id"`
	Hostname             string `json:"hostname"`
	OS                   string `json:"os"`
	Arch                 string `json:"arch"`
	AgentVersion         string `json:"agent_version"`
	GroupName            string `json:"group_name"`
	RepositoryURL        string `json:"repository_url"`
	CertCN               string `json:"cert_cn"`
	CertSerial           string `json:"cert_serial"`
	CertNotAfterUnix     int64  `json:"cert_not_after_unix"`
	FdaGranted           *bool  `json:"fda_granted"`
	LastHeartbeatUnix    *int64 `json:"last_heartbeat_unix"`
	LastBackupUnix       *int64 `json:"last_backup_unix"`
	LastExitCode         *int64 `json:"last_exit_code"`
	ActivePolicyRevision int64  `json:"active_policy_revision"`
	EnrolledAtUnix       int64  `json:"enrolled_at_unix"`
}

// ---------------------------------------------------------------------------
// API Methods
// ---------------------------------------------------------------------------

// GetTenant returns the authenticated tenant's current record.
func (c *Client) GetTenant(ctx context.Context) (*Tenant, error) {
	var out Tenant
	if err := c.do(ctx, http.MethodGet, "/api/v1/tenant", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateTenantSettings updates age_recipients, excubio_webhook_url, and single_admin_mode.
func (c *Client) UpdateTenantSettings(ctx context.Context, req UpdateTenantSettingsRequest) (*Tenant, error) {
	if req.AgeRecipients == nil {
		req.AgeRecipients = []string{}
	}
	var out Tenant
	if err := c.do(ctx, http.MethodPut, "/api/v1/tenant/settings", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPolicies returns all active backup policies in the tenant.
func (c *Client) ListPolicies(ctx context.Context) ([]BackupPolicyRecord, error) {
	var out []BackupPolicyRecord
	if err := c.do(ctx, http.MethodGet, "/api/v1/policies", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetPolicy finds a single active backup policy by (scope_kind, scope_key).
// Uses ListPolicies so it remains compatible with seponio-server versions before
// GET /api/v1/policies/{scope_kind}/{scope_key} was introduced.
func (c *Client) GetPolicy(ctx context.Context, scopeKind, scopeKey string) (*BackupPolicyRecord, error) {
	list, err := c.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ScopeKind == scopeKind && list[i].ScopeKey == scopeKey {
			return &list[i], nil
		}
	}
	return nil, ErrNotFound
}

// DeletePolicy deletes an active backup policy by (scope_kind, scope_key).
func (c *Client) DeletePolicy(ctx context.Context, scopeKind, scopeKey string) error {
	path := fmt.Sprintf("/api/v1/policies/%s/%s", url.PathEscape(scopeKind), url.PathEscape(scopeKey))
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// ListPolicyChanges returns policy change sets for the tenant.
func (c *Client) ListPolicyChanges(ctx context.Context) ([]PolicyChangeSetRecord, error) {
	var out []PolicyChangeSetRecord
	if err := c.do(ctx, http.MethodGet, "/api/v1/policy-changes", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ProposePolicyChange creates a new pending backup policy change set.
func (c *Client) ProposePolicyChange(ctx context.Context, req ProposePolicyChangeRequest) (*PolicyChangeSetRecord, error) {
	if req.ProposedSpec.Paths == nil {
		req.ProposedSpec.Paths = []string{}
	}
	if req.ProposedSpec.Excludes == nil {
		req.ProposedSpec.Excludes = []string{}
	}
	var out PolicyChangeSetRecord
	if err := c.do(ctx, http.MethodPost, "/api/v1/policy-changes", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ApprovePolicyChange approves a pending policy change set using either the primary token or approver_token.
func (c *Client) ApprovePolicyChange(ctx context.Context, changeID, note string, useApprover bool) (*ApprovePolicyChangeResponse, error) {
	tok := c.token
	if useApprover {
		tok = c.approverToken
	}
	var notePtr *string
	if note != "" {
		notePtr = &note
	}
	var out ApprovePolicyChangeResponse
	path := "/api/v1/policy-changes/" + url.PathEscape(changeID) + "/approve"
	if err := c.doWithToken(ctx, tok, http.MethodPost, path, DecidePolicyChangeRequest{Note: notePtr}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListVaultMcpPolicies returns all approved Vault MCP Cedar policy versions (newest first).
func (c *Client) ListVaultMcpPolicies(ctx context.Context) ([]VaultMcpPolicyRecord, error) {
	var out []VaultMcpPolicyRecord
	if err := c.do(ctx, http.MethodGet, "/api/v1/vault/policies", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetLatestVaultMcpPolicy returns the highest-version active Vault MCP Cedar policy.
func (c *Client) GetLatestVaultMcpPolicy(ctx context.Context) (*VaultMcpPolicyRecord, error) {
	list, err := c.ListVaultMcpPolicies(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNotFound
	}
	best := &list[0]
	for i := 1; i < len(list); i++ {
		if list[i].Version > best.Version {
			best = &list[i]
		}
	}
	return best, nil
}

// ListVaultMcpPolicyChanges returns pending and decided Vault MCP policy change sets.
func (c *Client) ListVaultMcpPolicyChanges(ctx context.Context) ([]VaultMcpPolicyChangeSetRecord, error) {
	var out []VaultMcpPolicyChangeSetRecord
	if err := c.do(ctx, http.MethodGet, "/api/v1/vault/policy-changes", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ProposeVaultMcpPolicyChange creates a new pending Vault MCP Cedar policy change set.
func (c *Client) ProposeVaultMcpPolicyChange(ctx context.Context, req ProposeVaultMcpPolicyRequest) (*VaultMcpPolicyChangeSetRecord, error) {
	var out VaultMcpPolicyChangeSetRecord
	if err := c.do(ctx, http.MethodPost, "/api/v1/vault/policy-changes", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ApproveVaultMcpPolicyChange approves a pending Vault MCP Cedar policy change set.
func (c *Client) ApproveVaultMcpPolicyChange(ctx context.Context, changeID, reason string, useApprover bool) (*VaultMcpPolicyDecisionResponse, error) {
	tok := c.token
	if useApprover {
		tok = c.approverToken
	}
	var out VaultMcpPolicyDecisionResponse
	path := "/api/v1/vault/policy-changes/" + url.PathEscape(changeID) + "/approve"
	if err := c.doWithToken(ctx, tok, http.MethodPost, path, VaultMcpDecisionRequest{Reason: reason}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListApiTokens returns all API token records in the tenant.
func (c *Client) ListApiTokens(ctx context.Context) ([]ApiTokenRecord, error) {
	var out []ApiTokenRecord
	if err := c.do(ctx, http.MethodGet, "/api/v1/api-tokens", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateApiToken creates a new scoped API token and returns its one-time plaintext secret.
func (c *Client) CreateApiToken(ctx context.Context, req CreateApiTokenRequest) (*CreateApiTokenResponse, error) {
	var out CreateApiTokenResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/api-tokens", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeApiToken revokes an API token by UUID.
func (c *Client) RevokeApiToken(ctx context.Context, tokenID string) error {
	path := "/api/v1/api-tokens/" + url.PathEscape(tokenID)
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// ListAgents returns all enrolled endpoint agents in the tenant.
func (c *Client) ListAgents(ctx context.Context) ([]AgentRecord, error) {
	var out []AgentRecord
	if err := c.do(ctx, http.MethodGet, "/api/v1/agents", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}
