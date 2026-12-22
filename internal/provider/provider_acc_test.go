package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"

	"github.com/convexio/terraform-provider-seponio/internal/client"
)

const (
	testAdminToken    = "spapi_test_admin_primary"
	testApproverToken = "spapi_test_admin_approver"
	testTenantID      = "01a28d15-d24e-7a23-8a53-7303f4bceec8"
	testExternalID    = "d0657872-4e6e-447d-8833-bb2dc8eb21ca"
)

type fakeSeponio struct {
	mu           sync.Mutex
	seq          int
	tenant       client.Tenant
	policies     map[string]client.BackupPolicyRecord
	changes      map[string]client.PolicyChangeSetRecord
	vaultPols    []client.VaultMcpPolicyRecord
	vaultChanges map[string]client.VaultMcpPolicyChangeSetRecord
	apiTokens    map[string]client.ApiTokenRecord
	agents       []client.AgentRecord
}

func newFakeSeponio(t *testing.T, singleAdmin bool) (*httptest.Server, *fakeSeponio) {
	t.Helper()
	ext := testExternalID
	f := &fakeSeponio{
		tenant: client.Tenant{
			ID:              testTenantID,
			Slug:            "household",
			DisplayName:     "Household",
			AgeRecipients:   []string{},
			SingleAdminMode: singleAdmin,
			ExternalID:      &ext,
			CreatedAtUnix:   1797663347,
		},
		policies:     map[string]client.BackupPolicyRecord{},
		changes:      map[string]client.PolicyChangeSetRecord{},
		vaultChanges: map[string]client.VaultMcpPolicyChangeSetRecord{},
		apiTokens:    map[string]client.ApiTokenRecord{},
		agents: []client.AgentRecord{
			{
				ID:                   "01a28d20-0000-7000-8000-000000000001",
				TenantID:             testTenantID,
				HostID:               "halo",
				Hostname:             "halo.home",
				OS:                   "linux",
				Arch:                 "amd64",
				AgentVersion:         "0.4.0",
				GroupName:            "always-on",
				RepositoryURL:        "rest:https://backup.example.com/seponio-halo/",
				CertCN:               "seponio-halo",
				CertSerial:           "01",
				CertNotAfterUnix:     1900000000,
				ActivePolicyRevision: 1,
				EnrolledAtUnix:       1797663400,
			},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(srv.Close)
	return srv, f
}

func (f *fakeSeponio) nextID(prefix string) string {
	f.seq++
	return fmt.Sprintf("01a28d99-0000-7000-8000-%s%08d", prefix, f.seq)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeProblem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "about:blank",
		"title":  http.StatusText(status),
		"status": status,
		"code":   code,
		"detail": detail,
	})
}

func specRequiresFourEyes(cur *client.BackupPolicySpec, prop client.BackupPolicySpec) bool {
	if cur == nil {
		return false
	}
	if cur.KeepDaily != nil && (prop.KeepDaily == nil || *prop.KeepDaily < *cur.KeepDaily) {
		return true
	}
	if cur.KeepWeekly != nil && (prop.KeepWeekly == nil || *prop.KeepWeekly < *cur.KeepWeekly) {
		return true
	}
	if cur.KeepMonthly != nil && (prop.KeepMonthly == nil || *prop.KeepMonthly < *cur.KeepMonthly) {
		return true
	}
	if cur.KeepYearly != nil && (prop.KeepYearly == nil || *prop.KeepYearly < *cur.KeepYearly) {
		return true
	}
	for _, ex := range prop.Excludes {
		found := false
		for _, old := range cur.Excludes {
			if old == ex {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	for _, old := range cur.Paths {
		found := false
		for _, p := range prop.Paths {
			if p == old {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	if cur.IntervalSeconds != nil && prop.IntervalSeconds != nil && *prop.IntervalSeconds > *cur.IntervalSeconds {
		return true
	}
	if cur.StaleAfterSecs != nil && prop.StaleAfterSecs != nil && *prop.StaleAfterSecs > *cur.StaleAfterSecs {
		return true
	}
	return false
}

func (f *fakeSeponio) serveHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	var principal string
	switch r.Header.Get("Authorization") {
	case "Bearer " + testAdminToken:
		principal = "ops-opentofu"
	case "Bearer " + testApproverToken:
		principal = "ops-approver"
	default:
		writeProblem(w, http.StatusUnauthorized, "unauthorized", "invalid token")
		return
	}
	if reqTenant := r.Header.Get("X-Seponio-Tenant"); reqTenant != "" {
		if reqTenant != f.tenant.ID && reqTenant != f.tenant.Slug && (f.tenant.ExternalID == nil || reqTenant != *f.tenant.ExternalID) {
			writeProblem(w, http.StatusForbidden, "forbidden", "tenant mismatch")
			return
		}
	}

	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/api/v1/tenant":
		writeJSON(w, http.StatusOK, f.tenant)

	case r.Method == http.MethodPut && p == "/api/v1/tenant/settings":
		var req client.UpdateTenantSettingsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeProblem(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		for _, rcp := range req.AgeRecipients {
			if !strings.HasPrefix(rcp, "age1") {
				writeProblem(w, http.StatusBadRequest, "bad_request", "invalid age recipient")
				return
			}
		}
		if req.AgeRecipients == nil {
			req.AgeRecipients = []string{}
		}
		f.tenant.AgeRecipients = req.AgeRecipients
		f.tenant.ExcubioWebhookURL = req.ExcubioWebhookURL
		if req.SingleAdminMode != nil {
			f.tenant.SingleAdminMode = *req.SingleAdminMode
		}
		writeJSON(w, http.StatusOK, f.tenant)

	case r.Method == http.MethodGet && p == "/api/v1/agents":
		writeJSON(w, http.StatusOK, f.agents)

	case r.Method == http.MethodGet && p == "/api/v1/policies":
		out := make([]client.BackupPolicyRecord, 0, len(f.policies))
		for _, rec := range f.policies {
			out = append(out, rec)
		}
		writeJSON(w, http.StatusOK, out)

	case strings.HasPrefix(p, "/api/v1/policies/"):
		rest := strings.TrimPrefix(p, "/api/v1/policies/")
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 {
			writeProblem(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		key := parts[0] + "/" + parts[1]
		rec, ok := f.policies[key]
		if !ok {
			writeProblem(w, http.StatusNotFound, "not_found", "backup policy not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, rec)
		case http.MethodDelete:
			delete(f.policies, key)
			writeJSON(w, http.StatusOK, rec)
		default:
			writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		}

	case r.Method == http.MethodGet && p == "/api/v1/policy-changes":
		out := make([]client.PolicyChangeSetRecord, 0, len(f.changes))
		for _, cs := range f.changes {
			out = append(out, cs)
		}
		writeJSON(w, http.StatusOK, out)

	case r.Method == http.MethodPost && p == "/api/v1/policy-changes":
		var req client.ProposePolicyChangeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeProblem(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		key := req.ScopeKind + "/" + req.ScopeKey
		var cur *client.BackupPolicySpec
		if existing, ok := f.policies[key]; ok {
			c := existing.Spec
			cur = &c
		}
		reqFourEyes := !f.tenant.SingleAdminMode && specRequiresFourEyes(cur, req.ProposedSpec)
		cs := client.PolicyChangeSetRecord{
			ID:               f.nextID("0001"),
			TenantID:         f.tenant.ID,
			ScopeKind:        req.ScopeKind,
			ScopeKey:         req.ScopeKey,
			ProposedSpec:     req.ProposedSpec,
			Summary:          req.Summary,
			RequiresFourEyes: reqFourEyes,
			State:            "pending",
			ProposerID:       principal,
			CreatedAtUnix:    1797664000,
		}
		f.changes[cs.ID] = cs
		writeJSON(w, http.StatusCreated, cs)

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/v1/policy-changes/") && strings.HasSuffix(p, "/approve"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/v1/policy-changes/"), "/approve")
		cs, ok := f.changes[id]
		if !ok || cs.State != "pending" {
			writeProblem(w, http.StatusNotFound, "not_found", "change set not found or already decided")
			return
		}
		if cs.RequiresFourEyes && cs.ProposerID == principal {
			writeProblem(w, http.StatusForbidden, "forbidden", "four-eyes requires a second distinct approver")
			return
		}
		var req client.DecidePolicyChangeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		approver := principal
		now := int64(1797664100)
		cs.State = "approved"
		cs.ApproverID = &approver
		cs.DecisionNote = req.Note
		cs.DecidedAtUnix = &now
		f.changes[id] = cs

		key := cs.ScopeKind + "/" + cs.ScopeKey
		rev := int64(1)
		polID := f.nextID("0002")
		if existing, ok := f.policies[key]; ok {
			rev = existing.Revision + 1
			polID = existing.ID
		}
		pol := client.BackupPolicyRecord{
			ID:            polID,
			TenantID:      f.tenant.ID,
			ScopeKind:     cs.ScopeKind,
			ScopeKey:      cs.ScopeKey,
			Revision:      rev,
			Spec:          cs.ProposedSpec,
			UpdatedBy:     principal,
			UpdatedAtUnix: now,
		}
		f.policies[key] = pol
		writeJSON(w, http.StatusOK, client.ApprovePolicyChangeResponse{ChangeSet: cs, Policy: pol})

	case r.Method == http.MethodGet && p == "/api/v1/vault/policies":
		writeJSON(w, http.StatusOK, f.vaultPols)

	case r.Method == http.MethodGet && p == "/api/v1/vault/policy-changes":
		out := make([]client.VaultMcpPolicyChangeSetRecord, 0, len(f.vaultChanges))
		for _, cs := range f.vaultChanges {
			out = append(out, cs)
		}
		writeJSON(w, http.StatusOK, out)

	case r.Method == http.MethodPost && p == "/api/v1/vault/policy-changes":
		var req client.ProposeVaultMcpPolicyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeProblem(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		sum := sha256.Sum256([]byte(req.CedarSource))
		cs := client.VaultMcpPolicyChangeSetRecord{
			ID:                  f.nextID("0003"),
			TenantID:            f.tenant.ID,
			ProposedCedarSource: req.CedarSource,
			ProposedSHA256:      hex.EncodeToString(sum[:]),
			Summary:             req.Summary,
			ProposerID:          principal,
			RequiresFourEyes:    !f.tenant.SingleAdminMode,
			State:               "pending",
			CreatedAtUnix:       1797664200,
		}
		f.vaultChanges[cs.ID] = cs
		writeJSON(w, http.StatusCreated, cs)

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/v1/vault/policy-changes/") && strings.HasSuffix(p, "/approve"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/v1/vault/policy-changes/"), "/approve")
		cs, ok := f.vaultChanges[id]
		if !ok || cs.State != "pending" {
			writeProblem(w, http.StatusNotFound, "not_found", "vault policy change set not found")
			return
		}
		if cs.RequiresFourEyes && cs.ProposerID == principal {
			writeProblem(w, http.StatusForbidden, "forbidden", "four-eyes forbids self-approval")
			return
		}
		var req client.VaultMcpDecisionRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		decider := principal
		now := int64(1797664300)
		cs.State = "approved"
		cs.DeciderID = &decider
		cs.DecisionReason = req.Reason
		cs.DecidedAtUnix = &now
		f.vaultChanges[id] = cs

		ver := int64(len(f.vaultPols) + 1)
		pol := client.VaultMcpPolicyRecord{
			ID:            f.nextID("0004"),
			TenantID:      f.tenant.ID,
			Version:       ver,
			CedarSource:   cs.ProposedCedarSource,
			SHA256:        cs.ProposedSHA256,
			Summary:       cs.Summary,
			ApprovedBy:    principal,
			CreatedAtUnix: now,
		}
		f.vaultPols = append(f.vaultPols, pol)
		writeJSON(w, http.StatusOK, client.VaultMcpPolicyDecisionResponse{ChangeSet: cs, ActivatedPolicy: &pol})

	case r.Method == http.MethodGet && p == "/api/v1/api-tokens":
		out := make([]client.ApiTokenRecord, 0, len(f.apiTokens))
		for _, tok := range f.apiTokens {
			out = append(out, tok)
		}
		writeJSON(w, http.StatusOK, out)

	case r.Method == http.MethodPost && p == "/api/v1/api-tokens":
		var req client.CreateApiTokenRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeProblem(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		now := int64(1797664400)
		var exp *int64
		if req.TTLSeconds != nil {
			v := now + *req.TTLSeconds
			exp = &v
		}
		rec := client.ApiTokenRecord{
			ID:            f.nextID("0005"),
			TenantID:      f.tenant.ID,
			PrincipalID:   req.PrincipalID,
			DisplayName:   req.DisplayName,
			Role:          req.Role,
			CreatedAtUnix: now,
			ExpiresAtUnix: exp,
		}
		f.apiTokens[rec.ID] = rec
		writeJSON(w, http.StatusCreated, client.CreateApiTokenResponse{
			Record:         rec,
			PlaintextToken: "spapi_generated_" + rec.ID[len(rec.ID)-8:],
		})

	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/api/v1/api-tokens/"):
		id := strings.TrimPrefix(p, "/api/v1/api-tokens/")
		rec, ok := f.apiTokens[id]
		if !ok {
			writeProblem(w, http.StatusNotFound, "not_found", "API token not found")
			return
		}
		now := int64(1797664500)
		rec.RevokedAtUnix = &now
		f.apiTokens[id] = rec
		writeJSON(w, http.StatusOK, rec)

	default:
		writeProblem(w, http.StatusNotFound, "not_found", "unknown route: "+r.Method+" "+p)
	}
}

var testProviders = map[string]func() (tfprotov6.ProviderServer, error){
	"seponio": providerserver.NewProtocol6WithError(New("test")()),
}

func TestMain(m *testing.M) {
	if os.Getenv("TF_ACC") != "" {
		for k, v := range map[string]string{
			"TF_ACC_PROVIDER_HOST":      "registry.opentofu.org",
			"TF_ACC_PROVIDER_NAMESPACE": "hashicorp",
		} {
			if os.Getenv(k) == "" {
				_ = os.Setenv(k, v)
			}
		}
	}
	os.Exit(m.Run())
}

func providerBlock(endpoint, approver string) string {
	extra := ""
	if approver != "" {
		extra = fmt.Sprintf("  approver_token = %q\n", approver)
	}
	return fmt.Sprintf(`provider "seponio" {
  endpoint = %q
  token    = %q
  tenant   = "household"
%s}
`, endpoint, testAdminToken, extra)
}

func TestAccTenantSettingsAndPoliciesSingleAdmin(t *testing.T) {
	srv, _ := newFakeSeponio(t, true)
	cedarV1 := `permit(principal, action, resource);`
	cedarV2 := `permit(principal, action, resource) when { true };`

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				Config: providerBlock(srv.URL, "") + fmt.Sprintf(`
resource "seponio_tenant_settings" "this" {
  single_admin_mode = true
  age_recipients    = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]
}

resource "seponio_backup_policy" "workstations" {
  scope_kind              = "group"
  scope_key               = "workstations"
  paths                   = ["/Users"]
  excludes                = ["**/.lima", "**/.colima"]
  interval_seconds        = 3600
  stale_after_secs        = 604800
  keep_daily              = 14
  keep_weekly             = 8
  keep_monthly            = 6
  keep_yearly             = 2
  apfs_snapshot           = true
  skip_on_battery         = true
  skip_on_metered_network = true
}

resource "seponio_vault_mcp_policy" "this" {
  cedar_source = %q
}

resource "seponio_api_token" "audit" {
  principal_id = "obsigio-audit"
  display_name = "Obsigio Audit Reader"
  role         = "auditor"
  ttl_seconds  = 86400
}

data "seponio_tenant" "current" {}
data "seponio_agents" "all" {}
`, cedarV1),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("seponio_tenant_settings.this", "slug", "household"),
					resource.TestCheckResourceAttr("seponio_tenant_settings.this", "single_admin_mode", "true"),
					resource.TestCheckResourceAttr("seponio_tenant_settings.this", "age_recipients.#", "1"),
					resource.TestCheckResourceAttr("seponio_backup_policy.workstations", "id", "group/workstations"),
					resource.TestCheckResourceAttr("seponio_backup_policy.workstations", "revision", "1"),
					resource.TestCheckResourceAttr("seponio_vault_mcp_policy.this", "version", "1"),
					resource.TestCheckResourceAttrSet("seponio_api_token.audit", "token"),
					resource.TestCheckResourceAttr("data.seponio_tenant.current", "display_name", "Household"),
					resource.TestCheckResourceAttr("data.seponio_agents.all", "agents.#", "1"),
					resource.TestCheckResourceAttr("data.seponio_agents.all", "agents.0.host_id", "halo"),
				),
			},
			{
				ResourceName:      "seponio_tenant_settings.this",
				ImportState:       true,
				ImportStateId:     "household",
				ImportStateVerify: true,
			},
			{
				ResourceName:      "seponio_backup_policy.workstations",
				ImportState:       true,
				ImportStateId:     "group/workstations",
				ImportStateVerify: true,
			},
			{
				Config: providerBlock(srv.URL, "") + fmt.Sprintf(`
resource "seponio_tenant_settings" "this" {
  single_admin_mode = true
  age_recipients    = []
}

resource "seponio_backup_policy" "workstations" {
  scope_kind              = "group"
  scope_key               = "workstations"
  paths                   = ["/Users"]
  excludes                = ["**/.lima", "**/.colima", "**/.cache"]
  interval_seconds        = 3600
  stale_after_secs        = 604800
  keep_daily              = 7
  keep_weekly             = 8
  keep_monthly            = 6
  keep_yearly             = 2
  apfs_snapshot           = true
  skip_on_battery         = true
  skip_on_metered_network = true
}

resource "seponio_vault_mcp_policy" "this" {
  cedar_source = %q
}
`, cedarV2),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("seponio_tenant_settings.this", "age_recipients.#", "0"),
					resource.TestCheckResourceAttr("seponio_backup_policy.workstations", "revision", "2"),
					resource.TestCheckResourceAttr("seponio_backup_policy.workstations", "keep_daily", "7"),
					resource.TestCheckResourceAttr("seponio_vault_mcp_policy.this", "version", "2"),
				),
			},
		},
	})
}

func TestAccFourEyesRequiresApproverOrSecondAdmin(t *testing.T) {
	srv, _ := newFakeSeponio(t, false)

	base := func(approver string, keepDaily int) string {
		return providerBlock(srv.URL, approver) + fmt.Sprintf(`
resource "seponio_backup_policy" "servers" {
  scope_kind       = "group"
  scope_key        = "always-on"
  interval_seconds = 3600
  stale_after_secs = 28800
  keep_daily       = %d
}
`, keepDaily)
	}

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testProviders,
		Steps: []resource.TestStep{
			{
				// Initial policy creation does not require four-eyes.
				Config: base("", 14),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("seponio_backup_policy.servers", "revision", "1"),
					resource.TestCheckResourceAttr("seponio_backup_policy.servers", "keep_daily", "14"),
				),
			},
			{
				// Weakening keep_daily without approver_token fails with an actionable change_set_id error.
				Config:      base("", 7),
				ExpectError: regexp.MustCompile(`Four-eyes approval required`),
			},
			{
				// Supplying approver_token reuses the pending change set and approves it cleanly.
				Config: base(testApproverToken, 7),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("seponio_backup_policy.servers", "revision", "2"),
					resource.TestCheckResourceAttr("seponio_backup_policy.servers", "keep_daily", "7"),
					resource.TestCheckResourceAttr("seponio_backup_policy.servers", "updated_by", "ops-approver"),
				),
			},
		},
	})
}
