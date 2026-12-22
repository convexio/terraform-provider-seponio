package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/convexio/terraform-provider-seponio/internal/client"
)

// ===========================================================================
// seponio_tenant_settings
// ===========================================================================

type tenantSettingsResource struct{ client *client.Client }

var (
	_ resource.ResourceWithConfigure   = (*tenantSettingsResource)(nil)
	_ resource.ResourceWithImportState = (*tenantSettingsResource)(nil)
)

func newTenantSettingsResource() resource.Resource { return &tenantSettingsResource{} }

type tenantSettingsModel struct {
	ID                types.String `tfsdk:"id"`
	Slug              types.String `tfsdk:"slug"`
	DisplayName       types.String `tfsdk:"display_name"`
	ExternalID        types.String `tfsdk:"external_id"`
	AgeRecipients     types.List   `tfsdk:"age_recipients"`
	ExcubioWebhookURL types.String `tfsdk:"excubio_webhook_url"`
	SingleAdminMode   types.Bool   `tfsdk:"single_admin_mode"`
}

func (r *tenantSettingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_tenant_settings"
}

func (r *tenantSettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	emptyStrings, _ := types.ListValue(types.StringType, []attr.Value{})
	resp.Schema = schema.Schema{
		Description: "Singleton settings for the authenticated Seponio tenant (age escrow recipients, Excubio alert webhook URL, and single-admin governance mode). Destroy removes the resource from state without deleting the tenant.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "Seponio tenant UUID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"slug": schema.StringAttribute{
				Computed:      true,
				Description:   "Tenant URL slug.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"display_name": schema.StringAttribute{
				Computed:    true,
				Description: "Tenant display name (pushed from Convexio Billing).",
			},
			"external_id": schema.StringAttribute{
				Computed:      true,
				Description:   "External Billing workspace UUID, if bound.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"age_recipients": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(emptyStrings),
				Description: "Zero-knowledge age public keys (`age1...`) used by agents to escrow repository passwords.",
			},
			"excubio_webhook_url": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Optional Excubio webhook URL receiving fleet backup health alerts.",
			},
			"single_admin_mode": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "When true, waives mandatory four-eyes approval on policy change sets for solo or single-admin tenants.",
			},
		},
	}
}

func (r *tenantSettingsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (m *tenantSettingsModel) fromTenant(ctx context.Context, t *client.Tenant, diags *diag.Diagnostics) {
	m.ID = types.StringValue(t.ID)
	m.Slug = types.StringValue(t.Slug)
	m.DisplayName = types.StringValue(t.DisplayName)
	m.ExternalID = stringPtrToValue(t.ExternalID)
	m.AgeRecipients = sliceToStringList(ctx, t.AgeRecipients, diags)
	m.ExcubioWebhookURL = stringPtrToValue(t.ExcubioWebhookURL)
	m.SingleAdminMode = types.BoolValue(t.SingleAdminMode)
}

func (r *tenantSettingsResource) applySettings(ctx context.Context, plan *tenantSettingsModel, diags *diag.Diagnostics) {
	singleAdmin := plan.SingleAdminMode.ValueBool()
	req := client.UpdateTenantSettingsRequest{
		AgeRecipients:     stringListToSlice(ctx, plan.AgeRecipients, diags),
		ExcubioWebhookURL: optionalStringPtr(plan.ExcubioWebhookURL),
		SingleAdminMode:   &singleAdmin,
	}
	if diags.HasError() {
		return
	}
	updated, err := r.client.UpdateTenantSettings(ctx, req)
	if err != nil {
		diags.AddError("Updating Seponio tenant settings failed", err.Error())
		return
	}
	plan.fromTenant(ctx, updated, diags)
}

func (r *tenantSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan tenantSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applySettings(ctx, &plan, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *tenantSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state tenantSettingsModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	t, err := r.client.GetTenant(ctx)
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Seponio tenant settings failed", err.Error())
		return
	}
	state.fromTenant(ctx, t, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	}
}

func (r *tenantSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan tenantSettingsModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applySettings(ctx, &plan, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *tenantSettingsResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Seponio tenant settings removed from state",
		"Seponio tenants are owned by Billing and cannot be deleted via tenant settings; the resource has been forgotten from OpenTofu state without mutating the tenant.",
	)
}

func (r *tenantSettingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	t, err := r.client.GetTenant(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Importing Seponio tenant settings failed", err.Error())
		return
	}
	if req.ID != "" && req.ID != t.ID && req.ID != t.Slug && (t.ExternalID == nil || req.ID != *t.ExternalID) {
		resp.Diagnostics.AddError(
			"Import ID does not match authenticated Seponio tenant",
			fmt.Sprintf("Import ID %q does not match tenant id=%q, slug=%q.", req.ID, t.ID, t.Slug),
		)
		return
	}
	var state tenantSettingsModel
	state.fromTenant(ctx, t, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	}
}

// ===========================================================================
// seponio_backup_policy
// ===========================================================================

type backupPolicyResource struct{ client *client.Client }

var (
	_ resource.ResourceWithConfigure   = (*backupPolicyResource)(nil)
	_ resource.ResourceWithImportState = (*backupPolicyResource)(nil)
)

func newBackupPolicyResource() resource.Resource { return &backupPolicyResource{} }

type backupPolicyModel struct {
	ID                   types.String `tfsdk:"id"`
	PolicyID             types.String `tfsdk:"policy_id"`
	ScopeKind            types.String `tfsdk:"scope_kind"`
	ScopeKey             types.String `tfsdk:"scope_key"`
	Paths                types.List   `tfsdk:"paths"`
	Excludes             types.List   `tfsdk:"excludes"`
	IntervalSeconds      types.Int64  `tfsdk:"interval_seconds"`
	KeepDaily            types.Int64  `tfsdk:"keep_daily"`
	KeepWeekly           types.Int64  `tfsdk:"keep_weekly"`
	KeepMonthly          types.Int64  `tfsdk:"keep_monthly"`
	KeepYearly           types.Int64  `tfsdk:"keep_yearly"`
	SkipOnBattery        types.Bool   `tfsdk:"skip_on_battery"`
	SkipOnMeteredNetwork types.Bool   `tfsdk:"skip_on_metered_network"`
	ApfsSnapshot         types.Bool   `tfsdk:"apfs_snapshot"`
	StaleAfterSecs       types.Int64  `tfsdk:"stale_after_secs"`
	Summary              types.String `tfsdk:"summary"`
	Revision             types.Int64  `tfsdk:"revision"`
	UpdatedBy            types.String `tfsdk:"updated_by"`
}

func (r *backupPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_backup_policy"
}

func (r *backupPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	emptyStrings, _ := types.ListValue(types.StringType, []attr.Value{})
	resp.Schema = schema.Schema{
		Description: "Layered Seponio backup policy (`tenant`, `group`, or `host` scope). Updates flow through Seponio's audited policy change-set workflow; when four-eyes approval is required, configure `approver_token` or approve the pending change set in `app.seponio.com` and re-apply.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "Composite identifier `<scope_kind>/<scope_key>`.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"policy_id": schema.StringAttribute{
				Computed:      true,
				Description:   "Server-assigned UUID of the active backup policy row.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"scope_kind": schema.StringAttribute{
				Required:      true,
				Description:   "Policy scope kind: `tenant`, `group`, or `host`.",
				Validators:    []validator.String{stringvalidator.OneOf("tenant", "group", "host")},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"scope_key": schema.StringAttribute{
				Required:      true,
				Description:   "Policy scope key (e.g. `default` for tenant, group name for group, or `host_id` for host).",
				Validators:    []validator.String{stringvalidator.LengthAtLeast(1)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"paths": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(emptyStrings),
				Description: "Filesystem paths backed up by agents matching this scope.",
			},
			"excludes": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(emptyStrings),
				Description: "Glob patterns excluded from backups (additive across tenant -> group -> host layers).",
			},
			"interval_seconds": schema.Int64Attribute{
				Optional:    true,
				Description: "Backup cadence in seconds.",
			},
			"keep_daily": schema.Int64Attribute{
				Optional:    true,
				Description: "Number of daily snapshots retained by off-endpoint maintenance.",
			},
			"keep_weekly": schema.Int64Attribute{
				Optional:    true,
				Description: "Number of weekly snapshots retained.",
			},
			"keep_monthly": schema.Int64Attribute{
				Optional:    true,
				Description: "Number of monthly snapshots retained.",
			},
			"keep_yearly": schema.Int64Attribute{
				Optional:    true,
				Description: "Number of yearly snapshots retained.",
			},
			"skip_on_battery": schema.BoolAttribute{
				Optional:    true,
				Description: "Skip scheduled backup runs while running on battery power.",
			},
			"skip_on_metered_network": schema.BoolAttribute{
				Optional:    true,
				Description: "Skip scheduled backup runs on metered networks.",
			},
			"apfs_snapshot": schema.BoolAttribute{
				Optional:    true,
				Description: "Create and back up from a local APFS snapshot on macOS.",
			},
			"stale_after_secs": schema.Int64Attribute{
				Optional:    true,
				Description: "RPO freshness threshold in seconds before backup_stale alerts fire.",
			},
			"summary": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("Managed by OpenTofu"),
				Description: "Audit summary recorded on policy change sets created by OpenTofu.",
			},
			"revision": schema.Int64Attribute{
				Computed:    true,
				Description: "Monotonic policy revision assigned by Seponio.",
			},
			"updated_by": schema.StringAttribute{
				Computed:    true,
				Description: "Principal that approved the active revision.",
			},
		},
	}
}

func (r *backupPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (m *backupPolicyModel) toSpec(ctx context.Context, diags *diag.Diagnostics) client.BackupPolicySpec {
	return client.BackupPolicySpec{
		Paths:                stringListToSlice(ctx, m.Paths, diags),
		Excludes:             stringListToSlice(ctx, m.Excludes, diags),
		IntervalSeconds:      optionalInt64Ptr(m.IntervalSeconds),
		KeepDaily:            optionalInt64Ptr(m.KeepDaily),
		KeepWeekly:           optionalInt64Ptr(m.KeepWeekly),
		KeepMonthly:          optionalInt64Ptr(m.KeepMonthly),
		KeepYearly:           optionalInt64Ptr(m.KeepYearly),
		SkipOnBattery:        optionalBoolPtr(m.SkipOnBattery),
		SkipOnMeteredNetwork: optionalBoolPtr(m.SkipOnMeteredNetwork),
		ApfsSnapshot:         optionalBoolPtr(m.ApfsSnapshot),
		StaleAfterSecs:       optionalInt64Ptr(m.StaleAfterSecs),
	}
}

func (m *backupPolicyModel) fromRecord(ctx context.Context, rec *client.BackupPolicyRecord, diags *diag.Diagnostics) {
	m.ID = types.StringValue(rec.ScopeKind + "/" + rec.ScopeKey)
	m.PolicyID = types.StringValue(rec.ID)
	m.ScopeKind = types.StringValue(rec.ScopeKind)
	m.ScopeKey = types.StringValue(rec.ScopeKey)
	m.Paths = sliceToStringList(ctx, rec.Spec.Paths, diags)
	m.Excludes = sliceToStringList(ctx, rec.Spec.Excludes, diags)
	m.IntervalSeconds = int64PtrToValue(rec.Spec.IntervalSeconds)
	m.KeepDaily = int64PtrToValue(rec.Spec.KeepDaily)
	m.KeepWeekly = int64PtrToValue(rec.Spec.KeepWeekly)
	m.KeepMonthly = int64PtrToValue(rec.Spec.KeepMonthly)
	m.KeepYearly = int64PtrToValue(rec.Spec.KeepYearly)
	m.SkipOnBattery = boolPtrToValue(rec.Spec.SkipOnBattery)
	m.SkipOnMeteredNetwork = boolPtrToValue(rec.Spec.SkipOnMeteredNetwork)
	m.ApfsSnapshot = boolPtrToValue(rec.Spec.ApfsSnapshot)
	m.StaleAfterSecs = int64PtrToValue(rec.Spec.StaleAfterSecs)
	if m.Summary.IsNull() || m.Summary.IsUnknown() {
		m.Summary = types.StringValue("Managed by OpenTofu")
	}
	m.Revision = types.Int64Value(rec.Revision)
	m.UpdatedBy = types.StringValue(rec.UpdatedBy)
}

func (r *backupPolicyResource) applyPolicy(ctx context.Context, plan *backupPolicyModel, diags *diag.Diagnostics) {
	scopeKind := plan.ScopeKind.ValueString()
	scopeKey := plan.ScopeKey.ValueString()
	desired := plan.toSpec(ctx, diags)
	if diags.HasError() {
		return
	}

	// Fast path: already matches active policy on the server.
	existing, err := r.client.GetPolicy(ctx, scopeKind, scopeKey)
	if err == nil && existing.Spec.Equal(desired) {
		plan.fromRecord(ctx, existing, diags)
		return
	}
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		diags.AddError("Reading active Seponio backup policy failed", err.Error())
		return
	}

	// Reuse a matching pending change set if one already exists (idempotent retries during four-eyes handoff).
	var cs *client.PolicyChangeSetRecord
	changes, err := r.client.ListPolicyChanges(ctx)
	if err != nil {
		diags.AddError("Listing Seponio policy change sets failed", err.Error())
		return
	}
	for i := range changes {
		c := &changes[i]
		if c.State == "pending" && c.ScopeKind == scopeKind && c.ScopeKey == scopeKey && c.ProposedSpec.Equal(desired) {
			cs = c
			break
		}
	}

	summary := plan.Summary.ValueString()
	if summary == "" {
		summary = "Managed by OpenTofu"
	}
	if cs == nil {
		cs, err = r.client.ProposePolicyChange(ctx, client.ProposePolicyChangeRequest{
			ScopeKind:    scopeKind,
			ScopeKey:     scopeKey,
			ProposedSpec: desired,
			Summary:      summary,
		})
		if err != nil {
			diags.AddError("Proposing Seponio backup policy change failed", err.Error())
			return
		}
	}

	useApprover := false
	note := "Approved automatically by OpenTofu"
	if cs.RequiresFourEyes {
		if !r.client.HasApproverToken() {
			diags.AddError(
				"Four-eyes approval required for Seponio backup policy",
				fmt.Sprintf(
					"Policy change set %s for %s/%s weakens protection and requires a second distinct admin to approve (single_admin_mode is false). "+
						"Approve change set %s in Seponio (or configure provider approver_token) and re-run apply.",
					cs.ID, scopeKind, scopeKey, cs.ID,
				),
			)
			return
		}
		useApprover = true
		note = "Approved via OpenTofu approver_token"
	}

	approved, err := r.client.ApprovePolicyChange(ctx, cs.ID, note, useApprover)
	if err != nil {
		diags.AddError("Approving Seponio backup policy change failed", err.Error())
		return
	}
	plan.fromRecord(ctx, &approved.Policy, diags)
}

func (r *backupPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan backupPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applyPolicy(ctx, &plan, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *backupPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state backupPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rec, err := r.client.GetPolicy(ctx, state.ScopeKind.ValueString(), state.ScopeKey.ValueString())
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Seponio backup policy failed", err.Error())
		return
	}
	state.fromRecord(ctx, rec, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	}
}

func (r *backupPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan backupPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applyPolicy(ctx, &plan, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *backupPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state backupPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	err := r.client.DeletePolicy(ctx, state.ScopeKind.ValueString(), state.ScopeKey.ValueString())
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Deleting Seponio backup policy failed", err.Error())
	}
}

func (r *backupPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	scopeKind, scopeKey, err := splitPair(req.ID, "<scope_kind>/<scope_key>")
	if err != nil {
		resp.Diagnostics.AddError("Invalid backup policy import ID", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("scope_kind"), scopeKind)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("scope_key"), scopeKey)...)
}

// ===========================================================================
// seponio_vault_mcp_policy
// ===========================================================================

type vaultMcpPolicyResource struct{ client *client.Client }

var (
	_ resource.ResourceWithConfigure   = (*vaultMcpPolicyResource)(nil)
	_ resource.ResourceWithImportState = (*vaultMcpPolicyResource)(nil)
)

func newVaultMcpPolicyResource() resource.Resource { return &vaultMcpPolicyResource{} }

type vaultMcpPolicyModel struct {
	ID          types.String `tfsdk:"id"`
	CedarSource types.String `tfsdk:"cedar_source"`
	Summary     types.String `tfsdk:"summary"`
	Version     types.Int64  `tfsdk:"version"`
	SHA256      types.String `tfsdk:"sha256"`
	ApprovedBy  types.String `tfsdk:"approved_by"`
}

func (r *vaultMcpPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vault_mcp_policy"
}

func (r *vaultMcpPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Active Cedar 4.14 Vault MCP policy for the authenticated Seponio tenant. Destroy forgets the resource from state without deleting immutable policy history.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "Seponio tenant UUID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"cedar_source": schema.StringAttribute{
				Required:    true,
				Description: "Cedar 4.14 policy source validated strictly against vault-policy.cedarschema.",
				Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"summary": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("Managed by OpenTofu"),
				Description: "Audit summary recorded on Vault MCP policy change sets.",
			},
			"version": schema.Int64Attribute{
				Computed:    true,
				Description: "Monotonic active policy version.",
			},
			"sha256": schema.StringAttribute{
				Computed:    true,
				Description: "SHA-256 hex digest of the active Cedar policy source.",
			},
			"approved_by": schema.StringAttribute{
				Computed:    true,
				Description: "Principal that approved the active version.",
			},
		},
	}
}

func (r *vaultMcpPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (m *vaultMcpPolicyModel) fromRecord(rec *client.VaultMcpPolicyRecord) {
	m.ID = types.StringValue(rec.TenantID)
	m.CedarSource = types.StringValue(rec.CedarSource)
	if m.Summary.IsNull() || m.Summary.IsUnknown() {
		m.Summary = types.StringValue("Managed by OpenTofu")
	}
	m.Version = types.Int64Value(rec.Version)
	m.SHA256 = types.StringValue(rec.SHA256)
	m.ApprovedBy = types.StringValue(rec.ApprovedBy)
}

func (r *vaultMcpPolicyResource) applyPolicy(ctx context.Context, plan *vaultMcpPolicyModel, diags *diag.Diagnostics) {
	desired := plan.CedarSource.ValueString()
	existing, err := r.client.GetLatestVaultMcpPolicy(ctx)
	if err == nil && existing.CedarSource == desired {
		plan.fromRecord(existing)
		return
	}
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		diags.AddError("Reading active Seponio Vault MCP policy failed", err.Error())
		return
	}

	var cs *client.VaultMcpPolicyChangeSetRecord
	changes, err := r.client.ListVaultMcpPolicyChanges(ctx)
	if err != nil {
		diags.AddError("Listing Seponio Vault MCP policy change sets failed", err.Error())
		return
	}
	for i := range changes {
		c := &changes[i]
		if c.State == "pending" && c.ProposedCedarSource == desired {
			cs = c
			break
		}
	}

	summary := plan.Summary.ValueString()
	if summary == "" {
		summary = "Managed by OpenTofu"
	}
	if cs == nil {
		cs, err = r.client.ProposeVaultMcpPolicyChange(ctx, client.ProposeVaultMcpPolicyRequest{
			CedarSource: desired,
			Summary:     summary,
		})
		if err != nil {
			diags.AddError("Proposing Seponio Vault MCP policy change failed", err.Error())
			return
		}
	}

	useApprover := false
	reason := "Approved automatically by OpenTofu"
	if cs.RequiresFourEyes {
		if !r.client.HasApproverToken() {
			diags.AddError(
				"Four-eyes approval required for Seponio Vault MCP policy",
				fmt.Sprintf(
					"Vault MCP policy change set %s requires a second distinct admin to approve (single_admin_mode is false). "+
						"Approve change set %s in Seponio (or configure provider approver_token) and re-run apply.",
					cs.ID, cs.ID,
				),
			)
			return
		}
		useApprover = true
		reason = "Approved via OpenTofu approver_token"
	}

	decided, err := r.client.ApproveVaultMcpPolicyChange(ctx, cs.ID, reason, useApprover)
	if err != nil {
		diags.AddError("Approving Seponio Vault MCP policy change failed", err.Error())
		return
	}
	if decided.ActivatedPolicy == nil {
		diags.AddError("Seponio Vault MCP policy approval returned no active policy", "The server approved change set "+cs.ID+" without returning an activated policy.")
		return
	}
	plan.fromRecord(decided.ActivatedPolicy)
}

func (r *vaultMcpPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan vaultMcpPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applyPolicy(ctx, &plan, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *vaultMcpPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state vaultMcpPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rec, err := r.client.GetLatestVaultMcpPolicy(ctx)
	if errors.Is(err, client.ErrNotFound) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading Seponio Vault MCP policy failed", err.Error())
		return
	}
	state.fromRecord(rec)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *vaultMcpPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan vaultMcpPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.applyPolicy(ctx, &plan, &resp.Diagnostics)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	}
}

func (r *vaultMcpPolicyResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Seponio Vault MCP policy removed from state",
		"Vault MCP policy history is append-only in Seponio; the resource has been forgotten from OpenTofu state without modifying the active server policy.",
	)
}

func (r *vaultMcpPolicyResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	rec, err := r.client.GetLatestVaultMcpPolicy(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Importing Seponio Vault MCP policy failed", err.Error())
		return
	}
	var state vaultMcpPolicyModel
	state.fromRecord(rec)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// ===========================================================================
// seponio_api_token
// ===========================================================================

type apiTokenResource struct{ client *client.Client }

var (
	_ resource.ResourceWithConfigure   = (*apiTokenResource)(nil)
	_ resource.ResourceWithImportState = (*apiTokenResource)(nil)
)

func newApiTokenResource() resource.Resource { return &apiTokenResource{} }

type apiTokenModel struct {
	ID            types.String `tfsdk:"id"`
	PrincipalID   types.String `tfsdk:"principal_id"`
	DisplayName   types.String `tfsdk:"display_name"`
	Role          types.String `tfsdk:"role"`
	TTLSeconds    types.Int64  `tfsdk:"ttl_seconds"`
	Token         types.String `tfsdk:"token"`
	CreatedAtUnix types.Int64  `tfsdk:"created_at_unix"`
	ExpiresAtUnix types.Int64  `tfsdk:"expires_at_unix"`
}

func (r *apiTokenResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_api_token"
}

func (r *apiTokenResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Scoped Seponio control-plane API token (`spapi_...`). Destroy revokes the token.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "API token UUID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"principal_id": schema.StringAttribute{
				Required:      true,
				Description:   "Audit principal identifier bound to this token.",
				Validators:    []validator.String{stringvalidator.LengthAtLeast(1)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"display_name": schema.StringAttribute{
				Required:      true,
				Description:   "Human-readable label for the token.",
				Validators:    []validator.String{stringvalidator.LengthAtLeast(1)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"role": schema.StringAttribute{
				Required:      true,
				Description:   "Cedar RBAC role: `admin`, `operator`, `auditor`, or `viewer`.",
				Validators:    []validator.String{stringvalidator.OneOf("admin", "operator", "auditor", "viewer")},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"ttl_seconds": schema.Int64Attribute{
				Optional:      true,
				Description:   "Optional lifetime in seconds; omit for a non-expiring token.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"token": schema.StringAttribute{
				Computed:      true,
				Sensitive:     true,
				Description:   "One-time plaintext Bearer token returned on creation.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"created_at_unix": schema.Int64Attribute{
				Computed:      true,
				Description:   "Creation Unix timestamp.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"expires_at_unix": schema.Int64Attribute{
				Computed:      true,
				Description:   "Expiration Unix timestamp, if bounded.",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *apiTokenResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (m *apiTokenModel) fromRecord(rec *client.ApiTokenRecord) {
	m.ID = types.StringValue(rec.ID)
	m.PrincipalID = types.StringValue(rec.PrincipalID)
	m.DisplayName = types.StringValue(rec.DisplayName)
	m.Role = types.StringValue(rec.Role)
	m.CreatedAtUnix = types.Int64Value(rec.CreatedAtUnix)
	m.ExpiresAtUnix = int64PtrToValue(rec.ExpiresAtUnix)
}

func (r *apiTokenResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan apiTokenModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	created, err := r.client.CreateApiToken(ctx, client.CreateApiTokenRequest{
		PrincipalID: plan.PrincipalID.ValueString(),
		DisplayName: plan.DisplayName.ValueString(),
		Role:        plan.Role.ValueString(),
		TTLSeconds:  optionalInt64Ptr(plan.TTLSeconds),
	})
	if err != nil {
		resp.Diagnostics.AddError("Creating Seponio API token failed", err.Error())
		return
	}
	plan.fromRecord(&created.Record)
	plan.Token = types.StringValue(created.PlaintextToken)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *apiTokenResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state apiTokenModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	tokens, err := r.client.ListApiTokens(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Reading Seponio API tokens failed", err.Error())
		return
	}
	for i := range tokens {
		if tokens[i].ID == state.ID.ValueString() {
			if tokens[i].RevokedAtUnix != nil {
				resp.State.RemoveResource(ctx)
				return
			}
			state.fromRecord(&tokens[i])
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

func (r *apiTokenResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("Unexpected update", "All mutable attributes of seponio_api_token require replacement.")
}

func (r *apiTokenResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state apiTokenModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	err := r.client.RevokeApiToken(ctx, state.ID.ValueString())
	if err != nil && !errors.Is(err, client.ErrNotFound) {
		resp.Diagnostics.AddError("Revoking Seponio API token failed", err.Error())
	}
}

func (r *apiTokenResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
