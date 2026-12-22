// Package provider implements the OpenTofu/Terraform Plugin Framework provider for Seponio.
package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/convexio/terraform-provider-seponio/internal/client"
)

const (
	EnvEndpoint      = "SEPONIO_ENDPOINT"
	EnvToken         = "SEPONIO_TOKEN"
	EnvTenant        = "SEPONIO_TENANT"
	EnvApproverToken = "SEPONIO_APPROVER_TOKEN"
	EnvCACert        = "SEPONIO_CA_CERT"
)

type seponioProvider struct {
	version string
}

// New constructs a provider factory for the given build version.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &seponioProvider{version: version} }
}

type providerModel struct {
	Endpoint      types.String `tfsdk:"endpoint"`
	Token         types.String `tfsdk:"token"`
	Tenant        types.String `tfsdk:"tenant"`
	ApproverToken types.String `tfsdk:"approver_token"`
	CACertFile    types.String `tfsdk:"ca_cert_file"`
}

func (p *seponioProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "seponio"
	resp.Version = p.version
}

func (p *seponioProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Declarative management of Seponio SaaS and self-hosted tenants: tenant settings (age escrow recipients, Excubio alert webhook, single-admin mode), layered backup policies, Vault MCP Cedar 4.14 policies, and scoped API tokens.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "Seponio control-plane URL (e.g. https://app.seponio.com); default $" + EnvEndpoint + ".",
			},
			"token": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Seponio control-plane API token (spapi_...); default $" + EnvToken + ".",
			},
			"tenant": schema.StringAttribute{
				Optional:    true,
				Description: "Optional tenant slug, UUID, or Billing external_id sent as X-Seponio-Tenant; default $" + EnvTenant + ".",
			},
			"approver_token": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Optional second-admin API token used to approve four-eyes policy change sets; default $" + EnvApproverToken + ".",
			},
			"ca_cert_file": schema.StringAttribute{
				Optional:    true,
				Description: "Optional path to a PEM CA certificate bundle appended to system roots for self-hosted deployments; default $" + EnvCACert + ".",
			},
		},
	}
}

func (p *seponioProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var m providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if m.Endpoint.IsUnknown() || m.Token.IsUnknown() || m.Tenant.IsUnknown() || m.ApproverToken.IsUnknown() || m.CACertFile.IsUnknown() {
		resp.Diagnostics.AddError("Unknown provider configuration", "endpoint, token, tenant, approver_token, and ca_cert_file must be known at plan time.")
		return
	}
	endpoint := os.Getenv(EnvEndpoint)
	token := os.Getenv(EnvToken)
	tenant := os.Getenv(EnvTenant)
	approverToken := os.Getenv(EnvApproverToken)
	caCertFile := os.Getenv(EnvCACert)
	if !m.Endpoint.IsNull() {
		endpoint = m.Endpoint.ValueString()
	}
	if !m.Token.IsNull() {
		token = m.Token.ValueString()
	}
	if !m.Tenant.IsNull() {
		tenant = m.Tenant.ValueString()
	}
	if !m.ApproverToken.IsNull() {
		approverToken = m.ApproverToken.ValueString()
	}
	if !m.CACertFile.IsNull() {
		caCertFile = m.CACertFile.ValueString()
	}
	if endpoint == "" {
		resp.Diagnostics.AddAttributeError(path.Root("endpoint"), "Missing endpoint", "Set endpoint or $"+EnvEndpoint+".")
	}
	if token == "" {
		resp.Diagnostics.AddAttributeError(path.Root("token"), "Missing token", "Set token or $"+EnvToken+".")
	}
	if resp.Diagnostics.HasError() {
		return
	}
	c, err := client.NewWithCA(endpoint, token, tenant, approverToken, "terraform-provider-seponio/"+p.version, caCertFile)
	if err != nil {
		resp.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *seponioProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newTenantSettingsResource,
		newBackupPolicyResource,
		newVaultMcpPolicyResource,
		newApiTokenResource,
	}
}

func (p *seponioProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		newTenantDataSource,
		newAgentsDataSource,
	}
}
