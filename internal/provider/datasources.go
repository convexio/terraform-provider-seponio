package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/convexio/terraform-provider-seponio/internal/client"
)

// ===========================================================================
// data.seponio_tenant
// ===========================================================================

type tenantDataSource struct{ client *client.Client }

var _ datasource.DataSourceWithConfigure = (*tenantDataSource)(nil)

func newTenantDataSource() datasource.DataSource { return &tenantDataSource{} }

type tenantDataModel struct {
	ID              types.String `tfsdk:"id"`
	Slug            types.String `tfsdk:"slug"`
	DisplayName     types.String `tfsdk:"display_name"`
	ExternalID      types.String `tfsdk:"external_id"`
	AgeRecipients   types.List   `tfsdk:"age_recipients"`
	SingleAdminMode types.Bool   `tfsdk:"single_admin_mode"`
}

func (d *tenantDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_tenant"
}

func (d *tenantDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		Description: "Metadata for the authenticated Seponio tenant.",
		Attributes: map[string]dschema.Attribute{
			"id":                dschema.StringAttribute{Computed: true, Description: "Tenant UUID."},
			"slug":              dschema.StringAttribute{Computed: true, Description: "Tenant slug."},
			"display_name":      dschema.StringAttribute{Computed: true, Description: "Tenant display name."},
			"external_id":       dschema.StringAttribute{Computed: true, Description: "Billing external workspace ID."},
			"age_recipients":    dschema.ListAttribute{ElementType: types.StringType, Computed: true, Description: "Configured age escrow recipient public keys."},
			"single_admin_mode": dschema.BoolAttribute{Computed: true, Description: "Whether single-admin governance mode is enabled."},
		},
	}
}

func (d *tenantDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (d *tenantDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	t, err := d.client.GetTenant(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Reading Seponio tenant failed", err.Error())
		return
	}
	m := tenantDataModel{
		ID:              types.StringValue(t.ID),
		Slug:            types.StringValue(t.Slug),
		DisplayName:     types.StringValue(t.DisplayName),
		ExternalID:      stringPtrToValue(t.ExternalID),
		AgeRecipients:   sliceToStringList(ctx, t.AgeRecipients, &resp.Diagnostics),
		SingleAdminMode: types.BoolValue(t.SingleAdminMode),
	}
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	}
}

// ===========================================================================
// data.seponio_agents
// ===========================================================================

type agentsDataSource struct{ client *client.Client }

var _ datasource.DataSourceWithConfigure = (*agentsDataSource)(nil)

func newAgentsDataSource() datasource.DataSource { return &agentsDataSource{} }

type agentItemModel struct {
	ID                   types.String `tfsdk:"id"`
	HostID               types.String `tfsdk:"host_id"`
	Hostname             types.String `tfsdk:"hostname"`
	OS                   types.String `tfsdk:"os"`
	Arch                 types.String `tfsdk:"arch"`
	AgentVersion         types.String `tfsdk:"agent_version"`
	GroupName            types.String `tfsdk:"group_name"`
	RepositoryURL        types.String `tfsdk:"repository_url"`
	CertCN               types.String `tfsdk:"cert_cn"`
	ActivePolicyRevision types.Int64  `tfsdk:"active_policy_revision"`
}

type agentsDataModel struct {
	Agents []agentItemModel `tfsdk:"agents"`
}

func (d *agentsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agents"
}

func (d *agentsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		Description: "Enrolled Seponio endpoint agents in the authenticated tenant.",
		Attributes: map[string]dschema.Attribute{
			"agents": dschema.ListNestedAttribute{
				Computed:    true,
				Description: "Enrolled agents.",
				NestedObject: dschema.NestedAttributeObject{
					Attributes: map[string]dschema.Attribute{
						"id":                     dschema.StringAttribute{Computed: true},
						"host_id":                dschema.StringAttribute{Computed: true},
						"hostname":               dschema.StringAttribute{Computed: true},
						"os":                     dschema.StringAttribute{Computed: true},
						"arch":                   dschema.StringAttribute{Computed: true},
						"agent_version":          dschema.StringAttribute{Computed: true},
						"group_name":             dschema.StringAttribute{Computed: true},
						"repository_url":         dschema.StringAttribute{Computed: true},
						"cert_cn":                dschema.StringAttribute{Computed: true},
						"active_policy_revision": dschema.Int64Attribute{Computed: true},
					},
				},
			},
		},
	}
}

func (d *agentsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = configureClient(req.ProviderData, &resp.Diagnostics)
}

func (d *agentsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	list, err := d.client.ListAgents(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Listing Seponio agents failed", err.Error())
		return
	}
	items := make([]agentItemModel, 0, len(list))
	for _, a := range list {
		items = append(items, agentItemModel{
			ID:                   types.StringValue(a.ID),
			HostID:               types.StringValue(a.HostID),
			Hostname:             types.StringValue(a.Hostname),
			OS:                   types.StringValue(a.OS),
			Arch:                 types.StringValue(a.Arch),
			AgentVersion:         types.StringValue(a.AgentVersion),
			GroupName:            types.StringValue(a.GroupName),
			RepositoryURL:        types.StringValue(a.RepositoryURL),
			CertCN:               types.StringValue(a.CertCN),
			ActivePolicyRevision: types.Int64Value(a.ActivePolicyRevision),
		})
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &agentsDataModel{Agents: items})...)
}
