package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/convexio/terraform-provider-seponio/internal/client"
)

func configureClient(providerData any, diags *diag.Diagnostics) *client.Client {
	if providerData == nil {
		return nil
	}
	c, ok := providerData.(*client.Client)
	if !ok {
		diags.AddError("Unexpected provider data type", fmt.Sprintf("Expected *client.Client, got %T.", providerData))
		return nil
	}
	return c
}

func stringListToSlice(ctx context.Context, list types.List, diags *diag.Diagnostics) []string {
	if list.IsNull() || list.IsUnknown() {
		return []string{}
	}
	var out []string
	diags.Append(list.ElementsAs(ctx, &out, false)...)
	if out == nil {
		return []string{}
	}
	return out
}

func sliceToStringList(ctx context.Context, items []string, diags *diag.Diagnostics) types.List {
	if items == nil {
		items = []string{}
	}
	val, d := types.ListValueFrom(ctx, types.StringType, items)
	diags.Append(d...)
	return val
}

func optionalStringPtr(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	s := v.ValueString()
	if s == "" {
		return nil
	}
	return &s
}

func stringPtrToValue(p *string) types.String {
	if p == nil || *p == "" {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

func optionalInt64Ptr(v types.Int64) *int64 {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	x := v.ValueInt64()
	return &x
}

func int64PtrToValue(p *int64) types.Int64 {
	if p == nil {
		return types.Int64Null()
	}
	return types.Int64Value(*p)
}

func optionalBoolPtr(v types.Bool) *bool {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	x := v.ValueBool()
	return &x
}

func boolPtrToValue(p *bool) types.Bool {
	if p == nil {
		return types.BoolNull()
	}
	return types.BoolValue(*p)
}

func splitPair(raw, format string) (string, string, error) {
	a, b, ok := strings.Cut(raw, "/")
	if !ok || a == "" || b == "" {
		return "", "", fmt.Errorf("expected import ID in %s format, got %q", format, raw)
	}
	return a, b, nil
}
