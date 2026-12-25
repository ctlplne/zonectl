// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	pschema "github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type zonectl struct{}

func newProvider() provider.Provider { return zonectl{} }

func (zonectl) Metadata(_ context.Context, _ provider.MetadataRequest, r *provider.MetadataResponse) {
	r.TypeName = "zonectl"
}
func (zonectl) Schema(_ context.Context, _ provider.SchemaRequest, r *provider.SchemaResponse) {
	r.Schema = pschema.Schema{Description: "Requests devices from a zonectl site. A person still approves and applies each change.", Attributes: map[string]pschema.Attribute{
		"endpoint":   pschema.StringAttribute{Optional: true, Description: "Loopback address of the API. Default http://127.0.0.1:8771."},
		"token_file": pschema.StringAttribute{Required: true, Description: "File with a requester token. The token never enters the state."},
		"site":       pschema.StringAttribute{Optional: true, Description: "Site ID from zonectl sites, if the token serves several."},
	}}
}
func (zonectl) Configure(ctx context.Context, q provider.ConfigureRequest, r *provider.ConfigureResponse) {
	var c struct {
		Endpoint  types.String `tfsdk:"endpoint"`
		TokenFile types.String `tfsdk:"token_file"`
		Site      types.String `tfsdk:"site"`
	}
	r.Diagnostics.Append(q.Config.Get(ctx, &c)...)
	if r.Diagnostics.HasError() {
		return
	}
	endpoint := c.Endpoint.ValueString()
	if endpoint == "" {
		endpoint = "http://127.0.0.1:8771"
	}
	api, err := newClient(endpoint, c.TokenFile.ValueString(), c.Site.ValueString())
	if err != nil {
		r.Diagnostics.AddError("Cannot use this zonectl configuration", err.Error())
		return
	}
	r.ResourceData = api
}
func (zonectl) DataSources(context.Context) []func() datasource.DataSource { return nil }
func (zonectl) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{func() resource.Resource { return &device{} }}
}

type device struct{ api *client }

type deviceModel struct {
	ID       types.String `tfsdk:"id"`
	Name     types.String `tfsdk:"name"`
	Device   types.String `tfsdk:"device"`
	Owner    types.String `tfsdk:"owner"`
	Reason   types.String `tfsdk:"reason"`
	RetireOn types.String `tfsdk:"retire_on"`
	WaitFor  types.String `tfsdk:"wait_for"`
	Timeout  types.String `tfsdk:"timeout"`
	Address  types.String `tfsdk:"address"`
	State    types.String `tfsdk:"state"`
	Drift    types.List   `tfsdk:"drift"`
}

func (d *device) Metadata(_ context.Context, q resource.MetadataRequest, r *resource.MetadataResponse) {
	r.TypeName = q.ProviderTypeName + "_device"
}
func (d *device) Schema(_ context.Context, _ resource.SchemaRequest, r *resource.SchemaResponse) {
	fixed := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Required: true, Description: description, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}}
	}
	r.Schema = schema.Schema{Description: "One device request. Changing a value requests a new device and retires or cancels this one.", Attributes: map[string]schema.Attribute{
		"id": schema.StringAttribute{Optional: true, Computed: true, Description: "Change ID of 8 to 80 letters, digits, hyphens or underscores. Generated if left out.",
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()}},
		"name":      fixed("Host name in the site's zone, in lower case without a final dot"),
		"device":    fixed("MAC address in lower case with colons"),
		"owner":     fixed("Owner"),
		"reason":    fixed("Reason for the request"),
		"retire_on": fixed("Retirement date, YYYY-MM-DD"),
		"wait_for": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("proposed"),
			Description: "How far to wait for people and clients: proposed, published or verified."},
		"timeout": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("10m"), Description: "Longest wait, such as 30m."},
		"address": schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		"state":   schema.StringAttribute{Computed: true, Description: "State of the change in zonectl"},
		"drift":   schema.ListAttribute{Computed: true, ElementType: types.StringType, Description: "Differences between the change and the live systems at the last refresh"},
	}}
}
func (d *device) Configure(_ context.Context, q resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	d.api, _ = q.ProviderData.(*client)
}

func (m *deviceModel) set(c change) {
	a := c.Plan.Claim
	m.ID, m.Name, m.Device, m.Owner = types.StringValue(c.Plan.ID), types.StringValue(strings.TrimSuffix(a.Name, ".")), types.StringValue(a.Device), types.StringValue(a.Owner)
	m.RetireOn, m.Address, m.State = types.StringValue(c.Plan.RetireOn), types.StringValue(a.Address), types.StringValue(c.State)
}

func strings2list(ctx context.Context, in []string, diags *diag.Diagnostics) types.List {
	if in == nil {
		in = []string{}
	}
	out, more := types.ListValueFrom(ctx, types.StringType, in)
	diags.Append(more...)
	return out
}

var published = []string{"awaiting-observation", "verified"}

func (d *device) Create(ctx context.Context, q resource.CreateRequest, r *resource.CreateResponse) {
	var m deviceModel
	r.Diagnostics.Append(q.Plan.Get(ctx, &m)...)
	if r.Diagnostics.HasError() {
		return
	}
	limit, err := time.ParseDuration(m.Timeout.ValueString())
	goal := map[string][]string{"proposed": nil, "published": published, "verified": {"verified"}}
	want, known := goal[m.WaitFor.ValueString()]
	if err != nil || limit <= 0 || !known {
		r.Diagnostics.AddError("Invalid wait", "Use wait_for proposed, published or verified, and a timeout such as 10m.")
		return
	}
	id := m.ID.ValueString()
	if id == "" {
		id = "tf-" + strings.ToLower(rand.Text())
	}
	c, err := d.api.request(ctx, id, request{m.Name.ValueString(), m.Device.ValueString(), m.Owner.ValueString(), m.Reason.ValueString(), m.RetireOn.ValueString()})
	if err != nil {
		r.Diagnostics.AddError("zonectl refused the request", err.Error())
		return
	}
	if strings.TrimSuffix(c.Plan.Claim.Name, ".") != m.Name.ValueString() || c.Plan.Claim.Device != m.Device.ValueString() {
		r.Diagnostics.AddWarning("Different spelling", "zonectl stores the name and MAC address in lower case. Use that spelling to avoid a replacement.")
	}
	save := func() {
		m.ID, m.Address, m.State = types.StringValue(id), types.StringValue(c.Plan.Claim.Address), types.StringValue(c.State)
		m.Drift = strings2list(ctx, nil, &r.Diagnostics)
		r.Diagnostics.Append(r.State.Set(ctx, &m)...)
	}
	// Save first. An interrupted wait must not lose track of the claim.
	save()
	deadline := time.Now().Add(limit)
	for want != nil && !slices.Contains(want, c.State) {
		if c.State == "cancelled" {
			r.Diagnostics.AddError("The request was rejected", "See the reason in the zonectl change history.")
			return
		}
		if time.Now().After(deadline) {
			r.Diagnostics.AddError("Still waiting", fmt.Sprintf("Change %s is %s. The address stays claimed. Run apply again after the next step is done.", id, c.State))
			return
		}
		select {
		case <-ctx.Done():
			r.Diagnostics.AddError("Interrupted", "The address stays claimed under "+id+".")
			return
		case <-time.After(3 * time.Second):
		}
		next, ok, err := d.api.find(ctx, id)
		if err == nil && ok {
			c = next
		}
		save()
	}
}

func (d *device) Read(ctx context.Context, q resource.ReadRequest, r *resource.ReadResponse) {
	var m deviceModel
	r.Diagnostics.Append(q.State.Get(ctx, &m)...)
	if r.Diagnostics.HasError() {
		return
	}
	c, ok, err := d.api.find(ctx, m.ID.ValueString())
	if err != nil {
		r.Diagnostics.AddError("Cannot read this change", err.Error())
		return
	}
	if !ok || c.State == "retired" || c.State == "cancelled" {
		r.State.RemoveResource(ctx)
		return
	}
	m.set(c)
	if m.Reason.IsNull() {
		m.Reason = types.StringValue(c.Plan.Reason)
	}
	if m.WaitFor.IsNull() {
		m.WaitFor, m.Timeout = types.StringValue("proposed"), types.StringValue("10m")
	}
	live, err := d.api.device(ctx, c.Plan.ID)
	switch {
	case err != nil:
		r.Diagnostics.AddError("Cannot compare this device", err.Error())
		return
	case !live.Complete:
		// Keep the last known drift. A silent source is not a clean result.
		r.Diagnostics.AddWarning("Incomplete check of "+m.Name.ValueString(), "A DNS or DHCP source did not answer, so drift is unknown.")
	default:
		m.Drift = strings2list(ctx, live.Drift, &r.Diagnostics)
		if len(live.Drift) > 0 {
			r.Diagnostics.AddWarning(m.Name.ValueString()+" was changed outside zonectl", strings.Join(live.Drift, "\n")+"\nTerraform cannot repair this. Resolve it with the zone or DHCP owner.")
		}
	}
	if m.Drift.IsNull() {
		m.Drift = strings2list(ctx, nil, &r.Diagnostics)
	}
	r.Diagnostics.Append(r.State.Set(ctx, &m)...)
}

// Update only stores the wait settings. Every other change replaces the device.
func (d *device) Update(ctx context.Context, q resource.UpdateRequest, r *resource.UpdateResponse) {
	var plan, state deviceModel
	r.Diagnostics.Append(q.Plan.Get(ctx, &plan)...)
	r.Diagnostics.Append(q.State.Get(ctx, &state)...)
	if r.Diagnostics.HasError() {
		return
	}
	state.WaitFor, state.Timeout = plan.WaitFor, plan.Timeout
	r.Diagnostics.Append(r.State.Set(ctx, &state)...)
}

func (d *device) Delete(ctx context.Context, q resource.DeleteRequest, r *resource.DeleteResponse) {
	var m deviceModel
	r.Diagnostics.Append(q.State.Get(ctx, &m)...)
	if r.Diagnostics.HasError() {
		return
	}
	c, ok, err := d.api.find(ctx, m.ID.ValueString())
	if err != nil {
		r.Diagnostics.AddError("Cannot read this change", err.Error())
		return
	}
	switch {
	case !ok, c.State == "retired", c.State == "cancelled", strings.HasPrefix(c.State, "retire-"), c.State == "on-hold":
		return
	case c.State == "proposed" || c.State == "approved":
		_, err = d.api.decide(ctx, "cancel", c.Plan.ID, c.Revision, "Removed from the Terraform configuration")
	case c.State == "verified":
		if _, err = d.api.decide(ctx, "retire", c.Plan.ID, c.Revision, "Removed from the Terraform configuration"); err == nil {
			r.Diagnostics.AddWarning("Retirement requested for "+m.Name.ValueString(), "The device is still published until an approver and an operator complete the retirement in zonectl.")
		}
	default:
		err = errors.New("the change is " + c.State + ". Finish it in zonectl, then destroy it")
	}
	if err != nil {
		r.Diagnostics.AddError("Cannot remove this device", err.Error())
	}
}

func (d *device) ImportState(ctx context.Context, q resource.ImportStateRequest, r *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), q, r)
}
