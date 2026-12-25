// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func newExternal(t *testing.T, product string) (Config, *standin.Plan) {
	t.Helper()
	other := map[string]string{"infoblox": "RESERVED", "bluecat": "RESERVED", "efficientip": "reserved"}[product]
	odd := map[string]string{"infoblox": "LEASE", "bluecat": "A_STATE_FROM_A_NEWER_VERSION", "efficientip": "newer"}[product]
	p := &standin.Plan{Product: product, User: "reader", Password: "synthetic", Space: "Lab Space", Network: "192.0.2.0/24",
		Pools: [][2]string{{"192.0.2.100", "192.0.2.149"}, {"192.0.2.50", "192.0.2.59"}},
		Addresses: []standin.Address{
			{IP: "192.0.2.45", Name: "Plotter.lab.test", MAC: "02:00:00:00:00:45", Owner: "Facilities", Extra: "R1", Fields: map[string]string{"Floor": "2", "Asset": "A-7", "Building": "West", "Contract": "none"}},
			{IP: "192.0.2.51", Name: "spare.lab.test", MAC: "", Owner: "Facilities", State: other},
			{IP: "192.0.2.52", Name: "odd.lab.test", MAC: "02:00:00:00:00:52", Owner: "Facilities", State: odd},
			{IP: "192.0.2.53", Name: "noowner.lab.test", MAC: "02:00:00:00:00:53"},
			{IP: "192.0.2.54", Name: "elsewhere.example", MAC: "02:00:00:00:00:54", Owner: "Facilities"},
			{IP: "192.0.2.55", Name: "twin.lab.test", MAC: "02:00:00:00:00:55", Owner: "Facilities"},
			{IP: "192.0.2.56", Name: "twin.lab.test", MAC: "02:00:00:00:00:56", Owner: "Facilities"},
		}}
	for i := 150; i < 254; i++ {
		p.Addresses = append(p.Addresses, standin.Address{IP: "192.0.2." + strings.TrimSpace(itoa(i)), Owner: "x"})
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	url := srv.URL
	if product == "infoblox" {
		url += "/wapi/v2.12"
	}
	return Config{Scope: ddi.Scope{Tenant: "t", Site: "s", Domain: "d", View: "v", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7},
		External: &External{Product: product, URL: url, Space: "Lab Space", OwnerField: "Owner", CredentialFile: keep(t, "cred", map[string]string{"Username": "reader", "Password": "synthetic"})}}, p
}

func itoa(i int) string {
	return string([]byte{byte('0' + i/100), byte('0' + i/10%10), byte('0' + i%10)})
}

func TestExternalPlans(t *testing.T) {
	own := ddi.Range{First: "192.0.2.50", Last: "192.0.2.59"}
	ctx := context.Background()
	for _, product := range []string{"infoblox", "bluecat", "efficientip"} {
		t.Run(product, func(t *testing.T) {
			c, p := newExternal(t, product)
			if err := c.External.validate(); err != nil {
				t.Fatal(err)
			}
			got, err := c.ReadPlan(ctx, own)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Rows) != 1 || got.Rows[0].Name != "plotter.lab.test." || got.Rows[0].Device != "02:00:00:00:00:45" || got.Rows[0].Owner != "Facilities" || got.Rows[0].Ref == "" || len(got.Rows[0].Unmapped) != 5 {
				t.Fatal("rows", got.Rows)
			}
			// Attributes come without an order. That is no change of the plan.
			for range 10 {
				if again, err := c.ReadPlan(ctx, own); err != nil || again.Revision != got.Revision {
					t.Fatal(err)
				}
			}
			held := map[string]string{}
			for _, o := range got.Occupied {
				held[o.First] = o.Reason
			}
			for ip, why := range map[string]string{"192.0.2.51": "", "192.0.2.52": "", "192.0.2.53": "no owner", "192.0.2.54": "no plain DNS name", "192.0.2.55": "repeats", "192.0.2.56": "repeats", "192.0.2.100": "covers", "192.0.2.253": ""} {
				if reason, ok := held[ip]; !ok || !strings.Contains(reason, why) {
					t.Fatal(ip, "not held", reason)
				}
			}
			// 6 devices, 104 bare addresses and one pool. The site's own range does not hold itself.
			if len(got.Occupied) != 111 || got.Source.System != c.PlanSystem() || got.Routing != "Lab Space" || len(got.Revision) != 64 {
				t.Fatal(len(got.Occupied), got.Source, got.Routing)
			}
			if again, err := c.ReadPlan(ctx, own); err != nil || again.Revision != got.Revision {
				t.Fatal("unstable revision", err)
			}
			for m := range p.Methods {
				if m != "GET" && !(product == "bluecat" && m == "POST" && p.Methods[m] == 12) { // one sign-in for each read
					t.Fatal("wrote", p.Methods)
				}
			}
			// A record that disappears between the two reads.
			c, p = newExternal(t, product)
			p.Shift = map[string]int{"infoblox": 9, "bluecat": 10, "efficientip": 9}[product]
			if out, err := c.ReadPlan(ctx, own); err == nil || !strings.Contains(err.Error(), "changed during the read") || len(out.Rows)+len(out.Occupied) != 0 {
				t.Fatal("accepted a moving plan", err)
			}
			for name, edit := range map[string]func(*Config, *standin.Plan){
				"password": func(_ *Config, p *standin.Plan) { p.Password = "other" },
				"space":    func(c *Config, _ *standin.Plan) { c.External.Space = "Other" },
				"network":  func(_ *Config, p *standin.Plan) { p.Network = "192.0.3.0/24" },
				"outside":  func(_ *Config, p *standin.Plan) { p.Addresses[0].IP = "198.18.0.1" },
			} {
				c, p := newExternal(t, product)
				edit(&c, p)
				if out, err := c.ReadPlan(ctx, own); err == nil || out.Source.Problem == "" || len(out.Occupied) != 0 {
					t.Fatal("accepted wrong", name)
				}
			}
		})
	}
	c, p := newExternal(t, "infoblox")
	p.Addresses[0].State = "HOST"
	if got, err := c.ReadPlan(ctx, own); err != nil || len(got.Rows) != 1 || !strings.HasPrefix(got.Rows[0].Ref, "record:host/") {
		t.Fatal("host record", got.Rows, err)
	}
	for name, edit := range map[string]func(*External){
		"product":    func(x *External) { x.Product = "other" },
		"injection":  func(x *External) { x.Space = "x' or '1'='1" },
		"plain http": func(x *External) { x.URL = "http://ddi.example" },
		"no owner":   func(x *External) { x.OwnerField = "" },
	} {
		x := *c.External
		edit(&x)
		if x.validate() == nil {
			t.Fatal("accepted", name)
		}
	}
}
