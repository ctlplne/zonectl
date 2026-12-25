// SPDX-License-Identifier: BUSL-1.1

//go:build localstack

package provider

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

// Run with ./lab/localstack. LocalStack is an independent implementation of the
// Route 53 API. It does not check signatures.
func TestRoute53AgainstLocalStack(t *testing.T) {
	const endpoint = "http://127.0.0.1:4566"
	ctx := context.Background()
	raw := `{"AccessKeyID":"AKIASYNTHETICTEST","SecretAccessKey":"synthetic-secret-test"}`
	admin := &remote{name: "LocalStack", base: endpoint, client: http.DefaultClient}
	api, err := newRoute53(admin, []byte(raw), false)
	if err != nil {
		t.Fatal(err)
	}
	r := api.(route53)
	zone := func(name string) string {
		body := fmt.Sprintf(`<?xml version="1.0"?><CreateHostedZoneRequest xmlns="%s"><Name>%s</Name><CallerReference>%s-%d</CallerReference></CreateHostedZoneRequest>`, route53XML, name, name, os.Getpid())
		res, err := r.call(ctx, "POST", "/2013-04-01/hostedzone", nil, map[string]string{"Content-Type": "text/xml"}, []byte(body))
		var out struct {
			ID string `xml:"HostedZone>Id"`
		}
		if err != nil || res.status != 201 || xml.Unmarshal(res.body, &out) != nil {
			t.Fatal(res.status, string(res.body), err)
		}
		return strings.TrimPrefix(out.ID, "/hostedzone/")
	}
	forward, reverse := zone("lab.test."), zone("2.0.192.in-addr.arpa.")
	scope := ddi.Scope{Tenant: "t", Site: "s", Domain: "d", View: "v", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	read, write := t.TempDir()+"/read", t.TempDir()+"/write"
	for _, f := range []string{read, write} {
		if err := os.WriteFile(f, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	site := Config{Scope: scope, Socket: "/k", Authority: "192.0.2.10:5300", Resolver: "192.0.2.10:53", Cloud: &Cloud{Provider: "route53", Forward: forward, Reverse: reverse, Endpoint: endpoint, CredentialFile: read}}
	w, err := site.Writer(Grant{Scope: scope, Socket: "/w", Lock: "/l", Exclusive: true, UpdateKeyFile: write})
	if err != nil {
		t.Fatal(err)
	}
	z := cloudZone{forward, "lab.test."}
	// Fill several pages, with a wildcard, an alias and a weighted set.
	for i := 0; i < 310; i++ {
		if err := r.create(ctx, z, ddi.Record{Name: fmt.Sprintf("h%03d.lab.test.", i), Type: "A", TTL: 60, Values: []string{"203.0.113.1", "203.0.113.2"}}); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := r.create(ctx, z, ddi.Record{Name: "*.apps.lab.test.", Type: "A", TTL: 60, Values: []string{"203.0.113.3"}}); err != nil {
		t.Fatal(err)
	}
	special := `<?xml version="1.0"?><ChangeResourceRecordSetsRequest xmlns="` + route53XML + `"><ChangeBatch><Changes>
<Change><Action>CREATE</Action><ResourceRecordSet><Name>alias.lab.test.</Name><Type>A</Type><AliasTarget><HostedZoneId>` + forward + `</HostedZoneId><DNSName>h000.lab.test.</DNSName><EvaluateTargetHealth>false</EvaluateTargetHealth></AliasTarget></ResourceRecordSet></Change>
<Change><Action>CREATE</Action><ResourceRecordSet><Name>split.lab.test.</Name><Type>A</Type><SetIdentifier>blue</SetIdentifier><Weight>1</Weight><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>203.0.113.4</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change>
</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>`
	if res, err := r.call(ctx, "POST", route53API+forward+"/rrset", nil, map[string]string{"Content-Type": "text/xml"}, []byte(special)); err != nil || res.status != 200 {
		t.Fatal(res.status, string(res.body), err)
	}
	got, err := site.ReadZone(ctx, "lab.test.")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 315 { // 311 sets, two specials, SOA and NS
		t.Fatal("sets across pages", len(got))
	}
	if x := find(got, "h299.lab.test.", "A"); !slices.Equal(x.Values, []string{"203.0.113.1", "203.0.113.2"}) || !x.ManagedType {
		t.Fatal(x)
	}
	if find(got, "alias.lab.test.", "A").Policy != "alias" || !strings.HasPrefix(find(got, "split.lab.test.", "A").Policy, "routing policy") || find(got, "*.apps.lab.test.", "A").Name == "" {
		t.Fatal("special sets", find(got, "alias.lab.test.", "A"), find(got, "split.lab.test.", "A"))
	}
	t.Log("PASS 315 sets over two pages with wildcard, alias and weighted sets")
	a := ddi.Assignment{Name: "printer-07.lab.test.", Address: "192.0.2.50"}
	for _, back := range []bool{false, true} {
		if err := w.Publish(ctx, a, back, ddi.PublishTTL); err != nil {
			t.Fatal(err)
		}
	}
	if got, err = site.ReadZone(ctx, "lab.test."); err != nil || !slices.Equal(find(got, a.Name, "A").Values, []string{a.Address}) {
		t.Fatal("published record", err)
	}
	t.Log("PASS publish both records and read them back")
	// AWS refuses a CREATE for an existing set. Report what this service does,
	// in a zone of its own, because safe publication depends on it.
	probe := cloudZone{zone("probe.test."), "probe.test."}
	taken := ddi.Record{Name: "taken.probe.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.77"}}
	if err := r.create(ctx, probe, taken); err != nil {
		t.Fatal(err)
	}
	taken.Values = []string{"192.0.2.78"}
	if err := r.create(ctx, probe, taken); errors.Is(err, ErrPrerequisite) {
		t.Log("PASS CREATE refused an existing set")
	} else {
		t.Logf("NOT PROVEN here: CREATE on an existing set returned %v. Check this on AWS", err)
	}
	h := find(got, "h001.lab.test.", "A")
	if err := w.Withdraw(ctx, ddi.Removal{Before: h, Remove: "203.0.113.1", After: []string{"203.0.113.2"}}); err != nil {
		t.Fatal(err)
	}
	got, err = site.ReadZone(ctx, "lab.test.")
	if x := find(got, "h001.lab.test.", "A"); err != nil || !slices.Equal(x.Values, []string{"203.0.113.2"}) {
		t.Fatal(x, err)
	}
	if err := w.Withdraw(ctx, ddi.Removal{Before: find(got, a.Name, "A"), Remove: a.Address}); err != nil {
		t.Fatal(err)
	}
	got, _ = site.ReadZone(ctx, "lab.test.")
	if find(got, a.Name, "A").Name != "" {
		t.Fatal("record still present")
	}
	t.Log("PASS partial and full withdrawal")
	old := ddi.Record{Name: "old.probe.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.80"}}
	if err := r.create(ctx, probe, old); err != nil {
		t.Fatal(err)
	}
	old.Values = []string{"192.0.2.81"}
	if err = r.replace(ctx, probe, old, ddi.Record{}); errors.Is(err, ErrPrerequisite) {
		t.Log("PASS DELETE refused values that no longer match")
	} else if err == nil {
		t.Fatal("DELETE removed a set with other values")
	} else {
		t.Logf("DELETE with old values was refused with another code: %v", err)
	}
}
