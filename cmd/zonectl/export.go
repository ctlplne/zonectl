// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

type Bundle struct {
	Format     string
	Created    time.Time
	Inventory  ddi.Snapshot
	Ownership  []store.Work
	History    []store.Event
	Exceptions []string
	// Zones holds the records of further zones. Policy names the one among them whose
	// records are rules about names of others.
	Zones  []ddi.Record `json:",omitempty"`
	Policy string       `json:",omitempty"`
	// Settings holds what belongs to no zone: who may ask the resolver, which servers
	// it asks, and what the DHCP server gives to the devices of this subnet.
	Settings []ddi.Record `json:",omitempty"`
	// Domains is the register of domains at registrars.
	Domains []ddi.Registration `json:",omitempty"`
	// NetworkPlan is part of the export of the site that looks after it.
	NetworkPlan *networkExport `json:",omitempty"`
}

type networkExport struct {
	Name     string
	Entries  []ddi.Block
	Requests []ddi.NetChange
}

func (s *Server) export(ctx context.Context, u User) (Bundle, error) {
	var bundle Bundle
	err := s.DB.Do(ctx, true, func(t *store.Tx) error {
		var last ddi.Snapshot
		if e := t.Latest("refresh", &last); e != nil {
			return e
		}
		snap := s.Provider.Collect(ctx, last.Plan)
		// Exit must not depend on another product. Keep the saved read with its own times.
		snap.IPAM = last.IPAM
		if !snap.Complete(time.Now()) {
			return errors.New("cannot read all sources")
		}
		jobs, e := t.List()
		if e != nil {
			return e
		}
		if e = t.Append(u.ID, "export", rand.Text(), map[string]string{"InventorySHA256": ddi.Fingerprint(snap)}); e != nil {
			return e
		}
		events, e := t.History()
		if e != nil {
			return e
		}
		bundle = Bundle{Format: "zonectl.local/v1", Created: time.Now().UTC(), Inventory: snap, Ownership: jobs, History: events,
			Exceptions: []string{
				"Lease observations are historical. Do not reactivate them or assume absence permits reuse.",
				"Ownership, approvals and events are archived. Reconcile with live providers before resuming management.",
				"Provider credentials, signing material, server defaults, hook settings and transfer policy are not portable.",
				"The DHCP profile holds the subnet, its pools, device reservations, timers, its own options, and the domain and resolver options that it inherits. Nothing else of the DHCP server is exported.",
			}}
		if e = t.Latest("domains", &bundle.Domains); e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return e
		}
		// Say what is unfinished, so nobody has to find it in the history.
		for _, j := range jobs {
			switch j.State {
			case "verified", "retired", "cancelled", ddi.Superseded:
			default:
				bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("Change %s for %s is %s. It is not verified as finished.", j.Plan.ID, j.Plan.Claim.Name, j.State))
			}
		}
		if n := len(snap.Findings(snap.Read())); n > 0 {
			bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("%d findings were open when this was exported. Compare the plan with the providers to list them.", n))
		}
		// Whoever rebuilds the site must decide which side is right.
		bundle.Exceptions = append(bundle.Exceptions, snap.Disagreements(snap.Read())...)
		if snap.DNS == ddi.BIND9 {
			bundle.Exceptions = append(bundle.Exceptions, "Zones were read from one BIND 9 view by signed transfer. named.conf, other views, ACLs, TSIG keys, DNSSEC and zone options are not exported. zonectl unpack writes standard zone files that BIND 9 and other servers can load.")
		}
		if snap.DNS != "" && snap.DNS != ddi.BIND9 {
			bundle.Exceptions = append(bundle.Exceptions, "Zones were read from "+snap.DNS+". Zone settings, access policy, signing, health checks, tags and the account are not exported.")
		}
		if snap.IPAM != nil {
			bundle.Exceptions = append(bundle.Exceptions, "The address plan is the last saved read of "+snap.IPAM.Source.System+" and may be older than the provider data. That product remains its owner.")
			for _, o := range snap.IPAM.Occupied {
				bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("%s %s holds %s - %s and is not a device assignment. %s", snap.IPAM.Source.System, o.Object, o.First, o.Last, o.Reason))
			}
			for _, row := range snap.IPAM.Rows {
				if len(row.Unmapped) > 0 {
					bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("%s %s has values that stay there: %s", snap.IPAM.Source.System, row.Record(), strings.Join(row.Unmapped, ", ")))
				}
			}
		}
		if snap.Network.DDNS {
			bundle.Exceptions = append(bundle.Exceptions, snap.DHCPSource()+" dynamic DNS is enabled. Rebuild update policy and key references separately. Reconcile live leases and DNS before importing any lease-driven records.")
		}
		if snap.DHCPServer != "" {
			bundle.Exceptions = append(bundle.Exceptions, "The subnet was read from "+snap.DHCPServer+". Policies, filters, failover, user and vendor classes, and options other than routers, DNS servers, domain name and time servers are not exported.")
		}
		if snap.Network.HA != nil || snap.Peer != nil {
			bundle.Exceptions = append(bundle.Exceptions, "Rebuild the Kea pair separately. Peer observations are historical and cannot restore replication or lease authority.")
		}
		if snap.Scope.V6() {
			bundle.Exceptions = append(bundle.Exceptions, "This is an IPv6 site. Prefix delegation, temporary addresses and router advertisements are not part of the export, and the lab restore covers IPv4 only.")
		}
		if snap.Network.Shared != "" {
			bundle.Exceptions = append(bundle.Exceptions, "This subnet belongs to the shared network "+snap.Network.Shared+". The network and its other subnets are not reconstructed.")
		}
		settings := s.Provider.Settings(ctx)
		bundle.Settings = settings.Records
		for _, typ := range slices.Sorted(maps.Keys(settings.Problems)) {
			what := map[string]string{ddi.AccessType: "The list of who may ask the resolver", ddi.ForwardType: "The list of servers that the resolver asks", ddi.DHCPType: "The own options of the subnet"}[typ]
			bundle.Exceptions = append(bundle.Exceptions, what+" could not be read and is missing here. "+sentence(settings.Problems[typ]))
		}
		if s.Provider.Access == nil {
			bundle.Exceptions = append(bundle.Exceptions, "This site has no access to the settings of its resolver. Which networks may ask it and which servers it asks is not exported.")
		}
		plain := ddi.PlainOptions(settings.Records)
		for _, x := range snap.Network.Unread {
			if _, there := plain[strings.TrimPrefix(x, "option ")]; !there {
				bundle.Exceptions = append(bundle.Exceptions, snap.DHCPSource()+" has a setting whose value is not exported: "+x)
			}
		}
		if len(snap.Network.Relays) > 0 || len(snap.Network.Classes) > 0 {
			bundle.Exceptions = append(bundle.Exceptions, "Relays and client classes require manual migration. Class tests, relay process configuration and option inheritance are not reconstructed.")
		}
		var unread map[string]string
		bundle.Zones, unread = s.Provider.MoreRecords(ctx)
		for _, zone := range slices.Sorted(maps.Keys(unread)) {
			bundle.Exceptions = append(bundle.Exceptions, "The zone "+zone+" could not be read and is missing here. "+sentence(unread[zone]))
		}
		var rules []ddi.Record
		if policy := s.Provider.Policy; policy != "" {
			if rules, e = s.Provider.PolicyZone(ctx); e != nil {
				bundle.Exceptions = append(bundle.Exceptions, "The zone "+policy+" with the rules about names of others could not be read and is missing here. "+sentence(e.Error()))
			} else {
				bundle.Policy = policy
			}
		}
		for _, r := range slices.Concat(snap.Records, bundle.Zones) {
			if r.HasComments || len(r.Disabled) > 0 {
				bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("%s %s has comments or disabled records requiring manual review", r.Name, r.Type))
			}
			if r.Policy != "" {
				bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("%s %s is decided by a provider feature (%s) and is not portable", r.Name, r.Type, r.Policy))
				continue
			}
			switch r.Type {
			case "SOA", "NS", "A", "AAAA", "PTR", "TXT":
			default:
				bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("%s %s requires provider-specific handling", r.Name, r.Type))
			}
		}
		// A rule is an alias or an address by its form, and nothing special.
		for _, r := range rules {
			if r.HasComments || len(r.Disabled) > 0 {
				bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("%s %s has comments or disabled records requiring manual review", r.Name, r.Type))
			}
		}
		bundle.Zones = append(bundle.Zones, rules...)
		return nil
	})
	if err != nil || s.Networks == "" {
		return bundle, err
	}
	st, err := s.readNetworks(ctx)
	if err != nil {
		return bundle, err
	}
	bundle.NetworkPlan = &networkExport{s.Networks, st.plan.Blocks(), st.changes}
	for _, c := range st.changes {
		if c.State == "proposed" {
			bundle.Exceptions = append(bundle.Exceptions, "The request "+c.ID+" to change the network plan is not decided. networks.csv does not contain it.")
		}
	}
	return bundle, nil
}
