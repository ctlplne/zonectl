// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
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
	// Last is the number of the event with which the history ends. It is there only
	// as long as the history itself is not.
	Last int64 `json:",omitempty"`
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

// parts returns the fields of a bundle as ready text.
func (b Bundle) parts() (out map[string]json.RawMessage, err error) {
	raw, err := json.Marshal(b)
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}

type networkExport struct {
	Name     string
	Entries  []ddi.Block
	Requests []ddi.NetChange
}

// export reads the site now and notes that in its history. That note is the last
// event of the bundle, and a verifier compares it with the inventory. The bundle
// does not hold the events yet.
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
		end, e := t.LatestSeq("export")
		if e != nil {
			return e
		}
		bundle = Bundle{Format: "zonectl.local/v1", Created: time.Now().UTC(), Inventory: snap, Ownership: jobs, History: []store.Event{}, Last: end,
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
			bundle.Exceptions = append(bundle.Exceptions, fmt.Sprintf("%d findings were open when this was exported. zonectl unpack writes them to findings.csv.", n))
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
		for i, r := range bundle.Settings {
			// The data alone would let another server do something else.
			if why := settings.DHCP.Special[ddi.OptionName(r)]; why != "" && r.Policy == "" {
				bundle.Settings[i].Policy = why
			}
		}
		for _, typ := range slices.Sorted(maps.Keys(settings.Problems)) {
			what := map[string]string{ddi.AccessType: "The list of who may ask the resolver", ddi.ForwardType: "The list of servers that the resolver asks", ddi.DHCPType: "The own options of the subnet"}[typ]
			bundle.Exceptions = append(bundle.Exceptions, what+" could not be read and is missing here. "+sentence(settings.Problems[typ]))
		}
		if s.Provider.Access == nil {
			bundle.Exceptions = append(bundle.Exceptions, "This site has no access to the settings of its resolver. Which networks may ask it and which servers it asks is not exported.")
		}
		plain := ddi.PlainOptions(bundle.Settings)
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

// exportEnd checks the boundary before any part of a download can leave.
// An older worker supplies a finished history. A newer one supplies an empty
// array and the number of the export event in the shared database.
func (s *Server) exportEnd(ctx context.Context, parts map[string]json.RawMessage) (int64, error) {
	bad := errors.New("incomplete export")
	history := parts["History"]
	inventory := parts["Inventory"]
	if len(inventory) == 0 || inventory[0] != '{' || len(history) < 2 || history[0] != '[' {
		return 0, bad
	}
	fingerprint := ddi.Fingerprint(inventory)
	if parts["Last"] == nil {
		// Decode one event at a time, preserving unfamiliar fields in the original.
		dec := json.NewDecoder(bytes.NewReader(history))
		if _, err := dec.Token(); err != nil {
			return 0, bad
		}
		var end store.Event
		for dec.More() {
			var event store.Event
			if err := dec.Decode(&event); err != nil || event.Seq <= end.Seq {
				return 0, bad
			}
			end = event
		}
		var note struct{ InventorySHA256 string }
		if end.Kind != "export" || json.Unmarshal(end.Body, &note) != nil || note.InventorySHA256 != fingerprint {
			return 0, bad
		}
		return 0, nil
	}
	var last int64
	if json.Unmarshal(parts["Last"], &last) != nil || last <= 0 || len(bytes.TrimSpace(history[1:len(history)-1])) != 0 {
		return 0, bad
	}
	return last, s.DB.Do(ctx, false, func(t *store.Tx) error {
		return t.CheckExport(last, fingerprint)
	})
}

// sendExport sends the parts of a bundle with its events. A part that this version
// does not know comes from a newer worker and stays.
func (s *Server) sendExport(w http.ResponseWriter, r *http.Request, parts map[string]json.RawMessage) {
	last, err := s.exportEnd(r.Context(), parts)
	delete(parts, "Last")
	if err == nil {
		err = s.long(w, r, func(out io.Writer) error {
			between := "{"
			for _, name := range slices.Sorted(maps.Keys(parts)) {
				key, err := json.Marshal(name)
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(out, "%s%s:", between, key); err != nil {
					return err
				}
				between = ","
				if name == "History" && last > 0 {
					if err := s.events(r.Context(), out, last); err != nil {
						return err
					}
				} else if _, err := out.Write(parts[name]); err != nil {
					return err
				}
			}
			_, err := io.WriteString(out, "}\n")
			return err
		})
	}
	if err != nil {
		send(w, 503, "The history could not be added to the export. Check the database and try again.")
	}
}

func (s *Server) sendHistory(w http.ResponseWriter, r *http.Request) {
	if err := s.long(w, r, func(out io.Writer) error {
		if err := s.events(r.Context(), out, 0); err != nil {
			return err
		}
		_, err := io.WriteString(out, "\n")
		return err
	}); err != nil {
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
	}
}

// events writes the history of a site as a list, up to one event, or to the last
// one if that is 0. Nothing ever changes in a history, so it can be read in parts.
func (s *Server) events(ctx context.Context, w io.Writer, last int64) error {
	ctx, cancel := context.WithTimeout(ctx, longTime)
	defer cancel()
	between := "["
	for after := int64(0); ; {
		var page []store.Event
		if err := s.DB.Do(ctx, false, func(t *store.Tx) (err error) {
			if last == 0 {
				if last, err = t.LastSeq(); err != nil {
					return err
				}
			}
			page, err = t.Page(after, last)
			return err
		}); err != nil {
			return err
		}
		if len(page) == 0 {
			if after != last {
				return errors.New("the history ended before the requested event")
			}
			break
		}
		for _, e := range page {
			raw, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if _, err = fmt.Fprintf(w, "%s%s", between, raw); err != nil {
				return err
			}
			between = ","
		}
		after = page[len(page)-1].Seq
	}
	if between == "[" {
		between = "[]"
	} else {
		between = "]"
	}
	_, err := io.WriteString(w, between)
	return err
}

// A long answer may take its time as long as it moves on. Each part of it has to
// arrive within partTime, and the whole within longTime.
const (
	partTime = time.Minute
	longTime = 15 * time.Minute
)

// long sends an answer while it grows. If that fails before anything has left,
// the caller can still say why. After that the connection breaks off, so that
// nobody takes a part for the whole. Other requests of the site go on meanwhile.
func (s *Server) long(w http.ResponseWriter, r *http.Request, write func(io.Writer) error) error {
	if t, _ := r.Context().Value(turnKey{}).(*turn); t != nil {
		t.leave()
	}
	sent := &begun{to: w}
	out := bufio.NewWriterSize(sent, 64<<10)
	err := write(out)
	if err == nil {
		err = out.Flush()
	}
	if err == nil || !sent.yes {
		return err
	}
	slog.Warn("a long answer broke off", "site", s.Provider.Scope.Site, "problem", err.Error())
	if a, here := w.(*answer); here {
		a.code = 0
		a.body.Reset()
		return err
	}
	panic(http.ErrAbortHandler)
}

// begun notes whether something of an answer has left.
type begun struct {
	to  http.ResponseWriter
	yes bool
}

func (b *begun) Write(p []byte) (int, error) {
	if !b.yes {
		b.yes = true
		b.to.Header().Set("Content-Type", "application/json")
		b.to.WriteHeader(200)
	}
	// An answer that is kept in memory has no such limit.
	http.NewResponseController(b.to).SetWriteDeadline(time.Now().Add(partTime))
	return b.to.Write(p)
}
