// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
)

// check asks every server of each site once and says what is missing. It needs
// no database and changes nothing, so it comes before the first start.
func check(paths []string, out io.Writer) error {
	servers, err := loadServers(paths, true)
	if err != nil {
		return err
	}
	failed := 0
	for _, s := range servers {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		failed += s.check(ctx, out)
		cancel()
	}
	if failed > 0 {
		return fmt.Errorf("%d checks failed. Until they pass, the site shows incomplete data and accepts no changes", failed)
	}
	return nil
}

func (s *Server) check(ctx context.Context, out io.Writer) (failed int) {
	c := s.Provider
	fmt.Fprintf(out, "Site %s: %s, %s and %s\n", c.Scope.Site, c.Scope.Prefix, c.Scope.Zone, c.Scope.Reverse)
	line := func(what, problem, found string) {
		if problem == "" {
			fmt.Fprintf(out, "  ok      %s%s\n", what, found)
			return
		}
		failed++
		fmt.Fprintf(out, "  FAILED  %s: %s\n", what, problem)
		if tip := hint(problem); tip != "" {
			fmt.Fprintf(out, "          %s\n", tip)
		}
	}
	snap := c.CollectServices(ctx, nil)
	records := map[string]int{}
	for _, r := range snap.Records {
		records[r.Zone]++
	}
	for i, src := range snap.Sources {
		found := ""
		switch i {
		case 0:
			found = fmt.Sprintf(", %d record sets", records[c.Scope.Zone])
		case 1:
			found = fmt.Sprintf(", %d record sets", records[c.Scope.Reverse])
		case 2:
			found = fmt.Sprintf(", %d pools and %d reservations", len(snap.Network.Pools), len(snap.Network.Reservations))
		case 3:
			found = fmt.Sprintf(", %d leases", len(snap.Network.Leases))
		}
		line(src.System, src.Problem, found)
	}
	for _, server := range []struct {
		role, address string
		authority     bool
	}{{"Authority", c.Authority, true}, {"Resolver", c.Resolver, false}} {
		for _, zone := range []string{c.Scope.Zone, c.Scope.Reverse} {
			a := c.Lookup(ctx, server.authority, zone, dns.TypeA)
			problem := a.Source.Problem
			if problem == "" && a.Status != "NOERROR" {
				problem = "it answers " + a.Status + ", so it does not know this zone"
			}
			line(fmt.Sprintf("%s %s for %s", server.role, server.address, zone), problem, "")
		}
	}
	further, problems := c.MoreRecords(ctx)
	for _, r := range further {
		records[r.Zone]++
	}
	for _, zone := range c.MoreNames() {
		line(c.DNSSystem()+" "+zone, problems[zone], fmt.Sprintf(", %d record sets", records[zone]))
		for _, x := range c.Servers(zone) {
			problem := ""
			if a := c.Reply(ctx, x.Address, zone, "SOA"); a.Problem != "" {
				problem = a.Problem
			} else if a.Status != "NOERROR" || len(a.Values) == 0 {
				problem = "it does not know this zone"
			}
			line(fmt.Sprintf("%s%s %s for %s", strings.ToUpper(x.Role[:1]), x.Role[1:], x.Address, zone), problem, "")
		}
	}
	if c.Access != nil {
		set, zones := c.Settings(ctx), 0
		for _, r := range set.Records {
			if r.Type == ddi.ForwardType {
				zones++
			}
		}
		line("PowerDNS Recursor "+c.Access.API, cmp.Or(set.Problems[ddi.AccessType], set.Problems[ddi.ForwardType]), fmt.Sprintf(", %d forwarded zones", zones))
	}
	now := time.Now()
	if c.PeerSocket != "" {
		found := ""
		if a, b := snap.Network.HA, snap.Peer.Network.HA; a != nil && b != nil {
			found = fmt.Sprintf(", a %s pair of %s (%s) and %s (%s)", a.Mode, a.Member, a.Role, b.Member, b.Role)
		}
		line("Kea peer", snap.PeerProblem(now), found)
	}
	if c.PlanSystem() != "" {
		_, err := c.ReadPlan(ctx, s.Delegated)
		problem := ""
		if err != nil {
			problem = err.Error()
		}
		line(c.PlanSystem()+" address plan", problem, "")
	}
	for _, r := range snap.Network.Restricts {
		fmt.Fprintf(out, "  note    %s. Device changes are blocked.\n", r)
	}
	if s.Execution == (provider.Grant{}) {
		fmt.Fprintln(out, "  note    zonectl only reads here, because there is no Execution grant.")
	} else if snap.Network.Pools != nil {
		if _, _, err := s.Delegated.Addresses(c.Scope, snap.Network.Pools); err != nil {
			line("Delegated range "+s.Delegated.First+" to "+s.Delegated.Last, err.Error(), "")
		}
	}
	return failed
}

// hint names the usual cause of a problem that a first installation meets.
func hint(problem string) string {
	for text, tip := range map[string]string{
		"Kea socket unavailable": "Check that Kea runs, that its configuration has this control-socket, and that this user may write to the socket.",
		"command not supported":  "Kea answers this only with the hook library libdhcp_lease_cmds.so.",
		"Kea scope mismatch":     "Compare SubnetID and Prefix with the subnet in Kea.",
		"PowerDNS unavailable":   "Check that PowerDNS has api=yes and webserver=yes, and that API names its webserver-address and webserver-port.",
		"PowerDNS HTTP 401":      "The key in KeyFile is not the api-key of PowerDNS.",
		"PowerDNS HTTP 404":      "PowerDNS does not have this zone. Compare Zone and Reverse with its zones.",
		"missing API key":        "The KeyFile is missing or empty, or this user may not read it.",
		"Kea refused this login": "Compare the LoginFile in Kea with the clients under authentication in the configuration of the Kea control agent.",
		"certificate of Kea is":  "Name the authority that signed it as CAFile in Kea. The certificate also has to name the host of the address.",
		"needs PeerSocket":       "This server is one of a redundant pair. Name the other one as PeerSocket.",
		"Recursor unavailable":   "Check that the Recursor has webserver=yes and an api-key, and that API in Access names its webserver-address and webserver-port.",
		"Recursor HTTP 401":      "The key in Access is not the api-key of the Recursor.",
	} {
		if strings.Contains(problem, text) {
			return tip
		}
	}
	return ""
}
