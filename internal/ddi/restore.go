// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Superseded marks a change from an older history that no longer exists at the
// services. Its claim ends with it.
const Superseded = "superseded"

// WorkStates are all states of a change, in the order it passes through them.
// It enters each of them at most once.
var WorkStates = []string{"proposed", "approved", "reserving", "persisting", "publishing-A", "publishing-PTR", "awaiting-observation", "verified",
	"retire-proposed", "retire-approved", "withdrawing-A", "withdrawing-PTR", "unreserving", "persisting-retirement", "removed", "on-hold", "retired", "cancelled", Superseded}

// Restored compares one change of an older history with the live services.
type Restored struct {
	ID, Name, Address, Device, State string
	Revision                         string
	// Next is the state that matches what the services hold. It equals State if
	// nothing has to be corrected.
	Next string
	Why  string
	// Problem says why no state fits. A person must correct the services first.
	Problem string `json:",omitempty"`
}

// Reconcile finds the state that fits what the services hold now. It must not
// be asked without complete observations.
func (p Plan) Reconcile(state string, s Snapshot, now time.Time) Restored {
	a := p.Claim
	out := Restored{ID: p.ID, Name: a.Name, Address: a.Address, Device: a.Device, State: state, Revision: Fingerprint(p), Next: state}
	if slices.Contains([]string{"proposed", "retired", "cancelled", Superseded}, state) {
		out.Why = "Nothing was written for this state."
		return out
	}
	if !s.Complete(now) || s.Scope != p.Scope {
		out.Problem = "A source did not answer."
		return out
	}
	reverse, _ := dns.ReverseAddr(a.Address)
	reserved, taken, holder := false, "", ""
	for _, r := range s.Network.Reservations {
		if r.Address == a.Address {
			holder = r.Device
		}
		switch {
		case r.Address == a.Address && r.Device == a.Device:
			reserved = true
		case r.Address == a.Address:
			taken = a.Address + " is reserved for " + r.Device
		case r.Device == a.Device:
			taken = a.Device + " has " + r.Address
		}
	}
	holds := func(name, typ, value string) bool {
		return slices.ContainsFunc(s.Records, func(r Record) bool {
			return r.Name == name && r.Type == typ && slices.Contains(r.Values, value)
		})
	}
	forward, back := holds(a.Name, AddressType(a.Address), a.Address), holds(reverse, "PTR", a.Name)
	all, none := reserved && forward && back, !reserved && !forward && !back
	leaving := p.Retirement != nil && state != "retire-proposed"
	// The reservation can be newer than the last ACK. A replacement may
	// already be renewing, or the previous device can still hold the address.
	// Check both peers before recognizing a replacement or ending a claim.
	lease := ""
	for _, l := range s.leases() {
		if l.Address != a.Address || l.State == 2 && l.End <= now.Unix() {
			continue
		}
		switch {
		case l.State == 1:
			out.Problem = "Kea reports a declined address. Resolve the conflict before accepting the comparison."
		case l.State != 0 || l.End <= now.Unix() || l.Device == "" || l.Device == OtherIdentifier:
			out.Problem = "Kea has not confirmed the lease holder or reclaimed the address. Check the lease before accepting the comparison."
		case l.Device == holder:
			lease = " The current lease agrees with the reservation for " + holder + "."
		case leaving && none && taken == "" && l.Device == a.Device:
			// Resuming withdrawal still goes through the normal hold and release checks.
			lease = " The retiring device still holds the lease. Keep the address on hold."
		default:
			out.Problem = "Kea still leases " + a.Address + " to " + l.Device + " without a matching reservation. Check the device and reconcile the lease first."
		}
		if out.Problem != "" {
			return out
		}
	}
	// The services can be ahead of an older history, never behind it.
	fits := func(next, why string) {
		out.Why = why
		if slices.Index(WorkStates, next) > slices.Index(WorkStates, state) {
			out.Next = next
		}
	}
	switch {
	case taken != "" && none:
		fits(Superseded, "The services hold nothing of it, and "+taken+".")
	case taken != "":
		out.Problem = "Only a part of it is left, and " + taken + "."
	case all && leaving && state != "retire-approved":
		out.Problem = "It was being removed, but the services still hold all of it."
	case all && !leaving && inProgress(state):
		fits("awaiting-observation", "The services already hold all of it.")
	case all:
		out.Why = "The services hold all of it."
	case none && state == "approved":
		out.Why = "The services hold nothing of it yet."
	case none && leaving:
		fits("persisting-retirement", "The services no longer hold any of it.")
	case none:
		fits(Superseded, "The services hold nothing of it.")
	case !leaving && reserved && !forward && !back && inProgress(state):
		fits("persisting", "Only the reservation is there.")
	case !leaving && reserved && forward && inProgress(state):
		fits("publishing-PTR", "The reverse record is missing.")
	case leaving && reserved && !forward && back:
		fits("withdrawing-PTR", "Only the forward record was removed.")
	case leaving && reserved && !forward && !back:
		fits("unreserving", "Both records were removed. The reservation is left.")
	default:
		var missing []string
		for what, there := range map[string]bool{"reservation": reserved, "forward record": forward, "reverse record": back} {
			if !there {
				missing = append(missing, what)
			}
		}
		slices.Sort(missing)
		out.Problem = "Missing at the services: " + strings.Join(missing, ", ") + "."
	}
	// Include the observed holder in the comparison revision. A renewal by
	// that same device should not invalidate a review already in progress.
	if out.Problem == "" {
		out.Why += lease
	}
	return out
}

// InService lists the states in which a device has its reservation and its records.
var InService = []string{"awaiting-observation", "verified", "retire-proposed", "retire-approved"}

func inProgress(state string) bool {
	return slices.Contains([]string{"approved", "reserving", "persisting", "publishing-A", "publishing-PTR"}, state)
}
