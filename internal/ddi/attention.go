// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"slices"
	"time"
)

// ExpiryNotice is how long before its retirement date a device needs review.
const ExpiryNotice = 30 * 24 * time.Hour

// DomainState marks a problem of a registered domain in the attention list.
const DomainState = "domain"

// AlertState marks a problem that the site watch found.
const AlertState = "alert"

// NetworkState marks a request to change the network plan.
const NetworkState = "network"

// Attention is one device change or domain problem that someone should act on.
type Attention struct {
	ID, Name, Address, Owner, State string
	Role, Action                    string
	Due                             string `json:",omitempty"`
}

var nextSteps = map[string][2]string{
	"proposed":              {"approver", "Review and approve the request."},
	"approved":              {"operator", "Apply the approved change."},
	"reserving":             {"operator", "The change stopped partway. Check live state and retry."},
	"persisting":            {"operator", "The change stopped partway. Check live state and retry."},
	"publishing-A":          {"operator", "The change stopped partway. Check live state and retry."},
	"publishing-PTR":        {"operator", "The change stopped partway. Check live state and retry."},
	"awaiting-observation":  {"observer", "Verify the lease and DNS from a real client."},
	"retire-proposed":       {"approver", "Review and approve the retirement."},
	"retire-approved":       {"operator", "Withdraw the approved values."},
	"withdrawing-A":         {"operator", "The retirement stopped partway. Check live state and retry."},
	"withdrawing-PTR":       {"operator", "The retirement stopped partway. Check live state and retry."},
	"unreserving":           {"operator", "The retirement stopped partway. Check live state and retry."},
	"persisting-retirement": {"operator", "The retirement stopped partway. Check live state and retry."},
	"removed":               {"operator", "The retirement stopped partway. Check live state and retry."},
	"on-hold":               {"operator", "Check whether the address can be released."},
}

// Next returns the step a plan is waiting for. A verified device needs one
// only when its retirement date is near or past. A state this version does not
// know is reported instead of being skipped.
func (p Plan) Next(state string, now time.Time) (Attention, bool) {
	a := Attention{ID: p.ID, Name: p.Claim.Name, Address: p.Claim.Address, Owner: p.Claim.Owner, State: state}
	switch state {
	case "retired", "cancelled", Superseded:
		return a, false
	case "verified":
		due, err := time.Parse(time.DateOnly, p.RetireOn)
		if err != nil {
			a.Role, a.Action = "operator", "The retirement date cannot be read. Check the change history."
			return a, true
		}
		if now.Before(due.Add(-ExpiryNotice)) {
			return a, false
		}
		a.Role, a.Due = "requester", p.RetireOn
		a.Action = "Request retirement or submit a replacement before this date."
		if !now.Before(due) {
			a.Action = "This device is past its retirement date. Request retirement."
		}
		return a, true
	}
	step, ok := nextSteps[state]
	if !ok {
		step = [2]string{"operator", "This state is unknown to this version. Check the change history."}
	}
	a.Role, a.Action = step[0], step[1]
	return a, true
}

// SortAttention puts dated work first, earliest date first.
func SortAttention(list []Attention) {
	slices.SortStableFunc(list, func(a, b Attention) int {
		if (a.Due == "") != (b.Due == "") {
			if a.Due != "" {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Due, b.Due), cmp.Compare(a.State, b.State), cmp.Compare(a.ID, b.ID))
	})
}
