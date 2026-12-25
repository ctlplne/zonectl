// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ChallengeGrant is a standing approval for one identity to publish temporary
// domain validation values. It covers exact host names until a fixed time.
type ChallengeGrant struct {
	User  string
	Names []string
	Until time.Time
	// DuringFreeze lets certificates renew while other changes are frozen.
	DuringFreeze bool `json:",omitempty"`
}

// Challenge is one validation value and what is known about it.
type Challenge struct {
	ID, Name, Value, By string
	State               string // pending, published, removing or removed
	Updated             time.Time
}

const challengePrefix = "_acme-challenge."

// ChallengeTTL keeps old answers out of caches for a short time only.
const ChallengeTTL = 30

// An ACME dns-01 value is an unpadded base64url SHA-256 digest (RFC 8555).
var challengeValue = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// Validate takes the zone of the site and further ones.
func (g ChallengeGrant) Validate(s Scope, more ...string) error {
	if g.User == "" || len(g.Names) == 0 || len(g.Names) > 200 || g.Until.IsZero() {
		return errors.New("a challenge grant needs a user, 1 to 200 host names and an end time")
	}
	for _, n := range g.Names {
		h, err := Host(n)
		if err != nil || h != n || !s.InZone(h) && !slices.ContainsFunc(more, func(zone string) bool { return h == zone || strings.HasSuffix(h, "."+zone) }) {
			return errors.New("a challenge grant names hosts in the zones of this site in full, in lower case and with a final dot")
		}
	}
	return nil
}

// Allows returns the record name for a host this grant covers now.
func (g ChallengeGrant) Allows(user, host string, now time.Time) (string, error) {
	h, err := Host(host)
	if err != nil || user != g.User || !slices.Contains(g.Names, h) {
		return "", errors.New("no challenge grant covers this host")
	}
	if !now.Before(g.Until) {
		return "", errors.New("the challenge grant has ended")
	}
	return challengePrefix + h, nil
}

func ValidChallenge(value string) bool { return challengeValue.MatchString(value) }

// Challenges rebuilds the current values from history in stored order.
func Challenges(events []WindowEvent) ([]Challenge, error) {
	list := map[string]*Challenge{}
	bad := errors.New("unreadable challenge history")
	for _, e := range events {
		var b struct{ ID, Name, Value string }
		if json.Unmarshal(e.Body, &b) != nil || b.ID == "" {
			return nil, bad
		}
		c := list[b.ID]
		if (c == nil) != (e.Kind == "challenge") {
			return nil, bad
		}
		switch e.Kind {
		case "challenge":
			list[b.ID] = &Challenge{ID: b.ID, Name: b.Name, Value: b.Value, By: e.Actor, State: "pending"}
		case "challenge-published":
			c = list[b.ID]
			c.State = "published"
		case "challenge-removing":
			c.State = "removing"
		case "challenge-removed":
			c.State = "removed"
		default:
			return nil, bad
		}
		list[b.ID].Updated = e.Occurred
	}
	out := []Challenge{}
	for _, c := range list {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b Challenge) int { return cmp.Or(a.Updated.Compare(b.Updated), cmp.Compare(a.ID, b.ID)) })
	return out, nil
}

// EditTXT returns the record set after adding or removing one value. Every
// other value stays, whoever wrote it. done is true if nothing has to change.
func EditTXT(records []Record, zone, name, value string, add bool) (before, after Record, done bool, err error) {
	quoted := `"` + value + `"`
	before = Record{Zone: zone, Name: name, Type: "TXT", TTL: ChallengeTTL}
	for _, r := range records {
		if r.Name != name {
			if r.governs(name) && !strings.HasPrefix(r.Name, "*.") {
				return before, after, false, errors.New("this name is delegated to another zone")
			}
			continue
		}
		if r.Type != "TXT" {
			return before, after, false, errors.New("this name has a " + r.Type + " record. Publish the value where it points")
		}
		if r.Policy != "" || r.HasComments || len(r.Disabled) > 0 {
			return before, after, false, errors.New("this record set has settings that zonectl does not change")
		}
		before = r
	}
	after = before
	after.Values = slices.Clone(before.Values)
	at := slices.Index(after.Values, quoted)
	if (at >= 0) == add {
		return before, before, true, nil
	}
	if add {
		after.Values = append(after.Values, quoted)
	} else {
		after.Values = slices.Delete(after.Values, at, at+1)
	}
	return before, after, false, nil
}
