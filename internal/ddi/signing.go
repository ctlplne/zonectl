// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A key change signs a zone, replaces its keys or ends signing. One person
// asks, another approves the whole course, and an operator takes each step. No
// step happens before every server shows the one before it and caches have let
// go of older answers. The keys stay in the DNS server.

// SigningKey is what the DNS server tells about one key.
type SigningKey struct {
	ID                string
	Role              string // csk, ksk or zsk
	Algorithm         uint8
	Active, Published bool
	DS                string   // identifies the key, and is what a parent zone publishes for it
	Digests           []string // the same key in every kind of digest that a parent zone may use
}

// SignedZone is one live look at a domain from every side.
type SignedZone struct {
	Check  DomainCheck
	Writes bool         // zonectl may change the keys
	Keys   []SigningKey // as the DNS server lists them
	// KeyProblem tells why the keys could not be read.
	KeyProblem string
	LongestTTL uint32 // of any record in the zone, and of a missing answer
}

const (
	Secure   = "secure"   // a validating resolver accepts it
	Insecure = "insecure" // it answers, and nothing proves the answers
	Bogus    = "bogus"    // a validating resolver refuses it
)

// unseenDS is how many seconds a DS record can stay in caches, if nothing tells
// the lifetime that the parent zone gives to such records.
const unseenDS = 3600

// NewKeyAlgorithm is ECDSA P-256 with SHA-256, RFC 8624.
const NewKeyAlgorithm = 13

// KeyChange is one request with its state, rebuilt from its events.
type KeyChange struct {
	ID, Revision, Zone, Reason string
	Kind                       string // sign, roll or unsign
	// State is proposed, approved, working, stopping, verified, stopped, cancelled
	// or abandoned.
	State               string
	Requester, Approver string
	Proposed            time.Time
	Old                 []SigningKey // the keys at the time of the request
	Parent              []string     // the DS records at the time of the request
	ParentTTL           uint32       // how long caches keep them
	Algorithm           uint8        // of the new key
	// Step is the last finished step: added, served, delegated, removed, or
	// returned and undone on the way back.
	Step   string
	Known  []string    `json:",omitempty"` // keys before the new one was made
	New    *SigningKey `json:",omitempty"`
	Seen   uint32      `json:",omitempty"` // how long caches keep the DS record of the new key, once a parent server showed it
	Told   bool        `json:",omitempty"` // zonectl asked people to name the new key at the parent
	Until  *time.Time  `json:",omitempty"` // no next step before this
	Answer string      `json:",omitempty"`
}

// Seal fixes everything that an approver decides about.
func (c KeyChange) Seal() string {
	return Fingerprint([]any{c.ID, c.Zone, c.Kind, c.Requester, c.Reason, c.Old, c.Parent, c.ParentTTL, c.Algorithm})
}

func (c KeyChange) Open() bool {
	return !slices.Contains([]string{"verified", "stopped", "cancelled", "abandoned"}, c.State)
}

// KeyStep says what comes next and whether it can happen now.
type KeyStep struct {
	// Do is add, remove or back for a write at the DNS server, removed or gone
	// for the end of one, or served, delegated, returned, verified or stopped for
	// something that every server shows now. It is empty while people must act or
	// wait.
	Do    string
	Text  string
	Until *time.Time `json:",omitempty"`
	// Parent is what the parent zone must publish now, if somebody must change it.
	Parent []string
	Needs  bool // the parent zone must be changed
}

func keyNames(list []SigningKey) []string {
	out := []string{}
	for _, k := range list {
		out = append(out, k.DS)
	}
	slices.Sort(out)
	return out
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// KeyTag returns the short number by which people know a key.
func KeyTag(ds string) string { tag, _, _ := strings.Cut(ds, " "); return tag }

func tags(list []string) string {
	var out []string
	for _, ds := range list {
		out = append(out, KeyTag(ds))
	}
	return strings.Join(out, ", ")
}

// parent returns the DS set, if every parent server gives the same.
func (z SignedZone) parent() (ds []string, ttl uint32, problem string) {
	for i, p := range z.Check.Parents {
		switch {
		case p.Problem != "":
			return nil, 0, "The parent server " + p.Server + " cannot be read. " + p.Problem
		case !p.Delegated:
			return nil, 0, "The parent server " + p.Server + " does not delegate this zone."
		case i > 0 && !sameSet(p.DS, ds):
			return nil, 0, "The parent servers " + z.Check.Parents[0].Server + " and " + p.Server + " publish different DS records. Wait until they agree."
		}
		ds, ttl = p.DS, max(ttl, p.DSTTL)
	}
	if len(z.Check.Parents) == 0 {
		return nil, 0, "No parent server is configured."
	}
	return ds, ttl, ""
}

// Has tells whether a DS record stands for exactly this key. The short number
// alone is not enough, because two keys can share it.
func (k SigningKey) Has(ds string) bool { return ds == k.DS || slices.Contains(k.Digests, ds) }

// all tells whether there are DS records, and each belongs to one of the keys.
func (z SignedZone) all(ds []string, keys []SigningKey) bool {
	for _, d := range ds {
		if !slices.ContainsFunc(keys, func(k SigningKey) bool { return k.Has(d) }) {
			return false
		}
	}
	return len(ds) > 0
}

// lagging names the first server that does not publish exactly these keys, or
// does not sign with the given one.
func (z SignedZone) lagging(want []string, signer *SigningKey) string {
	for _, s := range z.Check.Servers {
		switch {
		case s.Problem != "":
			return "The name server " + s.Server + " cannot be read. " + s.Problem
		case !sameSet(s.Published, want):
			return "The name server " + s.Server + " shows other keys (" + orNone(tags(s.Published)) + ") than expected (" + orNone(tags(want)) + "). It may not have copied the zone yet."
		case signer != nil && (!slices.Contains(s.Signing, signer.DS) || !slices.Contains(s.Data, signer.DS)):
			return "The name server " + s.Server + " does not give signatures of the key " + KeyTag(signer.DS) + " yet."
		}
	}
	if len(z.Check.Servers) == 0 {
		return "No name server is configured."
	}
	return ""
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func (z SignedZone) keyTTL() uint32 {
	ttl := z.LongestTTL
	for _, s := range z.Check.Servers {
		ttl = max(ttl, s.KeyTTL)
	}
	return ttl
}

// NewKeyChange works out what a request means for the zone as it is now.
func NewKeyChange(id, zone, kind, reason, requester string, z SignedZone) (KeyChange, error) {
	c := KeyChange{ID: id, Zone: zone, Kind: kind, Reason: reason, Requester: requester, State: "proposed", Old: slices.Clone(z.Keys), Parent: []string{}, Algorithm: NewKeyAlgorithm}
	if c.Old == nil {
		c.Old = []SigningKey{}
	}
	if z.KeyProblem != "" {
		return c, errors.New("the keys cannot be read. " + z.KeyProblem)
	}
	ds, ttl, problem := z.parent()
	if problem != "" {
		return c, errors.New(problem)
	}
	c.Parent, c.ParentTTL = append(c.Parent, ds...), ttl
	if late := z.lagging(keyNames(c.Old), nil); late != "" {
		return c, errors.New(late)
	}
	switch kind {
	case "sign":
		switch {
		case len(c.Old) > 0:
			return c, errors.New("this zone has keys already. Ask for a new key instead")
		case len(ds) > 0:
			return c, errors.New("the parent zone has DS records, but this zone has no keys, so validating resolvers refuse it now. Remove them there first")
		}
	case "roll":
		if len(c.Old) == 0 {
			return c, errors.New("this zone is not signed. Ask to sign it")
		}
		c.Algorithm = c.Old[0].Algorithm
		for _, k := range c.Old {
			if k.Algorithm != c.Algorithm {
				return c, errors.New("the keys use different algorithms. End signing and sign the zone again")
			}
			if !k.Active || !k.Published {
				return c, errors.New("the key " + KeyTag(k.DS) + " is not in use. Finish or remove it at the DNS server first")
			}
		}
		if !slices.Contains([]uint8{8, 10, 13, 14, 15, 16}, c.Algorithm) {
			return c, fmt.Errorf("algorithm %d is no longer safe, and a change of the algorithm needs an unsigned moment. End signing and sign the zone again", c.Algorithm)
		}
		if z.Check.Validation != Secure || !z.all(ds, c.Old) {
			return c, errors.New("validating resolvers do not accept this zone now (" + orNone(z.Check.Validation) + "). Repair that before you replace the key. " + z.repair(ds, c.Old))
		}
	case "unsign":
		if len(c.Old) == 0 {
			return c, errors.New("this zone is not signed")
		}
	default:
		return c, errors.New("choose sign, roll or unsign")
	}
	c.Revision = c.Seal()
	return c, nil
}

// repair tells how a zone that resolvers refuse comes back.
func (z SignedZone) repair(ds []string, keys []SigningKey) string {
	var top []string
	for _, k := range keys {
		if k.Role != "zsk" {
			top = append(top, k.DS)
		}
	}
	switch {
	case len(ds) == 0:
		return "The parent zone has no DS record."
	case !z.all(ds, keys):
		return "The parent zone must publish " + strings.Join(top, " and ") + "."
	}
	return "The DS record fits, so check the signatures and the clock of the DNS server. Caches can keep a refusal for a while."
}

// Next compares the approved course with what every server shows now.
func (c KeyChange) Next(z SignedZone, now time.Time) KeyStep {
	hold := func(format string, a ...any) KeyStep {
		return KeyStep{Text: fmt.Sprintf(format, a...), Parent: []string{}}
	}
	do := func(what, text string, wait uint32) KeyStep {
		s := KeyStep{Do: what, Text: text, Parent: []string{}}
		if wait > 0 {
			until := now.Add(time.Duration(wait) * time.Second).UTC().Truncate(time.Second).Add(time.Second)
			s.Until = &until
		}
		return s
	}
	must := func(ds []string, format string, a ...any) KeyStep {
		return KeyStep{Text: fmt.Sprintf(format, a...), Parent: ds, Needs: true}
	}
	switch c.State {
	case "proposed":
		return hold("Another person, an approver, decides about the whole course.")
	case "verified":
		return hold("Finished. Every server and a validating resolver confirmed it.")
	case "stopped":
		return hold("Stopped. The zone is as it was before.")
	case "cancelled":
		return hold("Nothing was changed by it.")
	case "abandoned":
		return hold("Someone gave it up. zonectl changed nothing more, so compare the keys at the DNS server with the DS records at the parent.")
	}
	if z.KeyProblem != "" {
		return hold("The keys cannot be read. %s", z.KeyProblem)
	}
	ds, ttl, problem := z.parent()
	if problem != "" {
		return hold("%s", problem)
	}
	var after []SigningKey // what the zone has in the end
	if c.New != nil {
		after = []SigningKey{*c.New}
	}
	have := map[string][]SigningKey{"": c.Old, "added": append(slices.Clone(c.Old), after...), "removed": after}
	have["served"], have["delegated"], have["returned"], have["undone"] = have["added"], have["added"], have["added"], c.Old
	keys := have[c.Step]
	made := c.Step == "" && c.Known != nil // the answer to a new key is missing
	if !made && !sameSet(keyNames(z.Keys), keyNames(keys)) {
		// A write whose answer got lost shows up here.
		switch {
		case c.Step == "delegated" && sameSet(keyNames(z.Keys), keyNames(after)):
			return do("removed", "The old keys are gone.", 0)
		case c.Step == "returned" && sameSet(keyNames(z.Keys), keyNames(c.Old)):
			return do("gone", "The new key is gone.", 0)
		case c.Step == "delegated" && within(keyNames(z.Keys), keyNames(keys)) && within(keyNames(after), keyNames(z.Keys)):
			return do("remove", "Some of the old keys are gone, so there is no way back. Remove the others.", 0)
		}
		return hold("Someone else changed the keys. The DNS server has %s, and this change expects %s. Restore them, or give up this change and compare the keys with the parent zone.", orNone(tags(keyNames(z.Keys))), orNone(tags(keyNames(keys))))
	}
	if made {
		return do("add", "The last step had no clear answer. Repeat it. It checks first whether the new key exists.", 0)
	}
	bogus := z.Check.Validation == Bogus
	if c.State == "stopping" && c.Step != "removed" {
		return c.back(z, ds, now, hold, must, do)
	}
	if bogus && c.Kind != "unsign" {
		return hold("Validating resolvers refuse this zone now. Nothing more happens until that is repaired. %s", z.repair(ds, keys))
	}
	wait := func(text string) (KeyStep, bool) {
		if c.Until != nil && now.Before(*c.Until) {
			s := hold("%s until %s.", text, c.Until.UTC().Format(time.RFC3339))
			s.Until = c.Until
			return s, true
		}
		return KeyStep{}, false
	}
	switch c.Step {
	case "":
		if c.Kind == "unsign" {
			if len(ds) > 0 {
				return must([]string{}, "Remove the DS record of this zone at the parent. The keys stay until caches have forgotten it.")
			}
			if late := z.lagging(keyNames(c.Old), nil); late != "" {
				return hold("%s", late)
			}
			return do("delegated", "The parent zone has no DS record any more.", max(c.ParentTTL, 1))
		}
		if !sameSet(ds, c.Parent) {
			return hold("The DS records at the parent changed after this request was made. Cancel it and ask again.")
		}
		if late := z.lagging(keyNames(c.Old), nil); late != "" {
			return hold("%s", late)
		}
		if c.Kind == "roll" && z.Check.Validation != Secure {
			return hold("No validating resolver confirms this zone now. The key changes only while everything works.")
		}
		return do("add", "Make the new key. The DNS server signs with it beside the old one.", 0)
	case "added":
		if late := z.lagging(keyNames(keys), c.New); late != "" {
			return hold("%s", late)
		}
		return do("served", "Every name server shows the new key and its signatures.", z.keyTTL())
	case "served":
		if s, waiting := wait("Caches can hold older answers without the new key"); waiting {
			if !sameSet(ds, c.Parent) {
				s.Text = "The parent zone changed too early. Resolvers that still hold older answers may refuse this zone. " + s.Text
			}
			return s
		}
		if late := z.lagging(keyNames(keys), c.New); late != "" {
			return hold("%s", late)
		}
		if !z.all(ds, after) {
			text := "The parent zone must now publish this DS record"
			if len(ds) > 0 {
				text += " in place of the old one"
			}
			return must([]string{c.New.DS}, "%s.", text)
		}
		if z.Check.Validation != Secure {
			return hold("The parent zone has the new DS record. The validating resolver does not confirm it yet (%s). A cache can be the reason.", orNone(z.Check.Validation))
		}
		if c.Kind == "sign" {
			return do("verified", "The zone is signed, and a validating resolver confirms it.", 0)
		}
		return do("delegated", "The parent zone has the new DS record.", max(ttl, c.ParentTTL, 1))
	case "delegated":
		if c.Kind == "unsign" && len(ds) > 0 || c.Kind == "roll" && !z.all(ds, after) {
			return must(keyNames(after), "The DS records at the parent changed again. This step needs them as they were.")
		}
		if s, waiting := wait("Caches can hold the old DS record"); waiting {
			return s
		}
		if c.Kind == "roll" {
			if late := z.lagging(keyNames(keys), c.New); late != "" {
				return hold("%s", late)
			}
		}
		if want := map[string]string{"roll": Secure, "unsign": Insecure}[c.Kind]; z.Check.Validation != want {
			return hold("A validating resolver must find this zone %s before the old keys go. It is %s now.", want, orNone(z.Check.Validation))
		}
		return do("remove", "Remove the old keys "+tags(keyNames(c.Old))+" from the DNS server.", 0)
	case "removed":
		if late := z.lagging(keyNames(after), c.New); late != "" {
			return hold("%s", late)
		}
		if want := map[string]string{"roll": Secure, "unsign": Insecure}[c.Kind]; z.Check.Validation != want {
			return hold("The old keys are gone. A validating resolver must now find this zone %s. It is %s.", want, orNone(z.Check.Validation))
		}
		return do("verified", "Every server and a validating resolver confirm the result.", 0)
	}
	return hold("This key change has an unknown step.")
}

func within(part, whole []string) bool {
	return !slices.ContainsFunc(part, func(s string) bool { return !slices.Contains(whole, s) })
}

// back leads to the state before the request.
func (c KeyChange) back(z SignedZone, ds []string, now time.Time, hold func(string, ...any) KeyStep, must func([]string, string, ...any) KeyStep, do func(string, string, uint32) KeyStep) KeyStep {
	if c.Step == "undone" {
		if late := z.lagging(keyNames(c.Old), nil); late != "" {
			return hold("%s", late)
		}
		if z.Check.Validation == Bogus {
			return hold("The new key is gone, and validating resolvers refuse this zone. %s", z.repair(ds, c.Old))
		}
		return do("stopped", "Every name server shows the zone as it was before.", 0)
	}
	if c.Step != "returned" {
		if !sameSet(ds, c.Parent) {
			return must(c.Parent, "The parent zone must publish the DS records from before again. The keys stay until then.")
		}
		if c.New == nil {
			return do("stopped", "The parent zone is as it was before.", 0)
		}
		// Someone may have named the new key at the parent between two looks.
		wait := c.Seen
		if c.Told {
			if wait = max(wait, c.ParentTTL); wait == 0 {
				wait = unseenDS
			}
		}
		return do("returned", "The parent zone does not name the new key.", wait)
	}
	if !sameSet(ds, c.Parent) {
		return must(c.Parent, "The DS records at the parent changed again. The parent zone must publish the ones from before.")
	}
	if c.Until != nil && now.Before(*c.Until) {
		s := hold("Caches can hold the DS record of the new key until %s.", c.Until.UTC().Format(time.RFC3339))
		s.Until = c.Until
		return s
	}
	if c.Kind == "roll" && z.Check.Validation != Secure {
		return hold("A validating resolver must accept the old key before the new one goes. The zone is %s now. %s", orNone(z.Check.Validation), z.repair(ds, c.Old))
	}
	return do("back", "Remove the new key "+KeyTag(c.New.DS)+" from the DNS server.", 0)
}

// KeyEvents are the kinds of events that make up key changes.
var KeyEvents = []string{"key-proposed", "key-approved", "key-cancelled", "key-dispatch", "key-added", "key-served", "key-delegated", "key-removed", "key-stopping", "key-returned", "key-undone", "key-seen", "key-stopped", "key-verified", "key-abandoned"}

// KeyHistory rebuilds all key changes, oldest first.
func KeyHistory(events []WindowEvent) ([]KeyChange, error) {
	out := []KeyChange{}
	at := map[string]int{}
	for _, e := range events {
		var c KeyChange
		if json.Unmarshal(e.Body, &c) != nil || c.ID == "" {
			return nil, errors.New("unreadable key change")
		}
		i, known := at[c.ID]
		if e.Kind == "key-proposed" {
			if known || c.Seal() != c.Revision {
				return nil, errors.New("a key change was stored twice or altered")
			}
			c.State, c.Proposed = "proposed", e.Occurred.UTC()
			at[c.ID] = len(out)
			out = append(out, c)
			continue
		}
		if !known || out[i].Revision != c.Revision {
			return nil, errors.New("a step without its key change")
		}
		x := &out[i]
		if !x.Open() || (e.Kind == "key-approved") != (x.State == "proposed" && e.Kind != "key-cancelled") {
			return nil, errors.New("a key change has its steps in the wrong order")
		}
		step, isStep := strings.CutPrefix(e.Kind, "key-")
		switch step {
		case "approved":
			x.State, x.Approver, isStep = "approved", e.Actor, false
		case "cancelled", "verified", "stopped", "abandoned":
			x.State, x.Until, isStep = step, nil, false
			if c.Answer != "" {
				x.Answer = c.Answer
			}
		case "stopping":
			x.Told = x.Step == "delegated" || x.Step == "served" && x.Until != nil && !e.Occurred.Before(*x.Until)
			x.State, x.Answer, x.Until, isStep = "stopping", c.Answer, nil, false
		case "dispatch":
			isStep = false
			if x.State == "approved" {
				x.State = "working"
			}
			if c.Known != nil {
				x.Known = c.Known
			}
		case "seen":
			x.Seen, isStep = c.Seen, false
		case "added":
			x.New = c.New
		}
		if isStep {
			if x.State == "approved" {
				x.State = "working"
			}
			x.Step, x.Until = step, c.Until
		}
	}
	return out, nil
}

// Names returns the lifetime of a DS record of the new key, if a parent server
// shows one now.
func (c KeyChange) Names(z SignedZone) uint32 {
	var ttl uint32
	for _, p := range z.Check.Parents {
		if c.New != nil && slices.ContainsFunc(p.DS, c.New.Has) {
			ttl = max(ttl, p.DSTTL, 1)
		}
	}
	return ttl
}

// DSRows writes the DS records of a zone as a sheet for a record change.
func DSRows(zone string, ds []string) string {
	var b strings.Builder
	b.WriteString("action,name,type,ttl,value\n")
	for _, d := range ds {
		b.WriteString("set," + zone + ",DS,," + d + "\n")
	}
	if len(ds) == 0 {
		b.WriteString("delete," + zone + ",DS,,\n")
	}
	return b.String()
}

// ReadDS splits the text of a DS record.
func ReadDS(text string) (tag uint16, algorithm, digest uint8, hash string, ok bool) {
	f := strings.Fields(text)
	if len(f) < 4 {
		return 0, 0, 0, "", false
	}
	a, e1 := strconv.ParseUint(f[0], 10, 16)
	b, e2 := strconv.ParseUint(f[1], 10, 8)
	d, e3 := strconv.ParseUint(f[2], 10, 8)
	return uint16(a), uint8(b), uint8(d), strings.ToUpper(strings.Join(f[3:], "")), e1 == nil && e2 == nil && e3 == nil
}
