// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

// Key changes sign a zone, replace its keys or end signing. The DNS server
// keeps the keys. zonectl only takes the next step once every name server, the
// parent zone and a validating resolver show that it is safe.

type signedZone struct {
	ddi.SignedZone
	Text  string
	Sheet string   // what the zone asks its parent for, as a sheet for a record change
	May   []string // what this person can ask for
}
type keyRequest struct {
	ddi.KeyChange
	May   []string
	Next  ddi.KeyStep
	Sheet string // the change that the parent zone needs now
}
type signingReport struct {
	Checked time.Time
	Zones   []signedZone
	Changes []keyRequest
	Next    string
}

const shownKeyChanges = 10

func (s *Server) ownZone(name string) bool {
	return name == s.Provider.Scope.Zone || name == s.Provider.Scope.Reverse
}

// domainsNow asks every side about these domains.
func (s *Server) domainsNow(ctx context.Context, list []provider.DomainWatch) []ddi.SignedZone {
	list = slices.Clone(list)
	for i := range list {
		list[i].RDAP = "" // The registry has no part in this.
	}
	out := make([]ddi.SignedZone, len(list))
	for i, c := range s.Provider.CheckDomains(ctx, list) {
		out[i] = ddi.SignedZone{Check: c, Keys: []ddi.SigningKey{}}
		if !s.ownZone(c.Name) || !s.Provider.WritesKeys(s.Execution) {
			continue
		}
		out[i].Writes = true
		writer, err := s.Provider.Writer(s.Execution)
		if err == nil {
			out[i].Keys, err = writer.Keys(ctx, c.Name)
		}
		var records []ddi.Record
		if err == nil {
			records, err = s.Provider.ReadZone(ctx, c.Name)
		}
		if err != nil {
			out[i].KeyProblem, out[i].Keys = sentence(err.Error()), []ddi.SigningKey{}
			continue
		}
		for _, r := range records {
			out[i].LongestTTL = max(out[i].LongestTTL, r.TTL)
		}
	}
	return out
}

func (s *Server) watchFor(zone string) (provider.DomainWatch, bool) {
	i := slices.IndexFunc(s.Domains, func(w provider.DomainWatch) bool { return w.Name == zone })
	if i < 0 {
		return provider.DomainWatch{}, false
	}
	return s.Domains[i], true
}

func (s *Server) keyChanges(ctx context.Context) ([]ddi.KeyChange, error) {
	var list []ddi.KeyChange
	err := s.DB.Do(ctx, false, func(t *store.Tx) (e error) { list, e = t.KeyChanges(); return e })
	if err != nil {
		return nil, errors.New("the history cannot be read")
	}
	return list, nil
}

func findKeyChange(list []ddi.KeyChange, id string) (ddi.KeyChange, bool) {
	i := slices.IndexFunc(list, func(c ddi.KeyChange) bool { return c.ID == id })
	if i < 0 {
		return ddi.KeyChange{}, false
	}
	return list[i], true
}

func (s *Server) signing(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if r.Method == http.MethodGet {
		out, err := s.signingReport(ctx, u)
		if err != nil {
			send(w, 503, sentence(err.Error()))
			return
		}
		send(w, 200, out)
		return
	}
	var action, id, zone, kind, revision, reason string
	if !readInput(r.Body, fields{"Action": &action, "ID": &id, "Zone": &zone, "Kind": &kind, "Revision": &revision, "Reason": &reason}) || len(reason) > 500 {
		send(w, 400, "Supply Action, ID, Zone, Kind, Revision and a Reason of up to 500 bytes. Use an empty text for what an action does not need.")
		return
	}
	roles := map[string][]string{"propose": {"requester", "operator"}, "approve": {"approver"}, "cancel": {"requester", "operator", "approver"},
		"next": {"operator"}, "stop": {"operator"}, "abandon": {"operator"}, "check": {"requester", "operator", "observer", "approver"}}[action]
	switch {
	case roles == nil:
		send(w, 400, "Action is propose, approve, next, check, stop, cancel or abandon.")
		return
	case !slices.Contains(roles, u.Role):
		send(w, 403, "Your role cannot do this.")
		return
	case !validID.MatchString(id):
		send(w, 400, "Supply an ID of 8 to 80 letters, digits, hyphens or underscores.")
		return
	case action != "propose" && !validRevision.MatchString(revision):
		send(w, 400, "Supply the exact 64-character revision.")
		return
	case slices.Contains([]string{"propose", "cancel", "stop", "abandon"}, action) && strings.TrimSpace(reason) == "":
		send(w, 400, "Supply a reason.")
		return
	}
	var out keyRequest
	var problem string
	var err error
	switch action {
	case "propose":
		out, problem, err = s.askKey(ctx, u, id, zone, kind, reason)
	case "approve", "cancel", "stop", "abandon":
		out, problem, err = s.decideKey(ctx, u, action, id, revision, reason)
	case "next", "check":
		out, problem, err = s.advanceKey(ctx, u, id, revision, action == "next")
	}
	switch {
	case err != nil:
		send(w, 503, "Unable to complete this step. "+sentence(err.Error()))
	case problem != "":
		send(w, 409, problem)
	default:
		send(w, 200, out)
	}
}

func (s *Server) signingReport(ctx context.Context, u User) (signingReport, error) {
	out := signingReport{Checked: time.Now().UTC(), Zones: []signedZone{}, Changes: []keyRequest{}}
	changes, err := s.keyChanges(ctx)
	if err != nil {
		return out, err
	}
	looks := s.domainsNow(ctx, s.Domains)
	busy, parent := map[string]bool{}, ""
	closed, waiting := 0, 0
	for _, c := range slices.Backward(changes) {
		if !c.Open() {
			if closed++; closed > shownKeyChanges {
				continue
			}
		}
		busy[c.Zone] = busy[c.Zone] || c.Open()
		var z ddi.SignedZone
		if i := slices.IndexFunc(looks, func(z ddi.SignedZone) bool { return z.Check.Name == c.Zone }); i >= 0 {
			z = looks[i]
		}
		x := s.keyRequest(c, z, u)
		if slices.Contains(x.May, "approve") || slices.Contains(x.May, "next") {
			waiting++
		}
		if x.Next.Needs {
			parent = c.Zone
		}
		out.Changes = append(out.Changes, x)
	}
	slices.SortStableFunc(out.Changes, func(a, b keyRequest) int { return cmp.Compare(btoi(!a.Open()), btoi(!b.Open())) })
	for _, z := range looks {
		out.Zones = append(out.Zones, s.signedZone(z, busy[z.Check.Name], u))
	}
	switch {
	case len(looks) == 0:
		out.Next = "Configure the domains to watch with their parent servers, name servers and a validating resolver."
	case waiting > 0:
		out.Next = "Key changes are waiting for you."
	case parent != "":
		out.Next = "The zone above " + strings.TrimSuffix(parent, ".") + " must change its DS record. The key change goes on after that."
	default:
		out.Next = "Nothing is waiting for you."
	}
	return out, nil
}

// signedZone puts the state of a zone into words.
func (s *Server) signedZone(z ddi.SignedZone, busy bool, u User) signedZone {
	out := signedZone{SignedZone: z, May: []string{}}
	keys, ds := 0, []string{}
	var wanted []string
	same := len(z.Check.Servers) > 0
	for i, v := range z.Check.Servers {
		keys = max(keys, v.Keys)
		if i > 0 && !slices.Equal(v.Wanted, wanted) {
			same = false
		}
		wanted = v.Wanted
	}
	for _, p := range z.Check.Parents {
		ds = append(ds, p.DS...)
	}
	switch {
	case z.Check.Validation == ddi.Bogus:
		out.Text = "Validating resolvers refuse this domain now."
	case z.Check.Validation == ddi.Secure:
		out.Text = "Signed. A validating resolver confirms the whole chain from the parent."
	case keys > 0 && len(ds) == 0:
		out.Text = "The zone has keys, but the parent does not name them, so nobody checks its signatures."
	case keys == 0 && len(ds) == 0 && z.Check.Complete():
		out.Text = "Not signed."
	case z.Check.Validation == "":
		out.Text = "Unknown. No validating resolver gave a usable answer."
	default:
		out.Text = "A validating resolver finds no proof for this domain."
	}
	// The signer can ask for other DS records itself, RFC 7344. One special value
	// asks for none, RFC 8078.
	if len(wanted) == 1 && strings.HasPrefix(wanted[0], "0 0 0 ") {
		wanted = []string{}
	}
	if same && wanted != nil && len(z.Check.Servers[0].Wanted) > 0 && !busy && slices.ContainsFunc(z.Check.Parents, func(p ddi.ParentView) bool { return p.Problem == "" && !slices.Equal(p.DS, wanted) }) {
		out.Text += " The DNS server asks for other DS records at the parent."
		out.Sheet = ddi.DSRows(z.Check.Name, wanted)
	}
	if z.Writes && !busy && (u.Role == "requester" || u.Role == "operator") {
		if len(z.Keys) == 0 {
			out.May = append(out.May, "sign")
		} else {
			out.May = append(out.May, "roll", "unsign")
		}
	}
	return out
}

func (s *Server) keyRequest(c ddi.KeyChange, z ddi.SignedZone, u User) keyRequest {
	out := keyRequest{KeyChange: c, May: []string{}, Next: c.Next(z, time.Now())}
	may := func(ok bool, action string) {
		if ok {
			out.May = append(out.May, action)
		}
	}
	mine, operator := same(u.ID, c.Requester), u.Role == "operator"
	switch c.State {
	case "proposed":
		may(u.Role == "approver" && !mine, "approve")
		may(u.Role == "approver" || mine, "cancel")
	case "approved", "working", "stopping":
		may(operator && out.Next.Do != "", "next")
		may(c.State == "approved" && (u.Role == "approver" || mine), "cancel")
		may(operator && c.State == "working" && c.Step != "removed", "stop")
		may(operator && c.State != "approved", "abandon")
	}
	if c.Open() && c.State != "proposed" {
		out.May = append(out.May, "check")
	}
	if out.Next.Needs {
		out.Sheet = ddi.DSRows(c.Zone, out.Next.Parent)
	}
	return out
}

const noKeys = "zonectl does not change the keys of this zone. That needs PowerDNS, a grant for keys, and the zone among the watched domains with a validating resolver."

func (s *Server) askKey(ctx context.Context, u User, id, zone, kind, reason string) (out keyRequest, problem string, err error) {
	w, ok := s.watchFor(zone)
	if !ok || w.Validator == "" || !s.ownZone(zone) || !s.Provider.WritesKeys(s.Execution) {
		return out, noKeys, nil
	}
	z := s.domainsNow(ctx, []provider.DomainWatch{w})[0]
	list, err := s.keyChanges(ctx)
	if err != nil {
		return out, "", err
	}
	if old, ok := findKeyChange(list, id); ok {
		if !same(old.Requester, u.ID) || old.Zone != zone || old.Kind != kind || old.Reason != reason {
			return out, "This ID was used for another key change.", nil
		}
		return s.keyRequest(old, z, u), "", nil
	}
	c, bad := ddi.NewKeyChange(id, zone, kind, reason, u.ID, z)
	if bad != nil {
		return out, sentence(bad.Error()), nil
	}
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		list, e := t.KeyChanges()
		if e != nil {
			return e
		}
		if i := slices.IndexFunc(list, func(x ddi.KeyChange) bool { return x.Zone == zone && x.Open() }); i >= 0 {
			problem = "The key change " + list[i].ID + " for this zone is still open. Finish or cancel it first."
			return nil
		}
		if e = t.Append(u.ID, "key-proposed", "key-proposed/"+id, c); e != nil {
			return e
		}
		if list, e = t.KeyChanges(); e == nil {
			c, _ = findKeyChange(list, id)
		}
		return e
	})
	if err != nil {
		return out, "", errors.New("the request cannot be stored")
	}
	return s.keyRequest(c, z, u), problem, nil
}

func (s *Server) decideKey(ctx context.Context, u User, action, id, revision, reason string) (out keyRequest, problem string, err error) {
	list, err := s.keyChanges(ctx)
	if err != nil {
		return out, "", err
	}
	c, ok := findKeyChange(list, id)
	w, watched := s.watchFor(c.Zone)
	if !ok || !watched && action == "approve" {
		return out, "There is no such key change for a watched domain.", nil
	}
	// A change of a domain that is no longer watched can still be ended.
	var z ddi.SignedZone
	if watched {
		z = s.domainsNow(ctx, []provider.DomainWatch{w})[0]
	}
	if action == "approve" {
		// The zone and its parent must be as the requester saw them.
		now, bad := ddi.NewKeyChange(c.ID, c.Zone, c.Kind, c.Reason, c.Requester, z)
		if bad != nil {
			return out, sentence(bad.Error()), nil
		}
		if now.Revision != c.Revision {
			return out, "The keys or the parent zone changed after this request was made. Cancel it and ask again.", nil
		}
	}
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		list, e := t.KeyChanges()
		if e != nil {
			return e
		}
		c, _ = findKeyChange(list, id)
		may := s.keyRequest(c, z, u).May
		switch {
		case c.Revision != revision:
			problem = "Read the change again. Only its exact revision can be decided."
		case action == "approve" && c.State == "proposed" && same(u.ID, c.Requester):
			problem = "Another person must approve this key change."
		case !slices.Contains(may, action):
			problem = "This key change is " + c.State + ", so this step is not possible for you now."
		}
		if problem != "" {
			return nil
		}
		kind := map[string]string{"approve": "key-approved", "cancel": "key-cancelled", "stop": "key-stopping", "abandon": "key-abandoned"}[action]
		if e = t.Append(u.ID, kind, kind+"/"+id, map[string]string{"ID": id, "Revision": revision, "Answer": reason}); e != nil {
			return e
		}
		if list, e = t.KeyChanges(); e == nil {
			c, _ = findKeyChange(list, id)
		}
		return e
	})
	if err != nil {
		return out, "", errors.New("the decision cannot be stored")
	}
	return s.keyRequest(c, z, u), problem, nil
}

// advanceKey stores what every server shows now. With write it also takes the
// step that is due at the DNS server.
func (s *Server) advanceKey(ctx context.Context, u User, id, revision string, write bool) (out keyRequest, problem string, err error) {
	var writer provider.Config
	if write {
		if writer, err = s.Provider.Writer(s.Execution); err != nil || !s.Provider.WritesKeys(s.Execution) {
			return out, noKeys, nil
		}
		lock, e := os.OpenFile(s.Execution.Lock, os.O_CREATE|os.O_RDWR, 0600)
		if e != nil {
			return out, "", errors.New("the lock file is not available")
		}
		defer lock.Close()
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			return out, "Another writer is active. Try again in a moment.", nil
		}
	}
	wrote := false
	for range 8 {
		list, err := s.keyChanges(ctx)
		if err != nil {
			return out, "", err
		}
		c, ok := findKeyChange(list, id)
		w, watched := s.watchFor(c.Zone)
		if !ok || !watched || c.Revision != revision {
			return out, "Read the change again. Only its exact revision can go on.", nil
		}
		z := s.domainsNow(ctx, []provider.DomainWatch{w})[0]
		out = s.keyRequest(c, z, u)
		if !c.Open() || c.State == "proposed" {
			return out, "", nil
		}
		// store adds one event if the change is still as it was read.
		store := func(kind string, body ddi.KeyChange) error {
			body.ID, body.Revision = id, revision
			return s.DB.Do(ctx, true, func(t *store.Tx) error {
				if e := unchanged(t, c); e != nil {
					return e
				}
				return t.Append(u.ID, kind, rand.Text(), body)
			})
		}
		if ttl := c.Names(z); ttl > c.Seen {
			if err = store("key-seen", ddi.KeyChange{Seen: ttl}); err != nil {
				return out, "", err
			}
		}
		step := out.Next
		switch step.Do {
		case "":
			return out, "", nil
		case "served", "delegated", "returned", "verified", "stopped":
			if err = store("key-"+step.Do, ddi.KeyChange{Until: step.Until}); err != nil {
				return out, "", err
			}
			continue
		}
		if !write || wrote && step.Do != "removed" && step.Do != "gone" {
			return out, "", nil
		}
		wrote = true
		switch step.Do {
		case "removed", "gone":
			if err = writer.Resigned(ctx, c.Zone, c.Kind == "roll"); err != nil {
				return out, "The keys are gone, but the DNS server did not finish. Repeat the step. " + sentence(err.Error()), nil
			}
			kind := map[string]string{"removed": "key-removed", "gone": "key-undone"}[step.Do]
			if err = store(kind, ddi.KeyChange{}); err != nil {
				return out, "", err
			}
			continue
		}
		if problem, err = s.sendKey(ctx, writer, c, z, step.Do, u.ID, store); err != nil || problem != "" {
			return out, problem, err
		}
	}
	return out, "", nil
}

// unchanged makes sure that nobody took or ended this change since it was read.
func unchanged(t *store.Tx, c ddi.KeyChange) error {
	list, err := t.KeyChanges()
	if err != nil {
		return err
	}
	if now, _ := findKeyChange(list, c.ID); now.Step != c.Step || !now.Open() || (now.State == "stopping") != (c.State == "stopping") {
		return errAnotherStep
	}
	return nil
}

var errAnotherStep = errors.New("another step was stored meanwhile. Look at it again")

// sendKey records one write and then sends it.
func (s *Server) sendKey(ctx context.Context, writer provider.Config, c ddi.KeyChange, z ddi.SignedZone, do, actor string, add func(string, ddi.KeyChange) error) (problem string, err error) {
	note := s.notesAt(s.Execution.Lock)
	known := c.Known
	if known == nil {
		known = []string{}
		for _, k := range z.Keys {
			known = append(known, k.DS)
		}
	}
	fresh := func(list []ddi.SigningKey) (out []ddi.SigningKey) {
		for _, k := range list {
			if !slices.Contains(known, k.DS) {
				out = append(out, k)
			}
		}
		return out
	}
	dispatch := func() (string, error) {
		body := ddi.KeyChange{ID: c.ID, Revision: c.Revision}
		if do == "add" {
			body.Known = known
		}
		var mark store.Mark
		var problem string
		err := s.DB.Do(ctx, true, func(t *store.Tx) (e error) {
			if e = unchanged(t, c); e != nil {
				return e
			}
			if problem, e = note.older(t); e != nil || problem != "" {
				return e
			}
			if problem, e = blocked(t, time.Now()); e != nil || problem != "" {
				return e
			}
			if e = t.Append(actor, "key-dispatch", rand.Text(), body); e != nil {
				return e
			}
			mark, e = t.Mark()
			return e
		})
		switch {
		case errors.Is(err, errAnotherStep):
			return "", err
		case err != nil:
			return "", errors.New("the step cannot be stored")
		case problem != "":
			return problem, nil
		case note.write(mark) != nil:
			return noteFailed, nil
		}
		return "", nil
	}
	const unclear = "The DNS server gave no clear answer. Repeat the step. It checks first what arrived. "
	if do != "add" {
		if problem, err = dispatch(); err != nil || problem != "" {
			return problem, err
		}
		gone := c.Old
		if do == "back" {
			gone = []ddi.SigningKey{*c.New}
		}
		for _, k := range gone {
			// The number of a key can be given again, so find it by its content.
			i := slices.IndexFunc(z.Keys, func(x ddi.SigningKey) bool { return x.DS == k.DS })
			if i < 0 {
				continue
			}
			if err = writer.RemoveKey(ctx, c.Zone, z.Keys[i].ID); err != nil {
				return unclear + sentence(err.Error()), nil
			}
		}
		return "", nil
	}
	made := fresh(z.Keys)
	if len(made) == 0 {
		if c.State == "stopping" {
			return "", add("key-stopped", ddi.KeyChange{})
		}
		if problem, err = dispatch(); err != nil || problem != "" {
			return problem, err
		}
		if err = writer.AddKey(ctx, c.Zone, c.Algorithm); err != nil {
			return unclear + sentence(err.Error()), nil
		}
		list, err := writer.Keys(ctx, c.Zone)
		if err != nil {
			return unclear + sentence(err.Error()), nil
		}
		made = fresh(list)
	}
	if len(made) != 1 || made[0].Role != "csk" || made[0].Algorithm != c.Algorithm || !made[0].Active || !made[0].Published {
		return "The DNS server does not show exactly one new key that signs everything. Someone else may have added one. Compare the keys there.", nil
	}
	if err = writer.Resigned(ctx, c.Zone, true); err != nil {
		return "The new key exists, but the DNS server did not finish. Repeat the step. " + sentence(err.Error()), nil
	}
	return "", add("key-added", ddi.KeyChange{New: &made[0]})
}

const keyTick = 30 * time.Second

// keyWatch looks at open key changes, so that waiting times start by themselves.
// It writes nothing at the DNS server.
func (s *Server) keyWatch(ctx context.Context, slot chan struct{}, every time.Duration) {
	if len(s.Domains) == 0 || !s.Provider.WritesKeys(s.Execution) {
		return
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		select {
		case slot <- struct{}{}:
			s.keysDue(ctx)
			<-slot
		default: // The site is busy. Look again at the next tick.
		}
	}
}

func (s *Server) keysDue(ctx context.Context) {
	now := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	open, err := s.recordsAt(ctx, nil)
	if err != nil {
		return
	}
	for _, c := range open.keys {
		// While caches run out, only look now and then whether the parent changed.
		if c.State == "proposed" || c.Until != nil && now.Before(*c.Until) && now.Unix()%300 >= int64(keyTick/time.Second) {
			continue
		}
		if _, _, err = s.advanceKey(ctx, User{ID: "system", Role: "observer"}, c.ID, c.Revision, false); err != nil {
			slog.Warn("key change waiting", "site", s.Provider.Scope.Site, "problem", err.Error())
		}
	}
}

const keyUse = `use one of these forms:
  zonectl signing
  zonectl key sign|roll|unsign ID ZONE REASON
  zonectl key approve ID REVISION
  zonectl key next ID REVISION
  zonectl key check ID REVISION
  zonectl key stop ID REVISION REASON
  zonectl key abandon ID REVISION REASON
  zonectl key cancel ID REVISION REASON`

// keyCall writes the request body for the commands that change keys.
func keyCall(args []string) ([]byte, error) {
	body := map[string]string{"Action": "", "ID": "", "Zone": "", "Kind": "", "Revision": "", "Reason": ""}
	ask := []string{"ID", "Zone", "Reason"}
	forms := map[string][]string{"sign": ask, "roll": ask, "unsign": ask, "approve": {"ID", "Revision"}, "next": {"ID", "Revision"}, "check": {"ID", "Revision"},
		"stop": {"ID", "Revision", "Reason"}, "abandon": {"ID", "Revision", "Reason"}, "cancel": {"ID", "Revision", "Reason"}}
	if len(args) < 2 || forms[args[1]] == nil || len(args)-2 != len(forms[args[1]]) {
		return nil, errors.New(keyUse)
	}
	body["Action"] = args[1]
	for i, name := range forms[args[1]] {
		body[name] = args[i+2]
	}
	if len(forms[args[1]]) == 3 && forms[args[1]][1] == "Zone" {
		body["Action"], body["Kind"] = "propose", args[1]
		body["Zone"] = strings.TrimSuffix(strings.ToLower(body["Zone"]), ".") + "."
	}
	return json.Marshal(body)
}
