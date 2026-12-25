// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

// Record changes set, extend or remove ordinary DNS records of a site, and in the
// same way a few settings of the resolver and the DHCP server. One person asks,
// another approves exactly the listed sets, and an operator publishes them. Names
// of devices stay with their own changes.

const (
	shownSets    = 500
	shownChanges = 20
)

type recordSet struct {
	Zone, Name, Type string
	Shown            string // the name as people write it
	TTL              uint32
	Values           []string
	Keeper           string // who decides about this set. Empty if a record change can
	// General marks a setting of the whole DHCP server. A change here gives this
	// subnet a value of its own.
	General bool
}
type recordAnswer struct {
	Server string // authority, secondary or resolver with its address, or DHCP server
	provider.SetAnswer
}
type recordRequest struct {
	ddi.RecordChange
	May     []string       // what this person can do with it now
	Answers []recordAnswer // of the last check, if this reply made one
	Next    string
}
type recordReport struct {
	Checked        time.Time
	Zones          []string
	Total, Matches int
	Sets           []recordSet // up to 500 of the matches
	Problems       []string    // settings that could not be read and are missing here
}
type recordList struct {
	Requests []recordRequest
	Writes   bool // record changes are possible at this site
	Next     string
}

// recordState is everything that a decision about records rests on.
type recordState struct {
	rules   ddi.RecordRules
	changes []ddi.RecordChange
	// waiting are device requests without any write so far, and running those that
	// stopped between two writes. Both rest on the DHCP settings as they are.
	waiting, running []string
}

func (st recordState) change(id string) (ddi.RecordChange, bool) {
	i := slices.IndexFunc(st.changes, func(c ddi.RecordChange) bool { return c.ID == id })
	if i < 0 {
		return ddi.RecordChange{}, false
	}
	return st.changes[i], true
}

// readRecords reads all zones and the settings now, and what zonectl itself keeps
// in them.
func (s *Server) readRecords(ctx context.Context) (recordState, error) {
	p := s.Provider
	st := recordState{rules: ddi.RecordRules{Policy: p.Policy, Scope: p.Scope, Held: map[string]string{}, Writes: p.WritesRecord, Public: p.Public(), Plain: p.PlainNames(), Resolver: p.Resolver, More: p.MoreNames(), Open: p.OpenZones()}}
	for _, server := range []string{p.Authority, p.Secondary, p.Resolver} {
		if at, err := netip.ParseAddrPort(server); err == nil {
			st.rules.Servers = append(st.rules.Servers, at.Addr().String())
		}
	}
	st.rules.Homes = map[string][]string{}
	for _, zone := range append([]string{p.Scope.Zone, p.Scope.Reverse}, p.MoreNames()...) {
		for _, server := range p.Servers(zone) {
			if server.Role != "resolver" {
				st.rules.Homes[zone] = append(st.rules.Homes[zone], server.Address)
			}
		}
	}
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		work, e := s.work(t)
		if e != nil {
			return e
		}
		for _, j := range work.jobs {
			if (ddi.Managed{Plan: j.Plan, State: j.State}).Open() {
				why := "the device change " + j.Plan.ID
				st.rules.Held[j.Plan.Claim.Name] = why
				st.rules.Held[reverseName(j.Plan.Claim.Address)] = why
			}
			switch j.State {
			case "proposed", "approved":
				st.waiting = append(st.waiting, j.Plan.ID)
			case "reserving", "persisting", "publishing-A", "publishing-PTR":
				st.running = append(st.running, j.Plan.ID)
			}
		}
		// Several sites can share a zone, and each one keeps its own devices there.
		others, e := t.OtherDevices()
		if e != nil {
			return e
		}
		for _, d := range others {
			why := "a device of the site " + d.Site
			st.rules.Held[d.Name] = why
			st.rules.Held[reverseName(d.Address)] = why
		}
		values, e := t.Challenges()
		if e != nil {
			return e
		}
		for _, c := range values {
			if c.State != "removed" {
				st.rules.Held[c.Name] = "a certificate validation"
			}
		}
		st.changes, e = t.RecordChanges()
		return e
	})
	if err != nil {
		return st, historyProblem(err)
	}
	var settings provider.Settings
	var further []ddi.Record
	var wait sync.WaitGroup
	wait.Go(func() { settings = p.Settings(ctx) })
	wait.Go(func() { further, st.rules.Unread = p.MoreRecords(ctx) })
	st.rules.Records, err = p.RecordZones(ctx)
	wait.Wait()
	st.rules.Records = slices.Concat(st.rules.Records, further, settings.Records)
	maps.Copy(st.rules.Unread, settings.Problems)
	st.rules.DHCP, st.rules.Own, st.rules.Self = settings.DHCP, ddi.Forwarded(st.changes), settings.Listens
	st.rules.DHCP.Delegated = s.Delegated
	return st, err
}

func (s *Server) records(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if r.URL.Path == "/v1/recordchanges" {
		// This needs no DNS server, so requests stay visible while it is silent.
		var list []ddi.RecordChange
		if s.DB.Do(ctx, false, func(t *store.Tx) (e error) { list, e = t.RecordChanges(); return e }) != nil {
			send(w, 503, "The record changes cannot be read. Check the database.")
			return
		}
		send(w, 200, s.recordList(ctx, list, u))
		return
	}
	if r.Method == http.MethodGet {
		values, e := url.ParseQuery(r.URL.RawQuery)
		q := strings.TrimSpace(values.Get("q"))
		if e != nil || len(values) > 1 || len(values) == 1 && (len(values["q"]) != 1 || !validSearch(q)) {
			send(w, 400, "Supply at most one search term of 1 to 256 bytes.")
			return
		}
		st, err := s.readRecords(ctx)
		if err != nil {
			send(w, 503, sentence(err.Error()))
			return
		}
		send(w, 200, s.recordReport(st, q))
		return
	}
	var action, id, of, text, revision, reason, end string
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		send(w, 400, "This request is larger than 1 MiB. Ask for the changes in parts.")
		return
	}
	if !readInput(bytes.NewReader(raw), fields{"Action": &action, "ID": &id, "Of": &of, "Rows": &text, "Revision": &revision, "Reason": &reason, "Until": &end}) || len(reason) > 500 {
		send(w, 400, "Supply Action, ID, Of, Rows, Revision, Until and a Reason of up to 500 bytes. Use an empty text for what an action does not need.")
		return
	}
	asks := action == "preview" || action == "propose" || action == "undo"
	roles := map[string][]string{"preview": {"requester", "operator"}, "propose": {"requester", "operator"}, "undo": {"requester", "operator"},
		"approve": {"approver"}, "cancel": {"requester", "operator", "approver"}, "apply": {"operator"}, "check": {"requester", "operator", "observer"}}[action]
	switch {
	case roles == nil:
		send(w, 400, "Action is preview, propose, approve, apply, check, undo or cancel.")
		return
	case !slices.Contains(roles, u.Role):
		send(w, 403, "Your role cannot do this.")
		return
	case action != "preview" && !validID.MatchString(id) && (asks || !validID.MatchString(strings.TrimSuffix(id, ddi.EndMark))), action == "undo" && !validID.MatchString(strings.TrimSuffix(of, ddi.EndMark)):
		send(w, 400, "Supply an ID of 8 to 80 letters, digits, hyphens or underscores.")
		return
	case !asks && !validRevision.MatchString(revision):
		send(w, 400, "Supply the exact 64-character revision.")
		return
	case (action == "propose" || action == "undo" || action == "cancel") && strings.TrimSpace(reason) == "":
		send(w, 400, "Supply a reason.")
		return
	}
	var steps []ddi.RecordStep
	if action == "preview" || action == "propose" {
		if steps, err = ddi.ReadRecordSheet(text); err != nil {
			send(w, 400, sentence(err.Error()))
			return
		}
	}
	var until *time.Time
	if end != "" {
		if until, err = endTime(end, time.Now()); err != nil || !asks || action == "undo" {
			send(w, 400, "Give the end as a UTC time in the coming two years, such as 2027-01-31T18:00Z. Only a new change can have one.")
			return
		}
	}
	var out recordRequest
	var problem string
	switch action {
	case "preview", "propose", "undo":
		out, problem, err = s.askRecords(ctx, u, recordAsk{action, id, of, reason, text, until, steps})
	case "approve", "cancel":
		out, problem, err = s.decideRecords(ctx, u, action, id, revision, reason)
	case "apply":
		if problem, err = s.publishRecords(ctx, id, revision, u.ID); err == nil && problem == "" {
			out, problem, err = s.checkRecords(ctx, u, id, revision)
		}
	case "check":
		out, problem, err = s.checkRecords(ctx, u, id, revision)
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

func (s *Server) recordReport(st recordState, q string) recordReport {
	out := recordReport{Checked: time.Now().UTC(), Zones: []string{s.Provider.Scope.Zone, s.Provider.Scope.Reverse}, Sets: []recordSet{}, Problems: []string{}}
	if out.Zones = append(out.Zones, st.rules.More...); st.rules.Policy != "" {
		out.Zones = append(out.Zones, st.rules.Policy)
	}
	for _, part := range slices.Sorted(maps.Keys(st.rules.Unread)) {
		what := "Settings of type " + part
		if strings.HasSuffix(part, ".") {
			what = "The zone " + part
		}
		out.Problems = append(out.Problems, what+" could not be read. "+sentence(st.rules.Unread[part]))
	}
	if d := st.rules.DHCP; len(d.Apart) > 0 {
		out.Problems = append(out.Problems, strings.Join(d.Pair, " and ")+" have different settings for this subnet: "+strings.Join(d.Apart, ", ")+". A change is still under way, or someone changed only one of them.")
	}
	dynamic := st.rules.Dynamic()
	term := strings.ToLower(q)
	add := func(x ddi.Record, keeper string, general bool) {
		out.Total++
		shown := ddi.Shown(x.Name, x.Type, st.rules.Policy)
		if term != "" && !strings.EqualFold(x.Type, q) && !slices.ContainsFunc(append([]string{x.Name, shown}, x.Values...), func(v string) bool { return strings.Contains(strings.ToLower(v), term) }) {
			return
		}
		out.Matches++
		out.Sets = append(out.Sets, recordSet{x.Zone, x.Name, x.Type, shown, x.TTL, append([]string{}, x.Values...), keeper, general})
	}
	own := map[string]bool{}
	for _, x := range st.rules.Records {
		own[x.Name] = own[x.Name] || x.Type == ddi.DHCPType
		add(x, st.rules.Keeper(x, dynamic), false)
	}
	for name, value := range st.rules.DHCP.General {
		if full := name + "." + ddi.DHCPZone; !own[full] {
			add(ddi.Record{Zone: ddi.DHCPZone, Name: full, Type: ddi.DHCPType, Values: []string{value}}, st.rules.DHCP.Fixed, true)
		}
	}
	slices.SortStableFunc(out.Sets, func(a, b recordSet) int {
		return cmp.Or(cmp.Compare(a.Zone, b.Zone), cmp.Compare(a.Shown, b.Shown), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type))
	})
	out.Sets = out.Sets[:min(len(out.Sets), shownSets)]
	return out
}

func (s *Server) recordList(ctx context.Context, changes []ddi.RecordChange, u User) recordList {
	out := recordList{Requests: []recordRequest{}}
	_, e := s.Provider.Writer(s.Execution)
	out.Writes = e == nil
	closed, waiting := 0, 0
	for _, c := range slices.Backward(changes) {
		if c.Closed() {
			if closed++; closed > shownChanges {
				continue
			}
		}
		x := s.recordRequest(c, u)
		if slices.Contains(x.May, "approve") || slices.Contains(x.May, "apply") {
			waiting++
		}
		if c.State == "proposed" {
			x.Views = append(slices.Clone(x.Views), s.otherViews(ctx, namesOf(c))...)
		}
		out.Requests = append(out.Requests, x)
	}
	open := func(c recordRequest) int { return btoi(c.Closed()) }
	slices.SortStableFunc(out.Requests, func(a, b recordRequest) int { return cmp.Compare(open(a), open(b)) })
	switch {
	case !out.Writes:
		out.Next = "zonectl only reads the zones of this site. Records change at the DNS provider."
	case waiting > 0:
		out.Next = "Record changes are waiting for you."
	default:
		out.Next = "Nothing is waiting for you."
	}
	return out
}

func (s *Server) recordRequest(c ddi.RecordChange, u User) recordRequest {
	out := recordRequest{RecordChange: c, May: []string{}, Answers: []recordAnswer{}}
	may := func(ok bool, action string) {
		if ok {
			out.May = append(out.May, action)
		}
	}
	mine, asks := same(u.ID, c.Requester), u.Role == "requester" || u.Role == "operator"
	switch c.State {
	case "proposed":
		out.Next = "Another person, an approver, decides about exactly these sets" + map[bool]string{true: " and about the end"}[c.Until != nil] + "."
		may(u.Role == "approver" && !mine, "approve")
		may(u.Role == "approver" || asks && mine, "cancel")
	case "approved":
		out.Next = "An operator publishes it."
		if c.Ends != "" {
			out.Next = "This is the approved end of " + c.Ends + ". zonectl tries it again by itself. Cancelling it keeps the records for good."
		}
		may(u.Role == "operator", "apply")
		may(u.Role == "approver" && !(mine && c.Ends != "") || asks && mine && c.Ends == "", "cancel")
	case "publishing":
		out.Next = "The change stopped partway. An operator repeats the step. It checks first what arrived."
		may(u.Role == "operator", "apply")
		may(u.Role == "approver" || asks && mine, "cancel")
	case "refused":
		out.Next = ddi.Sentence(c.Holder()+" refused it") + " Correct the cause and repeat the step, or cancel the change."
		may(u.Role == "operator", "apply")
		may(u.Role == "approver" || asks && mine, "cancel")
	case "published":
		out.Next = "Published. " + older(c)
		if c.CacheUntil != nil {
			out.Next += " until " + c.CacheUntil.Format(time.RFC3339)
		}
		out.Next += ". Check it again after that."
		may(asks || u.Role == "observer", "check")
		may(asks, "undo")
	case "verified":
		out.Next = "The authoritative servers and the resolver answer as approved."
		if ddi.Setting(c.Sets[0].Type) && c.Holder() != "one of the servers" {
			out.Next = ddi.Sentence(c.Holder() + " works with the approved settings")
		}
		if older := older(c); older != caches && c.CacheUntil != nil && time.Now().Before(*c.CacheUntil) {
			out.Next += " " + older + " until " + c.CacheUntil.Format(time.RFC3339) + "."
		}
		if c.Until != nil {
			out.Next += " zonectl takes it back at " + c.Until.Format(time.RFC3339) + ", unless someone extends or ends it earlier."
		}
		may(asks, "undo")
	case "replaced":
		out.Next = "The later change " + c.By + " replaced some of these records before every server had confirmed them."
	case "cancelled":
		out.Next = "Nothing was changed by it."
		if len(c.Stays) > 0 {
			out.Next = "It was left unfinished. These sets are published and stay: " + firstOf(c.Stays) + ". Ask for a new change to remove them."
		}
	}
	return out
}

const caches = "Caches can still give older answers"

// older tells who can still have what was there before a change.
func older(c ddi.RecordChange) string {
	if slices.ContainsFunc(c.Sets, func(x ddi.SetChange) bool { return x.Type == ddi.DHCPType }) {
		return "Devices that already have an address can keep the older settings"
	}
	return caches
}

// lateWrite is longer than any provider call can last.
var lateWrite = 2 * time.Minute

const tooLate = "The records that should stay longer changed, ended or got another end meanwhile. Cancel this request and ask again."

// prolongs tells whether a change can still move the end of the one it names.
func prolongs(changes []ddi.RecordChange, c ddi.RecordChange) bool {
	return slices.ContainsFunc(ddi.Temporary(changes), func(x ddi.RecordChange) bool { return x.ID == c.Prolongs && time.Now().Before(*x.Until) })
}

const endPassed = "The end of this change has passed. Cancel it and ask again."

const otherMeaning = "Other records changed, so this change means something else now. Cancel it and ask again."

const readOnlyRecords = "zonectl only reads the zones of this site. An operator must grant updates before anyone can ask for a record change."

// recordAsk is what a person asks for.
type recordAsk struct {
	action, id, of, reason, text string
	until                        *time.Time
	steps                        []ddi.RecordStep
}

// endTime reads the moment at which a change ends by itself.
func endTime(text string, now time.Time) (*time.Time, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z07:00"} {
		if t, err := time.Parse(layout, text); err == nil && t.After(now) && t.Before(now.AddDate(2, 0, 0)) {
			t = t.UTC()
			return &t, nil
		}
	}
	return nil, errors.New("no usable end")
}

// askRecords works out what a sheet, or taking back an earlier change, does to
// the zones as they are now. It stores the request if it has an ID.
func (s *Server) askRecords(ctx context.Context, u User, a recordAsk) (out recordRequest, problem string, err error) {
	action, id, of, reason := a.action, a.id, a.of, a.reason
	if _, e := s.Provider.Writer(s.Execution); e != nil {
		return out, readOnlyRecords, nil
	}
	st, err := s.readRecords(ctx)
	if err != nil {
		return out, "", err
	}
	c := ddi.RecordChange{ID: id, Reason: reason, Requester: u.ID, State: "preview", Sheet: ddi.Fingerprint([]any{a.text, of, reason, a.until}), Until: a.until, Notes: []string{}, Views: []string{}}
	if action == "preview" {
		c.ID, c.Reason = "", ""
	}
	if old, ok := st.change(c.ID); c.ID != "" && ok {
		if !same(old.Requester, u.ID) || old.Sheet != c.Sheet {
			return out, "This ID was used for another record change.", nil
		}
		return s.recordRequest(old, u), "", nil
	}
	var bad error
	if action == "undo" {
		old, ok := st.change(of)
		if !ok {
			return out, "There is no record change with the ID " + of + ".", nil
		}
		if !old.Live() {
			return out, "Only a published record change can be taken back.", nil
		}
		back := ddi.Reverse(old.Sets)
		if e := st.rules.Known(back); e != nil {
			return out, sentence(e.Error()), nil
		}
		if left, e := ddi.Remaining(back, st.rules.Records); e != nil || len(left) != len(back) {
			return out, "Someone changed one of these record sets after " + of + ". Ask for a new change with the values you want.", nil
		}
		c.Undoes, c.Sets = of, back
		c.Notes, bad = st.rules.Check(back)
	} else {
		c.Sets, c.Notes, bad = st.rules.Changes(a.steps)
		if old, ok := st.rules.Prolonged(a.steps, st.changes, time.Now()); ok && a.until != nil && errors.Is(bad, ddi.ErrNoChange) {
			c.Prolongs, c.Sets, c.Notes, bad = old.ID, old.Sets, []string{"The records stay as they are. The end moves from " + old.Until.Format(time.RFC3339) + " to " + a.until.Format(time.RFC3339) + "."}, nil
		}
	}
	if bad == nil {
		bad = s.fits(ctx, st.rules, c.Sets)
	}
	if bad != nil {
		return out, sentence(bad.Error()), nil
	}
	// Both are lists in every answer, also if there is nothing to say.
	c.Notes = append([]string{}, c.Notes...)
	c.Views = append([]string{}, slices.Concat(s.besides(c, st.changes), s.disturbed(ctx, st, c.Sets), st.rules.Completed(a.steps))...)
	if text := st.rules.Blind(c.Sets); text != "" {
		c.Views = append(c.Views, text)
	}
	if action == "preview" {
		c.Proposed = time.Now().UTC()
		c.Views = append(c.Views, s.otherViews(ctx, namesOf(c))...)
		return recordRequest{RecordChange: c, May: []string{}, Answers: []recordAnswer{}, Next: "Nothing is stored yet. Ask for this change with a reason."}, "", nil
	}
	c.Revision = c.Seal()
	var stored ddi.RecordChange
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		if e := t.Append(u.ID, "record-proposed", "record-proposed/"+c.ID, c); e != nil {
			return e
		}
		list, e := t.RecordChanges()
		stored, _ = recordState{changes: list}.change(c.ID)
		return e
	})
	if err != nil {
		return out, "", errors.New("the request cannot be stored")
	}
	return s.recordRequest(stored, u), "", nil
}

func namesOf(c ddi.RecordChange) map[string]bool {
	out := map[string]bool{}
	for _, x := range c.Sets {
		out[x.Name] = true
	}
	return out
}

// besides names other open requests for the same sets.
func (s *Server) besides(c ddi.RecordChange, changes []ddi.RecordChange) []string {
	out := []string{}
	touched := map[string]bool{}
	for _, x := range c.Sets {
		touched[x.Label()] = true
	}
	for _, o := range changes {
		if o.Closed() || o.State == "published" {
			continue
		}
		if slices.ContainsFunc(o.Sets, func(x ddi.SetChange) bool { return touched[x.Label()] }) {
			out = append(out, "The open request "+o.ID+" changes one of the same sets. Only the first one that is published can go ahead.")
		}
	}
	return out
}

// disturbed tells what other DHCP settings mean for the devices of this site now.
func (s *Server) disturbed(ctx context.Context, st recordState, sets []ddi.SetChange) []string {
	out := []string{}
	sets = slices.DeleteFunc(slices.Clone(sets), func(c ddi.SetChange) bool { return c.Type != ddi.DHCPType })
	if len(sets) > 0 && len(st.waiting) > 0 {
		out = append(out, "These device requests rest on the present settings. Someone has to ask for them again afterwards: "+firstOf(st.waiting)+".")
	}
	if slices.ContainsFunc(sets, func(c ddi.SetChange) bool { return c.Name == ddi.PoolName+"."+ddi.DHCPZone && c.Before != nil }) {
		if leases, err := s.Provider.Leases(ctx); err != nil {
			out = append(out, "The leases could not be read, so nobody knows how many devices would get another address.")
		} else if text := st.rules.Leaving(sets, leases, time.Now()); text != "" {
			out = append(out, text)
		}
	}
	return out
}

// fits lets the servers judge what only they can. It asks the name servers of
// every delegation whose DS records change, because a list that fits no key there
// would cut off the whole domain. The DHCP server tests its new settings.
func (s *Server) fits(ctx context.Context, r ddi.RecordRules, sets []ddi.SetChange) error {
	dhcp := slices.DeleteFunc(slices.Clone(sets), func(c ddi.SetChange) bool { return c.Type != ddi.DHCPType })
	if left, err := ddi.Remaining(dhcp, r.Records); err == nil && len(left) > 0 {
		writer, err := s.Provider.Writer(s.Execution)
		if err == nil {
			err = writer.Try(ctx, left)
		}
		if err != nil {
			return errors.New("the DHCP server did not pass a test of these settings. " + sentence(err.Error()))
		}
	}
	for _, c := range sets {
		if c.Type != "DS" || c.After == nil {
			continue
		}
		hosts, known := r.NameServers(sets, c)
		ok, err := s.Provider.Resolves(ctx, s.Provider.Hosts(ctx, hosts, known), c.Name, c.After.Values)
		if err != nil {
			return errors.New("zonectl cannot tell whether these DS records fit. A wrong one makes the whole domain fail. " + sentence(err.Error()))
		}
		if !ok {
			return errors.New("no key of " + c.Name + " fits these DS records, or it does not sign now. Resolvers that validate would refuse the whole domain")
		}
	}
	return nil
}

// decideRecords approves or cancels one request. An approval counts only while
// every set, and what the change means for others, is as it was shown.
func (s *Server) decideRecords(ctx context.Context, u User, action, id, revision, reason string) (out recordRequest, problem string, err error) {
	st, err := s.readRecords(ctx)
	if err != nil {
		return out, "", err
	}
	check := func(changes []ddi.RecordChange) (ddi.RecordChange, string) {
		c, ok := recordState{changes: changes}.change(id)
		switch {
		case !ok:
			return c, "There is no such record change."
		case c.Revision != revision:
			return c, "Read the change again. Only its exact revision can be decided."
		case action == "approve" && c.State != "proposed", action == "cancel" && !slices.Contains([]string{"proposed", "approved", "refused", "publishing"}, c.State):
			return c, "This record change is " + c.State + ", so this step is no longer possible."
		case action == "approve" && same(u.ID, c.Requester):
			return c, "Another person must approve this record change."
		case action == "cancel" && !slices.Contains(s.recordRequest(c, u).May, "cancel"):
			return c, "Only the requester or an approver can cancel this record change."
		}
		return c, ""
	}
	c, problem := check(st.changes)
	if problem != "" {
		return out, problem, nil
	}
	if half := st.rules.Partly(c); half != "" && action == "cancel" {
		return out, half + ". Publish this change again, which finishes it. Or set it back there by hand, and cancel then.", nil
	}
	// A request that wrote nothing can be cancelled without looking at any server.
	if e := st.rules.Known(c.Sets); e != nil && (action == "approve" || c.Sent != nil) {
		return out, sentence(e.Error()), nil
	}
	left, changed := ddi.Remaining(c.Sets, st.rules.Records)
	if action == "approve" && c.Until != nil && !time.Now().Before(*c.Until) {
		return out, endPassed, nil
	}
	if action == "approve" && c.Prolongs != "" {
		if changed != nil || len(left) != 0 || !prolongs(st.changes, c) {
			return out, tooLate, nil
		}
	} else if action == "approve" {
		if changed != nil || len(left) != len(c.Sets) {
			return out, map[bool]string{false: "The zone", true: "One of these settings"}[ddi.Setting(c.Sets[0].Type)] + " changed after this request was made. Cancel it and ask again.", nil
		}
		notes, bad := st.rules.Check(c.Sets)
		if bad == nil {
			bad = s.fits(ctx, st.rules, c.Sets)
		}
		if bad != nil {
			return out, sentence(bad.Error()), nil
		}
		if !slices.Equal(notes, c.Notes) {
			return out, otherMeaning, nil
		}
	}
	stays := []string{}
	if c.Sent != nil {
		// A write whose answer was lost can still arrive for a moment.
		if wait := time.Until(c.Sent.Add(lateWrite)); wait > 0 && c.State == "publishing" {
			return out, "The last write was sent less than " + lateWrite.String() + " ago and can still arrive. Wait " + wait.Round(time.Second).String() + ", then cancel.", nil
		}
		stays = ddi.Arrived(c.Sets, st.rules.Records)
	}
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		list, e := t.RecordChanges()
		if e != nil {
			return e
		}
		if _, problem = check(list); problem != "" {
			return nil
		}
		kind := map[string]string{"approve": "record-approved", "cancel": "record-cancelled"}[action]
		if e = t.Append(u.ID, kind, kind+"/"+id, ddi.RecordChange{ID: id, Revision: revision, Answer: reason, Stays: stays}); e != nil {
			return e
		}
		list, e = t.RecordChanges()
		c, _ = recordState{changes: list}.change(id)
		return e
	})
	if err != nil {
		return out, "", errors.New("the decision cannot be stored")
	}
	return s.recordRequest(c, u), problem, nil
}

// publishRecords brings the zones to the approved state. It records each write
// before it sends it, and reads the zones again before every step, so a repeated
// call never writes anything twice.
func (s *Server) publishRecords(ctx context.Context, id, revision, actor string) (problem string, err error) {
	writer, e := s.Provider.Writer(s.Execution)
	if e != nil {
		return readOnlyRecords, nil
	}
	lock, e := os.OpenFile(s.Execution.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return "", errors.New("the lock file is not available")
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return "Another writer is active. Try again in a moment.", nil
	}
	note := s.notesAt(s.Execution.Lock)
	saved := false // the DHCP server keeps its new settings for its next start
	for range 12 { // up to five places and a second DHCP server, each written and read again
		if !s.Provider.CaughtUp(ctx, transferWait) {
			return behindText, nil
		}
		st, err := s.readRecords(ctx)
		if err != nil {
			return "", err
		}
		// Keys can change after the approval, so ask again before the write.
		live := st.rules // st.rules shows below what counts while this change is under way
		if c, ok := st.change(id); ok && !c.Live() {
			st.rules = live.During(c)
			if e := st.rules.Known(c.Sets); e != nil {
				return sentence(e.Error()), nil
			}
			if slices.ContainsFunc(c.Sets, func(x ddi.SetChange) bool { return x.Type == ddi.DHCPType }) {
				if e := writer.Joined(ctx); e != nil {
					return sentence(e.Error()) + " Nothing more was written.", nil
				}
			}
			if left, e := live.Left(c); e == nil && len(left) > 0 {
				if e = s.fits(ctx, st.rules, left); e != nil {
					return sentence(e.Error()), nil
				}
			}
		}
		// A name that did not exist before looks blocked at once. Note that before
		// the first write, so that the check waits until the resolver has the rule.
		var already []string
		if c, ok := st.change(id); ok && c.State == "approved" {
			rules := slices.DeleteFunc(st.rules.Decide(c.Sets, false), func(x ddi.SetChange) bool { return x.Type != ddi.PolicyType })
			for _, a := range s.Provider.Seen(ctx, rules, s.Provider.Resolver) {
				if a.State == "new" {
					already = append(already, a.Name)
				}
			}
		}
		var next []ddi.SetChange
		var mark store.Mark
		done, save := false, false
		err = s.DB.Do(ctx, true, func(t *store.Tx) error {
			list, e := t.RecordChanges()
			if e != nil {
				return e
			}
			c, ok := recordState{changes: list}.change(id)
			switch {
			case !ok || c.Revision != revision:
				problem = "Read the change again. Only its exact revision can be published."
				return nil
			case c.Live():
				done = true
				return nil
			case !slices.Contains([]string{"approved", "publishing", "refused"}, c.State):
				problem = "This record change is " + c.State + ", so it cannot be published."
				return nil
			}
			if problem, e = note.older(t); e != nil || problem != "" {
				return e
			}
			if c.Until != nil && !time.Now().Before(*c.Until) && c.State == "approved" {
				problem = endPassed
				return nil
			}
			left, changed := live.Left(c)
			if c.Prolongs != "" && (changed != nil || len(left) > 0 || !prolongs(list, c)) {
				problem = tooLate
				return nil
			}
			if changed != nil {
				problem = sentence(changed.Error())
				return nil
			}
			// The DHCP server uses new settings at once and has to keep them as well,
			// also if a later part of this change cannot go on.
			dhcp := func(x ddi.SetChange) bool { return x.Type == ddi.DHCPType }
			if !saved && c.Prolongs == "" && slices.ContainsFunc(c.Sets, dhcp) && !slices.ContainsFunc(left, dhcp) {
				save = true
				if e = t.Append(actor, "record-dispatch", rand.Text(), map[string]any{"ID": id, "Revision": revision, "Records": []string{"the DHCP settings for the next start"}}); e != nil {
					return e
				}
				mark, e = t.Mark()
				return e
			}
			if len(left) == 0 {
				until := time.Now().UTC().Add(max(ddi.Longest(c.Sets, st.rules.Negative()), st.rules.Learned(c.Sets)))
				done = true
				return t.Append(actor, "record-published", "record-published/"+id, ddi.RecordChange{ID: id, Revision: revision, CacheUntil: &until})
			}
			if len(left) == len(c.Sets) && live.Partly(c) == "" {
				// Nothing was written yet, so a freeze or a new conflict still stops it.
				if problem, e = blocked(t, time.Now()); e != nil || problem != "" {
					return e
				}
				notes, bad := st.rules.Check(c.Sets)
				if bad != nil {
					problem = sentence(bad.Error())
					return nil
				}
				if !slices.Equal(notes, c.Notes) && c.Ends == "" {
					problem = otherMeaning
					return nil
				}
			}
			if left[0].Type == ddi.DHCPType && len(st.running) > 0 {
				problem = "The device change " + st.running[0] + " stopped partway and rests on the present DHCP settings. Finish it first."
				return nil
			}
			sets := []string{}
			where := ""
			if d := live.DHCP; left[0].Type == ddi.DHCPType && len(d.Pair) == 2 {
				// The second server comes first, unless it is the one that has them.
				first, e := ddi.Remaining(c.Sets, st.rules.Records)
				lacks := e == nil && slices.ContainsFunc(first, dhcp)
				where = " at " + d.Pair[map[bool]int{true: 1}[len(d.Apart) > 0 && lacks]]
			}
			for _, x := range left {
				if x.Zone == left[0].Zone {
					next = append(next, x)
					sets = append(sets, x.Label()+where)
				}
			}
			if e = t.Append(actor, "record-dispatch", rand.Text(), map[string]any{"ID": id, "Revision": revision, "Records": sets, "Already": already}); e != nil {
				return e
			}
			mark, e = t.Mark()
			return e
		})
		if err != nil {
			return "", errors.New("the step cannot be stored")
		}
		if problem != "" || done {
			return problem, nil
		}
		if note.write(mark) != nil {
			return noteFailed, nil
		}
		if save {
			if e := writer.Persist(ctx); e != nil {
				return "The DHCP server uses the new settings, but could not keep them for its next start. Correct the cause and repeat the step. " + sentence(e.Error()), nil
			}
			saved = true
			continue
		}
		err = writer.ChangeSets(ctx, next)
		var no provider.Refusal
		switch {
		case errors.As(err, &no):
			e := s.DB.Do(ctx, true, func(t *store.Tx) error {
				return t.Append(actor, "record-refused", rand.Text(), map[string]string{"ID": id, "Revision": revision, "Answer": no.Reason})
			})
			if e != nil {
				return "", errors.New("a server refused this step, and that cannot be stored")
			}
			who := ddi.Holder(next[0].Type)
			if next[0].Type == ddi.ForwardType {
				return ddi.Sentence(who+" refused this step") + " " + sentence(no.Reason), nil
			}
			if !ddi.Setting(next[0].Type) {
				who += " refused this step in the zone " + next[0].Zone
			} else {
				who += " refused this step"
			}
			return ddi.Sentence(who+" and stored nothing of it") + " " + sentence(no.Reason), nil
		case errors.Is(err, provider.ErrPrerequisite):
			return "Someone else made a change at this moment. Nothing was overwritten. Repeat the step, which compares again first.", nil
		case err != nil:
			return ddi.Sentence(ddi.Holder(next[0].Type)+" gave no clear answer") + " Repeat the step. It checks first what arrived. " + sentence(err.Error()), nil
		}
	}
	return "The servers do not show the change after it was sent. Compare them, then repeat the step.", nil
}

// checkRecords asks the servers as clients do. The change counts as verified
// once every authoritative server and the resolver give the approved answers.
func (s *Server) checkRecords(ctx context.Context, u User, id, revision string) (out recordRequest, problem string, err error) {
	st, err := s.readRecords(ctx)
	if err != nil {
		return out, "", err
	}
	c, ok := st.change(id)
	switch {
	case !ok || c.Revision != revision:
		return out, "Read the change again. Only its exact revision can be checked.", nil
	case c.State != "published" && c.State != "verified":
		return out, "This record change is " + c.State + ", so there is nothing to check yet.", nil
	}
	if e := st.rules.Known(c.Sets); e != nil {
		return out, sentence(e.Error()), nil
	}
	if left, e := ddi.Remaining(c.Sets, st.rules.Records); e != nil || len(left) > 0 {
		return out, "Someone changed one of these record sets after it was published. Compare them at " + c.Holder() + ".", nil
	}
	answers, waiting := []recordAnswer{}, []string{}
	ask := func(role, server string, want []ddi.SetChange) {
		if len(want) == 0 {
			return
		}
		for i, a := range s.Provider.Seen(ctx, want, server) {
			answers = append(answers, recordAnswer{strings.TrimSpace(role + " " + server), a})
			// A resolver asks the other side of a delegation, which can still be
			// missing or can name its servers itself.
			if t := want[i].Type; role == "resolver" && (t == "NS" || t == "DS") && (a.State == "other" || a.State == "none") {
				continue
			}
			if a.State == "unclear" || role == "resolver" && a.State == "new" && slices.Contains(c.Already, a.Name) {
				if s.policySettled(ctx, c, st.rules) {
					continue
				}
				waiting = append(waiting, want[i].Label()+" at the "+role)
				continue
			}
			if a.State != "new" {
				waiting = append(waiting, want[i].Label()+" at the "+role)
			}
		}
	}
	// Each zone can have servers of its own. The resolver comes last, because it
	// learns from the others.
	all := st.rules.Expected(c.Sets)
	decided := st.rules.Decide(all, true)
	for _, role := range []string{"authority", "secondary", "resolver"} {
		var servers []string
		parts := map[string][]ddi.SetChange{}
		for i, x := range all {
			switch {
			case x.Type == ddi.DHCPType, role != "resolver" && ddi.Setting(x.Type) && x.Type != ddi.PolicyType, role == "secondary" && x.Type == ddi.PolicyType:
				continue
			case role == "resolver":
				x = decided[i]
			}
			for _, server := range s.Provider.Servers(x.Zone) {
				if server.Role == role {
					if parts[server.Address] == nil {
						servers = append(servers, server.Address)
					}
					parts[server.Address] = append(parts[server.Address], x)
				}
			}
		}
		for _, server := range servers {
			ask(role, server, parts[server])
		}
	}
	ask(dhcpRole, "", slices.DeleteFunc(slices.Clone(all), func(x ddi.SetChange) bool { return x.Type != ddi.DHCPType }))
	if len(waiting) == 0 && c.State == "published" {
		err = s.DB.Do(ctx, true, func(t *store.Tx) error {
			list, e := t.RecordChanges()
			if e != nil {
				return e
			}
			if now, _ := (recordState{changes: list}).change(id); now.State == "published" {
				if e = t.Append(u.ID, "record-verified", "record-verified/"+id, map[string]string{"ID": id, "Revision": revision}); e != nil {
					return e
				}
				if list, e = t.RecordChanges(); e != nil {
					return e
				}
			}
			c, _ = recordState{changes: list}.change(id)
			return nil
		})
		if err != nil {
			return out, "", errors.New("the result cannot be stored")
		}
	}
	out = s.recordRequest(c, u)
	out.Answers = answers
	if len(waiting) > 0 {
		out.Next = "Not every server gives the approved answer yet: " + firstOf(waiting) + ". " + out.Next
	}
	return out, "", nil
}

const dhcpRole = "DHCP server"

// historyProblem keeps the words of a problem that only an administrator can
// solve, and nothing else that the database says.
func historyProblem(err error) error {
	if errors.Is(err, store.ErrOldRules) {
		return err
	}
	return errors.New("the history cannot be read")
}

// PowerDNS Recursor repeats a blocked answer for up to a minute from its packet
// cache, also after it has loaded another policy.
const (
	resolverRepeats = 65 * time.Second
	resolverUnknown = 5 * time.Minute // for a resolver that does not tell what it has loaded
)

// policySettled tells whether the resolver's present answer already comes from
// the changed policy, if the answer alone cannot show it.
func (s *Server) policySettled(ctx context.Context, c ddi.RecordChange, rules ddi.RecordRules) bool {
	if c.CacheUntil == nil || time.Now().Before(*c.CacheUntil) {
		return false
	}
	if since, ok := s.Provider.PolicyLoaded(ctx); ok {
		return !since.IsZero() && time.Since(since) > resolverRepeats
	}
	return time.Now().After(c.CacheUntil.Add(rules.Refresh() + resolverUnknown))
}

const recordTick = time.Minute

// recordWatch carries out approved ends, and checks published changes again once
// caches have let go of the older answers.
func (s *Server) recordWatch(ctx context.Context, slot chan struct{}, every time.Duration) {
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
			if err := s.recordsDue(ctx, time.Now()); err != nil {
				slog.Warn("record changes waiting", "site", s.Provider.Scope.Site, "problem", err.Error())
			}
			<-slot
		default: // The site is busy. Look again at the next tick.
		}
	}
}

func (s *Server) recordsDue(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	list, err := s.recordsAt(ctx, nil)
	if err != nil {
		return errors.New("history or database unavailable")
	}
	system := User{ID: "system", Role: "observer"}
	work := []ddi.RecordChange{}
	for _, c := range list.temporary {
		if now.Before(*c.Until) {
			continue
		}
		end := c.End()
		err := s.DB.Do(ctx, true, func(t *store.Tx) error {
			all, e := t.RecordChanges()
			if e != nil {
				return e
			}
			if !slices.ContainsFunc(ddi.Temporary(all), func(x ddi.RecordChange) bool { return x.ID == c.ID }) {
				return errors.New("settled meanwhile")
			}
			return t.Append(system.ID, "record-proposed", "record-proposed/"+end.ID, end)
		})
		if err == nil {
			end.State = "approved"
			work = append(work, end)
		}
	}
	for _, c := range append(work, list.open...) {
		problem := ""
		switch {
		case c.Ends != "" && (c.State == "approved" || c.State == "publishing"):
			if problem, err = s.publishRecords(ctx, c.ID, c.Revision, system.ID); err == nil && problem == "" {
				_, problem, err = s.checkRecords(ctx, system, c.ID, c.Revision)
			}
		case c.State == "published" && c.CacheUntil != nil && now.After(*c.CacheUntil) && now.Before(c.CacheUntil.Add(recheckFor)):
			_, problem, err = s.checkRecords(ctx, system, c.ID, c.Revision)
		}
		if err != nil {
			problem = err.Error()
		}
		if problem != "" {
			slog.Warn("record change waiting", "site", s.Provider.Scope.Site, "change", c.ID, "problem", problem)
		}
	}
	return nil
}

// recheckFor ends the repeated checks of a change that some server never shows.
const recheckFor = 24 * time.Hour

func firstOf(list []string) string {
	if len(list) > 5 {
		return strings.Join(list[:5], ", ") + " and others"
	}
	return strings.Join(list, ", ")
}

func reverseName(address string) string {
	name, _ := dns.ReverseAddr(address)
	return name
}

const recordUse = `use one of these forms:
  zonectl record list
  zonectl record check SHEET.csv
  zonectl record ask ID REASON SHEET.csv [END]
  zonectl record approve ID REVISION
  zonectl record publish ID REVISION
  zonectl record verify ID REVISION
  zonectl record undo NEW_ID REASON PUBLISHED_ID
  zonectl record cancel ID REVISION REASON`

// recordCall writes the request body for the commands that change records.
func recordCall(args []string, input io.Reader) ([]byte, error) {
	body := map[string]string{"Action": "", "ID": "", "Of": "", "Rows": "", "Revision": "", "Reason": "", "Until": ""}
	forms := map[string][]string{"check": {"Rows"}, "ask": {"ID", "Reason", "Rows"}, "approve": {"ID", "Revision"}, "publish": {"ID", "Revision"}, "verify": {"ID", "Revision"},
		"undo": {"ID", "Reason", "Of"}, "cancel": {"ID", "Revision", "Reason"}}
	if len(args) == 6 && args[1] == "ask" {
		args, body["Until"] = args[:5], args[5]
	}
	if len(args) < 2 || forms[args[1]] == nil || len(args)-2 != len(forms[args[1]]) {
		return nil, errors.New(recordUse)
	}
	body["Action"] = cmp.Or(map[string]string{"check": "preview", "ask": "propose", "publish": "apply", "verify": "check"}[args[1]], args[1])
	for i, name := range forms[args[1]] {
		body[name] = args[i+2]
	}
	if body["Rows"] != "" {
		var err error
		if body["Rows"], err = readSheet(body["Rows"], input); err != nil {
			return nil, err
		}
	}
	return json.Marshal(body)
}
