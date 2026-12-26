// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// One site of a tenant can look after the network plan of all of them. Its
// users are the network team. Others see and change only what the plan hands to
// them.

var networkPlanName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

const (
	// savedTrust is how old the saved data of a remote site may be when a
	// change of its network is judged.
	savedTrust = time.Hour
	// searchTrust is how old the saved data of other sites may be when it is
	// searched for the old network, or shown in the plan without a warning.
	searchTrust = 24 * time.Hour
	// nearlyFull is the share, in percent, at which space needs attention.
	nearlyFull    = 90
	shownRequests = 20
	// shownRows limits a decided request in the report. Its summary stays.
	shownRows = 100
)

// netState is the plan and every request, valid for the number of its last event.
type netState struct {
	seq     int64
	plan    ddi.Networks
	changes []ddi.NetChange
}

func (s *Server) netState(t *store.Tx) (*netState, error) {
	seq, err := t.NetSeq()
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		if c := s.cache.networks.Load(); c != nil && c.seq == seq {
			return c, nil
		}
	}
	st := &netState{seq: seq}
	if st.plan, st.changes, err = t.Networks(); err != nil {
		return nil, err
	}
	if s.cache != nil {
		s.cache.networks.Store(st)
	}
	return st, nil
}

func (s *Server) readNetworks(ctx context.Context) (st *netState, err error) {
	err = s.DB.NetworkPlan(s.Networks).Do(ctx, false, func(t *store.Tx) (e error) { st, e = s.netState(t); return e })
	return st, err
}

func (st *netState) change(id string) (ddi.NetChange, bool) {
	i := slices.IndexFunc(st.changes, func(c ddi.NetChange) bool { return c.ID == id })
	if i < 0 {
		return ddi.NetChange{}, false
	}
	return st.changes[i], true
}

// netPerson is someone who works with the network plan.
type netPerson struct {
	User
	groups []string
}

func (s *Server) netPerson(r *http.Request, u User) netPerson {
	p := netPerson{User: u}
	if s.logins != nil {
		if x, ok := s.logins.session(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); ok {
			p.groups = x.groups
		}
	}
	return p
}

// in tells whether a list names this person or one of their groups.
func (p netPerson) in(list []string) bool {
	return slices.ContainsFunc(list, func(who string) bool {
		if group, ok := strings.CutPrefix(who, "group:"); ok {
			return slices.Contains(p.groups, group)
		}
		return same(who, p.ID)
	})
}

// all tells whether this person belongs to the network team.
func (p netPerson) all() bool               { return p.Role == "operator" || p.Role == "approver" }
func (p netPerson) teams(b ddi.Block) bool  { return p.in(b.Team) }
func (p netPerson) judges(b ddi.Block) bool { return p.in(b.Reviewers) }
func (p netPerson) sees(b ddi.Block) bool   { return p.all() || p.teams(b) || p.judges(b) }

// told returns a problem without what this person may not see.
func (p netPerson) told(err error) string {
	if h := (ddi.Hidden{}); errors.As(err, &h) && !p.all() {
		return h.Public
	}
	return err.Error()
}

func (p netPerson) mayAsk(n ddi.Networks, rows []ddi.NetDiff) bool {
	return p.Role == "operator" || n.Allows(rows, p.teams)
}
func (p netPerson) mayApprove(n ddi.Networks, c ddi.NetChange) bool {
	return !same(p.ID, c.Requester) && (p.Role == "approver" || n.Allows(c.Rows, p.judges))
}

// netSite is one site that serves a network of the plan, from saved data.
type netSite struct {
	ID, Site string
	Devices  int
	Percent  int // of the addresses that devices can have
	Saved    *time.Time
	Old      bool // too old to say much about today
	Problem  string
}
type netRow struct {
	ddi.NetView
	Hosts string // how many addresses devices can have
	Sites []netSite
	Ask   bool // this person may ask for changes inside
}
type netRequest struct {
	ddi.NetChange
	Current bool     // nothing that it rests on has changed
	May     []string // what this person can do with it now
}
type netFinding struct{ Where, Problem, Action string }
type netReport struct {
	Plan     string
	Entries  []netRow
	Requests []netRequest
	Findings []netFinding
	Next     string
}

// useEntry keeps the number of devices of one site for its saved data.
type useEntry struct {
	saved, work int64
	devices     int
}

func (s *Server) devices(last *savedEntry, work *workEntry) int {
	if s.cache == nil {
		return last.snap.Devices(claimed(work.jobs))
	}
	return counted(&s.cache.use, last, work, func() int { return last.snap.Devices(claimed(work.jobs)) })
}

// known counts the devices that the saved plan names, and those that zonectl has
// published besides.
func (s *Server) known(last *savedEntry, work *workEntry) int {
	count := func() int {
		var more []ddi.Assignment
		for _, j := range work.jobs {
			if !slices.Contains([]string{"proposed", "approved", "on-hold", "retired", "cancelled", ddi.Superseded}, j.State) {
				more = append(more, j.Plan.Claim)
			}
		}
		n := len(last.snap.Plan) + len(more)
		if len(more) > 0 {
			planned := map[string]bool{}
			for _, a := range last.snap.Plan {
				planned[a.Address] = true
			}
			for _, a := range more {
				if planned[a.Address] {
					n--
				}
			}
		}
		return n
	}
	if s.cache == nil {
		return count()
	}
	return counted(&s.cache.known, last, work, count)
}

// counted counts again only after a new observation or change.
func counted(cache *atomic.Pointer[useEntry], last *savedEntry, work *workEntry, count func() int) int {
	if c := cache.Load(); c != nil && c.saved == last.seq && c.work == work.seq {
		return c.devices
	}
	e := &useEntry{last.seq, work.seq, count()}
	cache.Store(e)
	return e.devices
}

// claimed lists the addresses that zonectl holds for devices.
func claimed(jobs []store.Work) []ddi.Assignment {
	var out []ddi.Assignment
	for _, j := range jobs {
		if j.State != "retired" && j.State != "cancelled" && j.State != ddi.Superseded {
			out = append(out, j.Plan.Claim)
		}
	}
	return out
}

// tenantSites lists the sites of the same tenant that this process manages.
func (s *Server) tenantSites() []*estateSite {
	if s.estate == nil {
		return nil
	}
	var out []*estateSite
	for _, x := range s.estate.sites {
		if x.Provider.Scope.Tenant == s.Provider.Scope.Tenant {
			out = append(out, x)
		}
	}
	return out
}

func (s *Server) netSites(ctx context.Context) ([]*estateSite, []netSite) {
	sites := s.tenantSites()
	if len(sites) == 0 {
		return nil, nil
	}
	return sites, across(ctx, s.estate, sites, func(ctx context.Context, x *estateSite, h *store.Head) netSite {
		out := netSite{ID: x.id, Site: x.Provider.Scope.Site}
		last, work, ok := x.current(h)
		if !ok {
			if x.DB.Do(ctx, false, func(t *store.Tx) (e error) {
				if last, e = x.lastSaved(t); e == nil {
					work, e = x.work(t)
				}
				return e
			}) != nil {
				out.Problem = unreadable
				return out
			}
		}
		if last == nil || !last.complete {
			out.Problem = "No complete observation is saved."
			return out
		}
		at := last.snap.Read()
		out.Saved, out.Devices = &at, x.devices(last, work)
		out.Old = time.Since(at) > searchTrust
		return out
	})
}

func (s *Server) netReport(ctx context.Context, p netPerson, st *netState, query string) netReport {
	out := netReport{Plan: s.Networks, Entries: []netRow{}, Requests: []netRequest{}, Findings: []netFinding{}}
	sites, use := s.netSites(ctx)
	finding := func(where, problem, action string) {
		out.Findings = append(out.Findings, netFinding{where, problem, action})
	}
	match := func(ddi.Block) bool { return true }
	if query != "" {
		match = ddi.NetMatch(query)
	}
	var teams []netRow // the entries around the current one
	view := st.plan.View(p.sees)
	for _, v := range view {
		row := netRow{NetView: v, Sites: []netSite{}}
		for len(teams) > v.Depth {
			teams = teams[:len(teams)-1]
		}
		row.Ask = p.Role == "operator" || p.teams(v.Block) || len(teams) > 0 && teams[len(teams)-1].Ask
		teams = append(teams, row)
		if v.Kind == ddi.Subnet {
			row.Hosts = ddi.Hosts(v.Prefix)
			for i, x := range sites {
				if x.Provider.Scope.Domain != v.Domain || x.Provider.Scope.Prefix != v.Prefix {
					continue
				}
				one := use[i]
				one.Percent = percent(one.Devices, row.Hosts)
				row.Sites = append(row.Sites, one)
				if one.Percent >= nearlyFull {
					finding(v.Block.Label(), fmt.Sprintf("%d of %s addresses are in use at site %s.", one.Devices, row.Hosts, one.Site), "Plan a larger or a second network.")
				}
			}
		}
		if v.Kind == ddi.Container && v.Percent >= nearlyFull {
			piece := "Nothing is free."
			if v.Largest != "" {
				piece = "The largest free piece is " + v.Largest + "."
			}
			finding(v.Block.Label(), fmt.Sprintf("%d%% of it is assigned. %s", v.Percent, piece), "Plan more space before the next request.")
		}
		if match(v.Block) {
			out.Entries = append(out.Entries, row)
		}
	}
	if p.all() {
		for _, x := range sites {
			if problem, action := st.plan.Mismatch(x.Provider.Scope); problem != "" {
				finding("Site "+x.Provider.Scope.Site, problem, action)
			}
		}
	}
	decided := 0
	waiting := 0
	for _, c := range slices.Backward(st.changes) {
		r := s.netRequest(p, st, c)
		if !p.all() && len(r.May) == 0 && !same(p.ID, c.Requester) {
			continue
		}
		if c.State != "proposed" {
			if decided++; decided > shownRequests {
				continue
			}
			if len(r.Rows) > shownRows {
				r.Rows = []ddi.NetDiff{}
			}
		} else if slices.Contains(r.May, "approve") {
			waiting++
		}
		out.Requests = append(out.Requests, r)
	}
	// Open requests first, each group newest first.
	slices.SortStableFunc(out.Requests, func(a, b netRequest) int {
		return cmp.Compare(btoi(a.State != "proposed"), btoi(b.State != "proposed"))
	})
	switch {
	case waiting == 1:
		out.Next = "One request waits for your decision."
	case waiting > 1:
		out.Next = fmt.Sprintf("%d requests wait for your decision.", waiting)
	case len(view) == 0 && p.all():
		out.Next = "The plan is empty. An operator can load a sheet that starts with a routing domain."
	case len(view) == 0:
		out.Next = "Nothing in the network plan is handed to you. Ask the network team."
	case len(out.Findings) > 0:
		out.Next = "Review the findings."
	default:
		out.Next = "Nothing is waiting."
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func percent(n int, of string) int {
	var total float64
	if _, err := fmt.Sscan(of, &total); err != nil || total <= 0 {
		return 0
	}
	return min(100, int(float64(n)*100/total))
}

func (s *Server) netRequest(p netPerson, st *netState, c ddi.NetChange) netRequest {
	out := netRequest{NetChange: c, May: []string{}}
	if c.State != "proposed" {
		return out
	}
	out.Current = c.Current(st.plan)
	judge := p.mayApprove(st.plan, c)
	if judge && out.Current {
		out.May = append(out.May, "approve")
	}
	if judge || same(p.ID, c.Requester) || p.Role == "approver" {
		out.May = append(out.May, "withdraw")
	}
	return out
}

func (s *Server) networks(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if s.Networks == "" {
		send(w, 404, "This site does not look after a network plan. Set Networks in the profile of one site.")
		return
	}
	p := s.netPerson(r, u)
	st, err := s.readNetworks(ctx)
	if err != nil {
		send(w, 503, "The network plan cannot be read. Check the database.")
		return
	}
	if r.URL.Path == "/v1/networksheet" {
		var blocks []ddi.Block
		for _, v := range st.plan.View(p.sees) {
			blocks = append(blocks, v.Block)
		}
		var out strings.Builder
		if csv.NewWriter(&out).WriteAll(ddi.NetSheet(blocks)) != nil {
			send(w, 503, "The sheet cannot be written.")
			return
		}
		send(w, 200, map[string]string{"Sheet": out.String()})
		return
	}
	if r.Method == http.MethodGet {
		values, e := url.ParseQuery(r.URL.RawQuery)
		q := strings.TrimSpace(values.Get("q"))
		if e != nil || len(values) > 1 || len(values) == 1 && (len(values["q"]) != 1 || !validSearch(q)) {
			send(w, 400, "Supply at most one search term of 1 to 256 bytes.")
			return
		}
		send(w, 200, s.netReport(ctx, p, st, q))
		return
	}
	var action, id, text, revision, reason string
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		send(w, 400, "This request is larger than 1 MiB. Load the sheet in parts.")
		return
	}
	if !readInput(bytes.NewReader(raw), fields{"Action": &action, "ID": &id, "Rows": &text, "Revision": &revision, "Reason": &reason}) || len(reason) > 500 {
		send(w, 400, "Supply Action, ID, Rows, Revision and a Reason of up to 500 bytes. Use an empty text for what an action does not need.")
		return
	}
	var out netRequest
	var problem string
	switch action {
	case "preview", "propose":
		steps, e := ddi.ReadNetSheet(text)
		if e != nil {
			send(w, 400, sentence(e.Error()))
			return
		}
		if action == "preview" {
			id, reason = "", ""
		} else if !validID.MatchString(id) || strings.TrimSpace(reason) == "" {
			send(w, 400, "A request needs an ID of 8 to 80 letters, digits, hyphens or underscores, and a reason.")
			return
		}
		out, problem, err = s.askNetworks(ctx, r, p, st, id, text, reason, steps)
	case "approve", "withdraw":
		if !validID.MatchString(id) || !validRevision.MatchString(revision) || action == "withdraw" && strings.TrimSpace(reason) == "" {
			send(w, 400, "Supply the ID and the exact 64-character revision. Withdrawing also needs a reason.")
			return
		}
		out, problem, err = s.decideNetworks(ctx, r, p, st, action, id, revision, reason)
	default:
		send(w, 400, "Action is preview, propose, approve or withdraw.")
		return
	}
	switch {
	case err != nil:
		send(w, 503, "Unable to complete this step. Nothing was stored. "+err.Error())
	case problem != "":
		send(w, 409, problem)
	default:
		send(w, 200, out)
	}
}

const notYours = "Only an operator, or a team inside the space that is handed to it, can ask for this."

// askNetworks works out what a sheet does, and stores the request if it has an
// ID. Nothing in the plan changes before another person approves it.
func (s *Server) askNetworks(ctx context.Context, r *http.Request, p netPerson, st *netState, id, text, reason string, steps []ddi.NetStep) (out netRequest, problem string, err error) {
	sheet := ddi.Fingerprint([]string{text, reason})
	// An error text can describe entries, so it is only for people who see them.
	informed := p.Role == "operator" || !slices.ContainsFunc(steps, func(x ddi.NetStep) bool { return !st.plan.Within(x.Domain, x.Prefix, p.teams) })
	// work computes the request against one state of the plan.
	work := func(st *netState) (c ddi.NetChange, e ddi.NetEffect, problem string) {
		if old, ok := st.change(id); id != "" && ok {
			if !same(old.Requester, p.ID) || old.Sheet != sheet {
				return c, e, "This ID was used for another request."
			}
			return old, e, "" // The same request again.
		}
		e, bad := st.plan.Change(steps, ddi.Held(st.changes, ""))
		switch {
		case len(e.Rows) > 0 && !p.mayAsk(st.plan, e.Rows):
			return c, e, notYours
		case bad != nil && !informed:
			return c, e, notYours
		case bad != nil:
			return c, e, sentence(p.told(bad))
		}
		return ddi.NetChange{ID: id, Reason: reason, Requester: p.ID, State: "preview", Sheet: sheet, Summary: e.Summary, Rows: e.Rows, Near: e.Near, Notes: []string{}}, e, ""
	}
	c, effect, problem := work(st)
	if problem != "" {
		return out, problem, nil
	}
	if c.State != "preview" {
		return s.netRequest(p, st, c), "", nil
	}
	notes, blocked := s.netTrouble(ctx, r, st.plan, effect.After())
	if blocked != "" {
		return out, blocked, nil
	}
	c.Notes = notes
	if id == "" {
		c.Proposed = time.Now().UTC()
		return netRequest{NetChange: c, Current: true, May: []string{}}, "", nil
	}
	c.Revision = c.Seal()
	err = s.DB.NetworkPlan(s.Networks).Do(ctx, true, func(t *store.Tx) error {
		now, e := s.netState(t)
		if e != nil {
			return e
		}
		// The sites were read outside this transaction, so the plan must still
		// be the one that was compared with them.
		again, _, bad := work(now)
		again.Notes = notes
		if bad == "" && again.State == "preview" && again.Seal() != c.Revision {
			bad = "The network plan changed at this moment. Try again."
		}
		if problem = bad; problem != "" {
			return nil
		}
		if again.State != "preview" {
			c = again
			return nil
		}
		return t.Append(p.ID, "net-proposed", "net-proposed/"+id, c)
	})
	if err != nil || problem != "" {
		return out, problem, storeProblem(err)
	}
	if st, err = s.readNetworks(ctx); err != nil {
		return out, "", errors.New("the request is stored, but the plan cannot be read now")
	}
	c, _ = st.change(id)
	return s.netRequest(p, st, c), "", nil
}

func storeProblem(err error) error {
	if err == nil {
		return nil
	}
	return errors.New("the network plan cannot be stored")
}

// sentence makes an error text fit to stand alone.
func sentence(s string) string { return ddi.Sentence(s) }

// decideNetworks approves or withdraws one request. An approval changes the
// plan in the same transaction, exactly as the request shows it.
func (s *Server) decideNetworks(ctx context.Context, r *http.Request, p netPerson, st *netState, action, id, revision, reason string) (out netRequest, problem string, err error) {
	check := func(st *netState) (ddi.NetChange, string) {
		c, ok := st.change(id)
		visible := ok && (p.all() || same(p.ID, c.Requester) || p.mayApprove(st.plan, c))
		switch {
		case !visible:
			return c, "There is no such request."
		case c.Revision != revision:
			return c, "Read the request again. Only its exact revision can be decided."
		case c.State != "proposed":
			return c, "This request was already decided."
		case action == "withdraw" && !slices.Contains(s.netRequest(p, st, c).May, "withdraw"):
			return c, "Only the requester or an approver can withdraw this request."
		case action == "withdraw":
			return c, ""
		case same(p.ID, c.Requester):
			return c, "Another person must approve this request."
		case !p.mayApprove(st.plan, c):
			return c, "An approver, or a reviewer of this part of the plan, must decide this."
		case !c.Current(st.plan):
			return c, "The plan changed after this request was made. Withdraw it and ask again."
		}
		return c, ""
	}
	c, problem := check(st)
	if problem != "" {
		return out, problem, nil
	}
	if action == "approve" {
		// The devices may have changed since the request, so look again.
		after, bad := st.plan.With(c.Rows)
		if bad != nil {
			return out, sentence(p.told(bad)), nil
		}
		if _, blocked := s.netTrouble(ctx, r, st.plan, after); blocked != "" {
			return out, blocked, nil
		}
	}
	err = s.DB.NetworkPlan(s.Networks).Do(ctx, true, func(t *store.Tx) error {
		now, e := s.netState(t)
		if e != nil {
			return e
		}
		if _, problem = check(now); problem != "" {
			return nil
		}
		// The sites were compared with exactly this plan. Another approval in
		// between could change what the two mean together.
		if action == "approve" && now.seq != st.seq {
			problem = "The network plan changed at this moment. Try again."
			return nil
		}
		kind := map[string]string{"approve": "net-approved", "withdraw": "net-withdrawn"}[action]
		// One request can be decided once, whatever two processes do.
		return t.Append(p.ID, kind, "net-decided/"+id, map[string]string{"ID": id, "Revision": revision, "Answer": reason})
	})
	if err != nil || problem != "" {
		return out, problem, storeProblem(err)
	}
	if st, err = s.readNetworks(ctx); err != nil {
		return out, "", errors.New("the decision is stored, but the plan cannot be read now")
	}
	c, _ = st.change(id)
	return s.netRequest(p, st, c), "", nil
}

// look reads what a site serves now. Only its worker can read a remote site, so
// there the last saved data counts, if it is recent.
func (s *Server) look(ctx context.Context) (ddi.RenumberSide, error) {
	var out ddi.RenumberSide
	var saved *savedEntry
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		var e error
		if saved, e = s.lastSaved(t); e != nil {
			return e
		}
		work, e := s.work(t)
		if e != nil {
			return e
		}
		for _, j := range work.jobs {
			out.Changes = append(out.Changes, ddi.Managed{Plan: j.Plan, State: j.State})
		}
		return nil
	})
	name := "Site " + s.Provider.Scope.Site
	if err != nil {
		return out, errors.New(name + " cannot be read from the database")
	}
	if s.Remote {
		if saved == nil || !saved.complete || time.Since(saved.snap.Read()) > savedTrust {
			return out, fmt.Errorf("%s is remote and has no complete observation from the last hour. Save its observations first", name)
		}
		out.Snapshot = *saved.snap
		return out, nil
	}
	var plan []ddi.Assignment
	var ipam *ddi.IPAM
	if saved != nil {
		plan, ipam = saved.snap.Plan, saved.snap.IPAM
	}
	out.Snapshot = s.Provider.CollectServices(ctx, plan)
	out.IPAM = ipam
	if !out.Complete(time.Now()) {
		return out, errors.New(name + " did not answer completely, so nobody knows which addresses are in use there. Check its sources and try again")
	}
	return out, nil
}

// netTrouble compares a new plan with the devices of every site whose network
// it changes. A site that cannot be read stops the change.
func (s *Server) netTrouble(ctx context.Context, r *http.Request, before, after ddi.Networks) (notes []string, blocked string) {
	notes = []string{}
	var stop []string
	for _, x := range s.tenantSites() {
		if !before.Concerns(after, x.Provider.Scope) {
			continue
		}
		side, err := x.look(ctx)
		if err != nil {
			stop = append(stop, err.Error()+".")
			continue
		}
		var claims []ddi.Assignment
		for _, c := range side.Changes {
			if c.Open() {
				claims = append(claims, c.Plan.Claim)
			}
		}
		_, named := x.user(r)
		b, n := before.Trouble(after, side.Snapshot, claims, named)
		stop, notes = append(stop, b...), append(notes, n...)
	}
	return notes, strings.Join(stop, " ")
}

// renumber rehearses moving this site to another network. It stores nothing.
func (s *Server) renumber(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != "operator" {
		send(w, 403, "Requires a network operator.")
		return
	}
	in := ddi.RenumberInput{Hold: s.HoldSeconds}
	if !readInput(r.Body, fields{"Target": &in.Target}) {
		send(w, 400, "Supply only Target, the new network, such as 198.51.100.0/24.")
		return
	}
	in.Target = strings.TrimSpace(in.Target)
	var err error
	if in.From, err = s.look(ctx); err != nil {
		send(w, 409, err.Error()+".")
		return
	}
	var problems, notes []string
	blind := func(text string) { in.Blind = append(in.Blind, text) }
	hidden := 0
	for _, x := range s.tenantSites() {
		if x.Server == s {
			continue
		}
		scope := x.Provider.Scope
		here := scope.Domain == s.Provider.Scope.Domain
		_, mine := x.user(r)
		if zones := x.Provider.MoreNames(); len(zones) > 0 && mine && x.Remote {
			in.Unsearched = append(in.Unsearched, zones...)
		} else if len(zones) > 0 && mine {
			further, unread := x.Provider.MoreRecords(ctx)
			in.Further = append(in.Further, ddi.Snapshot{Scope: scope, Records: further})
			for _, zone := range slices.Sorted(maps.Keys(unread)) {
				blind("The zone " + zone + " of site " + scope.Site + " could not be searched for the old network. " + sentence(unread[zone]))
			}
		}
		switch {
		case here && scope.Prefix == in.Target && in.To == nil:
			if !mine {
				blind("Site " + scope.Site + " serves " + in.Target + ", but you have no role there.")
				continue
			}
			side, err := x.look(ctx)
			if err != nil {
				blind(err.Error() + ".")
				continue
			}
			in.To = &side
		case here && ddi.Overlap(scope.Prefix, in.Target):
			problems = append(problems, "Site "+scope.Site+" serves "+scope.Prefix+", which shares addresses with "+in.Target+".")
		case !mine:
			hidden++
		default:
			var last *savedEntry
			if x.DB.Do(ctx, false, func(t *store.Tx) (e error) { last, e = x.lastSaved(t); return e }) != nil || last == nil || !last.complete {
				blind("Site " + scope.Site + " has no complete saved data, so its records and settings could not be searched. Save its observations first.")
				continue
			}
			at := last.snap.Read()
			if time.Since(at) > searchTrust {
				blind("The saved data of site " + scope.Site + " is from " + at.Format(time.DateOnly) + ". Save its observations again.")
			}
			in.Elsewhere = append(in.Elsewhere, *last.snap)
		}
	}
	if s.Provider.Access != nil {
		if s.Remote {
			notes = append(notes, "The resolver of a remote site is not asked who may use it. Check that it answers "+in.Target+".")
		} else if in.Allowed, err = s.Provider.Allowed(ctx); err != nil {
			problems = append(problems, "The resolver did not tell who may ask it. Check its API and try again.")
		}
	}
	if zones := s.Provider.MoreNames(); len(zones) > 0 && s.Remote {
		in.Unsearched = append(in.Unsearched, zones...)
	} else if len(zones) > 0 {
		further, unread := s.Provider.MoreRecords(ctx)
		in.From.Records = slices.Concat(in.From.Records, further)
		for _, zone := range slices.Sorted(maps.Keys(unread)) {
			blind("The zone " + zone + " could not be searched for the old network. " + sentence(unread[zone]))
		}
	}
	if len(in.Unsearched) > 0 {
		notes = append(notes, "These further zones of remote sites were not searched for the old network: "+firstOf(in.Unsearched)+".")
	}
	planned := false
	for _, x := range s.tenantSites() {
		if x.Networks == "" {
			continue
		}
		planned = true
		st, err := x.readNetworks(ctx)
		if err != nil {
			problems = append(problems, "The network plan cannot be read.")
			break
		}
		problem, note := st.plan.Fits(s.Provider.Scope.Domain, in.Target, ddi.Held(st.changes, ""))
		if problem != "" {
			problems = append(problems, problem)
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	if !planned {
		notes = append(notes, "No site here looks after a network plan, so nobody checked whether "+in.Target+" is meant for something else.")
	}
	if hidden > 0 {
		blind(fmt.Sprintf("%d of your organization's other sites could not be searched for the old network, because you have no role there. Ask someone who does.", hidden))
	}
	in.Now = time.Now()
	out, err := ddi.Renumber(in)
	if err != nil {
		send(w, 400, sentence(err.Error()))
		return
	}
	out.Problems, out.Notes = append(append([]string{}, problems...), out.Problems...), append(out.Notes, notes...)
	out.Ready = len(out.Problems) == 0
	send(w, 200, out)
}

// maxSheet leaves room for the quotes that JSON adds to a sheet.
const maxSheet = 900 << 10

const networkUse = `use one of these forms:
  zonectl network sheet
  zonectl network check SHEET.csv
  zonectl network ask ID REASON SHEET.csv
  zonectl network approve ID REVISION
  zonectl network withdraw ID REVISION REASON`

// networkCall writes the request body for the commands that change the network
// plan, so that a sheet can stay an ordinary CSV file.
func networkCall(args []string, input io.Reader) ([]byte, error) {
	if args[0] == "renumber" {
		if len(args) != 2 {
			return nil, errors.New("give the new network, such as 198.51.100.0/24")
		}
		return json.Marshal(map[string]string{"Target": args[1]})
	}
	body := map[string]string{"Action": "", "ID": "", "Rows": "", "Revision": "", "Reason": ""}
	forms := map[string][]string{"check": {"Rows"}, "ask": {"ID", "Reason", "Rows"}, "approve": {"ID", "Revision"}, "withdraw": {"ID", "Revision", "Reason"}}
	if len(args) < 2 || forms[args[1]] == nil || len(args)-2 != len(forms[args[1]]) {
		return nil, errors.New(networkUse)
	}
	body["Action"] = cmp.Or(map[string]string{"check": "preview", "ask": "propose"}[args[1]], args[1])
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

// readSheet reads a CSV file, or the rest of the input for a hyphen. It refuses
// a file that is too large, because a cut one could still look complete.
func readSheet(path string, input io.Reader) (string, error) {
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		input = f
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxSheet+1))
	if err == nil && len(raw) > maxSheet {
		err = errors.New("this sheet is larger than zonectl reads at once. Load it in parts")
	}
	return string(raw), err
}
