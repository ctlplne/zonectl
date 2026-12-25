// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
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

const (
	// One request copies for this long at most. Repeat it to continue.
	moveTime = 30 * time.Second
	// How many names with other answers a report lists.
	moveShown = 20
)

type moveReport struct {
	From, To string
	Checked  time.Time
	Revision string
	Counts   map[string]int
	Rows     []ddi.MoveRow
	Move     *ddi.ZoneMove
	Left     int
	Answers  []string // names that the new authority answers differently
	Ready    bool
	Next     string
}

func moveName(c provider.Config) string { return c.DNSSystem() + " " + c.Authority }

// compare reads both providers now. Nothing here comes from saved data.
func (s *Server) compare(ctx context.Context) (from, to provider.Config, rows []ddi.MoveRow, err error) {
	from = s.Provider
	if to, err = s.Move.Target(s.Provider); err != nil {
		return
	}
	var a, b []ddi.Record
	if a, err = from.ReadZones(ctx, to.MoreNames()...); err != nil {
		return
	}
	if b, err = to.ReadZones(ctx, to.MoreNames()...); err != nil {
		return
	}
	return from, to, ddi.CompareZones(a, b, to.Writes), nil
}

// moveReport compares both providers and says what comes next.
func (s *Server) moveReport(ctx context.Context) (out moveReport, to provider.Config, err error) {
	var stays []string
	from, to, rows, err := s.compare(ctx)
	if err != nil {
		return moveReport{}, to, err
	}
	out = moveReport{From: moveName(from), To: moveName(to), Checked: time.Now().UTC(), Counts: map[string]int{}, Rows: rows, Answers: []string{}}
	for _, r := range rows {
		out.Counts[r.State]++
	}
	out.Revision = ddi.MoveRevision(s.Provider.Scope, out.From, out.To, rows)
	err = s.DB.Do(ctx, false, func(t *store.Tx) error {
		list, e := t.Moves()
		if n := len(list); e == nil && n > 0 && list[n-1].From == out.From && list[n-1].To == out.To {
			if out.Move = &list[n-1]; out.Move.State == "withdrawn" {
				stays, out.Move = out.Move.Left(rows), nil
			}
		}
		return e
	})
	if err != nil {
		return out, to, errors.New("the history cannot be read")
	}
	defer func() {
		if len(stays) > 0 {
			out.Next = strings.TrimSpace("The withdrawal left these record sets at the new provider, because someone changed them after the copy: " + firstOf(stays) + ". Decide there what becomes of them. " + out.Next)
		}
	}()
	out.Left = out.Counts["missing"]
	open := out.Counts["different"] + out.Counts["review"]
	switch {
	case out.Left > 0 && out.Move != nil && out.Move.State == "approved":
		out.Next = "Copy the approved record sets."
	case out.Left > 0 && out.Move != nil && out.Move.State == "proposed" && out.Move.Revision == out.Revision:
		out.Next = "An approver reviews exactly this list."
	case out.Left > 0:
		out.Next = "Propose this move. Nothing is written before someone else approves it."
	}
	if out.Left > 0 {
		return out, to, nil
	}
	// Everything is there. Now ask the new servers, as clients will.
	var all []ddi.MoveSet
	for _, r := range rows {
		if r.State == "same" {
			all = append(all, ddi.MoveSet{Zone: r.Zone, Name: r.Name, Type: r.Type, TTL: r.TTL, Values: r.Values})
		}
	}
	if out.Answers, err = to.Answers(ctx, all, moveShown); err != nil {
		out.Answers, out.Next = []string{}, "The copy is complete, but "+err.Error()
		return out, to, nil
	}
	if out.Answers == nil {
		out.Answers = []string{}
	}
	signed, unknown := from.Signed(ctx, append([]string{from.Scope.Zone, from.Scope.Reverse}, to.MoreNames()...))
	out.Ready = open == 0 && len(out.Answers) == 0 && len(all) > 0 && len(unknown) == 0
	switch {
	case len(out.Answers) > 0:
		out.Next = "The new provider holds the records but answers some names differently. Check its servers before you go on."
	case open > 0:
		out.Next = "Settle the record sets marked different or review by hand, then check again."
	case len(unknown) > 0:
		out.Next = "The copy is complete, but the current provider did not tell whether these zones are signed: " + strings.TrimSuffix(firstOf(unknown), ".") + ". Compare again before anyone changes the delegation."
	default:
		out.Next = "Both providers hold the same records and the new one answers for them."
		if out.Counts["extra"] > 0 {
			out.Next = "The new provider holds every record of the current one and answers for them. It also has record sets that the current one lacks, so look at those first."
		}
		if len(signed) > 0 {
			out.Next += " Signed at the current provider: " + strings.TrimSuffix(firstOf(signed), ".") + ". If the parent zone has a DS record for that, remove it now and wait until its lifetime has passed. Otherwise every resolver that validates refuses the answers of the new provider."
		}
		out.Next += " Freeze changes, change the delegation or forwarding, and then configure this site for the new provider with the old one as its next provider."
	}
	return out, to, nil
}

func (s *Server) move(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if s.Move == nil {
		send(w, 404, "No move to another provider is configured for this site.")
		return
	}
	if r.Method == http.MethodGet {
		out, _, err := s.moveReport(ctx)
		if err != nil {
			send(w, 503, "Unable to compare the providers. "+err.Error())
			return
		}
		send(w, 200, out)
		return
	}
	var action, revision, reason string
	if !readInput(r.Body, fields{"Action": &action, "Revision": &revision, "Reason": &reason}) || !validRevision.MatchString(revision) || reason == "" || len(reason) > 500 {
		send(w, 400, "Supply Action, the exact Revision and a Reason of 1 to 500 bytes.")
		return
	}
	roles := map[string]string{"propose": "operator", "approve": "approver", "copy": "operator", "withdraw": "operator"}
	if roles[action] == "" {
		send(w, 400, "Action is propose, approve, copy or withdraw.")
		return
	}
	if u.Role != roles[action] {
		send(w, 403, "Your role cannot do this.")
		return
	}
	var problem string
	var err error
	switch action {
	case "propose", "approve":
		problem, err = s.agreeMove(ctx, action, revision, reason, u)
	default:
		problem, err = s.runMove(ctx, action == "copy", revision, reason, u)
	}
	if err != nil {
		send(w, 503, "Unable to complete this step. "+err.Error())
		return
	}
	if problem != "" {
		send(w, 409, problem)
		return
	}
	out, _, err := s.moveReport(ctx)
	if err != nil {
		send(w, 503, "The step is done, but the providers cannot be compared now. "+err.Error())
		return
	}
	send(w, 200, out)
}

// agreeMove stores the request or the approval of exactly the current list.
func (s *Server) agreeMove(ctx context.Context, action, revision, reason string, u User) (problem string, err error) {
	now, _, err := s.moveReport(ctx)
	if err != nil {
		return "", err
	}
	if now.Revision != revision {
		return "The providers changed since this list was made. Read it again.", nil
	}
	steps := ddi.MoveSteps(now.Rows)
	if len(steps) == 0 {
		return "There is nothing to copy.", nil
	}
	if len(steps) > ddi.MaxMoveSets {
		return "This move is too large to review as one list.", nil
	}
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		list, e := t.Moves()
		if e != nil {
			return e
		}
		var last *ddi.ZoneMove
		if n := len(list); n > 0 {
			last = &list[n-1]
		}
		if action == "propose" {
			if last != nil && last.Revision == revision && last.State != "withdrawn" {
				problem = "This move is already proposed."
				return nil
			}
			// A new list replaces an older approval. What was already created
			// stays known, so that it can still be withdrawn.
			return t.Append(u.ID, "move-proposed", rand.Text(), ddi.ZoneMove{Revision: revision, From: now.From, To: now.To, Reason: reason, Steps: steps})
		}
		switch {
		case last == nil || last.Revision != revision || last.State != "proposed":
			problem = "No such proposal is waiting."
		case same(last.Requester, u.ID):
			problem = "Another person must approve this move."
		default:
			return t.Append(u.ID, "move-approved", rand.Text(), map[string]string{"Revision": revision, "Reason": reason})
		}
		return nil
	})
	return problem, err
}

func refusedText(r provider.Refusal, copying bool) string {
	names := []string{}
	for _, k := range r.Keys {
		_, name, _ := strings.Cut(k, " ")
		names = append(names, name)
	}
	more := ""
	if len(names) > moveShown {
		names, more = names[:moveShown], " and others"
	}
	if !copying {
		return "Everything else was removed, but the new provider keeps " + strings.Join(names, ", ") + more + ". " + r.Reason + ". Correct that there and withdraw the move again."
	}
	return "Everything else was copied, but the new provider does not accept " + strings.Join(names, ", ") + more + ". " + r.Reason + ". Often the name it points to does not exist. Correct it at the current provider, or add it by hand, and compare again."
}

// runMove copies what an approved move still lacks, or takes back what it
// created. Every batch is recorded before it is sent.
func (s *Server) runMove(ctx context.Context, copying bool, revision, reason string, u User) (problem string, err error) {
	writer, err := s.Move.Writer(s.Provider)
	if err != nil {
		return "This site has no write grant for the new provider.", nil
	}
	lock, err := os.OpenFile(s.Move.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", errors.New("the lock file is not available")
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return "Another move is running.", nil
	}
	end := time.Now().Add(moveTime)
	note := s.notesAt(s.Move.Lock)
	var refused provider.Refusal
	for {
		_, _, rows, err := s.compare(ctx)
		if err != nil {
			return "", err
		}
		var m ddi.ZoneMove
		var next []ddi.MoveSet
		var stays []string
		var mark store.Mark
		err = s.DB.Do(ctx, true, func(t *store.Tx) error {
			list, e := t.Moves()
			if e != nil {
				return e
			}
			if why, e := note.older(t); e != nil || why != "" {
				problem = "This database does not hold the last step of a move made from here, so it was probably restored from a backup. Compare both providers and start a new move. " + "Remove " + note.path + " once that is done."
				return e
			}
			if len(list) == 0 || list[len(list)-1].Revision != revision {
				problem = "This is not the current move."
				return nil
			}
			m = list[len(list)-1]
			if copying {
				if m.State != "approved" && m.State != "staged" {
					problem = "This move is not approved."
					return nil
				}
				if hold, e := blocked(t, time.Now()); e != nil || hold != "" {
					problem = hold
					return e
				}
				if next, e = m.Remaining(rows); e != nil {
					problem = e.Error()
					return nil
				}
			} else {
				if m.State == "withdrawn" {
					problem = "This move was already withdrawn."
					return nil
				}
				all := ddi.Together(list)
				zones := []string{s.Provider.Scope.Zone, s.Provider.Scope.Reverse}
				for _, z := range s.Move.Zones {
					zones = append(zones, z.Name)
				}
				if lost := all.Beyond(zones); len(lost) > 0 {
					problem = "The site configuration does not name " + firstOf(lost) + " in Zones of Move any more, so nobody sees what this move created there. Add it again, and then withdraw the move."
					return nil
				}
				next, stays = all.Undo(rows)
			}
			next = slices.DeleteFunc(next, func(x ddi.MoveSet) bool { return slices.Contains(refused.Keys, x.Key()) })
			if len(next) == 0 && len(refused.Keys) > 0 {
				problem = refusedText(refused, copying)
				return nil
			}
			// One batch holds sets of one zone.
			for i := range next {
				if next[i].Zone != next[0].Zone || i == writer.MoveBatch() {
					next = next[:i]
					break
				}
			}
			if len(next) == 0 {
				if copying && m.State == "staged" {
					return nil
				}
				kind, body := "move-staged", map[string]any{"Revision": revision, "Reason": reason}
				if !copying {
					if kind = "move-withdrawn"; len(stays) > 0 {
						body["Stays"] = stays
					}
				}
				return t.Append(u.ID, kind, rand.Text(), body)
			}
			keys := []string{}
			for _, x := range next {
				keys = append(keys, x.Key())
			}
			if copying {
				e = t.Append(u.ID, "move-step", rand.Text(), map[string]any{"Revision": revision, "Keys": keys})
			} else {
				e = t.Append(u.ID, "move-remove", rand.Text(), map[string]any{"Revision": revision, "Keys": keys})
			}
			if e == nil {
				mark, e = t.Mark()
			}
			return e
		})
		if err != nil || problem != "" || len(next) == 0 {
			return problem, err
		}
		if note.write(mark) != nil {
			return noteFailed, nil
		}
		if copying {
			err = writer.CreateSets(ctx, next)
		} else {
			err = writer.RemoveSets(ctx, next)
		}
		var no provider.Refusal
		if errors.As(err, &no) && len(no.Keys) > 0 {
			// Go on with the others and name these at the end.
			refused = provider.Refusal{Keys: append(refused.Keys, no.Keys...), Reason: no.Reason}
			err = nil
		} else if errors.As(err, &no) {
			return "The new provider refused this step and stored nothing of it. " + no.Reason + ".", nil
		}
		if errors.Is(err, provider.ErrPrerequisite) {
			return "The new provider changed at this moment. Nothing was overwritten. Read the list again.", nil
		}
		if err != nil {
			return "The new provider gave no clear answer. Repeat this step. It checks what arrived first. " + err.Error(), nil
		}
		if time.Now().After(end) {
			return "", nil // The report shows how many sets are left.
		}
	}
}
