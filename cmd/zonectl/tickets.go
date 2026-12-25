// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

// One ticket follows each change, from the request to its end. The event history
// is the queue, as for webhooks, so an outage of the ticket system loses nothing
// and never delays a change. Each step becomes a note, in the order of the
// history. A ticket closes once its change has ended, whatever ended it.

// ticketSteps are the events that a ticket tells about. %s is the person.
var ticketSteps = map[string]string{
	"proposed":             "Asked for by %s.",
	"approved":             "Approved by %s.",
	"conflict":             "Stopped, because something else changed meanwhile.",
	"uncertain":            "A step ended without a clear answer. An operator repeats it.",
	"awaiting-observation": "Published by %s. A check from the device is due.",
	"verified":             "Verified from the device by %s.",
	"cancelled":            "Cancelled by %s.",
	"superseded":           "Ended by %s, because the services no longer hold this change.",
	"retire-proposed":      "Retirement asked for by %s.",
	"retire-approved":      "Retirement approved by %s.",
	"on-hold":              "Withdrawn by %s. The address stays on hold until its lease and all caches have ended.",
	"retired":              "Retired. The address is free again.",
	"record-proposed":      "Asked for by %s.",
	"record-approved":      "Approved by %s.",
	"record-refused":       "A server refused the change.",
	"record-published":     "Published by %s. Caches and devices can still hold older values.",
	"record-verified":      "Every server gives the approved answer.",
	"record-cancelled":     "Cancelled by %s.",
	"key-proposed":         "Asked for by %s.",
	"key-approved":         "Approved by %s.",
	"key-added":            "The DNS server made the new key.",
	"key-delegated":        "Every server of the parent zone has the DS record that this change needs.",
	"key-removed":          "The old keys are gone.",
	"key-stopping":         "%s stopped the change. It goes back to the state before.",
	"key-stopped":          "The zone is as it was before.",
	"key-verified":         "Every server and a validating resolver confirm the result.",
	"key-cancelled":        "Cancelled by %s.",
	"key-abandoned":        "%s gave the change up. Compare the keys with the parent zone.",
	"net-proposed":         "Asked for by %s.",
	"net-approved":         "Approved by %s. The network plan has the change.",
	"net-withdrawn":        "Withdrawn by %s.",
	"move-proposed":        "Asked for by %s.",
	"move-approved":        "Approved by %s.",
	"move-staged":          "The approved records are copied. Compare both providers in zonectl before anyone changes the delegation.",
	"move-withdrawn":       "Withdrawn by %s.",
}

// The name of a change starts with its kind, because people choose the IDs of
// each kind on their own. A device request has only its ID.
const (
	recordTicket = "record/"
	keyTicket    = "key/"
	netTicket    = "net/"
	moveTicket   = "move/"
	retirement   = "/retirement"
)

// ticketNote is what one event means for a ticket.
type ticketNote struct {
	Change      string
	Opens       bool
	Line        string // for everyone who follows the ticket
	Title, Text string // of a new ticket
}

// noteOf explains an event. It returns nothing for events without a ticket.
func noteOf(h *history, e store.Event) (n ticketNote, ok bool) {
	var b struct {
		ID, Reason, Answer, Zone, Kind, Ends string
		From, To, Retirement                 string
		Until                                *time.Time
		Sets                                 []ddi.SetChange
		Summary, Stays                       []string
		Plan                                 ddi.Plan
	}
	step, wanted := ticketSteps[e.Kind]
	if !wanted || json.Unmarshal(e.Body, &b) != nil {
		return n, false
	}
	// Some providers let people choose the name of their account, but never the
	// number behind it. So a ticket shows both, like the history.
	who := e.Actor
	if who == "system" {
		who = "zonectl"
	}
	n.Line = strings.ReplaceAll(step, "%s", who)
	n.Opens = strings.HasSuffix(e.Kind, "proposed")
	reason := b.Reason
	switch kind, _, _ := strings.Cut(e.Kind, "-"); kind {
	case "record":
		n.Change = recordTicket + strings.TrimSuffix(b.ID, ddi.EndMark)
		if b.Ends != "" {
			n.Line, n.Opens, reason = "The approved end begins. Every record goes back to its state before.", false, ""
		}
		var sets []string
		for _, s := range b.Sets {
			to := "removed"
			if s.After != nil {
				to = strings.Join(s.After.Values, ", ")
			}
			label := ddi.Readable(s.Name) + " " + s.Type
			if ddi.Setting(s.Type) && s.Type != ddi.PolicyType {
				label = s.Title()
			}
			sets = append(sets, label+": "+to)
		}
		if len(b.Sets) > 0 {
			n.Title = map[bool]string{false: "DNS records: ", true: "Settings: "}[ddi.Setting(b.Sets[0].Type)] + b.Sets[0].Title()
			if more := len(b.Sets) - 1; more > 0 {
				n.Title += fmt.Sprintf(" and %d more", more)
			}
		}
		if e.Kind == "record-cancelled" && len(b.Stays) > 0 {
			n.Line += " These were published already and stay: " + firstOf(b.Stays) + "."
		}
		if n.Text = strings.Join(sets, "\n"); b.Until != nil {
			n.Text += "\n\nEnds by itself at " + b.Until.UTC().Format(time.RFC3339) + "."
		}
	case "key":
		n.Change = keyTicket + b.ID
		n.Title = map[string]string{"sign": "Sign ", "roll": "Replace the signing key of ", "unsign": "End signing of "}[b.Kind] + strings.TrimSuffix(b.Zone, ".")
	case "net":
		n.Change, n.Title, n.Text = netTicket+b.ID, "Network change", strings.Join(b.Summary, "\n")
	case "move":
		// The rest of the name follows from the history.
		n.Change, n.Title = moveTicket, "Move DNS from "+b.From+" to "+b.To
		if e.Kind == "move-withdrawn" && len(b.Stays) > 0 {
			n.Line += " Someone changed these records after the copy, so they stay at the next DNS provider: " + firstOf(b.Stays) + "."
		} else if e.Kind == "move-withdrawn" {
			n.Line += " The next DNS provider holds none of the copied records any more."
		}
	default:
		p := b.Plan
		if n.Change, reason = p.ID, p.Reason; p.ID == "" {
			n.Change = b.ID
		}
		if e.Kind == "conflict" || e.Kind == "uncertain" {
			b.Answer = b.Reason
		}
		name := strings.TrimSuffix(p.Claim.Name, ".")
		n.Title = "Device " + name
		n.Text = fmt.Sprintf("Name %s\nAddress %s\nDevice %s\nOwner %s\nPlanned until %s", p.Claim.Name, p.Claim.Address, p.Claim.Device, p.Claim.Owner, p.RetireOn)
		if p.Retirement != nil || b.Retirement != "" {
			n.Change += retirement
			n.Title = "Retire device " + name
		}
	}
	if n.Opens && reason != "" {
		n.Line += " " + reason
	}
	if b.Answer != "" {
		n.Line += " Reason: " + b.Answer
	}
	place := " (" + h.place() + ")"
	n.Title = provider.Within(n.Title, max(40, provider.LongTitle-len([]rune(place)))) + place
	return n, n.Change != ""
}

// ticket is what zonectl remembers about a ticket.
type ticket struct {
	Change, Mark string
	provider.Ticket
}

// followTickets works through waiting events in order. It stores its place after
// each one that reached the ticket system, and then closes the tickets of ended
// changes.
func (s *Server) followTickets(ctx context.Context, x provider.Tickets, h *history) (sent int, err error) {
	var events []store.Event
	at, first := int64(0), false
	err = h.DB.Do(ctx, true, func(t *store.Tx) error {
		n, known, e := t.Delivered(x.Name)
		if e != nil {
			return e
		}
		if first = !known; first {
			// A new ticket system starts now. Old changes get no tickets.
			if n, e = t.LastSeq(); e != nil {
				return e
			}
			return t.Append("system", "delivered", rand.Text(), delivered(x.Name, n))
		}
		at = n
		events, e = t.After(at, webhookBatch)
		return e
	})
	if err != nil || first || len(events) == 0 && h.settled {
		return 0, err
	}
	h.settled = false
	for _, e := range events {
		told, err := s.followOne(ctx, x, h, e)
		if err != nil {
			return sent, err
		}
		if told {
			at = e.Seq
			sent++
		}
	}
	if n := len(events); n > 0 && events[n-1].Seq > at {
		at = events[n-1].Seq
		if err = h.DB.Do(ctx, true, func(t *store.Tx) error {
			return t.Append("system", "delivered", rand.Text(), delivered(x.Name, at))
		}); err != nil {
			return sent, err
		}
	}
	return sent, s.closeTickets(ctx, x, h, at)
}

func delivered(receiver string, seq int64) any {
	return map[string]any{"Webhook": receiver, "Seq": seq}
}

func (s *Server) followOne(ctx context.Context, x provider.Tickets, h *history, e store.Event) (bool, error) {
	n, ok := noteOf(h, e)
	if !ok {
		return false, nil
	}
	var known ticket
	var found bool
	if err := h.DB.Do(ctx, false, func(t *store.Tx) error {
		if n.Change == moveTicket {
			number, _, err := t.MoveNumber(e.Seq)
			if err != nil {
				return err
			}
			n.Change += strconv.Itoa(number)
		}
		var err error
		found, err = t.Ticket(x.Name, n.Change, &known)
		return err
	}); err != nil {
		return false, err
	}
	if !found && !n.Opens {
		return false, nil // The change began before the ticket system was connected.
	}
	talk, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var err error
	if found {
		err = s.orGiveUp(talk, x, h, known, tell(talk, x, known, n.Line))
	} else {
		known = ticket{Change: n.Change, Mark: "zonectl-" + ddi.Fingerprint([]any{h.DB.Scope, h.Plan, n.Change, e.Seq, e.Occurred.UTC()})[:20]}
		if known.Ticket, err = openTicket(talk, x, h, known, n); err == nil {
			// Nobody has touched this ticket yet. If it takes no note, the account
			// may not write any, and all steps wait until that is corrected.
			err = tell(talk, x, known, n.Line)
		}
	}
	if err != nil {
		return false, err
	}
	// The new ticket and the place in the history are stored together.
	return true, h.DB.Do(ctx, true, func(t *store.Tx) error {
		if !found {
			if err := t.Append("system", "ticket", "ticket/"+x.Name+"/"+n.Change, known); err != nil {
				return err
			}
		}
		return t.Append("system", "delivered", rand.Text(), delivered(x.Name, e.Seq))
	})
}

func openTicket(ctx context.Context, x provider.Tickets, h *history, new ticket, n ticketNote) (provider.Ticket, error) {
	// The answer to an earlier attempt can be lost.
	out, found, err := x.Find(ctx, new.Mark)
	if err != nil || found {
		return out, err
	}
	if out, err = x.Open(ctx, new.Mark, n.Title, strings.TrimSpace(n.Text+"\n\nzonectl "+n.Change)); !isRefused(err) {
		return out, err
	}
	// The words of this change can be the reason. A ticket without them shows
	// it. If that is refused too, the configuration is wrong, and all wait.
	return x.Open(ctx, new.Mark, "zonectl "+n.Change+" ("+h.place()+")", "The ticket system refused the full text. Look this change up in zonectl.")
}

func isRefused(err error) bool {
	var r provider.Refused
	return errors.As(err, &r)
}

// tell adds one line to a ticket. If its words are refused, it says only that.
func tell(ctx context.Context, x provider.Tickets, known ticket, line string) error {
	err := x.Note(ctx, known.Ticket, line)
	if isRefused(err) {
		err = x.Note(ctx, known.Ticket, "Another step is stored in zonectl. The ticket system refused its text.")
	}
	return err
}

// orGiveUp decides about a refusal by a ticket that took notes before. If the
// ticket system answers otherwise, somebody closed, locked or deleted this
// ticket, and the next ones must not wait. If not, the configuration is wrong,
// and nothing may get lost.
func (s *Server) orGiveUp(ctx context.Context, x provider.Tickets, h *history, known ticket, err error) error {
	if !isRefused(err) {
		return err
	}
	if _, _, broken := x.Find(ctx, known.Mark); broken != nil {
		return broken
	}
	slog.Warn("a ticket does not take a change any more", "site", h.place(), "ticket", known.Key, "problem", err.Error())
	return nil
}

// closeTickets closes the tickets of all changes that have ended, once every
// step so far is in them.
func (s *Server) closeTickets(ctx context.Context, x provider.Tickets, h *history, at int64) error {
	type ending struct {
		ticket
		why string
	}
	var ended []ending
	waiting := false
	if err := h.DB.Do(ctx, false, func(t *store.Tx) error {
		open, err := t.OpenTickets(x.Name)
		if err != nil {
			return err
		}
		list, names := make([]ticket, len(open)), make([]string, len(open))
		for i, raw := range open {
			if json.Unmarshal(raw, &list[i]) != nil {
				return errors.New("unreadable ticket")
			}
			names[i] = list[i].Change
		}
		over, err := endedChanges(t, names)
		if err != nil {
			return err
		}
		for _, x := range list {
			if why, ok := over[x.Change]; ok {
				ended = append(ended, ending{x, why})
			}
		}
		// Look for newer steps last. A step that was stored while this looked at
		// the changes must reach its ticket first.
		more, err := t.After(at, 1)
		waiting = len(more) > 0
		return err
	}); err != nil || waiting {
		return err
	}
	for _, e := range ended {
		talk, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := x.Close(talk, e.Ticket, e.why)
		if isRefused(err) {
			// Often somebody was faster.
			if done, problem := x.Closed(talk, e.Ticket); done || problem != nil {
				err = problem
			} else {
				slog.Warn("a ticket cannot be closed", "site", h.place(), "ticket", e.Key, "problem", err.Error())
				err = x.Note(talk, e.Ticket, strings.TrimSpace(e.why+" This change has ended, but the ticket system does not let zonectl close the ticket. Please close it."))
			}
		}
		err = s.orGiveUp(talk, x, h, e.ticket, err)
		cancel()
		if err != nil {
			return err
		}
		if err = h.DB.Do(ctx, true, func(t *store.Tx) error {
			return t.Append("system", "ticket-closed", "ticket-closed/"+x.Name+"/"+e.Change, map[string]string{"Change": e.Change})
		}); err != nil {
			return err
		}
	}
	h.settled = true
	return nil
}

// endedChanges tells which of these changes need nothing more, and what ended
// one if no step of its own did.
func endedChanges(t *store.Tx, names []string) (map[string]string, error) {
	has := func(kind string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, kind) })
	}
	out := map[string]string{}
	if has(recordTicket) {
		list, err := t.RecordChanges()
		if err != nil {
			return nil, err
		}
		for id, why := range ddi.Ended(list) {
			out[recordTicket+id] = why
		}
	}
	if has(keyTicket) {
		list, err := t.KeyChanges()
		if err != nil {
			return nil, err
		}
		for _, c := range list {
			if !c.Open() {
				out[keyTicket+c.ID] = ""
			}
		}
	}
	if has(netTicket) {
		_, list, err := t.Networks()
		if err != nil {
			return nil, err
		}
		for _, c := range list {
			if c.State != "proposed" {
				out[netTicket+c.ID] = ""
			}
		}
	}
	if has(moveTicket) {
		n, withdrawn, err := t.MoveNumber(math.MaxInt64)
		if err != nil {
			return nil, err
		}
		for i := 1; i < n || i == n && withdrawn; i++ {
			out[moveTicket+strconv.Itoa(i)] = ""
		}
	}
	var ids []string
	for _, n := range names {
		if id := strings.TrimSuffix(n, retirement); !strings.Contains(id, "/") {
			ids = append(ids, id)
		}
	}
	states, err := t.States(ids)
	for id, state := range states {
		if slices.Index(ddi.WorkStates, state) >= slices.Index(ddi.WorkStates, "verified") {
			out[id] = ""
		}
		if slices.Contains([]string{"retired", "cancelled", ddi.Superseded}, state) {
			out[id+retirement] = ""
		}
	}
	return out, err
}

// tickets runs apart from the site's request slots. A failing ticket system
// never delays a change.
func (s *Server) tickets(ctx context.Context) {
	x := *s.Tickets
	for _, h := range s.histories() {
		go keepTrying(ctx, slog.With("site", h.place(), "tickets", x.Name), "tickets are waiting", "tickets are up to date again", func() error {
			_, err := s.followTickets(ctx, x, h)
			return err
		})
	}
}
