// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// A database restored from a backup does not know the changes made after it.
// Before each provider write, this program notes the event that announced it in
// a file beside the writer lock. A database without that event is an older copy,
// and nothing may be written from it until a person has reconciled it.

const olderText = "This database does not hold the last change made from here, so it was probably restored from a backup. Nothing is written until an approver has compared it with the live services. Use Restored database in the console, or zonectl restore."

const noteFailed = "Nothing was written, because the note beside the lock file cannot be stored. Give this program a writable, lasting directory for Execution.Lock."

type notes struct{ path string }

// Sites on one server can share the lock, so each site has its own note.
func (s *Server) notesAt(lock string) notes {
	return notes{lock + "-" + ddi.Fingerprint(s.Provider.Scope)[:16]}
}

// seen is the note of a program that stands by, or that has just started. It has
// a file of its own, so it never replaces a newer note of the program that writes.
func (n notes) seen() notes { return notes{n.path + "-seen"} }

// write must succeed before the provider is called.
func (n notes) write(e store.Mark) error {
	next := n.path + ".next"
	file, err := os.OpenFile(next, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(file, "%s\n", e)
	if err == nil {
		err = file.Sync()
	}
	if e := file.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(next, n.path)
	}
	return err
}

func (n notes) read() (store.Mark, bool, error) {
	var m store.Mark
	raw, err := os.ReadFile(n.path)
	if errors.Is(err, fs.ErrNotExist) {
		return m, false, nil
	}
	if err != nil {
		return m, false, err
	}
	if c, err := fmt.Sscanf(string(raw), "%d %s\n", &m.Seq, &m.Request); err != nil || c != 2 {
		return m, false, errors.New("unreadable note of the last change")
	}
	return m, true, nil
}

// lost lists what was noted here and is not in this database.
func (n notes) lost(t *store.Tx) ([]string, error) {
	out := []string{}
	for _, x := range []notes{n, n.seen()} {
		m, ok, err := x.read()
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		known, err := t.Has(m)
		if err != nil {
			return nil, err
		}
		if !known {
			out = append(out, m.String())
		}
	}
	return out, nil
}

// older returns the reason to refuse every write, or an empty text.
func (n notes) older(t *store.Tx) (string, error) {
	lost, err := n.lost(t)
	if err != nil || len(lost) == 0 {
		return "", err
	}
	return olderText, nil
}

// remember notes the last change on this machine, whoever made it. If this
// program takes the site over later, it recognizes an older copy of the database
// too. A note that the database lacks stays, because it is the evidence.
func (s *Server) remember(ctx context.Context) error {
	if !s.Execution.Exclusive {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	n := s.notesAt(s.Execution.Lock)
	var last store.Mark
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		why, err := n.older(t)
		if err != nil || why != "" {
			return err
		}
		last, err = t.LastWrite()
		return err
	})
	if err != nil || last.Seq == 0 {
		return err
	}
	if m, ok, err := n.seen().read(); err != nil || ok && m == last {
		return err
	}
	return n.seen().write(last)
}

type restoreReport struct {
	Older bool // the database lacks the last change made from here
	Items []ddi.Restored
	// Unknown lists live reservations in the managed range that this history
	// does not know. They stay as they are and are never allocated.
	Unknown  []ddi.Assignment
	Revision string
}

func (s *Server) restored(ctx context.Context, t *store.Tx, n notes) (restoreReport, []store.Work, error) {
	out := restoreReport{Items: []ddi.Restored{}, Unknown: []ddi.Assignment{}}
	why, err := n.older(t)
	if err != nil {
		return out, nil, err
	}
	out.Older = why != ""
	list, err := t.List()
	if err != nil {
		return out, nil, err
	}
	known := map[string]bool{}
	var open []store.Work
	for _, w := range list {
		if w.State != "retired" && w.State != "cancelled" && w.State != ddi.Superseded {
			open = append(open, w)
			known[w.Plan.Claim.Device+" "+w.Plan.Claim.Address] = true
		}
	}
	snap := s.Provider.Collect(ctx, nil)
	now := time.Now()
	if !snap.Complete(now) {
		if why := snap.PeerProblem(now); why != "" {
			return out, nil, errApart{errors.New(why)}
		}
		return out, nil, errIncomplete
	}
	lo, hi, err := s.Delegated.Addresses(s.Provider.Scope, snap.Network.Pools)
	if err != nil {
		return out, nil, err
	}
	for _, r := range snap.Network.Reservations {
		ip, err := netip.ParseAddr(r.Address)
		if err == nil && !ip.Less(lo) && !hi.Less(ip) && !known[r.Device+" "+r.Address] {
			out.Unknown = append(out.Unknown, r)
		}
	}
	for _, w := range open {
		out.Items = append(out.Items, w.Plan.Reconcile(w.State, snap, now))
	}
	out.Revision = ddi.Fingerprint([]any{out.Older, out.Items, out.Unknown})
	return out, open, nil
}

var errIncomplete = errors.New("a service did not answer")

// errApart says why the two DHCP servers of a pair cannot be compared with the
// history.
type errApart struct{ error }

// restore shows how an older history differs from the live services. An
// approver accepts exactly what was shown, and writes may start again.
func (s *Server) restore(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if _, err := s.Provider.Writer(s.Execution); err != nil {
		send(w, 404, "This site is read-only, so nothing has to be reconciled.")
		return
	}
	var revision, reason string
	accept := r.Method == http.MethodPost
	if accept {
		if u.Role != "approver" {
			send(w, 403, "Only an approver can accept a restored database.")
			return
		}
		if !readInput(r.Body, fields{"Revision": &revision, "Reason": &reason}) || !validRevision.MatchString(revision) || strings.TrimSpace(reason) == "" || len(reason) > 500 {
			send(w, 400, "Supply the Revision that was shown and a Reason of 1 to 500 bytes.")
			return
		}
	}
	lock, err := os.OpenFile(s.Execution.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		send(w, 503, "Writer lock unavailable.")
		return
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		send(w, 409, "Another writer is active.")
		return
	}
	n := s.notesAt(s.Execution.Lock)
	var out restoreReport
	var lost []string
	var problem string
	var last store.Mark
	err = s.DB.Do(ctx, accept, func(t *store.Tx) error {
		var open []store.Work
		var e error
		if out, open, e = s.restored(ctx, t, n); e != nil || !accept {
			return e
		}
		if lost, e = n.lost(t); e != nil {
			return e
		}
		if out.Revision != revision {
			problem = "The comparison changed. Read it again before you accept it."
			return nil
		}
		for _, x := range out.Items {
			if x.Problem != "" {
				problem = x.Name + ": " + x.Problem + " Correct this at the services and compare again."
				return nil
			}
		}
		for i := range open {
			x := out.Items[i]
			if x.Next == x.State {
				continue
			}
			if x.Next == ddi.Superseded {
				e = t.Supersede(&open[i], u.ID, x.Why)
			} else {
				e = t.Transition(&open[i], u.ID, x.Next)
			}
			if e != nil {
				return e
			}
		}
		if e = t.Append(u.ID, "restore-accepted", rand.Text(), map[string]any{"Revision": revision, "Reason": reason, "Items": out.Items, "Unknown": out.Unknown, "Lost": lost}); e != nil {
			return e
		}
		last, e = t.Mark()
		return e
	})
	var apart errApart
	switch {
	case errors.As(err, &apart):
		send(w, 409, "Nothing can be reconciled before both DHCP servers agree. "+apart.Error()+" Correct this at the servers and compare again.")
		return
	case errors.Is(err, errIncomplete):
		send(w, 409, "DNS or DHCP did not answer completely, so nothing can be reconciled now.")
		return
	case err != nil:
		send(w, 503, "Unable to complete this operation. Check the database, the note beside the lock file and the scope.")
		return
	case problem != "":
		send(w, 409, problem)
		return
	}
	if accept {
		if err := n.write(last); err != nil {
			send(w, 503, "Accepted, but the note beside the lock file could not be written. Accept it again.")
			return
		}
		out.Older = false
	}
	send(w, 200, out)
}
