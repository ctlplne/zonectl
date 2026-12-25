// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"net/http"
	"os"
	"slices"
	"syscall"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// validatorRole publishes validation values under its grants and nothing else.
const validatorRole = "validator"

const challengeWait = 10 * time.Second

func (s *Server) challengeName(u User, host string, now time.Time) (ddi.ChallengeGrant, string, string) {
	problem := "No challenge grant covers this host."
	for _, g := range s.Challenges {
		name, err := g.Allows(u.ID, host, now)
		if err == nil {
			return g, name, ""
		}
		if g.User == u.ID {
			problem = err.Error()
		}
	}
	return ddi.ChallengeGrant{}, "", problem
}

// challenge adds or removes one value. The intent is stored before the write,
// so a repeated call with the same ID finishes an interrupted one.
func (s *Server) challenge(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if r.Method == http.MethodGet {
		var list []ddi.Challenge
		if err := s.DB.Do(ctx, false, func(t *store.Tx) error { var e error; list, e = t.Challenges(); return e }); err != nil {
			send(w, 503, "Unable to read validation values.")
			return
		}
		if u.Role == validatorRole {
			list = slices.DeleteFunc(list, func(c ddi.Challenge) bool { return c.By != u.ID })
		}
		send(w, 200, list)
		return
	}
	add := r.URL.Path == "/v1/challenge"
	// An operator can clean up a value that its owner left behind.
	if u.Role != validatorRole && !(u.Role == "operator" && !add) {
		send(w, 403, "Only an identity with a challenge grant can publish validation values.")
		return
	}
	var id, host, value string
	want := fields{"ID": &id}
	if add {
		want["Host"], want["Value"] = &host, &value
	}
	if !readInput(r.Body, want) || !validID.MatchString(id) || (add && !ddi.ValidChallenge(value)) {
		send(w, 400, "Supply an ID, and to publish also the Host and its 43-character Value.")
		return
	}
	writer, err := s.Provider.Writer(s.Execution)
	if err != nil {
		send(w, 403, "This site has no update grant.")
		return
	}
	lock, err := os.OpenFile(s.Execution.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		send(w, 503, "Writer lock unavailable.")
		return
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		send(w, 409, "Another writer is active. Try again.")
		return
	}
	now := time.Now()
	note := s.notesAt(s.Execution.Lock)
	var mark store.Mark
	var c ddi.Challenge
	var problem string
	code := 409
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		list, e := t.Challenges()
		if e != nil {
			return e
		}
		if problem, e = note.older(t); e != nil || problem != "" {
			return e
		}
		at := slices.IndexFunc(list, func(x ddi.Challenge) bool { return x.ID == id })
		if !add {
			if at < 0 || u.Role == validatorRole && list[at].By != u.ID {
				code, problem = 404, "No such validation value."
				return nil
			}
			c = list[at]
			if c.State == "removed" || c.State == "removing" {
				return nil
			}
			c.State = "removing"
			if e = t.Challenge(u.ID, "challenge-removing", c); e == nil {
				mark, e = t.Mark()
			}
			return e
		}
		grant, name, refused := s.challengeName(u, host, now)
		if refused != "" {
			code, problem = 403, refused
			return nil
		}
		if !grant.DuringFreeze {
			if problem, e = blocked(t, now); e != nil || problem != "" {
				return e
			}
		}
		if at >= 0 {
			c = list[at]
			if c.Name != name || c.Value != value || c.By != u.ID || c.State == "removed" || c.State == "removing" {
				problem = "This ID was used for another validation value."
			}
			return nil
		}
		// Two IDs for one value would let the first removal break the second.
		if slices.ContainsFunc(list, func(x ddi.Challenge) bool { return x.Name == name && x.Value == value && x.State != "removed" }) {
			problem = "Another validation already uses this value."
			return nil
		}
		c = ddi.Challenge{ID: id, Name: name, Value: value, By: u.ID, State: "pending"}
		if e = t.Challenge(u.ID, "challenge", c); e == nil {
			mark, e = t.Mark()
		}
		return e
	})
	if err != nil {
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
		return
	}
	if problem != "" {
		send(w, code, problem)
		return
	}
	if c.State == "removed" {
		send(w, 200, c)
		return
	}
	if mark.Seq != 0 && note.write(mark) != nil {
		send(w, 503, noteFailed)
		return
	}
	if err := writer.ChangeTXT(ctx, c.Name, c.Value, add); err != nil {
		send(w, 409, "The DNS change is uncertain. Send the same request again. "+err.Error()+".")
		return
	}
	// Report publication only once every authority serves it, or stops serving it.
	deadline := time.Now().Add(challengeWait)
	for {
		if all, none := s.Provider.SeesTXT(ctx, c.Name, c.Value); add && all || !add && none {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			send(w, 409, "The provider accepted the change but an authoritative server does not show it yet. Send the same request again.")
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	kind, state := "challenge-published", "published"
	if !add {
		kind, state = "challenge-removed", "removed"
	}
	if c.State != state {
		c.State = state
		if err := s.DB.Do(ctx, true, func(t *store.Tx) error { return t.Challenge(u.ID, kind, c) }); err != nil {
			send(w, 503, "The value changed but could not be recorded. Send the same request again.")
			return
		}
	}
	send(w, 200, c)
}
