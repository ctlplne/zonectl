// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"net/http"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// probeRole reports what it sees elsewhere and reads nothing.
const probeRole = "probe"

func (s *Server) sighting(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != probeRole {
		send(w, 403, "Only a probe token can report from another place.")
		return
	}
	var location, server, name, typ, status, values, observed string
	if !readInput(r.Body, fields{"Location": &location, "Server": &server, "Name": &name, "Type": &typ, "Status": &status, "Values": &values, "Observed": &observed}) {
		send(w, 400, "Supply Location, Server, Name, Type, Status, Values and Observed as strings.")
		return
	}
	now := time.Now()
	x, err := ddi.NewSighting(s.Provider.Scope, location, server, name, typ, status, values, observed, now)
	if err != nil {
		send(w, 400, err.Error())
		return
	}
	stored := false
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		list, e := t.Sightings([]string{x.Name})
		if e != nil {
			return e
		}
		for _, old := range list {
			if old.Sighting.Same(x) && old.By == u.ID && x.Observed.Sub(old.Observed) < ddi.SightingRepeat {
				return nil
			}
		}
		stored = true
		return t.Append(u.ID, "sighting", rand.Text(), x)
	})
	if err != nil {
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
		return
	}
	send(w, 200, map[string]bool{"Stored": stored})
}
