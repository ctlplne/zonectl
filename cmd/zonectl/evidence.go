// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"zonectl/internal/store"
)

func (s *Server) evidence(ctx context.Context, id string) ([]store.Event, error) {
	var events []store.Event
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		if _, e := t.Work(id); e != nil {
			return e
		}
		var e error
		events, e = t.Evidence(id)
		return e
	})
	return events, err
}
