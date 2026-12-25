// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"slices"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
)

// RecordChanges rebuilds every record change of a site, oldest first.
func (t *Tx) RecordChanges() ([]ddi.RecordChange, error) {
	rows, err := t.Query(t.ctx, byKind, ddi.RecordEvents)
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
	if err != nil {
		return nil, err
	}
	return ddi.RecordHistory(events)
}

var requestEvents = append(slices.Clone(ddi.RecordEvents), ddi.KeyEvents...)

// RecordSeq returns the number of the last event of any record or key change,
// or 0.
func (t *Tx) RecordSeq() (int64, error) {
	var n int64
	err := t.QueryRow(t.ctx, workSeq, requestEvents).Scan(&n)
	return n, err
}
