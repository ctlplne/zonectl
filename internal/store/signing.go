// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
)

// KeyChanges rebuilds every key change of a site, oldest first.
func (t *Tx) KeyChanges() ([]ddi.KeyChange, error) {
	rows, err := t.Query(t.ctx, byKind, ddi.KeyEvents)
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
	if err != nil {
		return nil, err
	}
	return ddi.KeyHistory(events)
}
