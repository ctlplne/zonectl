// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// MaxBulk keeps one batch small enough to review.
const MaxBulk = 100

// Template fills the parts of a request that repeat.
type Template struct {
	Name, Owner, Reason string
	Days                int // until the retirement date
}

func (t Template) Validate() error {
	if strings.TrimSpace(t.Name) == "" || len(t.Name) > 60 || strings.TrimSpace(t.Owner) == "" || strings.TrimSpace(t.Reason) == "" || t.Days < 1 || t.Days > 3650 {
		return errors.New("a template needs a name, owner, reason and 1 to 3650 days")
	}
	return nil
}

// BulkRow is one device of a batch.
type BulkRow struct {
	ID, Name, Device, Address string
	State, Revision, Problem  string
}

// BulkID numbers the devices of a batch.
func BulkID(batch string, n int) string { return fmt.Sprintf("%s-%03d", batch, n+1) }

// BulkRequests reads the devices of a batch.
func BulkRequests(text string) ([]Request, error) {
	src := csv.NewReader(strings.NewReader(text))
	head, err := src.Read()
	if err != nil || !slices.Equal(head, []string{"name", "device", "owner", "reason", "retire_on"}) {
		return nil, errors.New("expected header name,device,owner,reason,retire_on")
	}
	var out []Request
	for line := 2; ; line++ {
		f, err := src.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("CSV record %d is malformed", line)
		}
		if len(out) == MaxBulk {
			return nil, fmt.Errorf("one batch holds up to %d devices", MaxBulk)
		}
		out = append(out, Request{Name: f[0], Device: f[1], Owner: f[2], Reason: f[3], RetireOn: f[4]})
	}
	if len(out) == 0 {
		return nil, errors.New("the batch is empty")
	}
	return out, nil
}

// ProposeAll plans a batch against one observation. Each device sees the
// addresses, names and identifiers that the earlier ones take. ok is false if
// any device has a problem.
func ProposeAll(s Snapshot, delegated Range, existing []Assignment, list []Request, actor, batch string, now time.Time) (plans []Plan, rows []BulkRow, ok bool) {
	taken := slices.Clone(existing)
	ok = true
	for i, r := range list {
		id := BulkID(batch, i)
		row := BulkRow{ID: id, Name: r.Name, Device: r.Device}
		p, err := Propose(s, delegated, taken, r, actor, id, now)
		if err != nil {
			row.Problem, ok = err.Error(), false
		} else {
			row.Name, row.Device, row.Address = p.Claim.Name, p.Claim.Device, p.Claim.Address
			plans, taken = append(plans, p), append(taken, p.Claim)
		}
		rows = append(rows, row)
	}
	return plans, rows, ok
}

// BulkRevision covers the exact revision of every device in a batch.
func BulkRevision(rows []BulkRow) string {
	list := [][2]string{}
	for _, r := range rows {
		list = append(list, [2]string{r.ID, r.Revision})
	}
	return Fingerprint(list)
}
