// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// savedEntry is the decoded last observation of one site. Stored events never
// change, so a copy is valid for its event number. The number itself is read
// under row-level security each time, which keeps the cache current and scoped.
type savedEntry struct {
	seq  int64
	snap *ddi.Snapshot
	// Facts about the observation at the time it was made.
	observed               time.Time
	findings, pool, leased int
	complete               bool
}

// workEntry is the brief list of all changes. Every change to the list stores an
// event, so the list is valid for the number of the last such event.
type workEntry struct {
	seq    int64
	jobs   []store.Work
	states map[string]int
}

// siteCache lives behind a pointer so that a Server value can be copied.
type siteCache struct {
	saved   atomic.Pointer[savedEntry]
	work    atomic.Pointer[workEntry]
	entries atomic.Pointer[entriesEntry]
	list    atomic.Pointer[listEntry]
	use     atomic.Pointer[useEntry]
	known   atomic.Pointer[useEntry]
	// records holds the open record and key changes.
	records atomic.Pointer[recordEntry]
	// networks is set only at the site that looks after the network plan.
	networks atomic.Pointer[netState]
}

// recordEntry lists the open record and key changes, valid for the number of
// their last event.
type recordEntry struct {
	seq       int64
	open      []ddi.RecordChange
	temporary []ddi.RecordChange // live changes with an approved end
	keys      []ddi.KeyChange
}

// recordsAt returns the open record and key changes. A fresh head that names
// their last event saves the way to the database.
func (s *Server) recordsAt(ctx context.Context, h *store.Head) (open *recordEntry, err error) {
	if h != nil && s.cache != nil {
		if h.Records == 0 {
			return &recordEntry{}, nil
		}
		if c := s.cache.records.Load(); c != nil && c.seq == h.Records {
			return c, nil
		}
	}
	err = s.DB.Do(ctx, false, func(t *store.Tx) (e error) { open, e = s.openRecords(t); return e })
	return open, err
}

func (s *Server) openRecords(t *store.Tx) (*recordEntry, error) {
	seq, err := t.RecordSeq()
	if err != nil || seq == 0 {
		return &recordEntry{}, err
	}
	if s.cache != nil {
		if c := s.cache.records.Load(); c != nil && c.seq == seq {
			return c, nil
		}
	}
	all, err := t.RecordChanges()
	if err != nil {
		return nil, err
	}
	keys, err := t.KeyChanges()
	if err != nil {
		return nil, err
	}
	e := &recordEntry{seq: seq, temporary: ddi.Temporary(all)}
	for _, c := range keys {
		if c.Open() {
			e.keys = append(e.keys, c)
		}
	}
	for _, c := range all {
		if !c.Closed() {
			e.open = append(e.open, c)
		}
	}
	if s.cache != nil {
		s.cache.records.Store(e)
	}
	return e, nil
}

// listEntry is the complete change list as sent to clients.
type listEntry struct {
	seq int64
	raw json.RawMessage
}

// allChanges returns every change of this site, already encoded.
func (s *Server) allChanges(t *store.Tx) (json.RawMessage, error) {
	seq, err := t.WorkSeq()
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		if c := s.cache.list.Load(); c != nil && c.seq == seq {
			return c.raw, nil
		}
	}
	jobs, err := t.List()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(jobs)
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		s.cache.list.Store(&listEntry{seq, raw})
	}
	return raw, nil
}

// entriesEntry is the searchable list built from one observation and work list.
type entriesEntry struct {
	saved, work int64
	built       time.Time
	all         []inventoryEntry
}

const entriesAge = 5 * time.Second

// lastSaved returns the last saved observation for reading only. Callers must
// not change it. It returns nil if nothing was saved.
func (s *Server) lastSaved(t *store.Tx) (*savedEntry, error) {
	seq, err := t.LatestSeq("refresh")
	if err != nil || seq == 0 {
		return nil, err
	}
	if s.cache != nil {
		if c := s.cache.saved.Load(); c != nil && c.seq == seq {
			return c, nil
		}
	}
	e := &savedEntry{seq: seq, snap: new(ddi.Snapshot)}
	if err := t.EventBody(seq, e.snap); err != nil {
		return nil, err
	}
	if len(e.snap.Sources) > 0 {
		// Judge findings at the time of the observation. Age is shown separately.
		at := e.snap.Read()
		e.observed = at
		e.findings, e.complete = len(e.snap.Findings(at)), e.snap.Complete(at)
		e.pool, e.leased = e.snap.Network.PoolUse(at)
	}
	if s.cache != nil {
		s.cache.saved.Store(e)
	}
	return e, nil
}

// work returns the brief list of changes for reading only.
func (s *Server) work(t *store.Tx) (*workEntry, error) {
	seq, err := t.WorkSeq()
	if err != nil {
		return nil, err
	}
	if s.cache != nil {
		if c := s.cache.work.Load(); c != nil && c.seq == seq {
			return c, nil
		}
	}
	e := &workEntry{seq: seq, states: map[string]int{}}
	if e.jobs, err = t.Brief(); err != nil {
		return nil, err
	}
	for _, j := range e.jobs {
		e.states[j.State]++
	}
	// A change between the two queries would pair a newer list with an older
	// number. The next read then sees the newer number and loads it again.
	if s.cache != nil {
		s.cache.work.Store(e)
	}
	return e, nil
}

// current returns cached data that a fresh head confirms, or nil. Nothing else
// is needed from the database then.
func (s *Server) current(h *store.Head) (*savedEntry, *workEntry, bool) {
	if h == nil || s.cache == nil {
		return nil, nil, false
	}
	saved, work := s.cache.saved.Load(), s.cache.work.Load()
	if h.Saved == 0 {
		saved = nil
	} else if saved == nil || saved.seq != h.Saved {
		return nil, nil, false
	}
	if work == nil || work.seq != h.Work {
		return nil, nil, false
	}
	return saved, work, true
}
