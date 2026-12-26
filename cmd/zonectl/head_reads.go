// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"slices"
	"sync"

	"zonectl/internal/store"
)

// Dashboard readers often ask for the same set of sites concurrently. Only
// readers waiting for a query that has not started yet may share its result.
// Each read still checks PostgreSQL, including the role and scope of every site.
type headReads struct {
	mu   sync.Mutex
	last map[[maxSites]*estateSite]*headRead
}

type headRead struct {
	done    chan struct{}
	started bool
	readers []context.Context
	cancel  context.CancelFunc
	heads   []store.Head
	err     error
}

type fetchHeads func(context.Context, []store.DB) ([]store.Head, error)

func (q *headReads) read(ctx context.Context, sites []*estateSite, fetch fetchHeads) ([]store.Head, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// An Estate has at most maxSites distinct, immutable site objects. Require
	// identical authorization and order. No user-specific output is shared.
	var key [maxSites]*estateSite
	copy(key[:len(sites)], sites)
	q.mu.Lock()
	if q.last == nil {
		q.last = make(map[[maxSites]*estateSite]*headRead)
	}
	b := q.last[key]
	if b == nil || b.started {
		var prior <-chan struct{}
		if b != nil {
			prior = b.done
		}
		b = &headRead{done: make(chan struct{})}
		q.last[key] = b
		go q.run(key, len(sites), prior, b, fetch)
	}
	slot := len(b.readers)
	b.readers = append(b.readers, ctx)
	q.mu.Unlock()
	select {
	case <-b.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return b.heads, b.err
	case <-ctx.Done():
		q.mu.Lock()
		b.readers[slot] = nil
		if b.cancel != nil && !b.wanted() {
			b.cancel()
		}
		q.mu.Unlock()
		return nil, ctx.Err()
	}
}

// Cancellation can reach a waiter before it gets a turn to leave the queue.
// Check the contexts themselves under the queue lock before issuing a query.
func (b *headRead) wanted() bool {
	return slices.ContainsFunc(b.readers, func(ctx context.Context) bool { return ctx != nil && ctx.Err() == nil })
}

func (q *headReads) run(key [maxSites]*estateSite, n int, prior <-chan struct{}, b *headRead, fetch fetchHeads) {
	if prior != nil {
		<-prior
	}
	q.mu.Lock()
	b.started = true
	if b.wanted() {
		ctx, cancel := context.WithTimeout(context.Background(), overviewTimeout)
		b.cancel = cancel
		q.mu.Unlock()
		dbs := make([]store.DB, n)
		for i, site := range key[:n] {
			dbs[i] = site.DB
		}
		b.heads, b.err = fetch(ctx, dbs)
		cancel()
		q.mu.Lock()
	}
	if q.last[key] == b {
		delete(q.last, key)
	}
	close(b.done)
	q.mu.Unlock()
}
