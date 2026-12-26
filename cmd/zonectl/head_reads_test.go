// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"zonectl/internal/store"
)

func TestConcurrentHeads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		a, b := &estateSite{Server: &Server{}}, &estateSite{Server: &Server{}}
		both := []*estateSite{a, b}
		var calls atomic.Int32
		var revision atomic.Int64
		revision.Store(1)
		hold := make(chan struct{})
		read := func(ctx context.Context, dbs []store.DB) ([]store.Head, error) {
			at := revision.Load()
			if calls.Add(1) == 1 {
				<-hold
			}
			return []store.Head{{Saved: at}}, nil
		}
		var q headReads
		request := func(ctx context.Context, sites []*estateSite) <-chan int64 {
			response := make(chan int64, 1)
			go func() {
				heads, err := q.read(ctx, sites, read)
				if errors.Is(err, context.Canceled) {
					response <- -1
					return
				}
				if err != nil || len(heads) != 1 {
					t.Errorf("read: %v %v", heads, err)
					response <- 0
					return
				}
				response <- heads[0].Saved
			}()
			return response
		}
		first := request(ctx, both)
		synctest.Wait()
		revision.Store(2)
		second := request(ctx, both)
		third := request(ctx, both)
		cancelCtx, cancel := context.WithCancel(ctx)
		skipped := request(cancelCtx, both)
		synctest.Wait()
		cancel()
		if <-skipped != -1 {
			t.Fatal("cancellation was ignored")
		}
		// Neither a smaller authorization nor the opposite order may queue behind us.
		if <-request(ctx, []*estateSite{b}) != 2 || <-request(ctx, []*estateSite{b, a}) != 2 || calls.Load() != 3 {
			t.Fatal("different sites shared a read or waiting readers ran early", calls.Load())
		}
		close(hold)
		if <-first != 1 || <-second != 2 || <-third != 2 || calls.Load() != 4 {
			t.Fatal("readers received a stale head or issued duplicate queries", calls.Load())
		}
		revision.Store(3)
		if <-request(ctx, both) != 3 || calls.Load() != 5 {
			t.Fatal("a completed read was reused")
		}
		synctest.Wait()
		if len(q.last) != 0 {
			t.Fatal("queue retained after completion")
		}
	})
}

func TestHeadReadAbandoned(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q headReads
		ctx, cancel := context.WithCancel(t.Context())
		var calls atomic.Int32
		blocked := func(ctx context.Context, dbs []store.DB) ([]store.Head, error) {
			calls.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		sites := []*estateSite{{Server: &Server{}}, {Server: &Server{}}}
		do := func() {
			if h, err := q.read(ctx, sites, blocked); h != nil || !errors.Is(err, context.Canceled) {
				t.Errorf("got %v, %v", h, err)
			}
		}
		go do()
		synctest.Wait()
		go do()
		synctest.Wait()
		cancel()
		synctest.Wait()
		if len(q.last) != 0 || calls.Load() != 1 {
			t.Fatal("abandoned reads still active", calls.Load())
		}
	})
}

func TestHeadFailureDoesNotReachNextReaders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var q headReads
		var calls atomic.Int32
		hold := make(chan struct{})
		fail := errors.New("database unavailable")
		db := func(ctx context.Context, dbs []store.DB) ([]store.Head, error) {
			if len(dbs) != 2 || dbs[0].Scope.Tenant != "a" || dbs[1].Scope.Tenant != "b" {
				t.Error("site order changed")
			}
			if calls.Add(1) == 1 {
				<-hold
				return nil, fail
			}
			return []store.Head{{Saved: 4}, {Saved: 7}}, nil
		}
		sites := []*estateSite{{Server: &Server{}}, {Server: &Server{}}}
		sites[0].DB.Scope.Tenant = "a"
		sites[1].DB.Scope.Tenant = "b"
		go func() {
			if h, err := q.read(t.Context(), sites, db); h != nil || !errors.Is(err, fail) {
				t.Errorf("database error lost: %v, %v", h, err)
			}
		}()
		synctest.Wait()
		for range 10 {
			go func() {
				h, err := q.read(t.Context(), sites, db)
				if err != nil || len(h) != 2 || h[0].Saved != 4 || h[1].Saved != 7 {
					t.Errorf("next reader got %v, %v", h, err)
				}
			}()
		}
		synctest.Wait()
		close(hold)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("expected one retry batch", calls.Load())
		}
	})
}
