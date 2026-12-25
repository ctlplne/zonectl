// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"zonectl/internal/store"
)

// needsSite lists the operations that read or change the site's own servers.
// Management forwards them for a remote site and answers all others itself.
var needsSite = []string{
	"POST /v1/preview", "POST /v1/refresh", "GET /v1/plan", "POST /v1/plan", "POST /v1/capacity", "GET /v1/device", "GET /v1/export",
	"GET /v1/views", "GET /v1/validation", "GET /v1/dhcp6", "POST /v1/delegation",
	"POST /v1/request", "POST /v1/approve", "POST /v1/apply", "POST /v1/observe", "POST /v1/retire", "POST /v1/review", "POST /v1/withdraw", "POST /v1/release",
	"POST /v1/challenge", "POST /v1/unchallenge", "GET /v1/move", "POST /v1/move", "POST /v1/bulk", "GET /v1/restore", "POST /v1/restore",
	"GET /v1/records", "POST /v1/records", "GET /v1/signing", "POST /v1/signing", "GET /v1/explain", "POST /v1/forget",
}

const (
	forwardWait = 40 * time.Second // how long a person waits for the site
	jobTime     = 45 * time.Second // how long a worker may take
	renewEvery  = 8 * time.Second
	// A worker stops this long before its lease ends, so a slow provider call
	// is cancelled before another worker can start.
	leaseMargin = 6 * time.Second
)

// maxAnswer limits what goes through the database. It is smaller in tests.
var maxAnswer = 32 << 20

// notAtSite is what a worker answers to an operation that it does not know.
// Workers of every release use these words, so management can recognize an older
// one. Do not change them.
const notAtSite = `"This operation does not run at the site."` + "\n"

// forward queues one operation for the site's worker and waits for its answer.
func (s *Server) forward(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		send(w, 400, "The request is too large.")
		return
	}
	job := store.Job{ID: rand.Text(), Actor: u.ID, Role: u.Role, Method: r.Method, Target: r.URL.RequestURI(), Body: body}
	present := false
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		var e error
		if present, e = t.Worker(); e != nil || !present {
			return e
		}
		return t.Submit(job, forwardWait)
	})
	switch {
	case errors.Is(err, store.ErrFull):
		send(w, 503, "Too many operations wait for this site. Try again later.")
		return
	case err != nil:
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
		return
	case !present:
		send(w, 503, "The worker of this site is not connected. Nothing was changed. DNS and DHCP at the site do not depend on it.")
		return
	}
	limit := time.NewTimer(forwardWait)
	defer limit.Stop()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		var code int
		var reply []byte
		if err := s.DB.Do(ctx, false, func(t *store.Tx) (e error) { code, reply, _, e = t.Outcome(job.ID); return e }); err == nil && code != 0 {
			s.DB.Do(ctx, true, func(t *store.Tx) error { return t.Forget(job.ID) })
			if code == 400 && string(reply) == notAtSite {
				send(w, 409, "The worker of this site is older than management and does not know this operation. Nothing was changed. Update the worker.")
				return
			}
			if code == 200 && len(reply) == 0 {
				// That is how older workers send an answer that is too large for them.
				send(w, 503, "The site carried this out, but its answer is larger than its worker can send. The worker is older than management. Update it.")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			w.Write(reply)
			return
		}
		select {
		case <-tick.C:
			continue
		case <-ctx.Done():
		case <-limit.C:
		}
		break
	}
	// The person may have left. Take the job back if nobody started it.
	last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	removed := false
	err = s.DB.Do(last, true, func(t *store.Tx) (e error) { removed, e = t.Withdraw(job.ID); return e })
	if err == nil && removed {
		send(w, 503, "The worker of this site did not start this operation. Nothing was changed.")
		return
	}
	send(w, 504, "The worker of this site did not finish in time. Check the state of the change before you repeat it.")
}

// forwardExport joins what the worker reads at its site with the history, which
// management has in its own database. A history grows with every saved observation,
// and at some time it is larger than any answer of a worker.
func (s *Server) forwardExport(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if r.URL.Query().Get("history") == "no" {
		s.forward(ctx, w, r, u)
		return
	}
	ask := r.Clone(ctx)
	ask.URL.RawQuery = "history=no"
	a := &answer{header: http.Header{}}
	s.forward(ctx, a, ask, u)
	if a.code != 200 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.code)
		w.Write(a.body.Bytes())
		return
	}
	var parts map[string]json.RawMessage
	if json.Unmarshal(a.body.Bytes(), &parts) != nil {
		send(w, 503, "The worker of this site sent no usable export. Look at its log.")
		return
	}
	s.sendExport(r.Context(), w, parts)
}

// answer keeps a handler's reply so that it can be stored.
type answer struct {
	header http.Header
	code   int
	body   bytes.Buffer
	large  bool // it does not fit
}

func (a *answer) Header() http.Header { return a.header }
func (a *answer) WriteHeader(code int) {
	if a.code == 0 {
		a.code = code
	}
}
func (a *answer) Write(b []byte) (int, error) {
	a.WriteHeader(200)
	if a.body.Len()+len(b) > maxAnswer {
		a.large = true
		return 0, errors.New("answer too large")
	}
	return a.body.Write(b)
}

// perform runs one job through the same handlers and role checks as a direct
// request.
func (s *Server) perform(ctx context.Context, j store.Job) (int, []byte) {
	ctx, cancel := context.WithTimeout(ctx, jobTime)
	defer cancel()
	target, err := url.ParseRequestURI(j.Target)
	if err != nil || !slices.Contains(needsSite, j.Method+" "+target.Path) {
		return 400, []byte(notAtSite)
	}
	r, err := http.NewRequestWithContext(ctx, j.Method, "http://"+endpoint+j.Target, bytes.NewReader(j.Body))
	if err != nil {
		return 400, []byte(`"Invalid operation."` + "\n")
	}
	a := &answer{header: http.Header{}}
	s.dispatch(a, r, User{ID: j.Actor, Role: j.Role})
	if a.large {
		return 503, []byte(`"The site carried this out, but its answer is larger than a worker can send."` + "\n")
	}
	if a.code == 0 {
		a.code = 503
	}
	return a.code, a.body.Bytes()
}

// hold keeps the lease of one site and works for it until the lease is lost or
// the program ends.
func (s *Server) hold(ctx context.Context, holder string, tick time.Duration) error {
	asked := time.Now()
	lease, err := s.DB.Acquire(ctx, holder)
	if err != nil {
		return err
	}
	site := *s
	site.Remote = false
	site.DB.Lease = lease
	log := slog.With("site", s.Provider.Scope.Site, "fence", lease.Fence)
	log.Info("site worker started")
	work, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	// The deadline counts from before the request, by this machine's clock. It
	// is never later than the database's own.
	expire := time.AfterFunc(time.Until(asked.Add(store.LeaseTime-leaseMargin)), func() { stop(store.ErrFenced) })
	defer expire.Stop()

	slots := make(chan struct{}, siteSlots)
	var running sync.WaitGroup
	if site.Execution.Exclusive {
		running.Go(func() { site.scheduler(work, slots, scheduleEvery) })
		running.Go(func() { site.recordWatch(work, slots, recordTick) })
	}
	running.Go(func() { site.domainWatch(work, slots, domainTick) })
	running.Go(func() { site.keyWatch(work, slots, keyTick) })
	if site.Watch != nil {
		running.Go(func() { site.watch(work, slots, watchTick) })
	}
	running.Go(func() {
		wait := time.NewTicker(tick)
		defer wait.Stop()
		for {
			select {
			case <-work.Done():
				return
			case slots <- struct{}{}:
			}
			var job store.Job
			var ok bool
			err := site.DB.Do(work, true, func(t *store.Tx) (e error) { job, ok, e = t.Take(lease.Fence); return e })
			if errors.Is(err, store.ErrFenced) {
				stop(err)
			}
			if err == nil && ok {
				running.Go(func() {
					defer func() { <-slots }()
					start := time.Now()
					code, reply := site.perform(work, job)
					// A fenced worker cannot store an answer. The next one repeats the job.
					// A large answer needs time on a slow line.
					done, cancel := context.WithTimeout(context.WithoutCancel(work), 5*time.Second+time.Duration(len(reply)>>20)*time.Second)
					defer cancel()
					err := site.DB.Do(done, true, func(t *store.Tx) error { return t.Finish(job.ID, lease.Fence, code, reply) })
					target, _ := url.ParseRequestURI(job.Target)
					log.Info("site operation", "method", job.Method, "path", target.Path, "status", code, "ms", time.Since(start).Milliseconds(), "user", job.Actor, "stored", err == nil)
				})
				continue
			}
			<-slots
			select {
			case <-work.Done():
				return
			case <-wait.C:
			}
		}
	})
	renew := time.NewTicker(renewEvery)
	defer renew.Stop()
	for work.Err() == nil {
		select {
		case <-work.Done():
		case <-renew.C:
			asked := time.Now()
			attempt, cancel := context.WithTimeout(work, renewEvery)
			next, err := s.DB.Acquire(attempt, holder)
			cancel()
			switch {
			case errors.Is(err, store.ErrFenced) || err == nil && next.Fence != lease.Fence:
				stop(store.ErrFenced)
			case err == nil:
				expire.Reset(time.Until(asked.Add(store.LeaseTime - leaseMargin)))
			default:
				log.Warn("the lease could not be renewed", "problem", "database unavailable")
			}
		}
	}
	running.Wait()
	cause := context.Cause(work)
	if ctx.Err() != nil {
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		site.DB.Give(end)
	}
	log.Info("site worker stopped", "problem", cause.Error())
	return cause
}

// keep waits for the lease of a site and takes over whenever it is free.
func (s *Server) keep(ctx context.Context, holder string, tick time.Duration) {
	waiting, unsure := false, false
	for ctx.Err() == nil {
		note := s.remember(ctx)
		if note != nil && !unsure && ctx.Err() == nil {
			slog.Warn("the last change cannot be noted here, so a restored database might not be recognized after a takeover", "site", s.Provider.Scope.Site, "problem", note.Error())
		}
		unsure = note != nil
		err := s.hold(ctx, holder, tick)
		if err != nil && ctx.Err() == nil && !waiting {
			slog.Info("standing by", "site", s.Provider.Scope.Site, "reason", err.Error())
		}
		waiting = err != nil
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}
}

// runWorker serves sites that have their own DNS and DHCP servers next to this
// program. It opens no port. Management elsewhere reaches it only through the
// database.
func runWorker(paths []string) error {
	jsonLog()
	servers, err := loadServers(paths, true)
	if err != nil {
		return err
	}
	if _, err = newEstate(servers); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	pool, err := openPool(ctx, siteSlots*len(servers)+2)
	if err != nil {
		return err
	}
	defer pool.Close()
	host, _ := os.Hostname()
	holder := fmt.Sprintf("%s/%d/%s", host, os.Getpid(), rand.Text()[:8])
	var all sync.WaitGroup
	for _, s := range servers {
		s.DB = store.DB{Scope: s.Provider.Scope, Pool: pool}
		err := s.DB.Do(ctx, false, func(t *store.Tx) error { _, e := t.Worker(); return e })
		if err == nil {
			err = s.DB.Registered(ctx)
		}
		if err != nil {
			return fmt.Errorf("site %s: %w", s.Provider.Scope.Site, databaseProblem(err))
		}
		all.Go(func() { s.keep(ctx, holder, time.Second) })
	}
	warnOutdated(ctx, servers[0].DB)
	slog.Info("worker ready", "sites", len(servers), "holder", holder)
	all.Wait()
	return nil
}
