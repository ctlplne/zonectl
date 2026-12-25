// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
)

const (
	// LeaseTime is how long a worker owns a site without renewing.
	LeaseTime = 30 * time.Second
	maxJobs   = 100
	keepJobs  = "10 minutes"
)

var (
	// ErrFenced means that another worker took over the site.
	ErrFenced = errors.New("another worker holds this site")
	ErrFull   = errors.New("too many operations wait for this site")
)

// Lease identifies the one worker that may act for a site. Fence rises with
// every change of the holder and never repeats.
type Lease struct {
	Holder string
	Fence  int64
}

// Job is one operation that needs the site's own DNS and DHCP servers.
type Job struct {
	ID, Actor, Role, Method, Target string
	Body                            []byte
}

// Acquire takes a free or expired site, or renews one already held.
func (db DB) Acquire(ctx context.Context, holder string) (Lease, error) {
	out := Lease{Holder: holder}
	db.Lease = Lease{}
	err := db.Do(ctx, true, func(t *Tx) error {
		err := t.QueryRow(ctx, `INSERT INTO zonectl.site_lease AS l (tenant,scope,holder,fence,until)
 VALUES ($1,$2,$3,1,clock_timestamp()+$4*interval '1 second')
 ON CONFLICT (tenant,scope,subnet_id) DO UPDATE SET holder=$3, until=excluded.until,
  fence=l.fence+CASE WHEN l.holder=$3 AND l.until>clock_timestamp() THEN 0 ELSE 1 END
 WHERE l.holder=$3 OR l.until<=clock_timestamp() RETURNING fence`, t.Tenant, t.Key, holder, LeaseTime.Seconds()).Scan(&out.Fence)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrFenced
		}
		return err
	})
	return out, err
}

// Give ends a lease early, so a replacement need not wait.
func (db DB) Give(ctx context.Context) error {
	return db.Do(ctx, true, func(t *Tx) error {
		_, err := t.Exec(ctx, "UPDATE zonectl.site_lease SET until=clock_timestamp() WHERE holder=$1 AND fence=$2", db.Lease.Holder, db.Lease.Fence)
		return err
	})
}

const workerSeen = "SELECT coalesce((SELECT until>clock_timestamp() FROM zonectl.site_lease),false)"

// Worker reports whether a worker holds this site now.
func (t *Tx) Worker() (ok bool, err error) {
	err = t.QueryRow(t.ctx, workerSeen).Scan(&ok)
	return ok, err
}

// Alone fails if a worker holds a site that this program manages directly.
func (db DB) Alone(ctx context.Context) error {
	if !db.Leases || db.Lease.Fence != 0 {
		return nil
	}
	return db.Do(ctx, false, func(t *Tx) error {
		held, err := t.Worker()
		if err == nil && held {
			return ErrFenced
		}
		return err
	})
}

// Submit queues one job. It expires by itself, so nothing runs long after the
// person who asked for it has left.
func (t *Tx) Submit(j Job, wait time.Duration) error {
	if _, err := t.Exec(t.ctx, "DELETE FROM zonectl.jobs WHERE expires<clock_timestamp()-$1::interval", keepJobs); err != nil {
		return err
	}
	var open int
	if err := t.QueryRow(t.ctx, "SELECT count(*) FROM zonectl.jobs WHERE code IS NULL AND expires>clock_timestamp()").Scan(&open); err != nil {
		return err
	}
	if open >= maxJobs {
		return ErrFull
	}
	_, err := t.Exec(t.ctx, `INSERT INTO zonectl.jobs (tenant,scope,id,actor,role,method,target,body,expires)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp()+$9*interval '1 second')`, t.Tenant, t.Key, j.ID, j.Actor, j.Role, j.Method, j.Target, j.Body, wait.Seconds())
	return err
}

// Take claims the oldest waiting job. A job of an earlier holder that never
// finished is given out again, because every operation re-reads live state.
func (t *Tx) Take(fence int64) (j Job, ok bool, err error) {
	err = t.QueryRow(t.ctx, `UPDATE zonectl.jobs SET fence=$1 WHERE id=(SELECT id FROM zonectl.jobs
  WHERE code IS NULL AND expires>clock_timestamp() AND (fence IS NULL OR fence<$1) ORDER BY seq LIMIT 1)
 RETURNING id,actor,role,method,target,body`, fence).Scan(&j.ID, &j.Actor, &j.Role, &j.Method, &j.Target, &j.Body)
	if errors.Is(err, pgx.ErrNoRows) {
		return j, false, nil
	}
	return j, err == nil, err
}

func (t *Tx) Finish(id string, fence int64, code int, reply []byte) error {
	tag, err := t.Exec(t.ctx, "UPDATE zonectl.jobs SET code=$3,reply=$4,body='',finished=clock_timestamp() WHERE id=$1 AND fence=$2 AND code IS NULL", id, fence, code, reply)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrFenced
	}
	return err
}

// Outcome returns the answer of a job. Code is 0 while it is unfinished, and
// taken tells whether a worker started it.
func (t *Tx) Outcome(id string) (code int, reply []byte, taken bool, err error) {
	err = t.QueryRow(t.ctx, "SELECT coalesce(code,0),reply,fence IS NOT NULL FROM zonectl.jobs WHERE id=$1", id).Scan(&code, &reply, &taken)
	return code, reply, taken, err
}

// Withdraw removes a job that no worker started. It reports whether it did.
func (t *Tx) Withdraw(id string) (bool, error) {
	tag, err := t.Exec(t.ctx, "DELETE FROM zonectl.jobs WHERE id=$1 AND fence IS NULL", id)
	return err == nil && tag.RowsAffected() == 1, err
}

// Forget removes a finished job and its answer.
func (t *Tx) Forget(id string) error {
	_, err := t.Exec(t.ctx, "DELETE FROM zonectl.jobs WHERE id=$1 AND code IS NOT NULL", id)
	return err
}

// WorkerLogin prints the statements that create a login bound to one site.
func WorkerLogin(s ddi.Scope, login string) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	if len(login) < 3 || len(login) > 63 || strings.Trim(login, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" || login == "zonectl_runtime" || strings.HasPrefix(login, "pg_") {
		return "", errors.New("a worker login has 3 to 63 lower-case letters, digits or underscores")
	}
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }
	return fmt.Sprintf(`-- Run as the bootstrap administrator after zonectl update-sql. Then set a
-- password or a client certificate rule for this login.
\set ON_ERROR_STOP on
BEGIN;
CREATE ROLE %[1]s LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
GRANT zonectl_runtime TO %[1]s;
INSERT INTO zonectl.worker_logins (login,tenant,scope,subnet_id) VALUES (%[2]s,%[3]s,%[4]s,%[5]d);
COMMIT;
`, login, quote(login), quote(s.Tenant), quote(DB{Scope: s}.key()), s.SubnetID), nil
}
