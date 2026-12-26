// SPDX-License-Identifier: BUSL-1.1

// Package store establishes a transaction-local scope for every runtime query.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"strconv"
	"strings"
	"time"
	"zonectl/internal/ddi"
)

type DB struct {
	Pool  *pgxpool.Pool
	Scope ddi.Scope
	// Lease is set in a worker. Every write then checks that it still holds.
	Lease Lease
	// Remote sites have a worker, whose presence is part of their head.
	Remote bool
	// Leases tells that this database has the tables for workers.
	Leases bool
	// plan names a network plan. Its events belong to the tenant, not to a site.
	plan string
}

// NetworkPlan opens a network plan of the same tenant instead of this site.
func (db DB) NetworkPlan(name string) DB { return DB{Pool: db.Pool, Scope: db.Scope, plan: name} }

type Event struct {
	Seq                  int64
	Actor, Kind, Request string
	Body                 json.RawMessage
	Occurred             time.Time
}
type Tx struct {
	pgx.Tx
	ctx         context.Context
	Tenant, Key string
}

// key names the scope in every row.
func (db DB) key() string {
	s := db.Scope
	parts := []string{s.Site, s.Domain, s.View, s.Prefix, s.Zone, s.Reverse}
	if db.plan != "" {
		parts = []string{"network plan", db.plan}
	}
	b, _ := json.Marshal(parts)
	return string(b)
}

func (db DB) subnet() string {
	if db.plan != "" {
		return "1"
	}
	return strconv.Itoa(db.Scope.SubnetID)
}

// guard refuses a runtime role or tables that would bypass row-level security.
func guard(ctx context.Context, tx pgx.Tx) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT current_user='zonectl_runtime' AND NOT rolsuper AND NOT rolbypassrls
 AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=session_user AND (rolsuper OR rolbypassrls))
 AND (SELECT count(*) FILTER (WHERE relname IN ('events','claims','work'))=3 AND bool_and(relforcerowsecurity AND relrowsecurity AND relowner<>r.oid) FROM pg_class
 WHERE EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid=pg_class.oid AND attname='subnet_id' AND attnotnull AND NOT attisdropped)
 AND relnamespace='zonectl'::regnamespace AND relname IN ('events','claims','work','jobs','site_lease'))
 FROM pg_roles r WHERE rolname=current_user`).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the login has too many rights, or the tables lack their row-level security")
	}
	return nil
}

// ErrLogin means that the database shows nothing of a site to this login.
var ErrLogin = errors.New("the database login does not belong to this site. Management logs in as zonectl_runtime, and a worker with the login that zonectl worker-sql created for its site")

// Registered checks that this login may see the site. To any other login, every
// table looks empty.
func (db DB) Registered(ctx context.Context) error {
	return db.Do(ctx, false, func(t *Tx) error {
		var ok bool
		if err := t.QueryRow(ctx, "SELECT session_user='zonectl_runtime'").Scan(&ok); err != nil || ok {
			return err
		}
		err := t.QueryRow(ctx, "SELECT EXISTS (SELECT FROM zonectl.worker_logins WHERE tenant=$1 AND scope=$2 AND subnet_id=$3)", t.Tenant, t.Key, db.Scope.SubnetID).Scan(&ok)
		if err == nil && !ok {
			err = ErrLogin
		}
		return err
	})
}

// Outdated tells whether this database still has the rules of an earlier
// release, which zonectl update-sql replaces.
func (db DB) Outdated(ctx context.Context) (old bool, err error) {
	err = db.Pool.QueryRow(ctx, "SELECT to_regprocedure('zonectl.other_devices()') IS NULL").Scan(&old)
	return old, err
}

const setScope = "SELECT set_config('zonectl.tenant',$1,true),set_config('zonectl.scope',$2,true),set_config('zonectl.subnet_id',$3,true)"

func (db DB) Do(ctx context.Context, write bool, fn func(*Tx) error) error {
	if err := db.Scope.Validate(); err != nil {
		return err
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	s, key := db.Scope, db.key()
	if err = guard(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, setScope, s.Tenant, key, db.subnet()); err != nil {
		return err
	}
	if write {
		if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", strings.Join([]string{s.Tenant, key}, "/")); err != nil {
			return err
		}
	}
	if write && db.Lease.Fence != 0 {
		// The site lock above keeps the lease unchanged until this commits.
		var held bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM zonectl.site_lease WHERE holder=$1 AND fence=$2 AND until>clock_timestamp())", db.Lease.Holder, db.Lease.Fence).Scan(&held); err != nil {
			return err
		}
		if !held {
			return ErrFenced
		}
	}
	if err = fn(&Tx{tx, ctx, s.Tenant, key}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Head tells whether cached data of one site is current.
type Head struct {
	Saved, Work int64
	Records     int64 // the last event of any record or key change
	Freezes     []ddi.Freeze
	Alerts      []ddi.DomainAlert
	Watched     []ddi.SiteAlert
	Worker      bool // a worker holds this remote site
}

const latestSeq = "SELECT coalesce((SELECT seq FROM zonectl.events WHERE kind=$1 ORDER BY seq DESC LIMIT 1),0)"

// Heads reads the head of many scopes in one transaction and one round trip.
// The scope is set again before the queries of each site, and row-level security
// applies to every one of them. Any problem fails the whole read.
func Heads(ctx context.Context, sites []DB) ([]Head, error) {
	if len(sites) == 0 {
		return nil, nil
	}
	b := &pgx.Batch{}
	for _, db := range sites {
		if err := db.Scope.Validate(); err != nil {
			return nil, err
		}
		if db.Pool != sites[0].Pool || db.Pool == nil {
			return nil, errors.New("sites use different databases")
		}
		b.Queue(setScope, db.Scope.Tenant, db.key(), strconv.Itoa(db.Scope.SubnetID))
		b.Queue(latestSeq, "refresh")
		b.Queue(workSeq, WorkStates)
		b.Queue(workSeq, requestEvents)
		b.Queue(byKind, append([]string{"domain-alert", "alert"}, windowKinds...))
		if db.Remote {
			b.Queue(workerSeen)
		}
	}
	tx, err := sites[0].Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	if err = guard(ctx, tx); err != nil {
		return nil, err
	}
	r := tx.SendBatch(ctx, b)
	defer r.Close()
	out := make([]Head, len(sites))
	for i := range sites {
		if _, err = r.Exec(); err != nil {
			return nil, err
		}
		if err = r.QueryRow().Scan(&out[i].Saved); err != nil {
			return nil, err
		}
		if err = r.QueryRow().Scan(&out[i].Work); err != nil {
			return nil, err
		}
		if err = r.QueryRow().Scan(&out[i].Records); err != nil {
			return nil, err
		}
		rows, err := r.Query()
		if err != nil {
			return nil, err
		}
		events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
		if err != nil {
			return nil, err
		}
		var windows, alerts, watched []ddi.WindowEvent
		for _, e := range events {
			switch e.Kind {
			case "domain-alert":
				alerts = append(alerts, e)
			case "alert":
				watched = append(watched, e)
			default:
				windows = append(windows, e)
			}
		}
		if out[i].Freezes, _, err = ddi.Windows(windows); err != nil {
			return nil, err
		}
		if out[i].Alerts, err = ddi.DomainAlerts(alerts); err != nil {
			return nil, err
		}
		if out[i].Watched, err = ddi.SiteAlerts(watched); err != nil {
			return nil, err
		}
		if sites[i].Remote {
			if err = r.QueryRow().Scan(&out[i].Worker); err != nil {
				return nil, err
			}
		}
	}
	return out, r.Close()
}
func (t *Tx) Append(actor, kind, request string, body any) error {
	_, err := t.Exec(t.ctx, "INSERT INTO zonectl.events(tenant,scope,actor,kind,request,body) VALUES($1,$2,$3,$4,$5,$6)", t.Tenant, t.Key, actor, kind, request, body)
	return err
}
func (t *Tx) Latest(kind string, v any) error {
	var b []byte
	err := t.QueryRow(t.ctx, "SELECT body FROM zonectl.events WHERE kind=$1 ORDER BY seq DESC LIMIT 1", kind).Scan(&b)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// pageSize limits the events of one page by their size in the database, where they
// are compressed. A page is some megabytes as text.
const pageSize = 256 << 10

// Page returns the next events after one of them, up to the one with the number
// last. The history of some years does not fit into memory, and whoever reads it
// slowly must not hold a connection to the database meanwhile.
func (t *Tx) Page(after, last int64) ([]Event, error) {
	rows, err := t.Query(t.ctx, `SELECT seq,actor,kind,request,body,occurred FROM (
 SELECT *,sum(pg_column_size(body)) OVER (ORDER BY seq)-pg_column_size(body) AS before
 FROM (SELECT * FROM zonectl.events WHERE seq>$1 AND seq<=$2 ORDER BY seq LIMIT 500) next) page
 WHERE before<$3 ORDER BY seq`, after, last, pageSize)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Event])
}

// Evidence handles mixed event schemas. Inventory plans are arrays, while
// work plans and client attestations identify a single change. A saved observation
// belongs to none. It is large, so PostgreSQL must not even unpack it.
func (t *Tx) Evidence(id string) ([]Event, error) {
	rows, err := t.Query(t.ctx, `SELECT seq,actor,kind,request,body,occurred FROM zonectl.events
 WHERE kind<>'refresh' AND (body->>'ID'=$1 OR body->'Plan'->>'ID'=$1 OR body->'Client'->>'ID'=$1)
 ORDER BY seq`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Event])
}

// byKind looks up each kind through the index. A plain IN list makes PostgreSQL
// walk the site's whole history.
const byKind = `SELECT e.kind,e.actor,e.occurred,e.body FROM unnest($1::text[]) k
 CROSS JOIN LATERAL (SELECT seq,kind,actor,occurred,body FROM zonectl.events WHERE kind=k OFFSET 0) e ORDER BY e.seq`

var windowKinds = []string{"freeze", "unfreeze", "scheduled", "unscheduled", "schedule-run", "schedule-result"}

// LatestSeq returns the number of the last event of a kind, or 0.
func (t *Tx) LatestSeq(kind string) (int64, error) {
	var n int64
	err := t.QueryRow(t.ctx, latestSeq, kind).Scan(&n)
	return n, err
}

// EventBody decodes one stored event of this scope.
func (t *Tx) EventBody(seq int64, v any) error {
	var b []byte
	if err := t.QueryRow(t.ctx, "SELECT body FROM zonectl.events WHERE seq=$1", seq).Scan(&b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// CheckExport binds a worker's inventory to the final event visible at this site.
func (t *Tx) CheckExport(seq int64, fingerprint string) error {
	var ok bool
	err := t.QueryRow(t.ctx, `SELECT EXISTS(SELECT FROM zonectl.events
 WHERE seq=$1 AND kind='export' AND body->>'InventorySHA256'=$2)`, seq, fingerprint).Scan(&ok)
	if err == nil && !ok {
		return errors.New("the export event is missing or names a different inventory")
	}
	return err
}

// DomainAlerts rebuilds the problems of registered domains.
func (t *Tx) DomainAlerts() ([]ddi.DomainAlert, error) {
	rows, err := t.Query(t.ctx, byKind, []string{"domain-alert"})
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
	if err != nil {
		return nil, err
	}
	return ddi.DomainAlerts(events)
}

// SiteAlerts rebuilds the problems that the site watch found.
func (t *Tx) SiteAlerts() ([]ddi.SiteAlert, error) {
	rows, err := t.Query(t.ctx, byKind, []string{"alert"})
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
	if err != nil {
		return nil, err
	}
	return ddi.SiteAlerts(events)
}

// LastTime returns when an event of this kind was last stored.
func (t *Tx) LastTime(kind string) (at time.Time, err error) {
	err = t.QueryRow(t.ctx, "SELECT occurred FROM zonectl.events WHERE kind=$1 ORDER BY seq DESC LIMIT 1", kind).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return at, nil
	}
	return at, err
}

// LastSignIn returns the role and time of a person's last sign-in here. The
// fixed part of the user ID identifies the person.
func (t *Tx) LastSignIn(fixed string) (role string, at time.Time, err error) {
	err = t.QueryRow(t.ctx, "SELECT body->>'Role',occurred FROM zonectl.events WHERE kind='sign-in' AND split_part(actor,'#',2)=$1 ORDER BY seq DESC LIMIT 1", fixed).Scan(&role, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", at, nil
	}
	return role, at, err
}

// Sightings returns the newest report of each observer, place, server and type
// about these names.
func (t *Tx) Sightings(names []string) ([]ddi.Elsewhere, error) {
	rows, err := t.Query(t.ctx, `SELECT DISTINCT ON (actor,body->>'Location',body->>'Server',body->>'Name',body->>'Type') actor,body FROM zonectl.events
 WHERE kind='sighting' AND body->>'Name'=ANY($1) ORDER BY actor,body->>'Location',body->>'Server',body->>'Name',body->>'Type',seq DESC`, names)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (ddi.Elsewhere, error) {
		var x ddi.Elsewhere
		var raw []byte
		err := r.Scan(&x.By, &raw)
		if err == nil {
			err = json.Unmarshal(raw, &x.Sighting)
		}
		return x, err
	})
}

// Moves rebuilds the provider moves of a site.
func (t *Tx) Moves() ([]ddi.ZoneMove, error) {
	rows, err := t.Query(t.ctx, byKind, []string{"move-proposed", "move-approved", "move-step", "move-staged", "move-withdrawn"})
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
	if err != nil {
		return nil, err
	}
	return ddi.Moves(events)
}

// NetSeq returns the number of the last event of a network plan, or 0.
func (t *Tx) NetSeq() (int64, error) {
	var n int64
	err := t.QueryRow(t.ctx, workSeq, ddi.NetEvents).Scan(&n)
	return n, err
}

// Networks rebuilds a network plan and every request to change it.
func (t *Tx) Networks() (ddi.Networks, []ddi.NetChange, error) {
	rows, err := t.Query(t.ctx, byKind, ddi.NetEvents)
	if err != nil {
		return ddi.Networks{}, nil, err
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
	if err != nil {
		return ddi.Networks{}, nil, err
	}
	return ddi.NetHistory(events)
}

// Windows rebuilds change freezes and schedules from the stored events.
func (t *Tx) Windows() ([]ddi.Freeze, []ddi.Schedule, error) {
	rows, err := t.Query(t.ctx, byKind, windowKinds)
	if err != nil {
		return nil, nil, err
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
	if err != nil {
		return nil, nil, err
	}
	return ddi.Windows(events)
}

// noticeKinds are the events worth telling another system about. Reads, saved
// observations and the delivery records themselves stay local.
const noticeKinds = `('proposed','approved','conflict','uncertain','awaiting-observation','verified',
 'retire-proposed','retire-approved','on-hold','retired','cancelled','freeze','unfreeze','scheduled','unscheduled','schedule-result','domain-alert','emergency-access','move-proposed','move-approved','move-staged','move-withdrawn','superseded','restore-accepted','alert','report',
 'record-proposed','record-approved','record-cancelled','record-refused','record-published','record-verified',
 'key-proposed','key-approved','key-cancelled','key-added','key-delegated','key-removed','key-stopping','key-stopped','key-verified','key-abandoned',
 'net-proposed','net-approved','net-withdrawn')`

// After returns notable events beyond a position, in order.
func (t *Tx) After(seq int64, limit int) ([]Event, error) {
	rows, err := t.Query(t.ctx, "SELECT seq,actor,kind,request,body,occurred FROM zonectl.events WHERE seq>$1 AND kind IN "+noticeKinds+" ORDER BY seq LIMIT $2", seq, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Event])
}
func (t *Tx) LastSeq() (int64, error) {
	var n int64
	err := t.QueryRow(t.ctx, "SELECT coalesce(max(seq),0) FROM zonectl.events").Scan(&n)
	return n, err
}

// Delivered returns how far a webhook got and whether it ever started.
func (t *Tx) Delivered(name string) (int64, bool, error) {
	var n int64
	err := t.QueryRow(t.ctx, "SELECT (body->>'Seq')::bigint FROM zonectl.events WHERE kind='delivered' AND body->>'Webhook'=$1 ORDER BY seq DESC LIMIT 1", name).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return n, err == nil, err
}

// Ticket reads the ticket that follows a change.
func (t *Tx) Ticket(system, change string, v any) (bool, error) {
	var b []byte
	err := t.QueryRow(t.ctx, "SELECT body FROM zonectl.events WHERE kind='ticket' AND request=$1", "ticket/"+system+"/"+change).Scan(&b)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

// TicketRow names the ticket of one change.
type TicketRow struct{ Change, Key, Link string }

// Tickets lists the newest tickets of the connected system.
func (t *Tx) Tickets(system string, limit int) ([]TicketRow, error) {
	rows, err := t.Query(t.ctx, "SELECT body->>'Change',body->>'Key',body->>'Link' FROM zonectl.events WHERE kind='ticket' AND starts_with(request,$1) ORDER BY seq DESC LIMIT $2", "ticket/"+system+"/", limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[TicketRow])
}

// OpenTickets lists the tickets that zonectl has not closed yet.
func (t *Tx) OpenTickets(system string) ([]json.RawMessage, error) {
	rows, err := t.Query(t.ctx, `SELECT e.body FROM zonectl.events e WHERE e.kind='ticket' AND starts_with(e.request,$1)
 AND NOT EXISTS (SELECT FROM zonectl.events c WHERE c.kind='ticket-closed' AND c.request=$2||(e.body->>'Change')) ORDER BY e.seq`, "ticket/"+system+"/", "ticket-closed/"+system+"/")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[json.RawMessage])
}

// MoveNumber counts the moves to other DNS providers up to a position, and
// tells whether the last one was withdrawn. A new list of records continues a
// move. A withdrawal or other providers begin the next one.
func (t *Tx) MoveNumber(until int64) (n int, withdrawn bool, err error) {
	rows, err := t.Query(t.ctx, `SELECT kind,coalesce(body->>'From',''),coalesce(body->>'To','') FROM zonectl.events
 WHERE kind IN ('move-proposed','move-withdrawn') AND seq<=$1 ORDER BY seq`, until)
	if err != nil {
		return 0, false, err
	}
	var kind, from, to, lastFrom, lastTo string
	_, err = pgx.ForEachRow(rows, []any{&kind, &from, &to}, func() error {
		if kind == "move-withdrawn" {
			withdrawn = true
			return nil
		}
		if n == 0 || withdrawn || from != lastFrom || to != lastTo {
			n++
		}
		withdrawn, lastFrom, lastTo = false, from, to
		return nil
	})
	return n, withdrawn, err
}

// Challenges rebuilds the validation values from the stored events.
func (t *Tx) Challenges() ([]ddi.Challenge, error) {
	rows, err := t.Query(t.ctx, byKind, []string{"challenge", "challenge-published", "challenge-removing", "challenge-removed"})
	if err != nil {
		return nil, err
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.WindowEvent])
	if err != nil {
		return nil, err
	}
	return ddi.Challenges(events)
}

// Challenge records one step. Each step of an ID can be stored only once.
func (t *Tx) Challenge(actor, kind string, c ddi.Challenge) error {
	return t.Append(actor, kind, kind+"/"+c.ID, map[string]string{"ID": c.ID, "Name": c.Name, "Value": c.Value})
}
