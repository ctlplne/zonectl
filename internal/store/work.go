// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"slices"
	"zonectl/internal/ddi"
)

type Work struct {
	Revision, State string
	Plan            ddi.Plan
}

func (t *Tx) Work(id string) (Work, error) {
	var w Work
	err := t.QueryRow(t.ctx, "SELECT revision,state,plan FROM zonectl.work WHERE id=$1", id).Scan(&w.Revision, &w.State, &w.Plan)
	return w, err
}

// States returns the state of each of these changes.
func (t *Tx) States(ids []string) (map[string]string, error) {
	out := map[string]string{}
	rows, err := t.Query(t.ctx, "SELECT id,state FROM zonectl.work WHERE id=ANY($1)", ids)
	if err != nil {
		return nil, err
	}
	var id, state string
	_, err = pgx.ForEachRow(rows, []any{&id, &state}, func() error { out[id] = state; return nil })
	return out, err
}

func (t *Tx) List() ([]Work, error) {
	rows, e := t.Query(t.ctx, "SELECT revision,state,plan FROM zonectl.work ORDER BY id")
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Work])
}

// WorkStates are all states of a change. Each move into one of them stores an
// event of that kind in the same transaction, under the lock of the site.
var WorkStates = ddi.WorkStates

const workSeq = `SELECT coalesce(max(e.seq),0) FROM unnest($1::text[]) k
 CROSS JOIN LATERAL (SELECT seq FROM zonectl.events WHERE kind=k ORDER BY seq DESC LIMIT 1) e`

// WorkSeq returns the last event that changed any work item. An unchanged number
// means that Brief would return the same list.
func (t *Tx) WorkSeq() (int64, error) {
	var n int64
	err := t.QueryRow(t.ctx, workSeq, WorkStates).Scan(&n)
	return n, err
}

// Brief lists every change with only the fields that searches and checks need.
func (t *Tx) Brief() ([]Work, error) {
	rows, e := t.Query(t.ctx, `SELECT revision,state,jsonb_build_object('ID',plan->'ID','RetireOn',plan->'RetireOn','RecordTTL',plan->'RecordTTL','Scope',plan->'Scope','Claim',plan->'Claim')
 FROM zonectl.work ORDER BY id`)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Work])
}

// RequireClaim checks the protection row in the same scope and locked
// transaction as the workflow change. A work item alone cannot prove ownership.
func (t *Tx) RequireClaim(p ddi.Plan) error {
	a := p.Claim
	var ok bool
	err := t.QueryRow(t.ctx, `SELECT count(*)=1 AND bool_and(domain=$2 AND address=$3 AND name=$4 AND device=$5)
	 FROM zonectl.claims WHERE change_id=$1`, p.ID, p.Scope.Domain, a.Address, a.Name, a.Device).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("missing or inconsistent address protection")
	}
	return nil
}

// OtherDevice is a device that another site keeps in a zone of this one.
type OtherDevice struct{ Name, Address, Site string }

// ErrOldRules means that zonectl update-sql has not run since the last upgrade.
var ErrOldRules = errors.New("the database has the rules of an earlier release. Run zonectl update-sql of this release as the database administrator")

// OtherDevices lists them. A database that lacks the function has the rules of an
// earlier release.
func (t *Tx) OtherDevices() ([]OtherDevice, error) {
	rows, e := t.Query(t.ctx, "SELECT name,address,site FROM zonectl.other_devices()")
	var list []OtherDevice
	if e == nil {
		list, e = pgx.CollectRows(rows, pgx.RowToStructByPos[OtherDevice])
	}
	var bad *pgconn.PgError
	if errors.As(e, &bad) && bad.Code == "42883" {
		return nil, ErrOldRules
	}
	return list, e
}

func (t *Tx) Claims(except string) ([]ddi.Assignment, error) {
	rows, e := t.Query(t.ctx, "SELECT host(address),name,device,'' FROM zonectl.claims WHERE change_id<>$1", except)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ddi.Assignment])
}

// Held explains why a claim is refused although this site has no such device or
// address. The other site stays unnamed, because this one cannot see it.
type Held struct{ problem string }

func (h Held) Error() string { return h.problem }

func heldElsewhere(err error) error {
	var bad *pgconn.PgError
	if !errors.As(err, &bad) || bad.Code != "23505" || bad.TableName != "claims" {
		return err
	}
	switch bad.ConstraintName {
	case "claims_tenant_domain_device_key":
		return Held{"another site in this routing domain holds this device. Retire it there first. Its old address must be released before you ask again"}
	case "claims_pkey":
		return Held{"another site in this routing domain holds this address"}
	}
	return err
}

func (t *Tx) Propose(plan ddi.Plan) (Work, error) {
	w := Work{ddi.Fingerprint(plan), "proposed", plan}
	a := plan.Claim
	_, err := t.Exec(t.ctx, "INSERT INTO zonectl.claims (tenant,domain,scope,address,name,device,change_id) VALUES ($1,$2,$3,$4,$5,$6,$7)", t.Tenant, plan.Scope.Domain, t.Key, a.Address, a.Name, a.Device, plan.ID)
	if err != nil {
		return Work{}, heldElsewhere(err)
	}
	_, err = t.Exec(t.ctx, "INSERT INTO zonectl.work (tenant,scope,id,revision,state,plan) VALUES ($1,$2,$3,$4,$5,$6)", t.Tenant, t.Key, plan.ID, w.Revision, w.State, plan)
	if err != nil {
		return Work{}, err
	}
	return w, t.Append(plan.Requester, w.State, "propose/"+plan.ID, w)
}
func (t *Tx) Transition(w *Work, actor, state string) error {
	if !slices.Contains(WorkStates, state) {
		return errors.New("unknown work state " + state)
	}
	tag, e := t.Exec(t.ctx, "UPDATE zonectl.work SET state=$1 WHERE id=$2 AND revision=$3 AND state=$4", state, w.Plan.ID, w.Revision, w.State)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return errors.New("stale change")
	}
	w.State = state
	return t.Append(actor, state, state+"/"+w.Plan.ID, w)
}

func (t *Tx) Retire(w *Work, p ddi.Plan, actor string) error {
	rev := ddi.Fingerprint(p)
	tag, e := t.Exec(t.ctx, "UPDATE zonectl.work SET plan=$1,revision=$2,state='retire-proposed' WHERE id=$3 AND revision=$4 AND state='verified'", p, rev, p.ID, w.Revision)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return errors.New("verified job no longer current")
	}
	*w = Work{rev, "retire-proposed", p}
	return t.Append(actor, w.State, "retire-proposed/"+p.ID, w)
}
func (t *Tx) VerifiedNetwork(id string) (ddi.DHCP, error) {
	var d ddi.DHCP
	err := t.QueryRow(t.ctx, `SELECT body->'Readback'->'Network' FROM zonectl.events
 WHERE kind='observation' AND body->'Client'->>'ID'=$1 AND body->>'Issue'='' ORDER BY seq DESC LIMIT 1`, id).Scan(&d)
	return d, err
}
func (t *Tx) Hold(id string) (ddi.Hold, error) {
	var h ddi.Hold
	err := t.QueryRow(t.ctx, `SELECT body FROM zonectl.events WHERE kind='hold' AND body->>'ID'=$1 ORDER BY seq DESC LIMIT 1`, id).Scan(&h)
	if errors.Is(err, pgx.ErrNoRows) {
		return h, nil
	}
	return h, err
}
func (t *Tx) Release(w *Work, actor string) error {
	tag, e := t.Exec(t.ctx, "DELETE FROM zonectl.claims WHERE change_id=$1 AND address=$2 AND device=$3", w.Plan.ID, w.Plan.Claim.Address, w.Plan.Claim.Device)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return errors.New("claim no longer matches")
	}
	return t.Transition(w, actor, "retired")
}

// Mark identifies one stored event. The request text is random or unique, so a
// restored database that reuses the number does not match.
type Mark struct {
	Seq     int64
	Request string
}

// Mark returns the newest event of this site.
func (t *Tx) Mark() (Mark, error) {
	var m Mark
	err := t.QueryRow(t.ctx, "SELECT seq,request FROM zonectl.events ORDER BY seq DESC LIMIT 1").Scan(&m.Seq, &m.Request)
	return m, err
}

func (m Mark) String() string { return fmt.Sprintf("%d %s", m.Seq, m.Request) }

// Has tells whether this database holds an event. An event that was lost in a
// restore counts as well, once an approver has accepted that by its mark.
func (t *Tx) Has(m Mark) (bool, error) {
	var ok bool
	err := t.QueryRow(t.ctx, `SELECT EXISTS(SELECT FROM zonectl.events WHERE seq=$1 AND request=$2)
 OR EXISTS(SELECT FROM zonectl.events WHERE kind='restore-accepted' AND body->'Lost' ? $3)`, m.Seq, m.Request, m.String()).Scan(&ok)
	return ok, err
}

// announced lists the events that are stored right before a write to the DNS or
// DHCP servers, and the one that settles a restored database.
var announced = []string{"dispatch", "record-dispatch", "key-dispatch", "challenge", "challenge-removing", "restore-accepted"}

// LastWrite returns the newest of these events, or an empty mark.
func (t *Tx) LastWrite() (Mark, error) {
	var m Mark
	err := t.QueryRow(t.ctx, `SELECT e.seq,e.request FROM unnest($1::text[]) k
 CROSS JOIN LATERAL (SELECT seq,request FROM zonectl.events WHERE kind=k ORDER BY seq DESC LIMIT 1) e ORDER BY e.seq DESC LIMIT 1`, announced).Scan(&m.Seq, &m.Request)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return m, err
}

// Supersede ends a change that a restored history still holds but the services
// do not. Its open schedule ends with it.
func (t *Tx) Supersede(w *Work, actor, reason string) error {
	if _, e := t.Exec(t.ctx, "DELETE FROM zonectl.claims WHERE change_id=$1", w.Plan.ID); e != nil {
		return e
	}
	if e := t.endSchedules(w, actor, "The change was superseded."); e != nil {
		return e
	}
	if e := t.Append(actor, "superseding", rand.Text(), map[string]string{"ID": w.Plan.ID, "Revision": w.Revision, "Reason": reason}); e != nil {
		return e
	}
	return t.Transition(w, actor, "superseded")
}

// Cancel frees the claim of a request that never reached a provider. An open
// schedule ends with it.
func (t *Tx) Cancel(w *Work, actor, reason string) error {
	tag, e := t.Exec(t.ctx, "DELETE FROM zonectl.claims WHERE change_id=$1 AND address=$2 AND device=$3", w.Plan.ID, w.Plan.Claim.Address, w.Plan.Claim.Device)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return errors.New("claim no longer matches")
	}
	if e = t.endSchedules(w, actor, "The request was cancelled."); e != nil {
		return e
	}
	if e = t.Append(actor, "cancellation", "cancellation/"+w.Plan.ID, map[string]string{"ID": w.Plan.ID, "Revision": w.Revision, "Reason": reason}); e != nil {
		return e
	}
	return t.Transition(w, actor, "cancelled")
}

func (t *Tx) endSchedules(w *Work, actor, reason string) error {
	_, schedules, e := t.Windows()
	if e != nil {
		return e
	}
	for _, s := range schedules {
		if s.ID == w.Plan.ID && s.Open() {
			if e = t.Append(actor, "unscheduled", "cancel-schedule/"+s.ID+"/"+s.Start.String(), map[string]string{"ID": s.ID, "Revision": s.Revision, "Reason": reason}); e != nil {
				return e
			}
		}
	}
	return nil
}
