// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/standin"
	"zonectl/internal/store"
)

// ticketDesk connects a site to an imitation of Jira and follows its histories.
type ticketDesk struct {
	*standin.Desk
	b    *bench
	list []*history
}

func newDesk(b *bench) *ticketDesk {
	b.t.Helper()
	desk := &standin.Desk{Kind: "jira"}
	web := httptest.NewServer(desk)
	b.t.Cleanup(web.Close)
	file := filepath.Join(b.t.TempDir(), "login")
	if err := os.WriteFile(file, []byte(`{"User":"robot","Token":"synthetic-token"}`), 0600); err != nil {
		b.t.Fatal(err)
	}
	b.Server.Tickets = &provider.Tickets{Name: "tickets-01", Kind: "jira", URL: web.URL, CredentialFile: file, Project: "NET", Done: "31"}
	d := &ticketDesk{desk, b, b.histories()}
	d.follow(0) // Old changes get no ticket.
	return d
}

func (d *ticketDesk) follow(want int) {
	d.b.t.Helper()
	sent := 0
	for _, h := range d.list {
		n, err := d.b.followTickets(d.b.t.Context(), *d.b.Tickets, h)
		if err != nil {
			d.b.t.Fatal(err)
		}
		sent += n
	}
	if sent != want {
		d.b.t.Fatalf("%d steps reached the ticket system, not %d", sent, want)
	}
}

// fails tells that steps wait because of a problem.
func (d *ticketDesk) fails(want string) {
	d.b.t.Helper()
	if n, err := d.b.followTickets(d.b.t.Context(), *d.b.Tickets, d.list[0]); err == nil || n != 0 || !strings.Contains(err.Error(), want) {
		d.b.t.Fatal(n, err)
	}
}

func (d *ticketDesk) is(n int, title, state string, notes ...string) {
	d.b.t.Helper()
	if n > len(d.Desk.Tickets) {
		d.b.t.Fatalf("no ticket %d", n)
	}
	if x := d.Desk.Tickets[n-1]; !strings.HasPrefix(x.Title, title) || x.State != state || !slices.Equal(x.Notes, notes) {
		d.b.t.Fatalf("ticket %d is %q, %q, %q", n, x.Title, x.State, x.Notes)
	}
}

const (
	closed = "transition 31"
	asked  = "Asked for by developer. test"
)

func TestTicketsFollowChanges(t *testing.T) {
	b := newBench(t)
	b.do("netops", "tickets", nil, 404, nil)
	b.askRecords("developer", "rec-before1", "name,type,value\nold,A,192.0.2.70")
	d := newDesk(b)
	b.records("reviewer", step("approve", b.recordList("netops").Requests[0]))
	c := b.askRecords("developer", "rec-ticket1", webSheet)
	device := b.approved("printer-07-001", "07")
	// The answer to the first new ticket gets lost.
	d.Look(func(d *standin.Desk) { d.Lose = true })
	d.fails("unavailable")
	d.follow(3)
	d.is(1, "DNS records: www.lab.test. and 3 more (bench)", "open", asked)
	d.is(2, "Device printer-07.lab.test (bench)", "open", asked, "Approved by reviewer.")
	if len(d.Tickets) != 2 || !strings.HasSuffix(d.Tickets[0].Text, "\n\nzonectl record/rec-ticket1") || !strings.Contains(d.Tickets[0].Text, "bücher.lab.test. A: 192.0.2.70") || !strings.Contains(d.Tickets[1].Text, "Address "+device.Plan.Claim.Address) {
		t.Fatalf("%+v %+v", d.Tickets[0], d.Tickets[len(d.Tickets)-1])
	}
	var list []store.TicketRow
	b.do("client", "tickets", nil, 200, &list)
	if len(list) != 2 || list[0].Change != "printer-07-001" || list[0].Key != "NET-2" || list[1].Change != "record/rec-ticket1" || list[1].Link != b.Tickets.URL+"/browse/NET-1" {
		t.Fatalf("%+v", list)
	}
	// An outage delays the ticket and never the change.
	d.Look(func(d *standin.Desk) { d.Down = true })
	if c = b.records("netops", step("apply", b.records("reviewer", step("approve", c)))); c.State != "verified" {
		t.Fatal(c.State)
	}
	d.fails("HTTP 503")
	d.Look(func(d *standin.Desk) { d.Down = false })
	// Management restarts meanwhile.
	d.list = b.histories()
	d.follow(3)
	d.follow(0)
	d.is(1, "DNS records: www", closed, asked, "Approved by reviewer. Reason: test", "Published by netops. Caches and devices can still hold older values.", "Every server gives the approved answer.")

	// Somebody closes a ticket by hand and deletes another. Both changes end, and
	// the next one still gets its ticket.
	x := b.askRecords("developer", "rec-ticket2", "name,type,value\nmail,A,192.0.2.71")
	d.follow(1)
	d.Look(func(d *standin.Desk) { d.Tickets[1].State, d.Tickets[2].State = "deleted", "closed by hand" })
	end := step("cancel", x)
	end["Reason"] = "not needed"
	b.records("developer", end)
	b.do("netops", "apply", obj{"ID": device.Plan.ID, "Revision": device.Revision}, 200, nil)
	b.askRecords("developer", "rec-ticket3", "name,type,value\nnews,A,192.0.2.72")
	d.follow(3)
	d.is(3, "DNS records: mail", "closed by hand", asked, "Cancelled by developer. Reason: not needed")
	d.is(4, "DNS records: news.lab.test.", "open", asked)
	d.follow(0)

	if h := b.do("netops", "history", nil, 200, nil); strings.Contains(h, "synthetic-token") {
		t.Fatal("the credential reached the history")
	}
}

// A ticket closes when its change has ended, whatever ended it.
func TestTicketsCloseWithTheirChange(t *testing.T) {
	b := newBench(t)
	d := newDesk(b)
	publish := func(id, sheet, until string) recordRequest {
		t.Helper()
		c := b.records("developer", obj{"Action": "propose", "ID": id, "Of": "", "Rows": sheet, "Revision": "", "Reason": "test", "Until": until})
		return b.records("netops", step("apply", b.records("reviewer", step("approve", c))))
	}
	const published, ok = "Published by netops. Caches and devices can still hold older values.", "Every server gives the approved answer."
	const approved = "Approved by reviewer. Reason: test"
	publish("rec-guest-01", "name,type,value\nguest,A,192.0.2.80", stamp(time.Hour))
	d.follow(4)
	d.is(1, "DNS records: guest", "open", asked, approved, published, ok)
	if !strings.Contains(d.Tickets[0].Text, "Ends by itself at") {
		t.Fatal(d.Tickets[0].Text)
	}
	publish("rec-guest-02", "name,type,value\nguest,A,192.0.2.80", stamp(3*time.Hour))
	d.follow(4)
	d.is(1, "DNS records: guest", closed, asked, approved, published, ok, "Prolonged by rec-guest-02.")
	d.is(2, "DNS records: guest", "open", asked, approved, published, ok)
	if err := b.recordsDue(t.Context(), time.Now().Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	d.follow(3)
	d.is(2, "DNS records: guest", closed, asked, approved, published, ok, "The approved end begins. Every record goes back to its state before.", "Published by zonectl. Caches and devices can still hold older values.", ok)

	// A later change replaces one that no server had confirmed.
	b.dnsDown.Store(true)
	publish("rec-web-0001", "name,type,value\nweb,A,192.0.2.81", "")
	d.follow(3)
	d.is(3, "DNS records: web", "open", asked, approved, published)
	publish("rec-web-0002", "name,type,value\nweb,A,192.0.2.82", "")
	b.dnsDown.Store(false)
	d.follow(3)
	d.is(3, "DNS records: web", closed, asked, approved, published, "Replaced by rec-web-0002.")

	// These histories are written by hand, because only their order matters here.
	add := func(kind string, body any) {
		t.Helper()
		if err := b.DB.Do(t.Context(), true, func(tx *store.Tx) error { return tx.Append("netops", kind, rand.Text(), body) }); err != nil {
			t.Fatal(err)
		}
	}
	// A key change may have the ID of a record change.
	key := ddi.KeyChange{ID: "rec-web-0001", Zone: "lab.test.", Kind: "sign", Requester: "netops", Reason: "Policy"}
	key.Revision = key.Seal()
	add("key-proposed", key)
	add("key-cancelled", obj{"ID": key.ID, "Revision": key.Revision, "Answer": "later"})
	d.follow(2)
	d.is(5, "Sign lab.test (bench)", closed, "Asked for by netops. Policy", "Cancelled by netops. Reason: later")

	// A new list continues a move to another provider. After a withdrawal, the
	// same list begins another one. So does the next provider after a move that
	// went through.
	for _, r := range []string{"list-1", "list-2"} {
		add("move-proposed", obj{"Revision": r, "From": "PowerDNS", "To": "Route 53", "Reason": "Data center closes"})
	}
	add("move-staged", obj{"Revision": "list-2", "Reason": "Data center closes"})
	add("move-withdrawn", obj{"Revision": "list-2", "Reason": "Wrong zone", "Stays": []string{"txt.lab.test. TXT"}})
	add("move-proposed", obj{"Revision": "list-2", "From": "PowerDNS", "To": "Route 53", "Reason": "Again"})
	d.follow(5)
	d.is(6, "Move DNS from PowerDNS to Route 53 (bench)", closed, "Asked for by netops. Data center closes", "Asked for by netops. Data center closes",
		"The approved records are copied. Compare both providers in zonectl before anyone changes the delegation.",
		"Withdrawn by netops. Someone changed these records after the copy, so they stay at the next DNS provider: txt.lab.test. TXT.")
	d.is(7, "Move DNS from PowerDNS to Route 53 (bench)", "open", "Asked for by netops. Again")
	add("move-proposed", obj{"Revision": "list-3", "From": "Route 53", "To": "BIND 9", "Reason": "Own servers again"})
	add("move-approved", obj{"Revision": "list-3", "Reason": "yes"})
	d.follow(2)
	d.is(7, "Move DNS from PowerDNS to Route 53 (bench)", closed, "Asked for by netops. Again")
	d.is(8, "Move DNS from Route 53 to BIND 9 (bench)", "open", "Asked for by netops. Own servers again", "Approved by netops.")

	// Problems and the end of a retirement belong to its own ticket.
	w := b.approved("printer-08-001", "08")
	add("conflict", obj{"ID": "printer-08-001", "Reason": "provider state changed"})
	d.follow(3)
	d.is(9, "Device printer-08.lab.test (bench)", "open", asked, "Approved by reviewer.", "Stopped, because something else changed meanwhile. Reason: provider state changed")
	w.Plan.Retirement, w.Plan.Reason = &ddi.Retirement{}, "Broken"
	admin(t, b.DB.Pool, "UPDATE zonectl.work SET state='retire-proposed' WHERE id='printer-08-001'")
	add("retire-proposed", w)
	add("uncertain", obj{"ID": "printer-08-001", "Action": "remove-A", "Retirement": "yes"})
	d.follow(2)
	d.is(9, "Device printer-08", closed, asked, "Approved by reviewer.", "Stopped, because something else changed meanwhile. Reason: provider state changed")
	d.is(10, "Retire device printer-08.lab.test (bench)", "open", "Retirement asked for by netops. Broken", "A step ended without a clear answer. An operator repeats it.")
	admin(t, b.DB.Pool, "UPDATE zonectl.work SET state='superseded' WHERE id='printer-08-001'")
	add("superseded", w)
	d.follow(1)
	d.is(10, "Retire device printer-08", closed, "Retirement asked for by netops. Broken", "A step ended without a clear answer. An operator repeats it.", "Ended by netops, because the services no longer hold this change.")
}

// Words that a ticket system refuses hold up nothing. A wrong configuration
// holds up everything, so that nothing gets lost.
func TestRefusedTickets(t *testing.T) {
	b := newBench(t)
	d := newDesk(b)
	ask := func(id, name, reason string) recordRequest {
		t.Helper()
		return b.records("developer", obj{"Action": "propose", "ID": id, "Of": "", "Rows": "name,type,value\n" + name + ",A,192.0.2.80", "Revision": "", "Reason": reason, "Until": ""})
	}
	d.Picky = "BADTEXT"
	x := ask("rec-word-01", "one", "BADTEXT")
	end := step("cancel", x)
	end["Reason"] = "BADTEXT too"
	b.records("developer", end)
	ask("rec-word-02", "two", "fine")
	d.follow(3)
	const unsaid = "Another step is stored in zonectl. The ticket system refused its text."
	d.is(1, "DNS records: one", closed, unsaid, unsaid)
	d.is(2, "DNS records: two", "open", "Asked for by developer. fine")
	d.Picky = "badname"
	ask("rec-word-1a", "badname", "fine")
	d.follow(1)
	d.is(3, "zonectl record/rec-word-1a (bench)", "open", "Asked for by developer. fine")

	d.Picky = "zonectl" // Every ticket has this label.
	ask("rec-word-03", "three", "fine")
	ask("rec-word-04", "four", "fine")
	d.fails("refused with HTTP 400. close_code: This field is needed.")
	d.fails("refused with HTTP 400")
	d.Picky = ""
	d.follow(2)
	d.is(5, "DNS records: four", "open", "Asked for by developer. fine")

	// An account that may open tickets but not write notes loses nothing either.
	d.Mute = true
	x = ask("rec-word-04a", "mute", "fine")
	b.records("reviewer", step("cancel", x))
	d.fails("HTTP 403")
	d.fails("HTTP 403")
	d.Mute = false
	d.follow(2)
	d.is(6, "DNS records: mute", closed, "Asked for by developer. fine", "Cancelled by reviewer. Reason: test")

	// The ticket system wants more before it closes a ticket. People see it there.
	d.Locked = true
	b.records("developer", step("cancel", ask("rec-word-05", "five", "fine")))
	d.follow(2)
	d.Locked = false
	d.follow(0)
	d.is(7, "DNS records: five", "open", "Asked for by developer. fine", "Cancelled by developer. Reason: test", "This change has ended, but the ticket system does not let zonectl close the ticket. Please close it.")
}

// Changes of a network plan have a history of their own.
func TestNetworkPlanReachesReceivers(t *testing.T) {
	b, _ := planned(t)
	b.Tickets = nil
	d := newDesk(b)
	if len(d.list) != 2 || d.list[1].Plan != "main" {
		t.Fatalf("%+v", d.list)
	}
	c := b.request("netops", "net-ticket-1", officePlan)
	b.decide("reviewer", "approve", c, 200)
	d.follow(2)
	d.is(1, "Network change (network plan main)", closed, "Asked for by netops. test", "Approved by reviewer. The network plan has the change. Reason: test")
	var list []store.TicketRow
	b.do("netops", "tickets", nil, 200, &list)
	if len(list) != 1 || list[0].Change != "net/net-ticket-1" {
		t.Fatalf("%+v", list)
	}

	var got []notice
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var n notice
		json.Unmarshal(raw, &n)
		got = append(got, n)
	}))
	defer web.Close()
	file := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(file, []byte(strings.Repeat("s", 32)), 0600)
	h := Webhook{Name: "notices-01", URL: web.URL, SecretFile: file}
	from := b.histories()[1]
	for i, want := range []int{0, 1} {
		if i == 1 {
			b.request("netops", "net-ticket-2", "domain,prefix,kind\nlab,,domain\n")
		}
		if n, err := b.notify(t.Context(), h, http.DefaultClient, from); err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	if len(got) != 1 || got[0].Kind != "net-proposed" || got[0].Plan != "main" || got[0].Site != "" || got[0].ID != "net-ticket-2" {
		t.Fatalf("%+v", got)
	}
}
