// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"zonectl/internal/standin"
)

func TestTicketSystems(t *testing.T) {
	const mark = "zonectl-0123456789abcdef0123"
	for kind, want := range map[string]struct{ key, link, closed, done string }{
		"jira":       {"NET-1", "/browse/NET-1", "transition 31", "31"},
		"jira-cloud": {"NET-1", "/browse/NET-1", "transition 31", "31"},
		"servicenow": {"CHG0000001", "/change_request.do?sys_id=" + strings.Repeat("0", 31) + "1", "state 3", "3"},
		"redmine":    {"#1", "/issues/1", "status 5", "5"},
	} {
		desk := &standin.Desk{Kind: kind}
		web := httptest.NewServer(desk)
		defer web.Close()
		login := map[string]string{"User": "robot", "Token": "synthetic-token"}
		if kind == "servicenow" {
			login["User"] = "" // a token of its own
		}
		x := Tickets{Name: "tickets-01", Kind: kind, URL: web.URL, CredentialFile: keep(t, "login", login), Project: "NET", Done: want.done, Fields: map[string]any{"assignment_group": "network"}, DoneFields: map[string]any{"close_code": map[string]any{"name": "Done"}}}
		if kind == "redmine" {
			x.Project, x.Type = "network", "2"
		}
		if err := x.Validate(); err != nil {
			t.Fatal(kind, err)
		}
		if _, found, err := x.Find(t.Context(), mark); err != nil || found {
			t.Fatal(kind, found, err)
		}
		one, err := x.Open(t.Context(), mark, "Device\nprinter-07 "+strings.Repeat("x", 200), "Asked for by ana.\x07 [~boss] [code]<b>x</b>[/code] !http://x.example/a.png! @boss {{include(x)}} it works!\nAddress 192.0.2.50")
		if err != nil || one.Key != want.key || one.Link != web.URL+want.link {
			t.Fatalf("%s: %+v %v", kind, one, err)
		}
		again, found, err := x.Find(t.Context(), mark)
		if err != nil || !found || again != one {
			t.Fatalf("%s: %+v %v %v", kind, again, found, err)
		}
		is := func(want bool) {
			t.Helper()
			if done, err := x.Closed(t.Context(), one); err != nil || done != want {
				t.Fatal(kind, done, err)
			}
		}
		is(false)
		for _, step := range []error{x.Note(t.Context(), one, "Approved by ben."), x.Close(t.Context(), one, "Replaced by rec-2.")} {
			if step != nil {
				t.Fatal(kind, step)
			}
		}
		is(true)
		got := desk.Tickets[0]
		if !slices.Equal(got.Notes, []string{"Approved by ben.", "Replaced by rec-2."}) || got.State != want.closed || got.Extra["assignment_group"] != "network" || got.Done["close_code"].(map[string]any)["name"] != "Done" ||
			!strings.HasPrefix(got.Title, "Device printer-07 xxx") || len([]rune(got.Title)) > 190 || strings.Contains(got.Text, "\x07") {
			t.Errorf("%s: %+v", kind, got)
		}
		// Markup from a reason must neither notify people nor show as HTML.
		if strings.HasPrefix(kind, "jira") && (!strings.Contains(got.Text, `\[~boss]`) || !strings.Contains(got.Text, `\!http`)) || kind == "servicenow" && strings.Contains(got.Text, "[code]") ||
			kind == "redmine" && !strings.Contains(got.Text, "! http://x.example/a.png! @ boss {{ include(x)}} it works!\nAddress") {
			t.Error(kind, got.Text)
		}
		var refused Refused
		desk.Picky = "BADTEXT"
		if err = x.Note(t.Context(), one, "BADTEXT"); !errors.As(err, &refused) || refused.Status != 400 || refused.Words != "close_code: This field is needed." {
			t.Error(kind, err)
		}
		// Somebody deleted the ticket.
		desk.Tickets[0].State = "deleted"
		if err = x.Note(t.Context(), one, "x"); !errors.As(err, &refused) || refused.Status != 404 {
			t.Error(kind, err)
		}
		// Without a closing state, the ticket stays open for people.
		x.Done, x.DoneFields = "", nil
		desk.Tickets[0].State = "open"
		if err = x.Close(t.Context(), one, ""); err != nil || desk.Tickets[0].State != "open" || len(desk.Tickets[0].Notes) != 2 {
			t.Error(kind, err, desk.Tickets[0])
		}
		x.CredentialFile = keep(t, "login", map[string]string{"User": "robot", "Token": "wrong"})
		if err = x.Note(t.Context(), one, "x"); err == nil || errors.As(err, &refused) || !strings.Contains(err.Error(), "HTTP 401") {
			t.Error(kind, err)
		}
	}
	// A page with HTTP 200 is no answer of a ticket system.
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>Sign in</html>"))
	}))
	defer page.Close()
	good := Tickets{Name: "tickets-01", Kind: "jira", URL: page.URL, CredentialFile: keep(t, "login", map[string]string{"Token": "x"}), Project: "NET"}
	if err := good.Note(t.Context(), Ticket{Ref: "NET-1"}, "x"); err == nil || !strings.Contains(err.Error(), "web page") {
		t.Error(err)
	}
	good.URL, good.CredentialFile = "https://jira.example", "/run/x"
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Tickets){
		"short name": func(x *Tickets) { x.Name = "x" }, "kind": func(x *Tickets) { x.Kind = "email" }, "plain http": func(x *Tickets) { x.URL = "http://jira.example" }, "relative file": func(x *Tickets) { x.CredentialFile = "x" },
		"no project": func(x *Tickets) { x.Project = "" }, "project with a path": func(x *Tickets) { x.Project = "NET/../x" }, "table with a path": func(x *Tickets) { x.Kind, x.Type = "servicenow", "a/b" },
		"transition by name": func(x *Tickets) { x.Done = "Done" }, "tracker by name": func(x *Tickets) { x.Kind, x.Type = "redmine", "Task" }, "field": func(x *Tickets) { x.Fields = map[string]any{"a b": "c"} },
		"closing fields without a closing state": func(x *Tickets) { x.DoneFields = map[string]any{"close_code": "x"} },
	} {
		x := good
		change(&x)
		if x.Validate() == nil {
			t.Error("accepted:", name)
		}
	}
}
