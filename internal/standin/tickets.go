// SPDX-License-Identifier: BUSL-1.1

package standin

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
)

// Desk imitates the parts of Jira, ServiceNow and Redmine that zonectl uses. It
// follows their public documentation, so it cannot confirm it.
type Desk struct {
	mu      sync.Mutex
	Kind    string
	Tickets []*DeskTicket
	Calls   []string
	Down    bool
	// Lose drops the answer to the next new ticket after it was stored.
	Lose bool
	// Picky is a word that this ticket system refuses anywhere. Locked refuses
	// to close tickets, and Mute refuses every note.
	Picky        string
	Locked, Mute bool
}
type DeskTicket struct {
	Title, Text, Mark, State string
	Extra, Done              map[string]any
	Notes                    []string
}

// Look runs fn while no request is served.
func (d *Desk) Look(fn func(*Desk)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fn(d)
}

func (d *Desk) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Down {
		w.WriteHeader(503)
		return
	}
	d.Calls = append(d.Calls, r.Method+" "+r.URL.Path)
	user, password, basic := r.BasicAuth()
	signed := basic && user == "robot" && password == "synthetic-token" || r.Header.Get("Authorization") == "Bearer synthetic-token"
	if d.Kind == "redmine" {
		signed = r.Header.Get("X-Redmine-API-Key") == "synthetic-token"
	}
	if !signed {
		w.WriteHeader(401)
		return
	}
	var in map[string]any
	if r.Method != http.MethodGet {
		raw, _ := io.ReadAll(r.Body)
		if json.Unmarshal(raw, &in) != nil {
			w.WriteHeader(400)
			return
		}
		closing := strings.HasSuffix(r.URL.Path, "/transitions") || strings.Contains(string(raw), `"state"`) || strings.Contains(string(raw), `"status_id"`)
		noting := strings.HasSuffix(r.URL.Path, "/comment") || strings.Contains(string(raw), `"work_notes"`) || strings.Contains(string(raw), `"notes"`)
		if d.Mute && noting {
			w.WriteHeader(403)
			return
		}
		if d.Picky != "" && strings.Contains(string(raw), d.Picky) || d.Locked && closing {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			io.WriteString(w, `{"errorMessages":[],"errors":{"close_code":"This field is needed."}}`)
			return
		}
	}
	answer := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if v != nil {
			json.NewEncoder(w).Encode(v)
		}
	}
	find := func(has func(*DeskTicket) bool) (int, *DeskTicket) {
		for i, t := range d.Tickets {
			if has(t) {
				return i + 1, t
			}
		}
		return 0, nil
	}
	at := func(text string) *DeskTicket {
		var n int
		fmt.Sscanf(text, "%d", &n)
		if n < 1 || n > len(d.Tickets) || d.Tickets[n-1].State == "deleted" {
			return nil
		}
		return d.Tickets[n-1]
	}
	text := func(m map[string]any, key string) string { s, _ := m[key].(string); return s }
	closed := func(t *DeskTicket) bool { return t.State != "open" }
	note := func(t *DeskTicket, s string) {
		if s != "" {
			t.Notes = append(t.Notes, s)
		}
	}
	add := func(t *DeskTicket) int {
		t.State = "open"
		d.Tickets = append(d.Tickets, t)
		return len(d.Tickets)
	}
	lost := func() bool {
		if d.Lose {
			d.Lose = false
			panic(http.ErrAbortHandler)
		}
		return false
	}
	q := r.URL.Query()
	switch d.Kind {
	case "jira", "jira-cloud":
		search := map[string]string{"jira": "/rest/api/2/search", "jira-cloud": "/rest/api/2/search/jql"}[d.Kind]
		rest, one := strings.CutPrefix(r.URL.Path, "/rest/api/2/issue/NET-")
		switch {
		case r.Method == "GET" && r.URL.Path == search:
			issues := []any{}
			if n, _ := find(func(t *DeskTicket) bool { return q.Get("jql") == `labels = "`+t.Mark+`"` }); n > 0 {
				issue := map[string]string{"id": fmt.Sprint(n)}
				if d.Kind == "jira" {
					issue["key"] = fmt.Sprintf("NET-%d", n)
				}
				issues = append(issues, issue)
			}
			answer(200, map[string]any{"issues": issues})
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/rest/api/2/issue/") && at(strings.TrimPrefix(path.Base(r.URL.Path), "NET-")) != nil:
			id := strings.TrimPrefix(path.Base(r.URL.Path), "NET-")
			category := map[bool]string{false: "new", true: "done"}[closed(at(id))]
			answer(200, map[string]any{"id": id, "key": "NET-" + id, "fields": map[string]any{"status": map[string]any{"statusCategory": map[string]string{"key": category}}}})
		case r.Method == "POST" && r.URL.Path == "/rest/api/2/issue":
			f, _ := in["fields"].(map[string]any)
			labels, _ := f["labels"].([]any)
			project, _ := f["project"].(map[string]any)
			kind, _ := f["issuetype"].(map[string]any)
			if len(labels) != 2 || text(project, "key") != "NET" || text(kind, "name") == "" || text(f, "summary") == "" {
				answer(400, map[string]any{"errors": map[string]string{"project": "required"}})
				return
			}
			n := add(&DeskTicket{Title: text(f, "summary"), Text: text(f, "description"), Mark: labels[1].(string), Extra: f})
			lost()
			answer(201, map[string]string{"id": fmt.Sprint(10000 + n), "key": fmt.Sprintf("NET-%d", n)})
		case r.Method == "POST" && one && strings.HasSuffix(rest, "/comment") && at(rest) != nil:
			note(at(rest), text(in, "body"))
			answer(201, map[string]string{"id": "1"})
		case r.Method == "POST" && one && strings.HasSuffix(rest, "/transitions") && at(rest) != nil:
			x, _ := in["transition"].(map[string]any)
			if at(rest).State != "open" {
				answer(400, map[string]any{"errorMessages": []string{"It seems that you have tried to perform a workflow operation that is not valid for the current state of this issue."}})
				return
			}
			at(rest).State = "transition " + text(x, "id")
			at(rest).Done, _ = in["fields"].(map[string]any)
			answer(204, nil)
		default:
			answer(404, nil)
		}
	case "servicenow":
		rest, one := strings.CutPrefix(r.URL.Path, "/api/now/table/change_request/")
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/now/table/change_request":
			result := []any{}
			if n, _ := find(func(t *DeskTicket) bool { return q.Get("sysparm_query") == "correlation_id="+t.Mark }); n > 0 {
				result = append(result, map[string]string{"sys_id": fmt.Sprintf("%032d", n), "number": fmt.Sprintf("CHG%07d", n)})
			}
			answer(200, map[string]any{"result": result})
		case r.Method == "POST" && r.URL.Path == "/api/now/table/change_request":
			n := add(&DeskTicket{Title: text(in, "short_description"), Text: text(in, "description"), Mark: text(in, "correlation_id"), Extra: in})
			lost()
			answer(201, map[string]any{"result": map[string]string{"sys_id": fmt.Sprintf("%032d", n), "number": fmt.Sprintf("CHG%07d", n)}})
		case r.Method == "GET" && one && at(rest) != nil:
			answer(200, map[string]any{"result": map[string]string{"active": fmt.Sprint(!closed(at(rest)))}})
		case r.Method == "PATCH" && one && at(rest) != nil:
			t := at(rest)
			note(t, text(in, "work_notes"))
			if s := text(in, "state"); s != "" {
				t.State, t.Done = "state "+s, in
			}
			answer(200, map[string]any{"result": map[string]string{}})
		default:
			answer(404, nil)
		}
	case "redmine":
		rest, one := strings.CutPrefix(r.URL.Path, "/issues/")
		f, _ := in["issue"].(map[string]any)
		switch {
		case r.Method == "GET" && r.URL.Path == "/issues.json":
			mark, _ := url.QueryUnescape(strings.TrimPrefix(q.Get("subject"), "~"))
			issues := []any{}
			if n, _ := find(func(t *DeskTicket) bool { return mark != "" && strings.Contains(t.Title, mark) }); n > 0 && q.Get("status_id") == "*" && q.Get("project_id") == "network" {
				issues = append(issues, map[string]int{"id": n})
			}
			answer(200, map[string]any{"issues": issues, "total_count": len(issues)})
		case r.Method == "POST" && r.URL.Path == "/issues.json":
			if text(f, "project_id") != "network" || text(f, "subject") == "" {
				answer(422, map[string]any{"errors": []string{"Subject cannot be blank"}})
				return
			}
			n := add(&DeskTicket{Title: text(f, "subject"), Text: text(f, "description"), Extra: f})
			lost()
			answer(201, map[string]any{"issue": map[string]any{"id": n}})
		case r.Method == "GET" && one && at(rest) != nil:
			answer(200, map[string]any{"issue": map[string]any{"status": map[string]any{"id": 1, "is_closed": closed(at(rest))}}})
		case r.Method == "PUT" && one && strings.HasSuffix(rest, ".json") && at(rest) != nil:
			t := at(rest)
			note(t, text(f, "notes"))
			if s, ok := f["status_id"].(float64); ok {
				t.State, t.Done = fmt.Sprintf("status %d", int(s)), f
			}
			answer(204, nil)
		default:
			answer(404, nil)
		}
	}
}
