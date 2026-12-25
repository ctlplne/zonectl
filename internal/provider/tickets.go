// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"zonectl/internal/secret"
)

// Tickets names a ticket system that gets one ticket for each change. The ticket
// follows the change. It never decides about it.
type Tickets struct {
	Name           string // tells this receiver apart from others
	Kind           string // jira, jira-cloud, servicenow or redmine
	URL            string
	CredentialFile string // JSON with User and Token. Without a user the token stands alone
	CAFile         string `json:",omitempty"`
	Project        string `json:",omitempty"` // key in Jira, identifier in Redmine
	Type           string `json:",omitempty"` // issue type, tracker number, or table in ServiceNow
	Done           string `json:",omitempty"` // transition, status or state that closes a ticket
	// Fields and DoneFields are fixed values that this ticket system demands of
	// a new ticket and of a closed one.
	Fields     map[string]any `json:",omitempty"`
	DoneFields map[string]any `json:",omitempty"`
}

// Ticket is one ticket as people and as the system name it.
type Ticket struct{ Key, Ref, Link string }

// Refused is an answer that the same request would get again, for example
// because a field is missing or somebody locked the ticket.
type Refused struct {
	Status int
	Words  string // what the ticket system says about it
}

func (r Refused) Error() string {
	text := fmt.Sprintf("the ticket system refused with HTTP %d", r.Status)
	if r.Words != "" {
		text += ". " + r.Words
	}
	return text
}

// LongTitle fits every ticket system that zonectl knows.
const LongTitle = 150

var (
	receiverName = regexp.MustCompile(`^[A-Za-z0-9_-]{8,80}$`)
	plainWord    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	fieldName    = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	codeTag      = regexp.MustCompile(`(?i)\[(/?code)\]`)
	jiraMarkup   = strings.NewReplacer("{", `\{`, "[", `\[`, "!", `\!`, "|", `\|`)
	// Pictures, wiki pages, macros, links and mentions of Redmine, in both of
	// its text formats.
	redmineMarkup = regexp.MustCompile(`(!|\{\{|\[\[|\]\(|(?:^|\s)@)(\S)`)
)

// Within keeps the start of a text.
func Within(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most-1]) + "…"
	}
	return s
}

// clean leaves out control characters, which some ticket systems refuse.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
}

// plain keeps names and reasons from being read as markup, which could notify
// people or load pictures.
func (t Tickets) plain(s string) string {
	most := 30000
	s = clean(s)
	switch t.Kind {
	case "jira", "jira-cloud":
		s = jiraMarkup.Replace(s)
	case "servicenow":
		s, most = codeTag.ReplaceAllString(s, "($1)"), 4000
	case "redmine":
		s = redmineMarkup.ReplaceAllString(s, "$1 $2")
	}
	return Within(s, most)
}

func (t Tickets) Validate() error {
	word := func(s string) bool { return s == "" || plainWord.MatchString(s) }
	number := func(s string) bool { _, err := strconv.ParseUint(s, 10, 31); return s == "" || err == nil }
	switch {
	case !receiverName.MatchString(t.Name):
		return errors.New("Tickets needs a name of 8 to 80 letters, digits, hyphens or underscores")
	case t.Kind != "jira" && t.Kind != "jira-cloud" && t.Kind != "servicenow" && t.Kind != "redmine":
		return errors.New("the kind of ticket system is jira, jira-cloud, servicenow or redmine")
	case !RestrictedURL(t.URL) || !strings.HasPrefix(t.CredentialFile, "/") || t.CAFile != "" && !strings.HasPrefix(t.CAFile, "/"):
		return errors.New("a ticket system needs an https address and an absolute credential file")
	case t.Kind != "servicenow" && t.Project == "" || !word(t.Project) || !word(t.Done) || len(t.Type) > 64:
		return errors.New("a ticket system needs a project, and plain words for the project and the closing state")
	case (t.Kind == "servicenow" || t.Kind == "redmine") && !word(t.Type):
		return errors.New("the type of ticket is one plain word here")
	case t.Kind != "servicenow" && !number(t.Done):
		return errors.New("Done is the number of the transition in Jira, or of the status in Redmine")
	case t.Kind == "redmine" && !number(t.Type):
		return errors.New("Type is the number of the tracker in Redmine")
	case len(t.DoneFields) > 0 && t.Done == "":
		return errors.New("fields for a closed ticket need Done, the state that closes it")
	}
	for _, fields := range []map[string]any{t.Fields, t.DoneFields} {
		for name := range fields {
			if !fieldName.MatchString(name) {
				return errors.New("the name of an extra ticket field has letters, digits and underscores")
			}
		}
	}
	return nil
}

func (t Tickets) open() (*remote, error) {
	raw, err := secret.Read(t.CredentialFile)
	var login struct{ User, Token string }
	if err != nil || json.Unmarshal(raw, &login) != nil || login.Token == "" {
		return nil, secret.Reason(err, "the ticket credential needs JSON with User and Token")
	}
	client, err := RestrictedClient(t.CAFile)
	if err != nil {
		return nil, err
	}
	return &remote{name: "the ticket system", base: strings.TrimSuffix(t.URL, "/"), client: client, sign: func(r *http.Request, _ []byte) error {
		r.Header.Set("Accept", "application/json")
		r.Header.Set("Content-Type", "application/json")
		switch {
		case t.Kind == "redmine":
			r.Header.Set("X-Redmine-API-Key", login.Token)
		case login.User != "":
			r.SetBasicAuth(login.User, login.Token)
		default:
			r.Header.Set("Authorization", "Bearer "+login.Token)
		}
		return nil
	}}, nil
}

// saying collects what a ticket system writes about a refusal.
func saying(raw []byte) string {
	var out []string
	var walk func(string, any)
	walk = func(key string, v any) {
		switch v := v.(type) {
		case string:
			if key != "" && v != "" {
				v = key + ": " + v
			}
			if v != "" {
				out = append(out, v)
			}
		case []any:
			for _, x := range v {
				walk(key, x)
			}
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(v)) {
				walk(k, v[k])
			}
		}
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	walk("", v)
	return Within(strings.ReplaceAll(clean(strings.Join(out, ". ")), "\n", " "), 300)
}

func (t Tickets) send(ctx context.Context, method, path string, query url.Values, body, out any) error {
	r, err := t.open()
	if err != nil {
		return err
	}
	var raw []byte
	if body != nil {
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	res, err := r.call(ctx, method, path, query, nil, raw)
	if err != nil {
		return err
	}
	switch {
	case res.status/100 == 4 && res.status != http.StatusUnauthorized && res.status != http.StatusRequestTimeout:
		return Refused{res.status, saying(res.body)}
	case res.status/100 != 2:
		return fmt.Errorf("the ticket system answered HTTP %d", res.status)
	case len(res.body) > 0 && !strings.Contains(res.header.Get("Content-Type"), "json"):
		// A sign-in page of a proxy also comes with HTTP 200.
		return errors.New("the ticket system answered with a web page instead of data. Check its address")
	}
	if out != nil {
		// Redmine writes numbers as numbers, the others as text.
		d := json.NewDecoder(bytes.NewReader(res.body))
		d.UseNumber()
		if d.Decode(out) != nil {
			return errors.New("unexpected answer of the ticket system")
		}
	}
	return nil
}

func (t Tickets) table() string {
	if t.Type == "" {
		return "change_request"
	}
	return t.Type
}

func (t Tickets) ticket(key, ref string) Ticket {
	base := strings.TrimSuffix(t.URL, "/")
	switch t.Kind {
	case "servicenow":
		return Ticket{key, ref, base + "/" + t.table() + ".do?sys_id=" + url.QueryEscape(ref)}
	case "redmine":
		return Ticket{"#" + key, ref, base + "/issues/" + ref}
	}
	return Ticket{key, ref, base + "/browse/" + url.PathEscape(key)}
}

// Find looks for a ticket that carries this mark, so that a lost answer never
// leads to a second one.
func (t Tickets) Find(ctx context.Context, mark string) (Ticket, bool, error) {
	switch t.Kind {
	case "servicenow":
		var out struct {
			Result []struct {
				Number string
				ID     string `json:"sys_id"`
			}
		}
		err := t.send(ctx, http.MethodGet, "/api/now/table/"+t.table(), url.Values{"sysparm_query": {"correlation_id=" + mark}, "sysparm_limit": {"1"}, "sysparm_fields": {"sys_id,number"}}, nil, &out)
		if err != nil || len(out.Result) == 0 {
			return Ticket{}, false, err
		}
		return t.ticket(out.Result[0].Number, out.Result[0].ID), true, nil
	case "redmine":
		var out struct{ Issues []struct{ ID json.Number } }
		err := t.send(ctx, http.MethodGet, "/issues.json", url.Values{"project_id": {t.Project}, "status_id": {"*"}, "subject": {"~" + mark}, "limit": {"1"}}, nil, &out)
		if err != nil || len(out.Issues) == 0 {
			return Ticket{}, false, err
		}
		id := out.Issues[0].ID.String()
		return t.ticket(id, id), true, nil
	}
	path := "/rest/api/2/search"
	if t.Kind == "jira-cloud" {
		path += "/jql"
	}
	var out struct{ Issues []struct{ ID, Key string } }
	err := t.send(ctx, http.MethodGet, path, url.Values{"jql": {`labels = "` + mark + `"`}, "maxResults": {"1"}, "fields": {"key"}}, nil, &out)
	if err != nil || len(out.Issues) == 0 {
		return Ticket{}, false, err
	}
	found := out.Issues[0]
	if found.Key == "" {
		// The search of Jira Cloud may name only the ID.
		if err = t.send(ctx, http.MethodGet, "/rest/api/2/issue/"+url.PathEscape(found.ID), url.Values{"fields": {"summary"}}, nil, &found); err != nil {
			return Ticket{}, false, err
		}
	}
	if found.Key == "" {
		return Ticket{}, false, errors.New("the ticket system did not name the ticket that it found")
	}
	return t.ticket(found.Key, found.Key), true, nil
}

// Open makes one ticket.
func (t Tickets) Open(ctx context.Context, mark, title, text string) (Ticket, error) {
	title = Within(strings.ReplaceAll(clean(title), "\n", " "), LongTitle)
	text = t.plain(text)
	fields := map[string]any{}
	maps.Copy(fields, t.Fields)
	missing := errors.New("the ticket system did not name the new ticket")
	switch t.Kind {
	case "servicenow":
		maps.Copy(fields, map[string]any{"short_description": title, "description": text, "correlation_id": mark, "correlation_display": "zonectl"})
		var out struct {
			Result struct {
				Number string
				ID     string `json:"sys_id"`
			}
		}
		if err := t.send(ctx, http.MethodPost, "/api/now/table/"+t.table(), nil, fields, &out); err != nil {
			return Ticket{}, err
		}
		if out.Result.ID == "" || out.Result.Number == "" {
			return Ticket{}, missing
		}
		return t.ticket(out.Result.Number, out.Result.ID), nil
	case "redmine":
		maps.Copy(fields, map[string]any{"project_id": t.Project, "subject": title + " [" + mark + "]", "description": text})
		if n, err := strconv.Atoi(t.Type); err == nil {
			fields["tracker_id"] = n
		}
		var out struct{ Issue struct{ ID json.Number } }
		if err := t.send(ctx, http.MethodPost, "/issues.json", nil, map[string]any{"issue": fields}, &out); err != nil {
			return Ticket{}, err
		}
		id := out.Issue.ID.String()
		if id == "" {
			return Ticket{}, missing
		}
		return t.ticket(id, id), nil
	}
	kind := t.Type
	if kind == "" {
		kind = "Task"
	}
	maps.Copy(fields, map[string]any{"project": map[string]string{"key": t.Project}, "issuetype": map[string]string{"name": kind}, "summary": title, "description": text, "labels": []string{"zonectl", mark}})
	var out struct{ Key string }
	if err := t.send(ctx, http.MethodPost, "/rest/api/2/issue", nil, map[string]any{"fields": fields}, &out); err != nil {
		return Ticket{}, err
	}
	if out.Key == "" {
		return Ticket{}, missing
	}
	return t.ticket(out.Key, out.Key), nil
}

// Note adds a text to a ticket.
func (t Tickets) Note(ctx context.Context, x Ticket, text string) error {
	ref, text := url.PathEscape(x.Ref), t.plain(text)
	switch t.Kind {
	case "servicenow":
		return t.send(ctx, http.MethodPatch, "/api/now/table/"+t.table()+"/"+ref, nil, map[string]string{"work_notes": text}, nil)
	case "redmine":
		return t.send(ctx, http.MethodPut, "/issues/"+ref+".json", nil, map[string]any{"issue": map[string]string{"notes": text}}, nil)
	}
	return t.send(ctx, http.MethodPost, "/rest/api/2/issue/"+ref+"/comment", nil, map[string]string{"body": text}, nil)
}

// Closed tells whether somebody closed this ticket already.
func (t Tickets) Closed(ctx context.Context, x Ticket) (bool, error) {
	ref := url.PathEscape(x.Ref)
	switch t.Kind {
	case "servicenow":
		var out struct{ Result struct{ Active string } }
		err := t.send(ctx, http.MethodGet, "/api/now/table/"+t.table()+"/"+ref, url.Values{"sysparm_fields": {"active"}}, nil, &out)
		return out.Result.Active == "false", err
	case "redmine":
		var out struct {
			Issue struct {
				Status struct {
					Closed *bool `json:"is_closed"`
				}
				ClosedOn string `json:"closed_on"`
			}
		}
		err := t.send(ctx, http.MethodGet, "/issues/"+ref+".json", nil, nil, &out)
		if c := out.Issue.Status.Closed; c != nil {
			return *c, err
		}
		return out.Issue.ClosedOn != "", err // Older versions name only the time.
	}
	var out struct {
		Fields struct {
			Status struct {
				Category struct{ Key string } `json:"statusCategory"`
			}
		}
	}
	err := t.send(ctx, http.MethodGet, "/rest/api/2/issue/"+ref, url.Values{"fields": {"status"}}, nil, &out)
	return out.Fields.Status.Category.Key == "done", err
}

// Close ends a ticket, if the configuration names the state for that. why can
// add a last word.
func (t Tickets) Close(ctx context.Context, x Ticket, why string) error {
	if t.Done == "" {
		if why == "" {
			return nil
		}
		return t.Note(ctx, x, why)
	}
	ref, fields := url.PathEscape(x.Ref), map[string]any{}
	maps.Copy(fields, t.DoneFields)
	switch t.Kind {
	case "servicenow":
		fields["state"] = t.Done
		if why != "" {
			fields["work_notes"] = t.plain(why)
		}
		return t.send(ctx, http.MethodPatch, "/api/now/table/"+t.table()+"/"+ref, nil, fields, nil)
	case "redmine":
		fields["status_id"], _ = strconv.Atoi(t.Done)
		if why != "" {
			fields["notes"] = t.plain(why)
		}
		return t.send(ctx, http.MethodPut, "/issues/"+ref+".json", nil, map[string]any{"issue": fields}, nil)
	}
	move := map[string]any{"transition": map[string]string{"id": t.Done}}
	if len(fields) > 0 {
		move["fields"] = fields
	}
	if err := t.send(ctx, http.MethodPost, "/rest/api/2/issue/"+ref+"/transitions", nil, move, nil); err != nil {
		return err
	}
	if why != "" {
		// Jira takes this in a second request. The ticket is closed already, so
		// a lost last word is no reason to try all of it again.
		_ = t.Note(ctx, x, why)
	}
	return nil
}
