// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidatorTokenIsConfined(t *testing.T) {
	const tool = "synthetic-validator-token-000000000000000"
	e, err := newEstate([]*Server{testSite("a", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, User{"ops", "operator", digest(sharedToken)}, User{"trstctl", validatorRole, digest(tool)})})
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, method, path, body string) (int, string) {
		r := httptest.NewRequest(method, "http://"+endpoint+"/v1/"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, path := range []string{"metrics", "overview", "find?q=x", "identity", "inventory", "history", "export", "changes", "windows", "search?q=x", "device?id=printer-01"} {
		if code, body := call(tool, "GET", path, ""); code != 403 {
			t.Fatal("validator reached", path, code, body)
		}
	}
	for _, path := range []string{"request", "approve", "apply", "retire", "cancel", "freeze", "schedule", "refresh", "plan"} {
		if code, _ := call(tool, "POST", path, "{}"); code != 403 {
			t.Fatal("validator reached", path, code)
		}
	}
	good := `{"ID":"order-0001","Host":"web.lab.test","Value":"` + strings.Repeat("a", 43) + `"}`
	if code, _ := call(sharedToken, "POST", "challenge", good); code != 403 {
		t.Fatal("an operator published a value", code)
	}
	for _, bad := range []string{`{}`, strings.Replace(good, "aaa", "a", 1), strings.Replace(good, `"ID"`, `"Extra":"x","ID"`, 1)} {
		if code, _ := call(tool, "POST", "challenge", bad); code != 400 {
			t.Fatal("accepted", bad, code)
		}
	}
	// This site has no update grant.
	if code, body := call(tool, "POST", "challenge", good); code != 403 || !strings.Contains(body, "no update grant") {
		t.Fatal(code, body)
	}
}
