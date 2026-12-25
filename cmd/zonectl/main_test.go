// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalAuthorization(t *testing.T) {
	token := strings.Repeat("a", 64)
	server := Server{Users: []User{{"alice", "requester", fmt.Sprintf("%x", sha256.Sum256([]byte(token)))}}}
	for _, tc := range []struct {
		host, path, token string
		want              int
	}{
		{"other.test", "/v1/history", token, 400},
		{endpoint, "/v1/preview", "", 401},
		{endpoint, "/v1/refresh", "invalid", 401},
		{endpoint, "/v1/refresh", token, 403},
		{endpoint, "/v1/preview", token, 403},
		{endpoint, "/v1/not-a-command", token, 404},
	} {
		r := httptest.NewRequest("POST", "http://"+tc.host+tc.path, nil)
		r.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("got %d want %d", w.Code, tc.want)
		}
	}
}

func TestReadinessRevealsNoData(t *testing.T) {
	server := Server{}
	for _, tc := range []struct {
		method, host, path string
		status             int
	}{
		{"GET", endpoint, "ready", 503}, {"GET", "other.test", "ready", 400}, {"POST", endpoint, "ready", 401}, {"GET", endpoint, "history", 401},
	} {
		req := httptest.NewRequest(tc.method, "http://"+tc.host+"/v1/"+tc.path, nil)
		response := httptest.NewRecorder()
		server.ServeHTTP(response, req)
		if response.Code != tc.status || tc.status == 503 && response.Body.String() != "\"unavailable\"\n" {
			t.Fatal(response.Code, response.Body.String())
		}
	}
}

func TestStreamToken(t *testing.T) {
	token := strings.Repeat("a", 64)
	for _, ending := range []string{"\n", "\r\n"} {
		body := "address,name,device,owner\nexample,other,a,b\n"
		reader := bufio.NewReader(strings.NewReader(token + ending + body))
		got, err := readToken(reader)
		rest, readErr := io.ReadAll(reader)
		if err != nil || got != token || readErr != nil || string(rest) != body {
			t.Fatal("token line changed or consumed the following body")
		}
	}
	for _, bad := range []string{"", "\n", "short\n", token, token + " secret\n", token + "\x00\n", strings.Repeat("a", 6000) + "\n"} {
		got, err := readToken(bufio.NewReader(strings.NewReader(bad)))
		if err == nil || got != "" || strings.Contains(err.Error(), token) {
			t.Fatal("accepted or exposed malformed token")
		}
	}
}
