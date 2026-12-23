package main

import (
	"crypto/sha256"
	"fmt"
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
