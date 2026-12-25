// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pipes is a listener without a port.
type pipes struct {
	made chan net.Conn
	done chan struct{}
}

func (p pipes) Accept() (net.Conn, error) {
	select {
	case c := <-p.made:
		return c, nil
	case <-p.done:
		return nil, net.ErrClosed
	}
}
func (p pipes) Close() error {
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	return nil
}
func (p pipes) Addr() net.Addr { return &net.TCPAddr{} }

// A stop lets a running request and a scheduled change come to their end.
func TestStopWaitsForRunningWork(t *testing.T) {
	l := pipes{make(chan net.Conn), make(chan struct{})}
	started, finish := make(chan struct{}), make(chan struct{})
	api := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-finish
		io.WriteString(w, "done")
	})}
	site := &estateSite{slots: make(chan struct{}, siteSlots)}
	site.slots <- struct{}{} // a scheduled change is running
	e := &Estate{sites: []*estateSite{site}}
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- e.untilAsked(ctx, api, func() error { return api.Serve(l) }) }()
	client := http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		here, there := net.Pipe()
		l.made <- there
		return here, nil
	}}}
	answer := make(chan string, 1)
	go func() {
		r, err := client.Get("http://127.0.0.1/")
		if err != nil {
			answer <- err.Error()
			return
		}
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		answer <- string(raw)
	}()
	<-started
	stop()
	still := func(why string) {
		t.Helper()
		select {
		case err := <-ended:
			t.Fatal("stopped during ", why, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	still("a request")
	close(finish)
	if got := <-answer; got != "done" {
		t.Fatal(got)
	}
	still("a scheduled change")
	<-site.slots
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if err := e.untilAsked(t.Context(), api, func() error { return net.ErrClosed }); err != net.ErrClosed {
		t.Fatal("a port that is taken went unnoticed", err)
	}
}

func TestDatabaseSetting(t *testing.T) {
	file := filepath.Join(t.TempDir(), "database")
	if err := os.WriteFile(file, []byte("host=db.example user=zonectl_runtime password=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	set := func(text, path string) (string, error) {
		t.Setenv("ZONECTL_DB", text)
		t.Setenv("ZONECTL_DB_FILE", path)
		return databaseSetting()
	}
	if got, err := set("", file); err != nil || got != "host=db.example user=zonectl_runtime password=synthetic" {
		t.Fatal(got, err)
	}
	if got, err := set("host=other", ""); err != nil || got != "host=other" {
		t.Fatal(got, err)
	}
	if _, err := set("host=other", file); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatal(err)
	}
	if _, err := set("", ""); err == nil || !strings.Contains(err.Error(), "ZONECTL_DB_FILE") {
		t.Fatal(err)
	}
	os.Chmod(file, 0644)
	if _, err := set("", file); err == nil || !strings.Contains(err.Error(), "open to other users") || strings.Contains(err.Error(), "synthetic") {
		t.Fatal(err)
	}
}
