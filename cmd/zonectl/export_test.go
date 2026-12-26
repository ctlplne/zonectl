// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Whoever saves a long answer must notice that it is not whole.
func TestLongAnswerBreaksOff(t *testing.T) {
	lost := errors.New("the database is gone")
	answers := map[string]func(io.Writer) error{
		"/whole": func(w io.Writer) error { _, err := io.WriteString(w, strings.Repeat("x", 200<<10)); return err },
		"/early": func(w io.Writer) error { io.WriteString(w, "["); return lost },
		"/late":  func(w io.Writer) error { io.WriteString(w, strings.Repeat("x", 200<<10)); return lost },
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := (&Server{}).long(w, r, answers[r.URL.Path]); err != nil {
			send(w, 503, "no")
		}
	}))
	defer web.Close()
	for path, want := range map[string]string{"/whole": "200 204800 <nil>", "/early": `503 5 <nil>`, "/late": "200 0 unexpected EOF"} {
		resp, err := http.Get(web.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			body = nil
		}
		if got := fmt.Sprint(resp.StatusCode, " ", len(body), " ", err); got != want {
			t.Errorf("%s: %s", path, got)
		}
	}
	// It may take longer than any other answer, as long as it moves on.
	slow := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(&Server{}).long(&recorder{ResponseWriter: w}, r, func(out io.Writer) error {
			for range 8 {
				if _, err := io.WriteString(out, strings.Repeat("x", 100<<10)); err != nil {
					return err
				}
				time.Sleep(100 * time.Millisecond)
			}
			return nil
		})
	}))
	slow.Config.WriteTimeout = 200 * time.Millisecond
	slow.Start()
	defer slow.Close()
	resp, err := http.Get(slow.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || len(body) != 800<<10 {
		t.Error("a slow answer was cut off", len(body), err)
	}
	// A worker keeps its answer until it is whole.
	a := &answer{header: http.Header{}}
	r := httptest.NewRequest("GET", "/late", nil)
	if err := (&Server{}).long(a, r, answers["/late"]); !errors.Is(err, lost) || a.code != 0 || a.body.Len() != 0 {
		t.Error("a worker would send a part", err, a.code, a.body.Len())
	}
}

// An older worker sends the events itself, and a newer one can send parts that this
// version does not know. Both stay as they are.
func TestExportOfAnotherVersionStaysWhole(t *testing.T) {
	const sent = `{"Format":"zonectl.local/v1","Inventory":{},"History":[{"Seq":7,"Kind":"export","Body":{"InventorySHA256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}}],"Later <b>":{"x":[1,2]}}`
	var parts map[string]json.RawMessage
	if err := json.Unmarshal([]byte(sent), &parts); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	(&Server{}).sendExport(w, httptest.NewRequest("GET", "/v1/export", nil), parts)
	var got, want any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatal(w.Code, err, w.Body)
	}
	json.Unmarshal([]byte(sent), &want)
	if !reflect.DeepEqual(got, want) {
		t.Error(w.Body)
	}
	for _, invalid := range []string{`null`, `[]`, `[{"Seq":7,"Kind":"export"}]`, `[{"Seq":7,"Kind":"export","Body":{"InventorySHA256":"different"}}]`} {
		parts["History"] = json.RawMessage(invalid)
		w := httptest.NewRecorder()
		(&Server{}).sendExport(w, httptest.NewRequest("GET", "/v1/export", nil), parts)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("accepted incomplete history %s", invalid)
		}
	}
}
