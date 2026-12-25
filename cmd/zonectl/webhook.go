// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zonectl/internal/provider"
	"zonectl/internal/secret"
	"zonectl/internal/store"
)

// Webhook receives signed notices about changes at one site. The event history
// is the queue, so an outage or restart loses nothing.
type Webhook struct {
	Name, URL, SecretFile string
	CAFile                string `json:",omitempty"`
}

// history is one place in which changes happen: a site, or a network plan that
// several sites share.
type history struct {
	DB         store.DB
	Site, Plan string // one of them
	// settled tells that every ended change has a closed ticket.
	settled bool
}

func (h *history) place() string {
	if h.Plan != "" {
		return "network plan " + h.Plan
	}
	return h.Site
}

// histories lists what the receivers of a site follow. Only one site looks
// after a network plan.
func (s *Server) histories() []*history {
	out := []*history{{DB: s.DB, Site: s.Provider.Scope.Site}}
	if s.Networks != "" {
		out = append(out, &history{DB: s.DB.NetworkPlan(s.Networks), Plan: s.Networks})
	}
	return out
}

// notice carries no name, address, device or owner. A receiver that needs them
// reads the change with its own token.
type notice struct {
	Site, Tenant string
	Plan         string `json:",omitempty"` // the network plan, for its changes
	Seq          int64
	Kind, Actor  string
	ID           string `json:",omitempty"`
	State        string `json:",omitempty"`
	Level        string `json:",omitempty"`
	// Counts are the numbers of a daily report.
	Counts   map[string]int `json:",omitempty"`
	Occurred time.Time
}

const (
	webhookBatch = 50
	webhookEvery = 5 * time.Second
	webhookPause = 5 * time.Minute
)

func (h Webhook) validate() error {
	if !validID.MatchString(h.Name) || !provider.RestrictedURL(h.URL) || !strings.HasPrefix(h.SecretFile, "/") || (h.CAFile != "" && !strings.HasPrefix(h.CAFile, "/")) {
		return errors.New("a webhook needs a name of 8 to 80 letters, digits, hyphens or underscores, an https URL and an absolute secret file")
	}
	return nil
}

func (h Webhook) secret() ([]byte, error) {
	raw, err := secret.Read(h.SecretFile)
	raw = bytes.TrimSpace(raw)
	if err != nil || len(raw) < 32 {
		return nil, secret.Reason(err, "missing webhook secret of at least 32 bytes")
	}
	return raw, nil
}

// signNotice covers the time and the body, so a receiver can refuse old copies.
func signNotice(secret, body []byte, at int64) string {
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%d.", at)
	m.Write(body)
	return "t=" + strconv.FormatInt(at, 10) + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func (h Webhook) post(ctx context.Context, client *http.Client, secret []byte, n notice) error {
	body, err := json.Marshal(n)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Zonectl-Signature", signNotice(secret, body, time.Now().Unix()))
	req.Header.Set("Idempotency-Key", n.Tenant+"/"+n.Site+"/"+strconv.FormatInt(n.Seq, 10))
	res, err := client.Do(req)
	if err != nil {
		return errors.New("no response")
	}
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return nil
}

// notify sends waiting notices in order. It stores the position after each
// batch, so a receiver may see a notice twice but never misses one.
func (s *Server) notify(ctx context.Context, h Webhook, client *http.Client, from *history) (sent int, err error) {
	secret, err := h.secret()
	if err != nil {
		return 0, err
	}
	var events []store.Event
	start := int64(-1)
	err = from.DB.Do(ctx, true, func(t *store.Tx) error {
		at, known, e := t.Delivered(h.Name)
		if e != nil {
			return e
		}
		if !known {
			// A new receiver starts now. Old history is not replayed to it.
			if at, e = t.LastSeq(); e != nil {
				return e
			}
			return t.Append("system", "delivered", rand.Text(), delivered(h.Name, at))
		}
		start = at
		events, e = t.After(at, webhookBatch)
		return e
	})
	if err != nil || start < 0 || len(events) == 0 {
		return 0, err
	}
	last := start
	for _, e := range events {
		var b struct {
			ID, State, Level string
			Counts           map[string]int
			Plan             struct{ ID string }
			Client           struct{ ID string }
		}
		json.Unmarshal(e.Body, &b)
		n := notice{Site: from.Site, Plan: from.Plan, Tenant: s.Provider.Scope.Tenant, Seq: e.Seq, Kind: e.Kind, Actor: e.Actor, ID: b.ID, State: b.State, Level: b.Level, Counts: b.Counts, Occurred: e.Occurred}
		if n.ID == "" {
			n.ID = b.Plan.ID
		}
		if n.ID == "" {
			n.ID = b.Client.ID
		}
		if err = h.post(ctx, client, secret, n); err != nil {
			break
		}
		last = e.Seq
		sent++
	}
	if last > start {
		if e := from.DB.Do(ctx, true, func(t *store.Tx) error {
			return t.Append("system", "delivered", rand.Text(), delivered(h.Name, last))
		}); e != nil {
			return sent, e
		}
	}
	return sent, err
}

// deliver runs apart from the site's request slots. A failing receiver never
// delays a change.
func (s *Server) deliver(ctx context.Context, h Webhook) {
	client, err := provider.RestrictedClient(h.CAFile)
	if err != nil {
		slog.Error("webhook disabled", "site", s.Provider.Scope.Site, "webhook", h.Name, "problem", err.Error())
		return
	}
	for _, from := range s.histories() {
		go keepTrying(ctx, slog.With("site", from.place(), "webhook", h.Name), "webhook delivery failing", "webhook delivery recovered", func() error {
			_, err := s.notify(ctx, h, client, from)
			return err
		})
	}
}

// keepTrying repeats work every few seconds, and less often while it fails.
func keepTrying(ctx context.Context, log *slog.Logger, failing, recovered string, work func() error) {
	pause, failed := webhookEvery, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		if err := work(); err != nil {
			if !failed {
				log.Warn(failing, "problem", err.Error())
			}
			failed, pause = true, min(pause*2, webhookPause)
			continue
		}
		if failed {
			log.Info(recovered)
		}
		failed, pause = false, webhookEvery
	}
}
