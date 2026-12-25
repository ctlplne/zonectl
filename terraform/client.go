// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

// client talks to a zonectl API on this host with a requester token.
type client struct {
	base, token, site string
	http              *http.Client
}

type apiError struct {
	Status  int
	Message string
}

func (e apiError) Error() string { return fmt.Sprintf("zonectl answered %d: %s", e.Status, e.Message) }

// newClient accepts only literal loopback addresses. The token stays in its
// file and never enters configuration or state.
func newClient(endpoint, tokenFile, site string) (*client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return nil, errors.New("endpoint must look like http://127.0.0.1:8771")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.IsLoopback() {
		return nil, errors.New("endpoint must be a literal loopback address")
	}
	if info, err := os.Stat(tokenFile); err == nil && runtime.GOOS != "windows" && info.Mode().Perm()&0o027 != 0 {
		return nil, errors.New("token_file is open to other users of this machine. Restrict it, for example with chmod 600")
	}
	raw, err := os.ReadFile(tokenFile)
	token := strings.TrimSpace(string(raw))
	if err != nil || len(token) < 32 || strings.ContainsAny(token, " \r\n\t") {
		return nil, errors.New("token_file does not hold a zonectl token")
	}
	return &client{strings.TrimSuffix(endpoint, "/"), token, site, &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *client) call(ctx context.Context, path string, in, out any) error {
	method, body := http.MethodGet, io.Reader(nil)
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		method, body = http.MethodPost, bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/v1/"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	if c.site != "" {
		req.Header.Set("Zonectl-Site", c.site)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return errors.New("zonectl is unreachable")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return errors.New("incomplete zonectl response")
	}
	if res.StatusCode != 200 {
		var message string
		if json.Unmarshal(raw, &message) != nil {
			message = "unreadable response"
		}
		return apiError{res.StatusCode, message}
	}
	return json.Unmarshal(raw, out)
}

type request struct{ Name, Device, Owner, Reason, RetireOn string }
type change struct {
	Revision, State string
	Plan            struct {
		ID, Requester, Reason, RetireOn string
		Claim                           struct{ Address, Name, Device, Owner string }
	}
}
type check struct {
	State, Address     string
	Complete, Expected bool
	Drift              []string
}

func (c *client) request(ctx context.Context, id string, r request) (change, error) {
	var out change
	return out, c.call(ctx, "request", map[string]any{"ID": id, "Request": r}, &out)
}

// find returns false if no change has this ID.
func (c *client) find(ctx context.Context, id string) (change, bool, error) {
	var list []change
	if err := c.call(ctx, "changes", nil, &list); err != nil {
		return change{}, false, err
	}
	for _, x := range list {
		if x.Plan.ID == id {
			return x, true, nil
		}
	}
	return change{}, false, nil
}
func (c *client) device(ctx context.Context, id string) (check, error) {
	var out check
	return out, c.call(ctx, "device?id="+url.QueryEscape(id), nil, &out)
}
func (c *client) decide(ctx context.Context, action, id, revision, reason string) (change, error) {
	var out change
	return out, c.call(ctx, action, map[string]string{"ID": id, "Revision": revision, "Reason": reason}, &out)
}
