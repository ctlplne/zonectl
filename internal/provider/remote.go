// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const maxReply = 8 << 20

// RestrictedURL accepts https, or http on a literal loopback address, with no
// credentials, query or fragment.
func RestrictedURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if u.Scheme == "http" {
		ip, err := netip.ParseAddr(u.Hostname())
		return err == nil && ip.IsLoopback()
	}
	return u.Scheme == "https"
}

// RestrictedClient uses no proxy and follows no redirect, so credentials only
// reach the configured server.
func RestrictedClient(caFile string) (*http.Client, error) {
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		conf.RootCAs = x509.NewCertPool()
		if err != nil || !conf.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("missing certificate authority")
		}
	}
	return &http.Client{
		Transport:     &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type reply struct {
	status int
	header http.Header
	body   []byte
}

type remote struct {
	name, base string
	client     *http.Client
	sign       func(*http.Request, []byte) error
	throttled  func(reply) bool
}

// call sends one request. Reads may repeat a throttled request. A write is sent
// once, because a repeat could act on a state nobody approved.
func (r *remote) call(ctx context.Context, method, path string, query url.Values, header map[string]string, body []byte) (reply, error) {
	target := r.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err != nil {
			return reply{}, errors.New("invalid " + r.name + " request")
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		if err := r.sign(req, body); err != nil {
			return reply{}, err
		}
		resp, err := r.client.Do(req)
		if err != nil {
			var cert *tls.CertificateVerificationError
			var slow interface{ Timeout() bool }
			switch {
			case errors.As(err, &cert):
				return reply{}, errors.New(r.name + " certificate is not trusted")
			case errors.As(err, &slow) && slow.Timeout():
				return reply{}, errors.New(r.name + " did not answer in time")
			}
			return reply{}, errors.New(r.name + " unavailable")
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
		resp.Body.Close()
		if err != nil || len(data) > maxReply {
			return reply{}, errors.New("incomplete " + r.name + " response")
		}
		out := reply{resp.StatusCode, resp.Header, data}
		if resp.StatusCode != http.StatusTooManyRequests && !(r.throttled != nil && r.throttled(out)) {
			return out, nil
		}
		if method != http.MethodGet || attempt == 3 {
			return out, errors.New(r.name + " rate limit reached. Try again later")
		}
		wait := time.Second << attempt
		if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n >= 0 {
			wait = min(time.Duration(n)*time.Second, 8*time.Second)
		}
		select {
		case <-ctx.Done():
			return reply{}, errors.New(r.name + " rate limit reached. Try again later")
		case <-time.After(wait):
		}
	}
}

func (r *remote) problem(out reply) error {
	switch out.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return errors.New(r.name + " refused these credentials")
	case http.StatusNotFound:
		return errors.New(r.name + " zone not found")
	}
	return errors.New(r.name + " HTTP " + strconv.Itoa(out.status))
}

func trimSlash(s string) string { return strings.TrimSuffix(s, "/") }
