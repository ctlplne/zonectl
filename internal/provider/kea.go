// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"zonectl/internal/secret"
)

// KeaAccess is what zonectl needs to reach a DHCP server on another machine, if
// Socket or PeerSocket is an https address and no file. Kea offers that through
// its control agent, and from version 3 on by itself.
type KeaAccess struct {
	// LoginFile holds NAME:PASSWORD for the basic authentication of Kea.
	LoginFile string `json:",omitempty"`
	CAFile    string `json:",omitempty"`
	// CertificateFile and KeyFile show who zonectl is, if Kea asks for that.
	CertificateFile string `json:",omitempty"`
	KeyFile         string `json:",omitempty"`
}

func (a *KeaAccess) validate(sockets ...string) error {
	if a == nil {
		a = &KeaAccess{}
	}
	for _, path := range []string{a.LoginFile, a.CAFile, a.CertificateFile, a.KeyFile} {
		if path != "" && !strings.HasPrefix(path, "/") {
			return errors.New("the files in Kea need absolute paths")
		}
	}
	if (a.CertificateFile == "") != (a.KeyFile == "") {
		return errors.New("Kea needs CertificateFile and KeyFile together")
	}
	for _, s := range sockets {
		if u, err := url.Parse(s); err == nil && u.Scheme == "https" && a.LoginFile == "" && a.KeyFile == "" {
			return errors.New("a DHCP server at " + s + " needs a login or a client certificate. Name LoginFile, or CertificateFile and KeyFile, in Kea")
		}
	}
	return nil
}

// keaSocket accepts the path of a control socket, or the address of the same
// interface on another machine.
func keaSocket(s string) bool { return strings.HasPrefix(s, "/") || RestrictedURL(s) }

// A large subnet or zone gives a long answer. A silent server is given up soon,
// and one that keeps sending may take longer.
const maxServerReply = 64 << 20

var (
	keaPause     = 4 * time.Second
	maxReplyTime = 15 * time.Second
	// With a new configuration, Kea reads all its leases again before it answers.
	newConfigTime = 35 * time.Second
)

// keaRefusal is the answer of a Kea that understood a command and rejected it.
type keaRefusal struct{ command, reason string }

func (r keaRefusal) Error() string { return "Kea refused " + r.command + ": " + r.reason }

// patient reads until the server pauses too long, sends too much or takes too
// long altogether.
type patient struct {
	conn  net.Conn
	pause time.Duration
	end   time.Time
	size  int
}

func (p *patient) Read(b []byte) (int, error) {
	if p.size > maxServerReply {
		return 0, io.ErrUnexpectedEOF
	}
	next := time.Now().Add(p.pause)
	if next.After(p.end) {
		next = p.end
	}
	p.conn.SetReadDeadline(next)
	n, err := p.conn.Read(b)
	p.size += n
	return n, err
}

type keaResult struct {
	Result    *int
	Text      string
	Arguments json.RawMessage
}

func (c Config) kea(ctx context.Context, cmd string, args any, out any) error {
	msg := map[string]any{"command": cmd}
	if args != nil {
		msg["arguments"] = args
	}
	ask := c.keaNear
	if !strings.HasPrefix(c.Socket, "/") {
		ask = c.keaFar
	}
	result, err := ask(ctx, msg)
	if err != nil {
		return err
	}
	if *result.Result != 0 && !((cmd == "lease4-get-all" || cmd == "lease6-get-all") && *result.Result == 3) {
		return keaRefusal{cmd, shorten(cmp.Or(place.ReplaceAllString(result.Text, ""), fmt.Sprintf("result %d", *result.Result)))}
	}
	if out != nil && json.Unmarshal(result.Arguments, out) != nil {
		return errors.New("missing Kea arguments")
	}
	return nil
}

// place is where Kea found a mistake in a command that no person has seen.
var place = regexp.MustCompile(` ?\(?<wire>:\d+:\d+\)?`)

// patience tells how long Kea may be silent, and how long an answer may take.
func patience(msg map[string]any) (pause, whole time.Duration) {
	if msg["command"] == "config-set" {
		return newConfigTime, newConfigTime
	}
	return keaPause, maxReplyTime
}

// keaNear asks through the control socket on this machine.
func (c Config) keaNear(ctx context.Context, msg map[string]any) (result keaResult, err error) {
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return result, errors.New("Kea socket unavailable")
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(keaPause))
	if err = json.NewEncoder(conn).Encode(msg); err != nil {
		return result, errors.New("Kea send failed")
	}
	pause, whole := patience(msg)
	reply := &patient{conn: conn, pause: pause, end: time.Now().Add(whole)}
	if err = json.NewDecoder(reply).Decode(&result); reply.size > maxServerReply {
		return result, errors.New("the Kea reply is larger than zonectl accepts")
	}
	if err != nil || result.Result == nil {
		return result, errors.New("incomplete Kea reply")
	}
	return result, nil
}

// keaFar asks over HTTPS. The control agent passes the command on to the service
// that it names, and answers with a list of one.
func (c Config) keaFar(ctx context.Context, msg map[string]any) (result keaResult, err error) {
	access := c.Kea
	if access == nil {
		access = &KeaAccess{}
	}
	client, err := RestrictedClient(access.CAFile)
	if err != nil {
		return result, errors.New("missing Kea certificate authority")
	}
	_, client.Timeout = patience(msg)
	if access.KeyFile != "" {
		key, err := secret.Read(access.KeyFile)
		if err != nil {
			return result, secret.Reason(err, "missing key for Kea")
		}
		pem, err := secret.ReadSettings(access.CertificateFile)
		if err != nil {
			return result, secret.Reason(err, "missing certificate for Kea")
		}
		pair, err := tls.X509KeyPair(pem, key)
		if err != nil {
			return result, errors.New("the certificate and the key for Kea do not fit")
		}
		client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{pair}
	}
	msg["service"] = []string{strings.ToLower(keaSections(c.Scope).root)}
	body, err := json.Marshal(msg)
	if err != nil {
		return result, errors.New("Kea send failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Socket, bytes.NewReader(body))
	if err != nil {
		return result, errors.New("invalid Kea address")
	}
	req.Header.Set("Content-Type", "application/json")
	if access.LoginFile != "" {
		raw, err := secret.Read(access.LoginFile)
		name, password, ok := strings.Cut(strings.TrimSpace(string(raw)), ":")
		if err != nil || !ok || name == "" || password == "" || strings.ContainsAny(name+password, "\r\n") {
			return result, secret.Reason(err, "missing login for Kea. The file needs NAME:PASSWORD in one line")
		}
		req.SetBasicAuth(name, password)
	}
	resp, err := client.Do(req)
	if err != nil {
		var cert *tls.CertificateVerificationError
		var slow interface{ Timeout() bool }
		switch {
		case errors.As(err, &cert):
			return result, errors.New("the certificate of Kea is not trusted")
		case errors.As(err, &slow) && slow.Timeout():
			return result, errors.New("Kea did not answer in time")
		}
		return result, errors.New("Kea unavailable at " + c.Socket)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxServerReply+1))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return result, errors.New("Kea refused this login")
	case resp.StatusCode != http.StatusOK:
		return result, fmt.Errorf("Kea HTTP %d", resp.StatusCode)
	case len(data) > maxServerReply:
		return result, errors.New("the Kea reply is larger than zonectl accepts")
	case err != nil:
		return result, errors.New("incomplete Kea reply")
	}
	var list []keaResult
	if json.Unmarshal(data, &list) != nil || len(list) != 1 || list[0].Result == nil {
		return result, errors.New("incomplete Kea reply")
	}
	return list[0], nil
}
