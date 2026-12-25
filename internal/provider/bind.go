// SPDX-License-Identifier: BUSL-1.1

package provider

// BIND 9 support. Zones are read with an authenticated full zone transfer
// (RFC 5936) signed with a TSIG key (RFC 8945). A key that selects one BIND view
// reads only that view. Writes need a separate update key in an execution grant
// and use dynamic updates (RFC 2136) whose prerequisites BIND checks atomically.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/secret"
)

// BIND names the transfer endpoint for one view and a tsig-keygen key file.
type BIND struct {
	Transfer, KeyFile string
	// managed is set only after the server validates an execution grant.
	managed bool
	update  *bindUpdate
}

// bindUpdate stays on the writer. The observing configuration never holds it.
type bindUpdate struct{ endpoint, keyFile string }

// ErrBINDGrant is returned when a write grant does not fit a BIND 9 site.
var ErrBINDGrant = errors.New("a BIND 9 grant needs an exclusive scope, a literal update address and an absolute update key file separate from the transfer key")

const maxTransferRecords = 200000

var keyFile = regexp.MustCompile(`^\s*key\s+"([A-Za-z0-9._-]{1,63})"\s*\{\s*algorithm\s+(hmac-sha256|hmac-sha384|hmac-sha512)\s*;\s*secret\s+"([A-Za-z0-9+/=]{16,200})"\s*;\s*\}\s*;\s*$`)

type tsigKey struct{ name, algorithm, secret string }

func literalEndpoint(s string) bool {
	a, err := netip.ParseAddrPort(s)
	return err == nil && a.Port() != 0 && a.Addr().Zone() == "" && !a.Addr().IsUnspecified() && !a.Addr().IsMulticast()
}

func (b BIND) validate() error {
	if !literalEndpoint(b.Transfer) || !strings.HasPrefix(b.KeyFile, "/") {
		return errors.New("BIND 9 needs a literal transfer address with a port and an absolute TSIG key file")
	}
	return nil
}

// readKey accepts exactly one key in the format written by tsig-keygen.
func (b BIND) readKey() (tsigKey, error) { return readTSIG(b.KeyFile) }

func readTSIG(path string) (tsigKey, error) {
	raw, err := secret.Read(path)
	if err != nil || len(raw) > 4096 {
		return tsigKey{}, secret.Reason(err, "missing TSIG key")
	}
	m := keyFile.FindSubmatch(raw)
	if m == nil {
		return tsigKey{}, errors.New("unsupported TSIG key file")
	}
	if _, err := base64.StdEncoding.DecodeString(string(m[3])); err != nil {
		return tsigKey{}, errors.New("unsupported TSIG key file")
	}
	alg := map[string]string{"hmac-sha256": dns.HmacSHA256, "hmac-sha384": dns.HmacSHA384, "hmac-sha512": dns.HmacSHA512}[string(m[2])]
	return tsigKey{dns.Fqdn(strings.ToLower(string(m[1]))), alg, string(m[3])}, nil
}

// transfer reads one complete zone. Every message must carry a valid TSIG
// signature. The zone must start and end with the same SOA.
func (b BIND) transfer(ctx context.Context, zone string) ([]ddi.Record, uint32, error) {
	key, err := b.readKey()
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := dialDNS(ctx, "tcp", b.Transfer)
	if err != nil {
		return nil, 0, errors.New("BIND 9 unavailable")
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	// With a secret configured, every message is verified and MACs are chained.
	// An unsigned or altered message ends the transfer with an error.
	t := &dns.Transfer{Conn: &dns.Conn{Conn: raw}, TsigSecret: map[string]string{key.name: key.secret}, ReadTimeout: time.Until(deadline)}
	q := new(dns.Msg).SetAxfr(zone)
	q.SetTsig(key.name, key.algorithm, 300, time.Now().Unix())
	ch, err := t.In(q, b.Transfer)
	if err != nil {
		return nil, 0, errors.New("BIND 9 unavailable")
	}
	var rrs []dns.RR
	var failure error
	for env := range ch {
		if failure != nil {
			continue
		}
		switch {
		case env.Error == nil:
		case errors.Is(env.Error, dns.ErrAuth), errors.Is(env.Error, dns.ErrSig), errors.Is(env.Error, dns.ErrSecret), errors.Is(env.Error, dns.ErrTime), errors.Is(env.Error, dns.ErrNoSig), errors.Is(env.Error, dns.ErrKeyAlg):
			failure = errors.New("zone transfer signature rejected")
		case strings.Contains(env.Error.Error(), "xfr"):
			failure = errors.New("zone transfer refused")
		default:
			failure = errors.New("incomplete zone transfer")
		}
		rrs = append(rrs, env.RR...)
		if failure == nil && len(rrs) > maxTransferRecords {
			failure = errors.New("zone exceeds the transfer record limit")
		}
	}
	if failure != nil {
		return nil, 0, failure
	}
	if len(rrs) < 2 {
		return nil, 0, errors.New("incomplete zone transfer")
	}
	return group(zone, rrs)
}

func group(zone string, rrs []dns.RR) ([]ddi.Record, uint32, error) {
	head, ok1 := rrs[0].(*dns.SOA)
	tail, ok2 := rrs[len(rrs)-1].(*dns.SOA)
	if !ok1 || !ok2 || !strings.EqualFold(head.Hdr.Name, zone) || head.Serial != tail.Serial || !strings.EqualFold(tail.Hdr.Name, zone) {
		return nil, 0, errors.New("incomplete zone, no matching SOA")
	}
	sets := map[[2]string]*ddi.Record{}
	var order [][2]string
	for _, rr := range rrs[:len(rrs)-1] {
		h := rr.Header()
		name := strings.ToLower(h.Name)
		if h.Class != dns.ClassINET || !dns.IsSubDomain(zone, name) {
			return nil, 0, errors.New("out-of-zone record")
		}
		typ := dns.TypeToString[h.Rrtype]
		if typ == "" {
			typ = fmt.Sprintf("TYPE%d", h.Rrtype)
		}
		if h.Rrtype == dns.TypeSOA && name == zone && len(order) > 0 {
			return nil, 0, errors.New("unexpected SOA inside the zone")
		}
		value := strings.TrimPrefix(rr.String(), h.String())
		switch v := rr.(type) {
		case *dns.RFC3597:
			value = fmt.Sprintf(`\# %d %s`, len(v.Rdata)/2, v.Rdata)
		case *dns.A:
			value = v.A.String()
		case *dns.PTR:
			value = strings.ToLower(v.Ptr)
		}
		k := [2]string{name, typ}
		r := sets[k]
		if r == nil {
			r = &ddi.Record{Zone: zone, Name: name, Type: typ, TTL: h.Ttl, ManagedType: managedType(typ)}
			sets[k] = r
			order = append(order, k)
		}
		r.TTL = min(r.TTL, h.Ttl)
		if !slices.Contains(r.Values, value) {
			r.Values = append(r.Values, value)
		}
	}
	out := make([]ddi.Record, 0, len(order))
	for _, k := range order {
		// A set has no order. Sort it so equal sets always compare equal.
		slices.Sort(sets[k].Values)
		out = append(out, *sets[k])
	}
	return out, head.Serial, nil
}

// ErrPrerequisite means the provider refused the update because the name or
// record set was not what the approved plan expects. It changed nothing.
var ErrPrerequisite = errors.New("provider state differs from the approved prerequisites")

// Refusal means that the provider understood a write and rejected it, so nothing
// of it was stored. Repeating the same write cannot help.
type Refusal struct {
	Keys   []string // the record sets at fault, if known
	Reason string
}

func (r Refusal) Error() string {
	return "update refused. " + r.Reason
}

// writer returns a copy that can send updates. The grant is checked again here.
func (b BIND) writer(g Grant) (*BIND, error) {
	if !literalEndpoint(g.API) || !strings.HasPrefix(g.UpdateKeyFile, "/") || g.UpdateKeyFile == b.KeyFile {
		return nil, ErrBINDGrant
	}
	b.managed = true
	b.update = &bindUpdate{g.API, g.UpdateKeyFile}
	return &b, nil
}

// Manage marks an observing site as managed after its grant validates.
func (c *Config) Manage(g Grant) error {
	if _, err := c.Writer(g); err != nil {
		return err
	}
	if c.BIND != nil {
		b := *c.BIND
		b.managed = true
		c.BIND = &b
	}
	if c.Cloud != nil {
		x := *c.Cloud
		x.managed = true
		c.Cloud = &x
	}
	c.pairManaged = c.PeerSocket != ""
	return nil
}

// copyWait bounds the wait for a secondary server that zonectl reads.
const copyWait = 8 * time.Second

// sameCopy compares the zone that takes the updates with the one that zonectl
// reads. BIND picks a view by the key, so an update key in the wrong view would
// publish names where nobody expects them.
func (b BIND) sameCopy(ctx context.Context, zone string) error {
	differs := false
	for end := time.Now().Add(copyWait); ; time.Sleep(250 * time.Millisecond) {
		there, here := apex(ctx, b.update.endpoint, b.update.keyFile, zone), apex(ctx, b.Transfer, b.KeyFile, zone)
		silent := there == "" || here == ""
		if !silent && there == here || silent && !differs {
			return nil // A server may answer only updates, and refuses those of a wrong key itself.
		}
		differs = true
		if ctx.Err() != nil || time.Now().After(end) {
			return fmt.Errorf("nothing was written, because the update key reaches another copy of %s than the transfer key. Check which view of BIND 9 each key selects. If zonectl reads a secondary server, check why it is behind", zone)
		}
	}
}

// apex returns the SOA record that a server shows to the holder of a key, or
// nothing if it gives no signed answer.
func apex(ctx context.Context, server, file, zone string) string {
	key, err := readTSIG(file)
	if err != nil {
		return ""
	}
	m := new(dns.Msg).SetQuestion(zone, dns.TypeSOA)
	m.RecursionDesired = false
	m.SetTsig(key.name, key.algorithm, 300, time.Now().Unix())
	r, err := exchange(ctx, dns.Client{Net: "tcp", Timeout: 2 * time.Second, TsigSecret: map[string]string{key.name: key.secret}}, m, server)
	if err != nil || r.IsTsig() == nil || !r.Authoritative || r.Rcode != dns.RcodeSuccess {
		return ""
	}
	for _, x := range r.Answer {
		if soa, ok := x.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, zone) {
			return strings.ToLower(strings.TrimPrefix(soa.String(), soa.Hdr.String()))
		}
	}
	return ""
}

// send dispatches one update message. BIND applies all of it or none of it.
func (b BIND) send(ctx context.Context, m *dns.Msg) error {
	if b.update == nil {
		return ErrBINDGrant
	}
	key, err := readTSIG(b.update.keyFile)
	if err != nil {
		return err
	}
	if err = b.sameCopy(ctx, m.Question[0].Name); err != nil {
		return err
	}
	m.SetTsig(key.name, key.algorithm, 300, time.Now().Unix())
	client := dns.Client{Net: "tcp", Timeout: 5 * time.Second, TsigSecret: map[string]string{key.name: key.secret}}
	r, err := exchange(ctx, client, m, b.update.endpoint)
	if err != nil {
		if errors.Is(err, dns.ErrAuth) {
			// This answer proves nothing, but it can name the cause.
			if t := r.IsTsig(); t != nil && t.Error == dns.RcodeBadTime {
				return errors.New("BIND 9 rejected the time of the signature. Correct the clock of this machine or of the server")
			}
			return errors.New("BIND 9 rejected the update key")
		}
		return errors.New("no usable BIND 9 update response")
	}
	if r.IsTsig() == nil || !r.Response || r.Opcode != dns.OpcodeUpdate {
		return errors.New("no usable BIND 9 update response")
	}
	switch r.Rcode {
	case dns.RcodeSuccess:
		return nil
	case dns.RcodeYXDomain, dns.RcodeYXRrset, dns.RcodeNXRrset, dns.RcodeNameError:
		return ErrPrerequisite
	}
	return Refusal{Reason: "BIND 9 answered " + dns.RcodeToString[r.Rcode]}
}

func record(name string, ttl uint32, typ, value string) (dns.RR, error) {
	r, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", name, ttl, typ, value))
	if err != nil || r == nil {
		return nil, errors.New("invalid record in the approved plan")
	}
	return r, nil
}

// publish adds one record only if no record of any type uses the name. With a
// sibling, the other address type is there, so the update names what must be
// absent instead.
func (b BIND) publish(ctx context.Context, zone, name, typ, value string, ttl uint32, sibling bool) error {
	r, err := record(name, ttl, typ, value)
	if err != nil {
		return err
	}
	m := new(dns.Msg).SetUpdate(zone)
	if sibling {
		alias := &dns.ANY{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME}}
		m.RRsetNotUsed([]dns.RR{r, alias})
	} else {
		m.NameNotUsed([]dns.RR{r})
	}
	m.Insert([]dns.RR{r})
	return b.send(ctx, m)
}

// withdraw removes one value only if the whole set is still the approved one.
func (b BIND) withdraw(ctx context.Context, r ddi.Removal) error {
	if !managedType(r.Before.Type) {
		return errors.New("unexpected record type")
	}
	var set []dns.RR
	for _, v := range r.Before.Values {
		x, err := record(r.Before.Name, r.Before.TTL, r.Before.Type, v)
		if err != nil {
			return err
		}
		set = append(set, x)
	}
	gone, err := record(r.Before.Name, r.Before.TTL, r.Before.Type, r.Remove)
	if err != nil {
		return err
	}
	m := new(dns.Msg).SetUpdate(r.Before.Zone)
	m.Used(set)
	m.Remove([]dns.RR{gone})
	return b.send(ctx, m)
}
