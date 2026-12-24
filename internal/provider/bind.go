package provider

// Read-only BIND 9 support. Zones are read with an authenticated full zone
// transfer (RFC 5936) signed with a TSIG key (RFC 8945). A key that selects one
// BIND view reads only that view. zonectl never writes to a BIND server.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// BIND names the transfer endpoint for one view and a tsig-keygen key file.
type BIND struct {
	Transfer, KeyFile string
}

// ErrReadOnlyBIND is returned for any write grant on a BIND 9 site.
var ErrReadOnlyBIND = errors.New("BIND 9 zones are read-only. Grant writes only on a PowerDNS site")

const maxTransferRecords = 200000

var keyFile = regexp.MustCompile(`^\s*key\s+"([A-Za-z0-9._-]{1,63})"\s*\{\s*algorithm\s+(hmac-sha256|hmac-sha384|hmac-sha512)\s*;\s*secret\s+"([A-Za-z0-9+/=]{16,200})"\s*;\s*\}\s*;\s*$`)

type tsigKey struct{ name, algorithm, secret string }

func (b BIND) validate() error {
	a, err := netip.ParseAddrPort(b.Transfer)
	if err != nil || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || !strings.HasPrefix(b.KeyFile, "/") {
		return errors.New("BIND 9 needs a literal transfer address with a port and an absolute TSIG key file")
	}
	return nil
}

// readKey accepts exactly one key in the format written by tsig-keygen.
func (b BIND) readKey() (tsigKey, error) {
	raw, err := os.ReadFile(b.KeyFile)
	if err != nil || len(raw) > 4096 {
		return tsigKey{}, errors.New("missing TSIG key")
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
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", b.Transfer)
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
			r = &ddi.Record{Zone: zone, Name: name, Type: typ, TTL: h.Ttl, ManagedType: typ == "A" || typ == "PTR"}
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
		out = append(out, *sets[k])
	}
	return out, head.Serial, nil
}
