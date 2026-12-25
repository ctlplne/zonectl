// SPDX-License-Identifier: BUSL-1.1

package standin

import (
	"crypto"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Signer imitates a PowerDNS server with signing keys, the zone above it and a
// validating resolver. The keys and signatures are real.
type Signer struct {
	mu      sync.Mutex
	Zone    string
	TTL     uint32
	Serial  uint32
	DS      []string // at the parent zone
	Writes  []string // methods and paths
	Raised  int      // how often the serial went up
	Signed  bool     // the last change prepared the proofs for missing names
	Before  func(call string) int
	After   func(call string) bool // true loses the answer
	Leaked  string                 // the private part of the last key
	last    int
	keys    []*signerKey
	Lagging []*signerKey // what the second name server still shows
	Late    bool
}
type signerKey struct {
	id      int
	key     *dns.DNSKEY
	private crypto.Signer
}

func NewSigner(zone string) *Signer {
	return &Signer{Zone: zone, TTL: 1, Serial: 1}
}

// Do runs fn while no request is served.
func (s *Signer) Do(fn func(*Signer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

func (s *Signer) dnsKeyDS(k *signerKey) string {
	d := k.key.ToDS(dns.SHA256)
	return fmt.Sprintf("%d %d %d %s", d.KeyTag, d.Algorithm, d.DigestType, strings.ToUpper(d.Digest))
}

// KeyDS lists the DS form of every key.
func (s *Signer) KeyDS() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	for _, k := range s.keys {
		out = append(out, s.dnsKeyDS(k))
	}
	return out
}

// Add makes a key as an administrator does, beside this program.
func (s *Signer) Add() int {
	s.last++
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: s.Zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: s.TTL}, Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	p, err := k.Generate(256)
	if err != nil {
		panic(err)
	}
	s.keys = append(s.keys, &signerKey{s.last, k, p.(crypto.Signer)})
	return s.last
}

func (s *Signer) describe(k *signerKey) map[string]any {
	return map[string]any{"type": "Cryptokey", "id": k.id, "keytype": "csk", "active": true, "published": true, "flags": 257, "algorithm": "ECDSAP256SHA256", "bits": 256,
		"dnskey": fmt.Sprintf("%d %d %d %s", k.key.Flags, k.key.Protocol, k.key.Algorithm, k.key.PublicKey), "ds": []string{strings.ToLower(s.dnsKeyDS(k))}}
}

// ServeHTTP is the part of the PowerDNS API that deals with one zone.
func (s *Signer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	below, ok := strings.CutPrefix(r.URL.Path, "/api/v1/servers/localhost/zones/"+s.Zone)
	call := r.Method + " " + below
	fail := func(code int, text string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"error": text})
	}
	if !ok || r.Header.Get("X-API-Key") == "" {
		fail(404, "Could not find domain")
		return
	}
	if r.Method != http.MethodGet {
		if s.Before != nil {
			if code := s.Before(call); code != 0 {
				fail(code, "refused by the test")
				return
			}
		}
		s.Writes = append(s.Writes, call)
	}
	var reply any
	code := 200
	switch {
	case call == "GET ":
		reply = map[string]any{"name": s.Zone, "rrsets": []any{
			map[string]any{"name": s.Zone, "type": "SOA", "ttl": s.TTL, "records": []any{map[string]any{"content": s.soa().String()[len(s.soa().Hdr.String()):]}}}}}
	case call == "GET /cryptokeys":
		list := []any{}
		for _, k := range s.keys {
			list = append(list, s.describe(k))
		}
		reply = list
	case call == "POST /cryptokeys":
		var in struct {
			KeyType           string
			Active, Published bool
			Algorithm         int
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.KeyType != "csk" || !in.Active || !in.Published || in.Algorithm != 13 {
			fail(422, "unexpected key")
			return
		}
		s.Add()
		made := s.describe(s.keys[len(s.keys)-1])
		s.Leaked = "Private-key-format: v1.2 synthetic"
		made["privatekey"] = s.Leaked
		s.Signed = false
		reply, code = made, 201
	case strings.HasPrefix(call, "DELETE /cryptokeys/"):
		id, _ := strconv.Atoi(strings.TrimPrefix(below, "/cryptokeys/"))
		n := len(s.keys)
		s.keys = slices.DeleteFunc(slices.Clone(s.keys), func(k *signerKey) bool { return k.id == id })
		if len(s.keys) == n {
			fail(422, "Could not DELETE "+strconv.Itoa(id))
			return
		}
		code = 204
	case call == "PUT /rectify":
		if len(s.keys) == 0 {
			fail(422, "Zone '"+s.Zone+"' is not DNSSEC signed, not rectifying.")
			return
		}
		s.Signed = true
		reply = map[string]string{"result": "Rectified"}
	case call == "PATCH ":
		var in struct {
			RRSets []struct {
				Type    string
				Records []struct{ Content string }
			}
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.RRSets) != 1 || in.RRSets[0].Type != "SOA" {
			fail(422, "unexpected change")
			return
		}
		n, _ := strconv.ParseUint(strings.Fields(in.RRSets[0].Records[0].Content)[2], 10, 32)
		if uint32(n) <= s.Serial {
			fail(422, "the serial went back")
			return
		}
		s.Serial, s.Raised, code = uint32(n), s.Raised+1, 204
	default:
		fail(404, "Not Found")
		return
	}
	if r.Method != http.MethodGet && s.After != nil && s.After(call) {
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(code)
	if reply != nil {
		json.NewEncoder(w).Encode(reply)
	}
}

func (s *Signer) soa() *dns.SOA {
	return &dns.SOA{Hdr: dns.RR_Header{Name: s.Zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: s.TTL}, Ns: "ns." + s.Zone, Mbox: "host." + s.Zone, Serial: s.Serial, Refresh: 60, Retry: 30, Expire: 3600, Minttl: s.TTL}
}

func (s *Signer) sign(set []dns.RR, keys []*signerKey) []dns.RR {
	out := slices.Clone(set)
	for _, k := range keys {
		sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: s.Zone, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: s.TTL}, Algorithm: k.key.Algorithm, KeyTag: k.key.KeyTag(), SignerName: s.Zone,
			Inception: uint32(time.Now().Add(-time.Hour).Unix()), Expiration: uint32(time.Now().Add(240 * time.Hour).Unix())}
		if err := sig.Sign(k.private, slices.Clone(set)); err != nil {
			panic(err)
		}
		out = append(out, sig)
	}
	return out
}

// Serve answers as the first or second name server, the parent or the resolver.
func (s *Signer) Serve(role string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, q *dns.Msg) {
		s.mu.Lock()
		defer s.mu.Unlock()
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = role != "resolver"
		keys := s.keys
		if role == "second" && s.Late {
			keys = s.Lagging
		}
		ns := &dns.NS{Hdr: dns.RR_Header{Name: s.Zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: s.TTL}, Ns: "ns.example."}
		question := q.Question[0]
		switch {
		case role == "resolver":
			m.RecursionAvailable = true
			fits := slices.ContainsFunc(s.keys, func(k *signerKey) bool { return slices.Contains(s.DS, s.dnsKeyDS(k)) })
			if len(s.DS) > 0 && !fits && !q.CheckingDisabled {
				m.Rcode = dns.RcodeServerFailure
				break
			}
			m.AuthenticatedData = len(s.DS) > 0 && fits
			if question.Name != s.Zone {
				m.Rcode = dns.RcodeNameError
			}
		case role == "parent" && question.Qtype == dns.TypeDS:
			for _, text := range s.DS {
				d, err := dns.NewRR(fmt.Sprintf("%s %d IN DS %s", s.Zone, s.TTL, text))
				if err != nil {
					panic(err)
				}
				m.Answer = append(m.Answer, d)
			}
		case role == "parent":
			m.Authoritative = false
			m.Ns = []dns.RR{ns}
		case question.Qtype == dns.TypeSOA:
			m.Answer = s.sign([]dns.RR{s.soa()}, keys)
		case question.Qtype == dns.TypeNS:
			m.Answer = []dns.RR{ns}
		case question.Qtype == dns.TypeDNSKEY && len(keys) > 0:
			var set []dns.RR
			for _, k := range keys {
				set = append(set, k.key)
			}
			m.Answer = s.sign(set, keys)
		}
		w.WriteMsg(m)
	}
}

// Lag lets the second name server keep its present keys.
func (s *Signer) Lag(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Late, s.Lagging = on, slices.Clone(s.keys)
}
