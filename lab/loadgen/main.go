// SPDX-License-Identifier: BUSL-1.1

// Command loadgen puts a steady load on the servers of the isolated lab and
// writes down how long each answer took. It is a client only, and it refuses to
// start on a computer that is not a guest of the lab.
//
//	loadgen wire -seconds 60 -dns 400 -dhcp 40     names and leases, on the device guest
//	loadgen http -seconds 60 -readers 20           the management API, on its own guest
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("use wire or http"))
	}
	if err := insideLab(); err != nil {
		fail(err)
	}
	seconds, work, err := parseLoad(os.Args[1:])
	if err != nil {
		fail(err)
	}
	begin := time.Now()
	result := map[string]any{"begin": begin.UTC().Format(time.RFC3339), "seconds": seconds}
	switch x := work.(type) {
	case wire:
		result["dns"], result["dhcp"], result["clients"] = x.dns, x.dhcp, x.clients
	case api:
		result["readers"], result["pause_ns"] = x.readers, x.pause.Nanoseconds()
		result["checked_responses"] = true
	}
	timers := work.run(begin.Add(time.Duration(seconds) * time.Second))
	result["elapsed_ns"] = time.Since(begin).Nanoseconds()
	for name, t := range timers {
		result[name] = t.summary(seconds)
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		fail(err)
	}
}

type workload interface {
	run(time.Time) map[string]*timer
}

// Parse before taking a copy of either workload. A method value created
// earlier keeps its receiver's defaults even when the flags change later.
func parseLoad(args []string) (int, workload, error) {
	if len(args) == 0 {
		return 0, nil, errors.New("use wire or http")
	}
	set := flag.NewFlagSet(args[0], flag.ContinueOnError)
	seconds := set.Int("seconds", 60, "how long")
	var w wire
	var a api
	switch args[0] {
	case "wire":
		set.IntVar(&w.dns, "dns", 400, "name queries each second")
		set.IntVar(&w.dhcp, "dhcp", 40, "lease requests each second")
		set.IntVar(&w.clients, "clients", 40, "devices with a lease")
		set.StringVar(&w.server, "server", "192.0.2.10", "address of the DNS and DHCP servers")
		set.StringVar(&w.own, "own", "192.0.2.250", "own address, which also stands for the relay")
	case "http":
		set.IntVar(&a.readers, "readers", 20, "people who read at the same time")
		set.DurationVar(&a.pause, "pause", 100*time.Millisecond, "how long each one waits before the next request")
		set.StringVar(&a.token, "token-file", "/run/zc/netops", "token of an operator")
	default:
		return 0, nil, errors.New("use wire or http")
	}

	if err := set.Parse(args[1:]); err != nil {
		return 0, nil, err
	}
	if set.NArg() != 0 || *seconds <= 0 {
		return 0, nil, errors.New("expected a positive duration and no extra arguments")
	}
	if args[0] == "wire" {
		if w.dns < 0 || w.dns%2 != 0 || w.dhcp < 0 || w.clients < 1 || w.clients > 50 || w.dns+w.dhcp == 0 {
			return 0, nil, errors.New("use an even DNS rate, nonnegative rates, at least one request per second and 1 to 50 clients")
		}
		return *seconds, w, nil
	}
	if a.readers < 1 || a.pause < 0 {
		return 0, nil, errors.New("expected readers and a nonnegative delay")
	}
	return *seconds, a, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "loadgen:", err)
	os.Exit(2)
}

// insideLab looks for the private link of the lab, and for a way out, which a
// guest of the lab never has.
func insideLab() error {
	if _, err := net.InterfaceByName("ddi0"); err != nil {
		return errors.New("this is no guest of the isolated lab")
	}
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[1] == "00000000" {
			return errors.New("this guest has a way out")
		}
	}
	return nil
}

// timer keeps every answer time, so that no percentile is an estimate.
type timer struct {
	mu     sync.Mutex
	took   []time.Duration
	errors map[string]int
	late   int // started more than 50 ms after the plan, because this guest was busy
}

func (t *timer) add(d time.Duration, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		if t.errors == nil {
			t.errors = map[string]int{}
		}
		t.errors[err.Error()]++
		return
	}
	t.took = append(t.took, d)
}

func (t *timer) summary(seconds int) map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	slices.Sort(t.took)
	at := func(q float64) float64 {
		if len(t.took) == 0 {
			return 0
		}
		d := t.took[min(int(float64(len(t.took))*q), len(t.took)-1)]
		return float64(d) / float64(time.Millisecond)
	}
	failed := 0
	for _, n := range t.errors {
		failed += n
	}
	return map[string]any{"answers": len(t.took), "failed": failed, "errors": t.errors, "late": t.late, "per_second": float64(len(t.took)) / float64(seconds),
		"p50_ms": at(.5), "p95_ms": at(.95), "p99_ms": at(.99), "max_ms": at(1)}
}

// paced calls do at a steady rate until the end, whatever the answers do. Many
// workers share the rate, so one slow answer holds up none of the others.
func paced(until time.Time, rate, workers int, t *timer, do func(worker int) error) {
	if rate == 0 {
		return
	}
	var wait sync.WaitGroup
	start := time.Now()
	for w := range workers {
		wait.Go(func() {
			for n := w; ; n += workers {
				due := start.Add(time.Duration(n) * time.Second / time.Duration(rate))
				if due.After(until) {
					return
				}
				time.Sleep(time.Until(due))
				begin := time.Now()
				if begin.Sub(due) > 50*time.Millisecond {
					t.mu.Lock()
					t.late++
					t.mu.Unlock()
				}
				err := do(w)
				t.add(time.Since(begin), err)
			}
		})
	}
	wait.Wait()
}

type wire struct {
	dns, dhcp, clients int
	server, own        string
}

func (w wire) run(until time.Time) map[string]*timer {
	out := map[string]*timer{"authority": {}, "resolver": {}, "leases": {}}
	var wait sync.WaitGroup
	for name, port := range map[string]string{"authority": "5300", "resolver": "53"} {
		wait.Go(func() { w.ask(until, net.JoinHostPort(w.server, port), out[name]) })
	}
	wait.Go(func() { w.lease(until, out["leases"]) })
	wait.Wait()
	return out
}

// ask looks up the names that every site of the lab has.
func (w wire) ask(until time.Time, server string, t *timer) {
	names := []dns.Question{{Name: "plotter.lab.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, {Name: "45.2.0.192.in-addr.arpa.", Qtype: dns.TypePTR, Qclass: dns.ClassINET}, {Name: "owner.lab.test.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET}}
	const workers = 32
	conns := make([]*dns.Conn, workers)
	client := dns.Client{Net: "udp", Timeout: 2 * time.Second}
	paced(until, w.dns/2, workers, t, func(i int) error {
		if conns[i] == nil {
			c, err := client.Dial(server)
			if err != nil {
				return errors.New("no connection")
			}
			conns[i] = c
		}
		m := new(dns.Msg)
		m.Id, m.RecursionDesired = dns.Id(), true
		m.Question = []dns.Question{names[rand.IntN(len(names))]}
		r, _, err := client.ExchangeWithConn(m, conns[i])
		switch {
		case err != nil:
			// A late answer must not count for the next question.
			conns[i].Close()
			conns[i] = nil
			return errors.New("no answer")
		case !expectedRecord(m.Question[0], r):
			return errors.New("wrong DNS answer")
		}
		return nil
	})
}

// These three records in lab/start must survive every change and outage.
func expectedRecord(q dns.Question, r *dns.Msg) bool {
	if r.Rcode != dns.RcodeSuccess || r.Truncated || len(r.Question) != 1 || r.Question[0] != q || len(r.Answer) != 1 {
		return false
	}
	h := r.Answer[0].Header()
	if h.Class != q.Qclass || h.Rrtype != q.Qtype || !strings.EqualFold(h.Name, q.Name) {
		return false
	}
	switch v := r.Answer[0].(type) {
	case *dns.A:
		return v.A.Equal(net.IPv4(192, 0, 2, 46))
	case *dns.PTR:
		return strings.EqualFold(v.Ptr, "unexpected.lab.test.")
	case *dns.TXT:
		return slices.Equal(v.Txt, []string{"preserve"})
	}
	return false
}

// lease acts as a relay for many devices. Each one gets a lease and then keeps
// extending it, much more often than a real device would.
func (w wire) lease(until time.Time, t *timer) {
	if w.dhcp == 0 {
		return
	}
	own, server := net.ParseIP(w.own).To4(), net.ParseIP(w.server).To4()
	// A DHCP server answers a relay on this port.
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: own, Port: 67}, &net.UDPAddr{IP: server, Port: 67})
	if err != nil {
		t.add(0, err)
		return
	}
	defer conn.Close()
	var mu sync.Mutex
	waiting := map[uint32]chan []byte{}
	go func() {
		for {
			b := make([]byte, 1500)
			n, err := conn.Read(b)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil || n < 240 || b[0] != 2 {
				continue
			}
			mu.Lock()
			answer := waiting[binary.BigEndian.Uint32(b[4:])]
			mu.Unlock()
			if answer != nil {
				select {
				case answer <- b[:n]:
				default:
				}
			}
		}
	}()
	exchange := func(kind, want byte, mac net.HardwareAddr, current, asked, from net.IP) (net.IP, net.IP, error) {
		id := rand.Uint32()
		answer := make(chan []byte, 1)
		mu.Lock()
		waiting[id] = answer
		mu.Unlock()
		defer func() { mu.Lock(); delete(waiting, id); mu.Unlock() }()
		if _, err := conn.Write(request(kind, id, mac, own, current, asked, from)); err != nil {
			return nil, nil, errors.New("cannot send")
		}
		select {
		case b := <-answer:
			got, id := reply(b)
			if got != want {
				return nil, nil, fmt.Errorf("answer %d in place of %d", got, want)
			}
			if !id.Equal(server) || !expectedLease(b, mac, current, asked) {
				return nil, nil, errors.New("wrong lease answer")
			}
			return net.IP(b[16:20]), id, nil
		case <-time.After(2 * time.Second):
			return nil, nil, errors.New("no answer")
		}
	}
	leases := make([]net.IP, w.clients)
	paced(until, w.dhcp, w.clients, t, func(i int) error {
		mac := net.HardwareAddr{2, 0, 0, 0x10, 0, byte(i)}
		if leases[i] != nil {
			_, _, err := exchange(3, 5, mac, leases[i], nil, nil)
			if err != nil {
				leases[i] = nil
			}
			return err
		}
		offered, from, err := exchange(1, 2, mac, nil, nil, nil)
		if err != nil {
			return err
		}
		got, _, err := exchange(3, 5, mac, nil, offered, from)
		if err == nil {
			leases[i] = slices.Clone(got)
		}
		return err
	})
}

func expectedLease(b []byte, mac net.HardwareAddr, current, asked net.IP) bool {
	if len(b) < 240 || b[1] != 1 || b[2] != 6 || !slices.Equal(b[28:34], []byte(mac)) {
		return false
	}
	ip := net.IP(b[16:20])
	return ip[0] == 192 && ip[1] == 0 && ip[2] == 2 && ip[3] >= 100 && ip[3] <= 149 &&
		(current == nil || ip.Equal(current)) && (asked == nil || ip.Equal(asked))
}

// request writes a DHCP message as a relay passes it on.
func request(kind byte, id uint32, mac net.HardwareAddr, relay, current, asked, from net.IP) []byte {
	b := make([]byte, 240, 300)
	b[0], b[1], b[2], b[3] = 1, 1, 6, 1
	binary.BigEndian.PutUint32(b[4:], id)
	copy(b[12:16], current.To4())
	copy(b[24:28], relay)
	copy(b[28:44], mac)
	copy(b[236:], []byte{99, 130, 83, 99})
	b = append(b, 53, 1, kind, 55, 3, 1, 6, 15)
	if asked != nil {
		b = append(append(b, 50, 4), asked.To4()...)
	}
	if from != nil {
		b = append(append(b, 54, 4), from.To4()...)
	}
	return append(b, 255)
}

// reply returns the kind of a DHCP message and the server that sent it.
func reply(b []byte) (kind byte, server net.IP) {
	for o := b[240:]; len(o) > 1 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		n := int(o[1])
		if len(o) < 2+n {
			break
		}
		switch {
		case o[0] == 53 && n == 1:
			kind = o[2]
		case o[0] == 54 && n == 4:
			server = net.IP(o[2:6])
		}
		o = o[2+n:]
	}
	return kind, server
}

type api struct {
	readers int
	pause   time.Duration
	token   string
}

// run reads what the console reads, in about the same mixture.
func (a api) run(until time.Time) map[string]*timer {
	raw, err := os.ReadFile(a.token)
	if err != nil {
		fail(err)
	}
	paths := map[string]int{"inventory": 25, "changes": 25, "search?q=plotter": 20, "windows": 15, "overview": 5, "find?q=192.0.2.46": 5, "metrics": 5}
	out := map[string]*timer{}
	var deck []string
	for p, weight := range paths {
		name, _, _ := strings.Cut(p, "?")
		out[name] = &timer{}
		for range weight {
			deck = append(deck, p)
		}
	}
	client := http.Client{Timeout: 70 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: a.readers}}
	var wait sync.WaitGroup
	for range a.readers {
		wait.Go(func() {
			for time.Now().Before(until) {
				p := deck[rand.IntN(len(deck))]
				name, _, _ := strings.Cut(p, "?")
				r, _ := http.NewRequest("GET", "http://127.0.0.1:8771/v1/"+p, nil)
				r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(raw)))
				begin := time.Now()
				resp, err := client.Do(r)
				if err != nil {
					out[name].add(0, errors.New("no answer"))
					time.Sleep(a.pause)
					continue
				}
				err = checkResponse(name, resp)
				out[name].add(time.Since(begin), err)
				time.Sleep(a.pause)
			}
		})
	}
	wait.Wait()
	return out
}

// These invariants hold throughout this one-site workload, including before
// the first publication and after all hundred. A site-level read error may
// appear inside a successful HTTP response. Never log response bodies.
func checkResponse(name string, resp *http.Response) error {
	defer resp.Body.Close()
	const limit = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return errors.New("incomplete API response")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if len(body) > limit || !expectedAPI(name, body) {
		return errors.New("unexpected API response")
	}
	return nil
}

func expectedAPI(name string, body []byte) bool {
	const prefix = "192.0.2.0/24"
	const plotter = "plotter.lab.test."
	type entry struct{ Name, Address string }
	switch name {
	case "inventory":
		var r struct {
			Snapshot struct {
				Scope struct{ Prefix string }
				Plan  []entry
			}
		}
		return json.Unmarshal(body, &r) == nil && r.Snapshot.Scope.Prefix == prefix && slices.ContainsFunc(r.Snapshot.Plan, func(e entry) bool { return e.Name == plotter })
	case "changes":
		type job struct{ Revision, State string }
		var jobs []job
		return json.Unmarshal(body, &jobs) == nil && jobs != nil &&
			!slices.ContainsFunc(jobs, func(j job) bool { return j.State == "" || j.Revision == "" })
	case "windows":
		var r struct {
			Now                time.Time
			Active             json.RawMessage
			Freezes, Schedules []json.RawMessage
		}
		return json.Unmarshal(body, &r) == nil && !r.Now.IsZero() && r.Active != nil && r.Freezes != nil && r.Schedules != nil
	case "search":
		var r struct {
			Matches int
			Entries []entry
		}
		return json.Unmarshal(body, &r) == nil && r.Matches > 0 && slices.ContainsFunc(r.Entries, func(e entry) bool { return e.Name == plotter })
	case "overview", "find":
		var sites []struct {
			Prefix           string
			Problem          *string
			Devices, Matches int
			Entries          []entry
		}
		if json.Unmarshal(body, &sites) != nil || len(sites) != 1 {
			return false
		}
		s := sites[0]
		if s.Prefix != prefix || s.Problem == nil || *s.Problem != "" {
			return false
		}
		if name == "overview" {
			return s.Devices > 0
		}
		return s.Matches > 0 && slices.ContainsFunc(s.Entries, func(e entry) bool { return e.Address == "192.0.2.46" })
	case "metrics":
		readable := 0
		for line := range strings.SplitSeq(string(body), "\n") {
			if strings.HasPrefix(line, "zonectl_site_readable{") {
				if line != `zonectl_site_readable{tenant="demo",site="bench",view="internal"} 1` {
					return false
				}
				readable++
			}
		}
		return readable == 1
	}
	return false
}
