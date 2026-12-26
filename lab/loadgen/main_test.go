// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestLoadAnswers(t *testing.T) {
	for _, text := range []string{"plotter.lab.test. 20 IN A 192.0.2.46", "45.2.0.192.in-addr.arpa. 20 IN PTR unexpected.lab.test.", `owner.lab.test. 20 IN TXT "preserve"`} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		q := dns.Question{Name: rr.Header().Name, Qtype: rr.Header().Rrtype, Qclass: dns.ClassINET}
		r := &dns.Msg{Question: []dns.Question{q}, Answer: []dns.RR{rr}}
		if !expectedRecord(q, r) {
			t.Fatal(text)
		}
		switch v := rr.(type) {
		case *dns.A:
			v.A = net.IPv4(192, 0, 2, 45)
		case *dns.PTR:
			v.Ptr = "plotter.lab.test."
		case *dns.TXT:
			v.Txt = []string{"changed"}
		}
		if expectedRecord(q, r) {
			t.Fatal("wrong answer counted as successful", rr)
		}
	}
	mac := net.HardwareAddr{2, 0, 0, 0x10, 0, 7}
	ip := net.IPv4(192, 0, 2, 100)
	b := make([]byte, 240)
	b[1], b[2] = 1, 6
	copy(b[16:], ip.To4())
	copy(b[28:], mac)
	if !expectedLease(b, mac, nil, ip) || !expectedLease(b, mac, ip, nil) {
		t.Fatal("matching lease rejected")
	}
	b[19]++
	if expectedLease(b, mac, nil, ip) || expectedLease(b, mac, ip, nil) {
		t.Fatal("wrong address at acquisition or renewal")
	}
	b[19] = 150
	if expectedLease(b, mac, nil, nil) {
		t.Fatal("outside dynamic pool")
	}
	b[19], b[33] = 100, 8
	if expectedLease(b, mac, nil, nil) {
		t.Fatal("another device")
	}
}

func TestMessages(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0x10, 0, 7}
	relay := net.ParseIP("192.0.2.250").To4()
	b := request(3, 0x01020304, mac, relay, nil, net.ParseIP("192.0.2.100"), net.ParseIP("192.0.2.10"))
	if len(b) < 240 || !bytes.Equal(b[4:8], []byte{1, 2, 3, 4}) || !net.IP(b[24:28]).Equal(relay) || !bytes.Equal(b[28:34], mac) || b[len(b)-1] != 255 {
		t.Fatal(b)
	}
	// The same options in an answer give its kind and its sender.
	b[0] = 2
	if kind, server := reply(b); kind != 3 || !server.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatal(kind, server)
	}
	for n := 240; n < len(b); n++ {
		reply(b[:n]) // a cut message must not stop the measurement
	}
}

func TestSummary(t *testing.T) {
	var x timer
	for i := 1; i <= 100; i++ {
		x.add(time.Duration(i)*time.Millisecond, nil)
	}
	x.add(0, errors.New("no answer"))
	x.add(0, errors.New("no answer"))
	s := x.summary(10)
	if s["answers"] != 100 || s["failed"] != 2 || s["p50_ms"] != 51.0 || s["p95_ms"] != 96.0 || s["p99_ms"] != 100.0 || s["max_ms"] != 100.0 || s["per_second"] != 10.0 {
		t.Fatal(s)
	}
	if insideLab() == nil {
		t.Fatal("this computer is no guest of the lab")
	}
}

func TestPace(t *testing.T) {
	var x timer
	begin := time.Now()
	paced(begin.Add(200*time.Millisecond), 100, 4, &x, func(int) error { return nil })
	if n := len(x.took); n < 15 || n > 21 {
		t.Fatal(n, "of about 20 calls")
	}
}

func TestWorkloadFlags(t *testing.T) {
	for _, tt := range []struct {
		args    []string
		seconds int
		want    workload
	}{
		{[]string{"wire", "-seconds", "15", "-dns", "100", "-dhcp", "10", "-clients", "25"}, 15, wire{100, 10, 25, "192.0.2.10", "192.0.2.250"}},
		{[]string{"http", "-readers", "10", "-pause", "500ms", "-token-file", "/run/example"}, 60, api{10, 500 * time.Millisecond, "/run/example"}},
		{[]string{"wire"}, 60, wire{400, 40, 40, "192.0.2.10", "192.0.2.250"}},
		{[]string{"http"}, 60, api{20, 100 * time.Millisecond, "/run/zc/netops"}},
	} {
		seconds, got, err := parseLoad(tt.args)
		if err != nil || seconds != tt.seconds || got != tt.want {
			t.Errorf("%v: %d %+v %v", tt.args, seconds, got, err)
		}
	}
	for _, args := range [][]string{{"wire", "-dns", "11"}, {"http", "-readers", "0"}, {"wire", "-clients", "51"}, {"wire", "-dhcp", "-1"}, {"http", "-pause", "-1s"}, {"wire", "-seconds", "0"}, {"http", "extra"}} {
		if _, _, err := parseLoad(args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
