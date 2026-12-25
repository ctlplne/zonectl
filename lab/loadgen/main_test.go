// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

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
