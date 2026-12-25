// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func TestPairNeedsBothWriteSockets(t *testing.T) {
	c := Config{Scope: ddi.Scope{Tenant: "test", Site: "lab", Domain: "internal", View: "internal", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", Prefix: "192.0.2.0/24", SubnetID: 7},
		Authority: "192.0.2.10:5300", Resolver: "192.0.2.10:53", API: "127.0.0.1:8081", Socket: "/run/primary", KeyFile: "/run/key"}
	grant := Grant{Scope: c.Scope, Lock: "/run/lock", Socket: "/run/write", API: "127.0.0.1:8083", Exclusive: true}
	if _, err := c.Writer(grant); err != nil {
		t.Fatal("invalid grant fixture", err)
	}
	for _, invalid := range []string{c.Socket, "relative"} {
		c.PeerSocket = invalid
		if c.Validate() == nil {
			t.Fatal("invalid peer socket", invalid)
		}
	}
	c.PeerSocket = "/run/standby"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Writer(grant); !errors.Is(err, ErrPairGrant) {
		t.Fatal("granted single-peer writer for an HA scope", err)
	}
	if err := c.Manage(grant); err == nil || c.pairManaged {
		t.Fatal("a pair counts as managed without a grant for both servers", err)
	}
	for _, bad := range []string{"/run/write", "relative"} {
		grant.PeerSocket = bad
		if _, err := c.Writer(grant); err == nil {
			t.Fatal("accepted the peer socket", bad)
		}
	}
	grant.PeerSocket = "/run/write2"
	w, err := c.Writer(grant)
	if err != nil || w.Socket != "/run/write" || w.PeerSocket != "/run/write2" || c.Manage(grant) != nil || !c.pairManaged {
		t.Fatal(w.Socket, w.PeerSocket, err)
	}
	c.PeerSocket = ""
	if _, err := c.Writer(grant); !errors.Is(err, ErrPairGrant) {
		t.Fatal("a site without a pair took the socket of a second server", err)
	}
}

func startPair(t *testing.T, mode string, away time.Duration) *standin.KeaPair {
	t.Helper()
	dir, err := os.MkdirTemp("", "zp") // Unix socket paths have a short limit.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	second, _ := ddi.PairMode(mode)
	p, err := standin.NewKeaPair(dir, mode, second, sharedKea, away)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func reserved(p *standin.KeaPair, x *standin.KeaServer, address string) bool {
	return slices.ContainsFunc(p.Subnet(x)["reservations"].([]any), func(r any) bool { return r.(map[string]any)["ip-address"] == address })
}

func TestReservationOnAPair(t *testing.T) {
	a := ddi.Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:07", Name: "printer.lab.test."}
	for mode, second := range map[string]string{"hot-standby": "standby", "load-balancing": "secondary"} {
		t.Run(mode, func(t *testing.T) {
			ctx, p := t.Context(), startPair(t, mode, 300*time.Millisecond)
			site := keaSite(p.First.Socket)
			site.PeerSocket, site.pairManaged = p.Second.Socket, true
			read := func() ddi.Snapshot {
				t.Helper()
				network, err := site.Network(ctx)
				if err != nil {
					t.Fatal(err)
				}
				peer := site.peer(ctx)
				if peer.Source.Problem != "" || !peer.Updates {
					t.Fatal(peer.Source.Problem)
				}
				return ddi.Snapshot{Scope: site.Scope, Network: network, Peer: peer}
			}
			step := func() string {
				t.Helper()
				if err := site.Joined(ctx); err != nil {
					t.Fatal(err)
				}
				turn := read().Turn(ddi.Reserved(a))
				if err := site.At(turn).Reserve(ctx, a, turn.Digest); err != nil {
					t.Fatal(turn, err)
				}
				return p.Steps()
			}
			own := map[string]string{"standby": "[]", "secondary": "[kea2]"}[second]
			cover := map[string]string{"standby": "kea2 ha-scopes [kea1], ", "secondary": "kea2 ha-scopes [kea1 kea2], "}[second]
			first := map[string]string{"standby": "kea2 config-test, kea1 config-test, kea2 config-set", "secondary": "kea2 config-test, kea1 config-test, kea1 ha-scopes [kea2 kea1], kea2 config-set, kea1 ha-scopes [kea1]"}[second]
			if got := step(); got != first {
				t.Fatalf("first step %q, want %q", got, first)
			}
			if reserved(p, p.First, a.Address) || !reserved(p, p.Second, a.Address) {
				t.Fatal("the wrong server has the reservation")
			}
			if got, want := step(), "kea1 config-test, "+cover+"kea1 config-set, kea2 ha-scopes "+own; got != want {
				t.Fatalf("second step %q, want %q", got, want)
			}
			if err := site.Joined(ctx); err != nil {
				t.Fatal(err)
			}
			s := read()
			if s.Network.HA.Serves[0] != "kea1" || !ddi.Reserved(a)(s.Network) || !ddi.Reserved(a)(s.Peer.Network) {
				t.Fatal(s.Network, s.Peer.Network)
			}
			// Somebody else was quicker.
			if err := site.Reserve(ctx, ddi.Assignment{Address: "192.0.2.51", Device: "02:00:00:00:00:08", Name: "x."}, "stale"); !errors.Is(err, ddi.ErrDrift) {
				t.Fatal(err)
			}
			if err := site.Persist(ctx); err != nil || p.First.Kept != 1 || p.Second.Kept != 1 {
				t.Fatal("only one server keeps the change", err)
			}
			p.Steps()
			plan := ddi.Plan{Retirement: &ddi.Retirement{ReservationDigest: s.Network.ReservationDigests[1]}}
			for range 2 {
				if err := site.Joined(ctx); err != nil {
					t.Fatal(err)
				}
				turn := read().Turn(ddi.Unreserved(a))
				if err := site.At(turn).Unreserve(ctx, plan, turn.Digest); err != nil {
					t.Fatal(turn, err)
				}
			}
			if reserved(p, p.First, a.Address) || reserved(p, p.Second, a.Address) {
				t.Fatal("a server still has the reservation")
			}
			if len(p.Unanswered) > 0 {
				t.Fatal("for a while nobody answered the devices of", p.Unanswered)
			}
		})
	}
}

func TestPairThatIsNotReady(t *testing.T) {
	a := ddi.Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:07", Name: "printer.lab.test."}
	begin := func(t *testing.T) (*standin.KeaPair, Config, ddi.Turn) {
		p := startPair(t, "hot-standby", 200*time.Millisecond)
		site := keaSite(p.First.Socket)
		site.PeerSocket, site.pairManaged = p.Second.Socket, true
		network, err := site.partner().Network(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return p, site, ddi.Turn{Server: "kea2", Peer: true, Digest: network.ConfigDigest}
	}
	t.Run("the other server refuses", func(t *testing.T) {
		p, site, turn := begin(t)
		p.Refused(p.First, "config-test", "no space")
		if err := site.At(turn).Reserve(t.Context(), a, turn.Digest); err == nil || !strings.Contains(err.Error(), "nothing was written") || strings.Contains(p.Steps(), "config-set") {
			t.Fatal(err)
		}
	})
	t.Run("one server is down for its partner", func(t *testing.T) {
		p, site, turn := begin(t)
		p.First.State = "partner-down"
		start := time.Now()
		if err := site.Joined(t.Context()); err == nil || !strings.Contains(err.Error(), "kea1 is in the state partner-down") || time.Since(start) > pairSilence {
			t.Fatal("waited for something that no heartbeat brings", err)
		}
		if err := site.At(turn).Reserve(t.Context(), a, turn.Digest); err == nil || strings.Contains(p.Steps(), "config-set") {
			t.Fatal("changed a pair outside normal operation", err)
		}
	})
	t.Run("the partner cannot cover", func(t *testing.T) {
		p, site, _ := begin(t)
		p.Refused(p.Second, "ha-scopes", "unknown command")
		network, _ := site.Network(t.Context())
		if err := site.Reserve(t.Context(), a, network.ConfigDigest); err == nil || !strings.Contains(err.Error(), "nothing was changed there") || strings.Contains(p.Steps(), "config-set") {
			t.Fatal(err)
		}
	})
	t.Run("a server that does not take the change is covered no longer", func(t *testing.T) {
		p, site, _ := begin(t)
		p.Refused(p.First, "config-set", "out of memory")
		network, _ := site.Network(t.Context())
		if err := site.Reserve(t.Context(), a, network.ConfigDigest); err == nil || !strings.Contains(err.Error(), "at kea1: Kea refused config-set") {
			t.Fatal(err)
		}
		if len(p.Second.Serves) != 0 {
			t.Fatal("both servers still answer the same devices")
		}
	})
	t.Run("left by an interrupted run", func(t *testing.T) {
		p, site, _ := begin(t)
		p.Second.Serves = []string{"kea1"}
		if err := site.Joined(t.Context()); err != nil || len(p.Second.Serves) != 0 {
			t.Fatal("both servers still answer the same devices", err)
		}
		if got := p.Steps(); got != "kea2 ha-scopes []" {
			t.Fatal(got)
		}
	})
	t.Run("a silent server", func(t *testing.T) {
		_, site, _ := begin(t)
		site.PeerSocket += "x"
		if err := site.Joined(t.Context()); err == nil {
			t.Fatal("one server is enough for a pair")
		}
	})
	t.Run("a slow heartbeat", func(t *testing.T) {
		_, site, _ := begin(t)
		socket, _ := keaStub(t, strings.Replace(sharedKea, `{"Dhcp4":{`, `{"Dhcp4":{"hooks-libraries":[{"library":"/x/libdhcp_ha.so","parameters":{"high-availability":[{"mode":"hot-standby","this-server-name":"a","heartbeat-delay":60000,"peers":[{"name":"a","role":"primary"},{"name":"b","role":"standby"}]}]}}],`, 1))
		site.Socket, site.PeerSocket = socket, ""
		if _, server, _, err := site.oneServer(t.Context()); err != nil || !strings.Contains(server.Fixed, "every 60 seconds") {
			t.Fatal(server.Fixed, err)
		}
	})
}
