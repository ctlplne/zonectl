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

func sideOf(t *testing.T, c Config, turn ddi.Turn) Config {
	t.Helper()
	side, err := c.At(t.Context(), turn)
	if err != nil {
		t.Fatal(err)
	}
	return side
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
				if err := sideOf(t, site, turn).Reserve(ctx, a, turn.Digest); err != nil {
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
				if err := sideOf(t, site, turn).Unreserve(ctx, plan, turn.Digest); err != nil {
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
		if err := sideOf(t, site, turn).Reserve(t.Context(), a, turn.Digest); err == nil || !strings.Contains(err.Error(), "nothing was written") || strings.Contains(p.Steps(), "config-set") {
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
		if err := sideOf(t, site, turn).Reserve(t.Context(), a, turn.Digest); err == nil || strings.Contains(p.Steps(), "config-set") {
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
	t.Run("a server of another pair", func(t *testing.T) {
		p, site, _ := begin(t)
		other := startPair(t, "load-balancing", 0)
		site.PeerSocket = other.Second.Socket
		network, _ := site.Network(t.Context())
		if err := site.Joined(t.Context()); err == nil || !strings.Contains(err.Error(), "not the two servers of one pair") {
			t.Fatal(err)
		}
		if err := site.Reserve(t.Context(), a, network.ConfigDigest); err == nil || strings.Contains(p.Steps(), "config-set") {
			t.Fatal("changed a server without its partner", err)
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

// A server can need longer than one step waits, or its answer can get lost. Its
// devices then keep their substitute until it is back.
func TestTakeoverLastsUntilTheServerIsBack(t *testing.T) {
	a := ddi.Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:07", Name: "printer.lab.test."}
	begin := func(t *testing.T, away time.Duration) (*standin.KeaPair, Config, string) {
		p := startPair(t, "hot-standby", away)
		site := keaSite(p.First.Socket)
		site.PeerSocket, site.pairManaged = p.Second.Socket, true
		network, err := site.Network(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return p, site, network.ConfigDigest
	}
	ended := func(t *testing.T, p *standin.KeaPair) {
		t.Helper()
		for range 100 {
			if state, _ := p.Now(p.First); state == p.Mode {
				if _, serves := p.Now(p.Second); len(serves) == 0 {
					break
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		if _, serves := p.Now(p.Second); len(serves) > 0 || len(p.Unanswered) > 0 {
			t.Fatal("both servers answer the same devices, or nobody did for a while", serves, p.Unanswered)
		}
	}
	t.Run("it is slow", func(t *testing.T) {
		before := pairWait
		pairWait = 300 * time.Millisecond
		defer func() { pairWait = before }()
		p, site, digest := begin(t, 1500*time.Millisecond)
		err := site.Reserve(t.Context(), a, digest)
		if err == nil || !strings.Contains(err.Error(), "kea1 has not joined its pair again") || !strings.Contains(err.Error(), "Until then, kea2 answers its devices") {
			t.Fatal(err)
		}
		if _, serves := p.Now(p.Second); !slices.Equal(serves, []string{"kea1"}) {
			t.Fatal("nobody answers the devices of kea1", serves)
		}
		ended(t, p)
	})
	t.Run("its answer is lost", func(t *testing.T) {
		p, site, digest := begin(t, 300*time.Millisecond)
		p.Dropped(p.First, "config-set", true)
		if err := site.Reserve(t.Context(), a, digest); err == nil || !strings.Contains(err.Error(), "at kea1: incomplete Kea reply") || !reserved(p, p.First, a.Address) {
			t.Fatal(err)
		}
		ended(t, p)
	})
	t.Run("the substitute does not go", func(t *testing.T) {
		p, site, digest := begin(t, 100*time.Millisecond)
		p.Refused(p.First, "config-set", "no space")
		p.Only(p.Second, "ha-scopes", 1)
		// Both problems count: the change failed, and the takeover goes on.
		if err := site.Reserve(t.Context(), a, digest); err == nil || !strings.Contains(err.Error(), "no space") || !strings.Contains(err.Error(), "kea2 still answers the devices of kea1") {
			t.Fatal(err)
		}
	})
	t.Run("an older takeover does not end a newer one", func(t *testing.T) {
		c := &counter{n: map[string]int{}}
		old := c.begin("s")
		now := c.begin("s")
		if !c.end("s", old, func() bool { t.Error("ended the newer one"); return true }) || c.end("s", now, func() bool { return false }) || !c.end("s", now, func() bool { return true }) {
			t.Error("the count is wrong")
		}
	})
	t.Run("the sockets for writing stand in another order", func(t *testing.T) {
		p, site, _ := begin(t, 100*time.Millisecond)
		peer, err := site.partner().Network(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		writer := site.partner()
		if err := sideOf(t, writer, ddi.Turn{Server: "kea2", Peer: true, Digest: peer.ConfigDigest}).Reserve(t.Context(), a, peer.ConfigDigest); err != nil || !reserved(p, p.Second, a.Address) || reserved(p, p.First, a.Address) {
			t.Fatal(err)
		}
		if _, err := writer.At(t.Context(), ddi.Turn{Server: "kea9"}); err == nil || !strings.Contains(err.Error(), "no write socket in Execution leads to the DHCP server kea9") {
			t.Fatal(err)
		}
	})
	t.Run("somebody was quicker", func(t *testing.T) {
		p, site, _ := begin(t, 100*time.Millisecond)
		raw, digest, err := site.edited(t.Context(), func(map[string]any) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		p.Subnet(p.First)["user-context"] = map[string]any{"by": "hand"}
		if err := site.setConfig(t.Context(), raw, digest); !errors.Is(err, ddi.ErrDrift) || strings.Contains(p.Steps(), "config-set") {
			t.Fatal("overwrote an edit that was made after the reading", err)
		}
	})
}

// From version 2.4 on, Kea adds a hash of its whole configuration. An approval must
// survive that zonectl itself or the owner of another subnet changes it.
func TestHashOfTheConfiguration(t *testing.T) {
	digest := func(hash string) ddi.DHCP {
		socket, _ := keaStub(t, strings.Replace(sharedKea, `{"Dhcp4":{`, `{"hash":"`+hash+`","Dhcp4":{`, 1))
		d, err := keaSite(socket).Network(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if a, b := digest("A1"), digest("B2"); a.SettingsDigest != b.SettingsDigest || a.ConfigDigest == b.ConfigDigest {
		t.Error("the hash decides about the settings of the subnet, or a write does not notice another configuration")
	}
}
