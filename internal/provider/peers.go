// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"zonectl/internal/ddi"
)

type hook4 struct {
	Library    string
	Parameters struct {
		Pairs []struct {
			Mode      string
			Self      string `json:"this-server-name"`
			Heartbeat *int   `json:"heartbeat-delay"`
			Peers     []struct{ Name, Role string }
		} `json:"high-availability"`
	}
}
type haReport struct {
	Groups []struct {
		Mode    string `json:"ha-mode"`
		Servers struct {
			Local struct {
				Role, State string
				Scopes      []string
			}
			Remote struct {
				Role    string
				State   string `json:"last-state"`
				Contact *bool  `json:"in-touch"`
				Lost    *bool  `json:"communication-interrupted"`
			}
		} `json:"ha-servers"`
	} `json:"high-availability"`
}

// Kea leaves its pair when it takes new settings, and joins it again with its
// next heartbeat. A change of both servers waits for that twice.
const (
	pairSilence  = 5 * time.Second // a server that takes new settings answers again sooner
	pairLook     = 100 * time.Millisecond
	pairReturn   = 15 * time.Minute // for one that has very many leases to copy
	maxHeartbeat = 15000            // milliseconds
	heartbeat    = 10000            // what Kea uses if nothing is set
)

var (
	pairWait = 25 * time.Second // shorter in tests

	errPair = errors.New("expected one configured pair in the mode hot-standby or load-balancing, with matching status")
	// ErrPairGrant tells an administrator what a change of a pair needs.
	ErrPairGrant = errors.New("a redundant pair of DHCP servers needs the write sockets of both. Name PeerSocket in Provider and in Execution")
)

// pairOf reads from the hooks of a configuration which pair a server belongs to.
// It is nil for a server that works alone.
func pairOf(hooks []hook4) (*ddi.KeaStatus, int, error) {
	var out *ddi.KeaStatus
	beat := heartbeat
	for _, h := range hooks {
		if filepath.Base(h.Library) != "libdhcp_ha.so" && len(h.Parameters.Pairs) == 0 {
			continue
		}
		if out != nil || len(h.Parameters.Pairs) != 1 {
			return nil, 0, errPair
		}
		cfg := h.Parameters.Pairs[0]
		second, known := ddi.PairMode(cfg.Mode)
		if !known || cfg.Self == "" || len(cfg.Peers) != 2 {
			return nil, 0, errPair
		}
		if cfg.Heartbeat != nil {
			beat = *cfg.Heartbeat
		}
		out = &ddi.KeaStatus{Mode: cfg.Mode}
		for _, p := range cfg.Peers {
			if p.Name == "" || p.Role != "primary" && p.Role != second {
				return nil, 0, errPair
			}
			if p.Name == cfg.Self {
				out.Member, out.Role = p.Name, p.Role
			} else {
				out.Partner = p.Name
			}
		}
		if out.Member == "" || out.Partner == "" || cfg.Peers[0].Role == cfg.Peers[1].Role {
			return nil, 0, errPair
		}
	}
	return out, beat, nil
}

// ask adds what the server says about its pair now.
func (c Config) ask(ctx context.Context, s *ddi.KeaStatus) error {
	var reply haReport
	if err := c.kea(ctx, "status-get", nil, &reply); err != nil {
		return err
	}
	if len(reply.Groups) != 1 || reply.Groups[0].Mode != s.Mode {
		return errPair
	}
	local, remote := reply.Groups[0].Servers.Local, reply.Groups[0].Servers.Remote
	if local.State == "" || local.Role != s.Role || remote.Role == local.Role {
		return errPair
	}
	s.State, s.LastState, s.Serves = local.State, remote.State, local.Scopes
	s.InTouch = remote.Contact != nil && *remote.Contact && remote.Lost != nil && !*remote.Lost
	return nil
}

func (c Config) haStatus(ctx context.Context, hooks []hook4) (*ddi.KeaStatus, int, error) {
	status, beat, err := pairOf(hooks)
	if status == nil || err != nil {
		return nil, 0, err
	}
	return status, beat, c.ask(ctx, status)
}

// partner is the same site seen from the other server of its pair.
func (c Config) partner() Config {
	c.Socket, c.PeerSocket = c.PeerSocket, c.Socket
	return c
}

// At turns to the server at which a change goes on. The sockets for writing can be
// named in another order than those for reading, so the name of the server counts.
func (c Config) At(ctx context.Context, t ddi.Turn) (Config, error) {
	if t.Server == "" {
		return c, nil
	}
	for _, side := range []Config{c, c.partner()} {
		s, err := side.member(ctx)
		if err != nil {
			return c, err
		}
		if s.Member == t.Server {
			return side, nil
		}
	}
	return c, fmt.Errorf("no write socket in Execution leads to the DHCP server %s, which Provider names", t.Server)
}

func (c Config) peer(ctx context.Context) *ddi.KeaPeer {
	out := &ddi.KeaPeer{Source: c.source("Kea peer"), Updates: c.pairManaged}
	if c.Socket == c.PeerSocket || !keaSocket(c.PeerSocket) {
		out.Source.Problem = "independent peer socket required"
		return out
	}
	c.Socket, c.PeerSocket = c.PeerSocket, ""
	n, err := c.Network(ctx)
	if err == nil {
		n.Leases, err = c.Leases(ctx)
	}
	out.Network = n
	if err != nil {
		out.Source.Problem = err.Error()
	}
	return out
}

// member tells which server of a pair answers at the socket, and how it is.
func (c Config) member(ctx context.Context) (*ddi.KeaStatus, error) {
	var raw map[string]any
	if err := c.kea(ctx, "config-get", nil, &raw); err != nil {
		return nil, err
	}
	conf, err := keaSections(c.Scope).understand(raw)
	if err != nil {
		return nil, err
	}
	s, _, err := c.haStatus(ctx, conf.Dhcp4.Hooks)
	if err == nil && s == nil {
		err = errPair
	}
	return s, err
}

// serve tells a server for whose devices it answers. Kea forgets this when its
// state changes.
func (c Config) serve(ctx context.Context, names []string) error {
	return c.kea(ctx, "ha-scopes", map[string]any{"scopes": append([]string{}, names...)}, nil)
}

// Joined waits until both servers of a pair are at work, and each answers only
// its own devices. What an interrupted change left behind ends here as well.
func (c Config) Joined(ctx context.Context) error {
	seen, err := c.Settled(ctx)
	if err != nil {
		return err
	}
	for i, s := range seen {
		if duty := s.Duty(); !slices.Equal(duty, s.Serves) && len(duty)+len(s.Serves) > 0 {
			side := c
			if i == 1 {
				side = c.partner()
			}
			if err := side.serve(ctx, duty); err != nil {
				return fmt.Errorf("the DHCP server %s does not answer the right devices, and zonectl could not correct that. %w", s.Member, err)
			}
		}
	}
	return nil
}

// Settled waits until both servers of a pair are at work. One of them can be on
// its way back after it took new settings. It only reads.
func (c Config) Settled(ctx context.Context) ([]*ddi.KeaStatus, error) {
	if c.PeerSocket == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, pairWait)
	defer cancel()
	sides := []Config{c, c.partner()}
	seen := make([]*ddi.KeaStatus, 2)
	heard := time.Now()
	for {
		var why error
		for i, side := range sides {
			var err error
			if seen[i] == nil {
				seen[i], err = side.member(ctx)
			} else {
				err = side.ask(ctx, seen[i])
			}
			if err != nil {
				why, seen[i] = err, nil
			}
		}
		if why == nil {
			var wait bool
			if why, wait = together(seen[0], seen[1]); why == nil || !wait {
				return seen, why
			}
			heard = time.Now()
		} else if time.Since(heard) > pairSilence {
			return nil, why
		}
		select {
		case <-ctx.Done():
			return nil, why
		case <-time.After(pairLook):
		}
	}
}

// together says why two servers are no working pair now, and whether waiting for
// the next heartbeat can help.
func together(a, b *ddi.KeaStatus) (why error, wait bool) {
	if a.Member != b.Partner || b.Member != a.Partner || a.Mode != b.Mode || a.Role == b.Role {
		return fmt.Errorf("the DHCP servers %s and %s are not the two servers of one pair", a.Member, b.Member), false
	}
	if a.AtWork() && b.AtWork() {
		return nil, false
	}
	wait = true
	for _, s := range []*ddi.KeaStatus{a, b} {
		wait = wait && slices.Contains([]string{s.Mode, "waiting", "syncing", "ready"}, s.State)
	}
	text := "the DHCP pair is not in normal operation. " + a.Member + " is in the state " + a.State + " and " + b.Member + " in the state " + b.State
	if wait {
		text = "the DHCP servers have not joined again since the last change. " + a.Member + " is in the state " + a.State + " and " + b.Member + " in the state " + b.State + ". They look for each other with every heartbeat, so try again in a moment"
	}
	return errors.New(text), wait
}

// takeovers counts how often a server began to answer for its partner, so that the
// late end of one takeover never ends the next one.
var takeovers = &counter{n: map[string]int{}}

type counter struct {
	sync.Mutex
	n map[string]int
}

func (c *counter) begin(socket string) int {
	c.Lock()
	defer c.Unlock()
	c.n[socket]++
	return c.n[socket]
}

// end tells whether a takeover is over, by itself or because a newer one began.
func (c *counter) end(socket string, mine int, try func() bool) bool {
	c.Lock()
	defer c.Unlock()
	return c.n[socket] != mine || try()
}

// covered lets the partner answer the devices of this server while it takes new
// settings. Kea then leaves its pair until the next heartbeat, and until then
// nobody else would answer them.
func (c Config) covered(ctx context.Context, write func() error) error {
	if c.PeerSocket == "" {
		return write()
	}
	partner := c.partner()
	own, err := c.member(ctx)
	if err != nil {
		return err
	}
	other, err := partner.member(ctx)
	if err != nil {
		return err
	}
	if why, _ := together(own, other); why != nil {
		return why
	}
	if len(own.Duty()) == 0 {
		// Nobody waits for the standby. The next step looks for it.
		return at(own.Member, write())
	}
	mine := takeovers.begin(partner.Socket)
	if err = partner.serve(ctx, append(own.Duty(), other.Duty()...)); err != nil {
		return fmt.Errorf("the DHCP server %s cannot answer in the place of %s, so nothing was changed there. %w", other.Member, own.Member, err)
	}
	err = at(own.Member, write())
	// Whatever it answered, its devices need somebody until it is seen at work.
	if away := c.back(ctx, *own); away != nil {
		go c.uncover(mine, *own, *other)
		text := fmt.Sprintf("Until then, %s answers its devices", other.Member)
		if err != nil {
			return fmt.Errorf("%w. %s. %s", err, ddi.Sentence(away.Error()), text)
		}
		return fmt.Errorf("%w. %s", away, text)
	}
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), pairSilence)
	defer cancel()
	if e := partner.serve(end, other.Duty()); e != nil {
		text := fmt.Sprintf("the DHCP server %s still answers the devices of %s as well. Repeat the step, which ends this", other.Member, own.Member)
		if err != nil {
			return fmt.Errorf("%w. %s", err, ddi.Sentence(text+". "+e.Error()))
		}
		return fmt.Errorf("%s. %w", text, e)
	}
	return err
}

// uncover ends the takeover once a server is back that took too long. If zonectl
// ends before, the next change does it, and until then a finding tells of it.
func (c Config) uncover(mine int, own, other ddi.KeaStatus) {
	ctx, cancel := context.WithTimeout(context.Background(), pairReturn)
	defer cancel()
	partner := c.partner()
	for {
		if takeovers.end(partner.Socket, mine, func() bool {
			return c.ask(ctx, &own) == nil && own.State == own.Mode && partner.serve(ctx, other.Duty()) == nil
		}) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// back waits until this server has joined its pair again. From then on it
// answers its devices itself.
func (c Config) back(ctx context.Context, s ddi.KeaStatus) error {
	ctx, cancel := context.WithTimeout(ctx, pairWait)
	defer cancel()
	begin := time.Now()
	for {
		err := c.ask(ctx, &s)
		if err == nil && s.State == s.Mode {
			return nil
		}
		state := "It is in the state " + s.State
		if err != nil {
			state = "It gives no answer now"
		}
		err = fmt.Errorf("the DHCP server %s has not joined its pair again after %s. %s. Repeat the step, which waits again", s.Member, time.Since(begin).Round(time.Second), state)
		select {
		case <-ctx.Done():
			return err
		case <-time.After(pairLook):
		}
	}
}

// at names the server of a pair in what went wrong there.
func at(member string, err error) error {
	if err == nil || member == "" {
		return err
	}
	return fmt.Errorf("at %s: %w", member, err)
}

// slow says why the heartbeat of a pair does not allow changes.
func slow(beat int) string {
	if beat <= maxHeartbeat {
		return ""
	}
	return fmt.Sprintf("The servers of this pair look for each other only every %d seconds, and a change waits for that twice. Set heartbeat-delay to %d or less", beat/1000, maxHeartbeat)
}
