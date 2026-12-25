// SPDX-License-Identifier: BUSL-1.1

package standin

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// KeaPair behaves as two Kea servers of a redundant pair do towards an operator.
// A server that takes new settings leaves its pair for a while and forgets for
// whom it answers. It was compared with two real Kea 2.2 servers.
type KeaPair struct {
	sync.Mutex
	Mode string
	Away time.Duration // how long a server is away after new settings
	// First is the primary server, Second the other one.
	First, Second *KeaServer
	Leases        []any
	// Unanswered names servers whose devices got no answer for a moment.
	Unanswered []string
	steps      []string
	listeners  []net.Listener
}

type KeaServer struct {
	Name, Role, Socket string
	Config             map[string]any
	State              string
	Serves             []string
	Refuse             map[string]string // by command
	Drop               map[string]bool   // commands that it obeys without an answer
	Times              map[string]int    // commands that it obeys only so often
	Kept               int               // how often it wrote its file
	file               []byte            // what it would start with
	until              time.Time
}

// NewKeaPair listens on two sockets in a folder. The configuration is one of a
// server that works alone.
func NewKeaPair(dir, mode, second, config string, away time.Duration) (*KeaPair, error) {
	p := &KeaPair{Mode: mode, Away: away, Leases: []any{}}
	for i, role := range []string{"primary", second} {
		x := &KeaServer{Name: fmt.Sprint("kea", i+1), Role: role, State: mode, Socket: filepath.Join(dir, fmt.Sprint("p", i+1)), Refuse: map[string]string{}, Drop: map[string]bool{}}
		x.Serves = x.duty()
		if err := json.Unmarshal([]byte(config), &x.Config); err != nil {
			return nil, err
		}
		for _, part := range x.Config {
			peers := []any{map[string]any{"name": "kea1", "role": "primary", "url": "http://192.0.2.1:8000/"}, map[string]any{"name": "kea2", "role": second, "url": "http://192.0.2.2:8000/"}}
			part.(map[string]any)["hooks-libraries"] = []any{map[string]any{"library": "/usr/lib/kea/hooks/libdhcp_ha.so", "parameters": map[string]any{
				"high-availability": []any{map[string]any{"mode": mode, "this-server-name": x.Name, "heartbeat-delay": 1000, "peers": peers}}}}}
		}
		x.file, _ = json.Marshal(x.Config)
		l, err := net.Listen("unix", x.Socket)
		if err != nil {
			p.Close()
			return nil, err
		}
		p.listeners = append(p.listeners, l)
		if i == 0 {
			p.First = x
		} else {
			p.Second = x
		}
	}
	for i, x := range []*KeaServer{p.First, p.Second} {
		go p.serve(p.listeners[i], x)
	}
	return p, nil
}

func (p *KeaPair) Close() error {
	var all error
	for _, l := range p.listeners {
		all = errors.Join(all, l.Close())
	}
	return all
}

func (x *KeaServer) duty() []string {
	if x.Role == "standby" {
		return []string{}
	}
	return []string{x.Name}
}

// Subnet returns the only subnet as this server has it now.
func (p *KeaPair) Subnet(x *KeaServer) map[string]any {
	p.Lock()
	defer p.Unlock()
	for _, part := range x.Config {
		return part.(map[string]any)["subnet4"].([]any)[0].(map[string]any)
	}
	return nil
}

// Refused lets a server refuse a command from now on, or accept it again if the
// reason is empty.
func (p *KeaPair) Refused(x *KeaServer, command, reason string) {
	p.Lock()
	defer p.Unlock()
	x.Refuse[command] = reason
}

// Dropped lets a server obey a command from now on without an answer.
func (p *KeaPair) Dropped(x *KeaServer, command string, on bool) {
	p.Lock()
	defer p.Unlock()
	x.Drop[command] = on
}

// Only lets a server obey a command from now on as often as this, and refuse it then.
func (p *KeaPair) Only(x *KeaServer, command string, times int) {
	p.Lock()
	defer p.Unlock()
	x.Times = map[string]int{command: times}
}

// Restart lets a server start again from its file. What it had not kept is gone.
func (p *KeaPair) Restart(x *KeaServer) {
	p.Lock()
	defer p.Unlock()
	x.Config = nil
	json.Unmarshal(x.file, &x.Config)
	x.State, x.until, x.Serves = "waiting", time.Now().Add(p.Away), []string{}
}

// Now tells the state of a server and for whom it answers.
func (p *KeaPair) Now(x *KeaServer) (string, []string) {
	p.Lock()
	defer p.Unlock()
	p.settle()
	return x.State, slices.Clone(x.Serves)
}

// Steps lists what was written and tested since the last call.
func (p *KeaPair) Steps() string {
	p.Lock()
	defer p.Unlock()
	out := strings.Join(p.steps, ", ")
	p.steps = nil
	return out
}

// settle brings back who was away long enough, and notes whose devices nobody
// answers.
func (p *KeaPair) settle() {
	both := []*KeaServer{p.First, p.Second}
	for _, x := range both {
		if x.State == "waiting" && !time.Now().Before(x.until) {
			x.State, x.Serves = p.Mode, x.duty()
		}
	}
	for _, x := range both {
		if len(x.duty()) > 0 && !slices.ContainsFunc(both, func(y *KeaServer) bool { return y.State == p.Mode && slices.Contains(y.Serves, x.Name) }) && !slices.Contains(p.Unanswered, x.Name) {
			p.Unanswered = append(p.Unanswered, x.Name)
		}
	}
}

func (p *KeaPair) serve(l net.Listener, x *KeaServer) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		var in struct {
			Command   string
			Arguments map[string]any
		}
		line, _ := bufio.NewReader(c).ReadBytes('\n')
		json.Unmarshal(line, &in)
		p.Lock()
		if out := p.answer(x, in.Command, in.Arguments); !x.Drop[in.Command] {
			json.NewEncoder(c).Encode(out)
		}
		p.Unlock()
		c.Close()
	}
}

func (p *KeaPair) answer(x *KeaServer, command string, args map[string]any) map[string]any {
	p.settle()
	if !slices.Contains([]string{"config-get", "status-get", "lease4-get-all"}, command) {
		step := x.Name + " " + command
		if command == "ha-scopes" {
			step += fmt.Sprint(" ", args["scopes"])
		}
		p.steps = append(p.steps, step)
	}
	if why := x.Refuse[command]; why != "" {
		return map[string]any{"result": 1, "text": why}
	}
	if n, few := x.Times[command]; few && n == 0 {
		return map[string]any{"result": 1, "text": "not again"}
	} else if few {
		x.Times[command]--
	}
	out := map[string]any{"result": 0}
	switch command {
	case "config-get":
		out["arguments"] = x.Config
	case "lease4-get-all":
		out["arguments"] = map[string]any{"leases": p.Leases}
	case "config-set":
		x.Config = args
		x.State, x.until, x.Serves = "waiting", time.Now().Add(p.Away), []string{}
		p.settle()
	case "config-write":
		x.Kept++
		x.file, _ = json.Marshal(x.Config)
	case "ha-scopes":
		x.Serves = []string{}
		list, _ := args["scopes"].([]any)
		for _, s := range list {
			x.Serves = append(x.Serves, fmt.Sprint(s))
		}
	case "status-get":
		other := p.First
		if x == other {
			other = p.Second
		}
		up := x.State == p.Mode
		out["arguments"] = map[string]any{"high-availability": []any{map[string]any{"ha-mode": p.Mode, "ha-servers": map[string]any{
			"local": map[string]any{"role": x.Role, "state": x.State, "scopes": x.Serves},
			// What it last heard of the other one is always a heartbeat old.
			"remote": map[string]any{"role": other.Role, "last-state": "ready", "in-touch": up, "communication-interrupted": !up}}}}}
	}
	return out
}
