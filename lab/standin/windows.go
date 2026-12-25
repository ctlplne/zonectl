// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"zonectl/internal/standin"
)

// serveWindows imitates a Windows server that owns the zones and the scope of
// the lab. What it reports comes from the live lab servers, so a real client and
// real lookups can be compared with it. It never runs the PowerShell script.
func serveWindows(dir string) {
	read := func(name string) []byte {
		raw, err := os.ReadFile(dir + "/" + name)
		if err != nil {
			log.Fatal(err)
		}
		return raw
	}
	host, err := ssh.ParsePrivateKey(read("windows-host.key"))
	if err != nil {
		log.Fatal(err)
	}
	user, _, _, _, err := ssh.ParseAuthorizedKey(read("windows-user.pub"))
	if err != nil {
		log.Fatal(err)
	}
	store := powerdns{strings.TrimSpace(string(read("key")))}
	w := standin.Windows{User: "zonectl-read", Key: user, Host: host, Answer: func(cmd string) ([]byte, uint32) {
		trace("windows " + cmd)
		out, err := windowsAnswer(store, cmd)
		if err != nil {
			raw, _ := json.Marshal(map[string]string{"Format": "zonectl.windows/1", "Problem": err.Error()})
			return raw, 1
		}
		raw, _ := json.Marshal(out)
		return raw, 0
	}}
	// It opens no port. In the guest, socat listens and hands over one connection.
	c, err := net.FileConn(os.Stdin)
	if err != nil {
		log.Fatal(err)
	}
	w.Serve(c)
}

func option(cmd, name string) string {
	_, rest, _ := strings.Cut(cmd, " -"+name+" ")
	value, _, _ := strings.Cut(rest, " ")
	return value
}

func windowsAnswer(store powerdns, cmd string) (map[string]any, error) {
	const program = `powershell.exe -NoProfile -NonInteractive -File "C:\Program Files\zonectl\zonectl-read.ps1" `
	if !strings.HasPrefix(cmd, program) {
		return nil, errors.New("unexpected command")
	}
	out := map[string]any{"Format": "zonectl.windows/1", "System": "stand-in", "Problem": "", "Zones": []any{}, "Scope": nil}
	zones := []any{}
	if list := option(cmd, "Zones"); list != "" {
		for _, z := range strings.Split(list, ",") {
			sets, err := store.List(z + ".")
			if err != nil {
				return nil, err
			}
			records := []any{}
			for _, s := range sets {
				name := strings.TrimSuffix(strings.TrimSuffix(s.Name, z+"."), ".")
				if name == "" {
					name = "@"
				}
				for _, v := range s.Values {
					data := strings.Fields(v)
					if s.Type == "TXT" {
						data = []string{strings.Trim(v, `"`)}
					}
					records = append(records, map[string]any{"Name": name, "Type": s.Type, "TTL": s.TTL, "Stamp": 0, "Data": data})
				}
			}
			zones = append(zones, map[string]any{"Name": z, "Type": "Primary", "Updates": "Secure", "Scopes": []string{z}, "Records": records})
		}
	}
	out["Zones"] = zones
	if id := option(cmd, "Scope"); id != "" {
		s, err := windowsScope(id)
		if err != nil {
			return nil, err
		}
		out["Scope"] = s
	}
	return out, nil
}

func kea(command string, args, out any) error {
	c, err := net.DialTimeout("unix", "/run/kea/dhcp4.sock", 2*time.Second)
	if err != nil {
		return errors.New("The DHCP Server service is not running")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	json.NewEncoder(c).Encode(map[string]any{"command": command, "arguments": args})
	var reply struct{ Arguments json.RawMessage }
	if err := json.NewDecoder(c).Decode(&reply); err != nil {
		return errors.New("The DHCP Server service did not answer")
	}
	return json.Unmarshal(reply.Arguments, out)
}

func windowsScope(id string) (map[string]any, error) {
	var conf struct {
		Dhcp4 struct {
			Subnet4 []struct {
				ID           int
				Subnet       string
				Lifetime     int `json:"valid-lifetime"`
				Pools        []struct{ Pool string }
				Options      []struct{ Name, Data string } `json:"option-data"`
				Reservations []struct {
					IP       string `json:"ip-address"`
					MAC      string `json:"hw-address"`
					Hostname string
				}
			}
		}
	}
	if err := kea("config-get", nil, &conf); err != nil {
		return nil, err
	}
	for _, s := range conf.Dhcp4.Subnet4 {
		if s.Subnet != id+"/24" {
			continue
		}
		first, last, _ := strings.Cut(strings.ReplaceAll(s.Pools[0].Pool, " ", ""), "-")
		options, reservations, leases := []any{}, []any{}, []any{}
		for _, o := range s.Options {
			if n := map[string]int{"domain-name-servers": 6, "domain-name": 15}[o.Name]; n != 0 {
				options = append(options, map[string]any{"ID": n, "Value": strings.Split(strings.ReplaceAll(o.Data, " ", ""), ",")})
			}
		}
		client := func(mac string) string { return strings.ReplaceAll(mac, ":", "-") }
		fixed := map[string]bool{}
		for _, r := range s.Reservations {
			fixed[r.IP] = true
			reservations = append(reservations, map[string]any{"IP": r.IP, "Client": client(r.MAC), "Name": r.Hostname, "Type": "Both"})
		}
		var list struct {
			Leases []struct {
				IP    string `json:"ip-address"`
				MAC   string `json:"hw-address"`
				CLTT  int64
				Life  int64 `json:"valid-lft"`
				State int
			}
		}
		if err := kea("lease4-get-all", map[string]any{"subnets": []int{s.ID}}, &list); err != nil {
			return nil, err
		}
		for _, l := range list.Leases {
			state, ends := []string{"Active", "Declined", "Expired"}[l.State], l.CLTT+l.Life
			if fixed[l.IP] && l.State == 0 {
				state, ends = "ActiveReservation", 0
			}
			leases = append(leases, map[string]any{"IP": l.IP, "Client": client(l.MAC), "Name": "", "State": state, "Ends": ends})
		}
		return map[string]any{"ID": id, "Mask": "255.255.255.0", "First": first, "Last": last, "State": "Active", "Lease": s.Lifetime, "Updates": "Never",
			"Exclusions": []any{}, "Reservations": reservations, "Leases": leases, "ServerOptions": []any{}, "ScopeOptions": options}, nil
	}
	return nil, fmt.Errorf("No scope %s on this server", id)
}
