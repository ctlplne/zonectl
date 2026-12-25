// SPDX-License-Identifier: BUSL-1.1

// Command standin serves imitation cloud DNS APIs inside the disposable lab.
// Records live in the lab PowerDNS, so real servers and clients see changes.
package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"zonectl/internal/standin"
)

type powerdns struct{ key string }

func (p powerdns) call(method, zone string, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, "http://127.0.0.1:8081/api/v1/servers/localhost/zones/"+zone, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", p.key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("PowerDNS %d", res.StatusCode)
	}
	return out, err
}

type content struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

func (p powerdns) List(zone string) ([]standin.Set, error) {
	raw, err := p.call("GET", zone, nil)
	if err != nil {
		return nil, err
	}
	var z struct {
		RRSets []struct {
			Name, Type string
			TTL        uint32
			Records    []content
		}
	}
	if err := json.Unmarshal(raw, &z); err != nil {
		return nil, err
	}
	var out []standin.Set
	for _, r := range z.RRSets {
		s := standin.Set{Name: r.Name, Type: r.Type, TTL: r.TTL}
		for _, v := range r.Records {
			s.Values = append(s.Values, v.Content)
		}
		out = append(out, s)
	}
	return out, nil
}
func (p powerdns) Apply(zone string, remove, add []standin.Set) error {
	sets := []any{}
	fresh := map[string]bool{}
	for _, s := range add {
		values := []content{}
		for _, v := range s.Values {
			values = append(values, content{Content: v})
		}
		fresh[s.Name+s.Type] = true
		sets = append(sets, map[string]any{"name": s.Name, "type": s.Type, "ttl": s.TTL, "changetype": "REPLACE", "records": values})
	}
	for _, s := range remove {
		if !fresh[s.Name+s.Type] {
			sets = append(sets, map[string]any{"name": s.Name, "type": s.Type, "changetype": "DELETE"})
		}
	}
	_, err := p.call("PATCH", zone, map[string]any{"rrsets": sets})
	return err
}

func trace(s string) {
	f, err := os.OpenFile("/run/read-trace", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	fmt.Fprintln(f, s)
}
func take(path string) bool { return os.Remove(path) == nil }

// stopManagement kills the zonectl process, as a crash after the write would.
func stopManagement() {
	raw, _ := os.ReadFile("/run/api.pid")
	parent := strings.TrimSpace(string(raw))
	children, _ := os.ReadFile("/proc/" + parent + "/task/" + parent + "/children")
	for _, c := range strings.Fields(string(children)) {
		name, _ := os.ReadFile("/proc/" + c + "/comm")
		if pid, err := strconv.Atoi(c); err == nil && strings.TrimSpace(string(name)) == "zonectl" {
			syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

// servePlan imitates the address plan of a commercial DDI product over TLS. The
// plan is read again for each request, so the lab can edit it as its owner.
func servePlan(product, dir string) {
	serve := func(w http.ResponseWriter, r *http.Request) {
		var p standin.Plan
		raw, err := os.ReadFile(filepath.Join(dir, "ddi-plan.json"))
		if err != nil || json.Unmarshal(raw, &p) != nil {
			http.Error(w, "no plan", 500)
			return
		}
		p.Product = product
		trace("ddi " + r.Method + " " + r.URL.Path)
		p.ServeHTTP(w, r)
	}
	log.Fatal(http.ListenAndServeTLS("127.0.0.1:8443", filepath.Join(dir, "ddi.pem"), filepath.Join(dir, "ddi.key"), http.HandlerFunc(serve)))
}

// serveDesk imitates a ticket system. The lab reads the tickets at /desk.
func serveDesk(product string) {
	d := &standin.Desk{Kind: product}
	log.Fatal(http.ListenAndServe("127.0.0.1:8092", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/desk" {
			d.Look(func(d *standin.Desk) { json.NewEncoder(w).Encode(d.Tickets) })
			return
		}
		_, err := os.Stat("/run/desk-down")
		lose := r.Method == http.MethodPost && take("/run/desk-lose")
		d.Look(func(d *standin.Desk) { d.Down, d.Lose = err == nil, d.Lose || lose })
		d.ServeHTTP(w, r)
	})))
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "plan" {
		servePlan(os.Args[2], os.Args[3])
	}
	if len(os.Args) == 3 && os.Args[1] == "windows" {
		serveWindows(os.Args[2])
	}
	if len(os.Args) == 3 && os.Args[1] == "desk" {
		serveDesk(os.Args[2])
	}
	if len(os.Args) != 3 {
		log.Fatal("usage: standin PROVIDER DIRECTORY standin plan PRODUCT DIRECTORY standin windows DIRECTORY or standin desk PRODUCT")
	}
	provider, dir := os.Args[1], os.Args[2]
	read := func(name string) map[string]string {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		out := map[string]string{}
		if err != nil || json.Unmarshal(raw, &out) != nil {
			log.Fatal("unreadable credential ", name)
		}
		return out
	}
	s := &standin.Server{Provider: provider, PageSize: 3}
	names := map[string][2]string{"route53": {"ZLABFORWARD", "ZLABREVERSE"}, "azure": {"lab.test", "2.0.192.in-addr.arpa"}, "google": {"lab-forward", "lab-reverse"}, "cloudflare": {"cf-forward", "cf-reverse"}}[provider]
	s.Zones = map[string]string{names[0]: "lab.test.", names[1]: "2.0.192.in-addr.arpa."}
	for _, f := range []string{"cloud-read.json", "cloud-write.json"} {
		c := read(f)
		a := standin.Account{Write: f == "cloud-write.json"}
		switch provider {
		case "route53":
			a.ID, a.Secret = c["AccessKeyID"], c["SecretAccessKey"]
		case "azure":
			a.ID, a.Secret = c["ClientID"], c["ClientSecret"]
		case "google":
			block, _ := pem.Decode([]byte(c["private_key"]))
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				log.Fatal(err)
			}
			a.ID, a.Public = c["client_email"], &key.(*rsa.PrivateKey).PublicKey
		case "cloudflare":
			a.Secret = c["Token"]
		}
		s.Accounts = append(s.Accounts, a)
	}
	key, err := os.ReadFile("/run/zc/key")
	if err != nil {
		log.Fatal(err)
	}
	s.Store = powerdns{strings.TrimSpace(string(key))}
	s.Before = func(typ string) error {
		if _, err := os.Stat("/run/fail-" + strings.ToLower(typ)); err == nil {
			return errors.New("injected outage")
		}
		if typ == "A" && take("/run/race-A") {
			return exec.Command("sh", "/lab/foreign", "add", "lab.test", "printer-07", "A", "20", "192.0.2.77").Run()
		}
		return nil
	}
	s.After = func(typ string) bool {
		trace("accepted " + typ)
		if typ == "A" && take("/run/interrupt-after-A") {
			stopManagement()
			return true
		}
		return false
	}
	log.Fatal(http.ListenAndServe("127.0.0.1:8090", s))
}
