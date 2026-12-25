// SPDX-License-Identifier: BUSL-1.1

package standin

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Address is one row of an imitated address plan. State is empty for a normal
// device, or the product's own word for any other use.
type Address struct {
	IP, Name, MAC, Owner, State, Extra string
	Fields                             map[string]string // further attributes
}

// Plan imitates the read side of a commercial DDI product. Its field names are
// those the adapter expects, so it cannot confirm them.
type Plan struct {
	Product, User, Password, Space, Network string
	Addresses                               []Address
	Pools                                   [][2]string
	// Shift changes the plan after this many requests, if it is not zero.
	Shift    int
	Methods  map[string]int
	requests int
}

func (p *Plan) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.Methods == nil {
		p.Methods = map[string]int{}
	}
	p.Methods[r.Method]++
	p.requests++
	if p.Shift > 0 && p.requests == p.Shift {
		p.Addresses = p.Addresses[1:]
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(p.User+":"+p.Password))
	q := r.URL.Query()
	refuse := func(code int) { answer(w, code, map[string]string{"text": "refused"}) }
	switch p.Product {
	case "infoblox":
		if r.Header.Get("Authorization") != basic || r.Method != "GET" {
			refuse(401)
			return
		}
		if q.Get("network_view") != p.Space || q.Get("_paging") != "1" || q.Get("_return_as_object") != "1" {
			refuse(400)
			return
		}
		p.wapi(w, strings.TrimPrefix(r.URL.Path, "/wapi/v2.12/"), q)
	case "bluecat":
		if r.URL.Path == "/api/v2/sessions" && r.Method == "POST" {
			var in struct{ Username, Password string }
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.Username != p.User || in.Password != p.Password {
				refuse(401)
				return
			}
			answer(w, 201, map[string]any{"apiToken": "t", "basicAuthenticationCredentials": "c3ludGhldGljOnRva2Vu", "state": "LOGGED_IN"})
			return
		}
		if r.Header.Get("Authorization") != "Basic c3ludGhldGljOnRva2Vu" || r.Method != "GET" {
			refuse(401)
			return
		}
		p.bam(w, strings.TrimPrefix(r.URL.Path, "/api/v2"), q)
	case "efficientip":
		enc := base64.StdEncoding.EncodeToString
		if r.Header.Get("X-IPM-Username") != enc([]byte(p.User)) || r.Header.Get("X-IPM-Password") != enc([]byte(p.Password)) || r.Method != "GET" {
			refuse(401)
			return
		}
		p.solid(w, strings.TrimPrefix(r.URL.Path, "/rest/"), q)
	}
}

func slice(all []any, limit, offset string) ([]any, int) {
	n, _ := strconv.Atoi(limit)
	from, _ := strconv.Atoi(offset)
	from = min(from, len(all))
	end := min(from+n, len(all))
	return all[from:end], end
}

func (p *Plan) wapi(w http.ResponseWriter, object string, q url.Values) {
	var all []any
	attrs := func(a Address) map[string]any {
		out := map[string]any{}
		if a.Owner != "" {
			out["Owner"] = map[string]any{"value": a.Owner}
		}
		if a.Extra != "" {
			out["Rack"] = map[string]any{"value": a.Extra}
		}
		for k, v := range a.Fields {
			out[k] = map[string]any{"value": v}
		}
		return out
	}
	if object != "record:host" && q.Get("network") != p.Network {
		answer(w, 200, map[string]any{"result": []any{}})
		return
	}
	switch object {
	case "network":
		all = append(all, map[string]any{"_ref": "network/ZG5z:192.0.2.0/24/default", "network": p.Network})
	case "range":
		for i, v := range p.Pools {
			all = append(all, map[string]any{"_ref": fmt.Sprintf("range/%d", i), "start_addr": v[0], "end_addr": v[1]})
		}
	case "fixedaddress":
		for i, a := range p.Addresses {
			if a.State == "" || a.State == "RESERVED" || a.State == "CLIENT_ID" {
				match := a.State
				if match == "" {
					match = "MAC_ADDRESS"
				}
				all = append(all, map[string]any{"_ref": fmt.Sprintf("fixedaddress/%d", i), "ipv4addr": a.IP, "mac": a.MAC, "name": a.Name, "match_client": match, "disable": false, "extattrs": attrs(a)})
			}
		}
	case "record:host":
		search, err := regexp.Compile(q.Get("ipv4addr~"))
		if err != nil {
			answer(w, 400, nil)
			return
		}
		for i, a := range p.Addresses {
			if a.State == "HOST" && search.MatchString(a.IP) {
				all = append(all, map[string]any{"_ref": fmt.Sprintf("record:host/%d", i), "name": a.Name, "extattrs": attrs(a), "ipv4addrs": []any{map[string]any{"ipv4addr": a.IP, "mac": a.MAC, "configure_for_dhcp": true}}})
			}
		}
	case "ipv4address":
		for _, a := range p.Addresses {
			types := []string{"FA"}
			if a.State != "" {
				types = []string{a.State}
			}
			all = append(all, map[string]any{"_ref": "ipv4address/" + a.IP, "ip_address": a.IP, "mac_address": a.MAC, "names": []string{a.Name}, "types": types, "is_conflict": a.State == "CONFLICT"})
		}
	default:
		answer(w, 400, nil)
		return
	}
	page, end := slice(all, q.Get("_max_results"), q.Get("_page_id"))
	out := map[string]any{"result": page}
	if end < len(all) {
		out["next_page_id"] = strconv.Itoa(end)
	}
	answer(w, 200, out)
}

func (p *Plan) bam(w http.ResponseWriter, path string, q url.Values) {
	all := []any{}
	switch path {
	case "/networks":
		if q.Get("filter") == "configuration.name:'"+p.Space+"' and range:'"+p.Network+"'" {
			all = append(all, map[string]any{"id": 41, "type": "IPv4Network", "range": p.Network, "configuration": map[string]any{"id": 1, "name": p.Space}})
		}
	case "/networks/41/ranges":
		for i, v := range p.Pools {
			all = append(all, map[string]any{"id": 60 + i, "type": "IPv4DHCPRange", "range": v[0] + "-" + v[1]})
		}
	case "/networks/41/addresses":
		for i, a := range p.Addresses {
			state := a.State
			if state == "" {
				state = "STATIC"
			}
			fields := map[string]any{"Owner": a.Owner, "Rack": a.Extra}
			for k, v := range a.Fields {
				fields[k] = v
			}
			o := map[string]any{"id": 100 + i, "type": "IPv4Address", "address": a.IP, "name": a.Name, "state": state, "userDefinedFields": fields, "macAddress": nil}
			if a.MAC != "" {
				o["macAddress"] = map[string]any{"id": 900 + i, "address": strings.ToUpper(strings.ReplaceAll(a.MAC, ":", "-"))}
			}
			all = append(all, o)
		}
	default:
		answer(w, 404, nil)
		return
	}
	page, _ := slice(all, q.Get("limit"), q.Get("offset"))
	answer(w, 200, map[string]any{"count": len(page), "data": page})
}

func (p *Plan) solid(w http.ResponseWriter, service string, q url.Values) {
	all := []any{}
	net := netip.MustParsePrefix(p.Network)
	size := strconv.Itoa(1 << (32 - net.Bits()))
	switch service {
	case "ip_block_subnet_list":
		if q.Get("WHERE") == fmt.Sprintf("site_name='%s' and start_hostaddr='%s' and subnet_size='%s' and is_terminal='1'", p.Space, net.Addr(), size) {
			all = append(all, map[string]any{"subnet_id": "17", "start_hostaddr": net.Addr().String(), "subnet_size": size, "site_name": p.Space})
		}
	case "ip_pool_list":
		for i, v := range p.Pools {
			all = append(all, map[string]any{"pool_id": strconv.Itoa(i + 1), "start_hostaddr": v[0], "end_hostaddr": v[1]})
		}
	case "ip_address_list":
		for i, a := range p.Addresses {
			typ := a.State
			if typ == "" {
				typ = "ip"
			}
			mac := a.MAC
			if mac == "" {
				mac = "EIP:c0000232"
			}
			params := url.Values{"Owner": {a.Owner}, "Rack": {a.Extra}}
			for k, v := range a.Fields {
				params.Set(k, v)
			}
			all = append(all, map[string]any{"ip_id": strconv.Itoa(i + 1), "hostaddr": a.IP, "mac_addr": mac, "name": a.Name, "type": typ, "ip_class_parameters": params.Encode()})
		}
	default:
		answer(w, 400, nil)
		return
	}
	page, _ := slice(all, q.Get("limit"), q.Get("offset"))
	if len(page) == 0 {
		w.WriteHeader(204)
		return
	}
	answer(w, 200, page)
}
