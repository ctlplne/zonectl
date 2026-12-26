// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// monitorRole reads metrics and nothing else.
const monitorRole = "monitor"

var metricHelp = [][3]string{
	{"zonectl_site_readable", "gauge", "1 if the saved data of the site could be read."},
	{"zonectl_saved_timestamp_seconds", "gauge", "Time of the last saved observation."},
	{"zonectl_saved_complete", "gauge", "1 if every source answered when the observation was saved."},
	{"zonectl_devices", "gauge", "Devices in the saved address plan, and those that zonectl published besides."},
	{"zonectl_held", "gauge", "Records of an external plan that hold addresses."},
	{"zonectl_findings", "gauge", "Findings in the saved observation."},
	{"zonectl_changes", "gauge", "Device changes in each state."},
	{"zonectl_waiting", "gauge", "Changes that wait for each role."},
	{"zonectl_domain_problems", "gauge", "Open problems of registered domains at each level."},
	{"zonectl_alerts", "gauge", "Open problems found by the site watch at each level."},
	{"zonectl_watch_timestamp_seconds", "gauge", "Time of the last site watch by this process."},
	{"zonectl_worker_connected", "gauge", "1 if the worker of a remote site is connected."},
	{"zonectl_frozen", "gauge", "1 while new changes are frozen."},
	{"zonectl_pool_addresses", "gauge", "Addresses in the dynamic pools of the saved observation."},
	{"zonectl_pool_leases", "gauge", "Active leases in the dynamic pools at the time of the saved observation."},
}

type sample struct {
	name, labels string
	value        float64
}

func quoteLabel(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`).Replace(s) + `"`
}

func bit(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// samples holds counts only. Names, addresses and owners never appear.
func (s siteSummary) samples() []sample {
	site := "tenant=" + quoteLabel(s.Tenant) + ",site=" + quoteLabel(s.Site) + ",view=" + quoteLabel(s.View)
	out := []sample{{"zonectl_site_readable", site, bit(s.Problem == "")}}
	if s.Problem != "" {
		return out
	}
	add := func(name, more string, v float64) { out = append(out, sample{name, site + more, v}) }
	add("zonectl_frozen", "", bit(s.Frozen != ""))
	if s.Worker != "" {
		add("zonectl_worker_connected", "", bit(s.Worker == "connected"))
	}
	for state, n := range s.Changes {
		add("zonectl_changes", ",state="+quoteLabel(state), float64(n))
	}
	waiting := map[string]int{"requester": 0, "approver": 0, "operator": 0, "observer": 0}
	for _, a := range s.Attention {
		if a.State != ddi.DomainState && a.State != ddi.AlertState {
			waiting[a.Role]++
		}
	}
	open := map[string]int{"urgent": 0, "warning": 0, "notice": 0}
	for _, level := range s.watch {
		open[level]++
	}
	for level, n := range open {
		add("zonectl_alerts", ",level="+quoteLabel(level), float64(n))
	}
	if s.watched > 0 {
		add("zonectl_watch_timestamp_seconds", "", float64(s.watched))
	}
	levels := map[string]int{"urgent": 0, "warning": 0, "notice": 0}
	for _, level := range s.alerts {
		levels[level]++
	}
	for level, n := range levels {
		add("zonectl_domain_problems", ",level="+quoteLabel(level), float64(n))
	}
	for role, n := range waiting {
		add("zonectl_waiting", ",role="+quoteLabel(role), float64(n))
	}
	if s.Saved == nil {
		return out
	}
	add("zonectl_saved_timestamp_seconds", "", float64(s.Saved.Unix()))
	add("zonectl_saved_complete", "", bit(s.complete))
	add("zonectl_devices", "", float64(s.Devices))
	add("zonectl_held", "", float64(s.Held))
	add("zonectl_findings", "", float64(s.Findings))
	if s.pool > 0 {
		add("zonectl_pool_addresses", "", float64(s.pool))
		add("zonectl_pool_leases", "", float64(s.leased))
	}
	return out
}

func (e *Estate) metrics(w http.ResponseWriter, r *http.Request, allowed []*estateSite, list []siteEntry) {
	now := time.Now()
	entries := map[string]siteEntry{}
	for _, x := range list {
		entries[x.ID] = x
	}
	var all []sample
	for _, s := range across(r.Context(), e, allowed, func(ctx context.Context, s *estateSite, h *store.Head) siteSummary {
		return s.summary(ctx, entries[s.id], now, h)
	}) {
		all = append(all, s.samples()...)
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	for _, m := range metricHelp {
		lines := []string{}
		for _, x := range all {
			if x.name == m[0] {
				lines = append(lines, fmt.Sprintf("%s{%s} %g\n", x.name, x.labels, x.value))
			}
		}
		if len(lines) == 0 {
			continue
		}
		slices.Sort(lines)
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s", m[0], m[2], m[0], m[1], strings.Join(lines, ""))
	}
}
