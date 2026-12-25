// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"path/filepath"
	"zonectl/internal/ddi"
)

type hook4 struct {
	Library    string
	Parameters struct {
		Pairs []struct {
			Mode  string
			Self  string `json:"this-server-name"`
			Peers []struct{ Name, Role string }
		} `json:"high-availability"`
	}
}
type haReport struct {
	Groups []struct {
		Mode    string `json:"ha-mode"`
		Servers struct {
			Local  struct{ Role, State string }
			Remote struct {
				Role    string
				State   string `json:"last-state"`
				Contact *bool  `json:"in-touch"`
				Lost    *bool  `json:"communication-interrupted"`
			}
		} `json:"ha-servers"`
	} `json:"high-availability"`
}

func (c Config) haStatus(ctx context.Context, hooks []hook4) (*ddi.KeaStatus, error) {
	invalid := errors.New("expected one configured hot-standby pair with matching status")
	var status *ddi.KeaStatus
	for _, h := range hooks {
		if filepath.Base(h.Library) != "libdhcp_ha.so" && len(h.Parameters.Pairs) == 0 {
			continue
		}
		if status != nil || len(h.Parameters.Pairs) != 1 {
			return nil, invalid
		}
		cfg := h.Parameters.Pairs[0]
		if cfg.Mode != "hot-standby" || cfg.Self == "" || len(cfg.Peers) != 2 {
			return nil, invalid
		}
		var reply haReport
		if err := c.kea(ctx, "status-get", nil, &reply); err != nil {
			return nil, err
		}
		if len(reply.Groups) != 1 || reply.Groups[0].Mode != cfg.Mode {
			return nil, invalid
		}
		peers := reply.Groups[0].Servers
		local, remote := peers.Local, peers.Remote
		if local.State == "" || local.Role == remote.Role {
			return nil, invalid
		}
		status = &ddi.KeaStatus{Member: cfg.Self, Mode: cfg.Mode, Role: local.Role, State: local.State, LastState: remote.State,
			InTouch: remote.Contact != nil && *remote.Contact && remote.Lost != nil && !*remote.Lost}
		found := false
		for _, p := range cfg.Peers {
			if p.Name == "" || p.Role != "standby" && p.Role != "primary" {
				return nil, invalid
			}
			if p.Name == cfg.Self {
				if p.Role != local.Role {
					return nil, invalid
				}
				found = true
			} else {
				if p.Role != remote.Role {
					return nil, invalid
				}
				status.Partner = p.Name
			}
		}
		if !found || status.Partner == "" {
			return nil, invalid
		}
	}
	return status, nil
}

func (c Config) peer(ctx context.Context) *ddi.KeaPeer {
	out := &ddi.KeaPeer{Source: c.source("Kea peer")}
	if c.Socket == c.PeerSocket || !filepath.IsAbs(c.PeerSocket) {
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
