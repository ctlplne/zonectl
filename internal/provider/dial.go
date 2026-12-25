// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"net"
	"time"

	"github.com/miekg/dns"
)

// dialDNS opens every connection to a DNS server. Tests replace it with
// connections in memory, so no test ever binds a DNS port on the host.
var dialDNS = (&net.Dialer{Timeout: 2 * time.Second}).DialContext

// exchange sends one query over its own connection.
func exchange(ctx context.Context, client dns.Client, m *dns.Msg, addr string) (*dns.Msg, error) {
	network := client.Net
	if network == "" {
		network = "udp"
	}
	conn, err := dialDNS(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	r, _, err := client.ExchangeWithConnContext(ctx, m, &dns.Conn{Conn: conn})
	return r, err
}
