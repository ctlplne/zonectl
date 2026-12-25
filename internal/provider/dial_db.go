// SPDX-License-Identifier: BUSL-1.1

//go:build db

package provider

import (
	"context"
	"net"
)

// SetDNSDialer exists only in database test builds.
func SetDNSDialer(dial func(ctx context.Context, network, addr string) (net.Conn, error)) (restore func()) {
	old := dialDNS
	dialDNS = dial
	return func() { dialDNS = old }
}
