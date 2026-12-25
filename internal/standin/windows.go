// SPDX-License-Identifier: BUSL-1.1

package standin

import (
	"bytes"
	"errors"
	"net"

	"golang.org/x/crypto/ssh"
)

// Windows imitates the SSH side of a Windows server. It accepts one user with
// one key, refuses everything but a single command, and never offers a terminal.
type Windows struct {
	User   string
	Key    ssh.PublicKey
	Host   ssh.Signer
	Answer func(command string) ([]byte, uint32)
}

func (w Windows) Serve(c net.Conn) {
	conf := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != w.User || !bytes.Equal(k.Marshal(), w.Key.Marshal()) {
			return nil, errors.New("refused")
		}
		return nil, nil
	}}
	conf.AddHostKey(w.Host)
	conn, channels, requests, err := ssh.NewServerConn(c, conf)
	if err != nil {
		c.Close()
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for n := range channels {
		if n.ChannelType() != "session" {
			n.Reject(ssh.UnknownChannelType, "refused")
			continue
		}
		ch, in, err := n.Accept()
		if err != nil {
			return
		}
		for r := range in {
			if r.Type != "exec" {
				r.Reply(false, nil)
				continue
			}
			var cmd struct{ Text string }
			if ssh.Unmarshal(r.Payload, &cmd) != nil {
				r.Reply(false, nil)
				continue
			}
			r.Reply(true, nil)
			out, code := w.Answer(cmd.Text)
			ch.Write(out)
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
			ch.Close()
		}
	}
}
