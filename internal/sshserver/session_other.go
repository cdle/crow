//go:build !unix

package sshserver

import (
	"context"

	"golang.org/x/crypto/ssh"
)

func (s *Server) serveSession(_ context.Context, channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for request := range requests {
		if request.WantReply {
			_ = request.Reply(false, nil)
		}
	}
}
