package rpc

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/pasarguard/node/common"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
)

// Bound both buffering and the wait for a slow sender. Only the receiver
// goroutine calls Recv. Returning from the RPC unblocks an outstanding Recv.
func syncUserBatches(stream grpc.ClientStreamingServer[common.User, common.Empty], apply func(context.Context, []*common.User) error) error {
	type result struct {
		user *common.User
		err  error
	}
	incoming := make(chan result)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			user, err := stream.Recv()
			select {
			case incoming <- result{user, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	const limit = 1024
	var batch []*common.User
	var timeout <-chan time.Time
	for {
		var recvErr error
		select {
		case item := <-incoming:
			recvErr = item.err
			if recvErr != nil {
				break
			}
			if item.user.GetEmail() == "" {
				recvErr = errors.New("email is required")
				break
			}
			if len(batch) == 0 {
				timeout = time.After(10 * time.Millisecond)
			}
			batch = append(batch, item.user)
			if len(batch) < limit {
				continue
			}
		case <-timeout:
		}
		if len(batch) > 0 {
			if err := apply(stream.Context(), batch); err != nil {
				return status.Errorf(syncErrorCode(err), "failed to update user: %v", err)
			}
			clear(batch)
			batch = batch[:0]
			timeout = nil
		}
		if recvErr == io.EOF {
			return stream.SendAndClose(&common.Empty{})
		}
		if recvErr != nil {
			return recvErr
		}
	}
}
