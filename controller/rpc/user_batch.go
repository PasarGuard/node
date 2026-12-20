package rpc

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/pasarguard/node/common"
	"google.golang.org/grpc"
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
	var firstErr error
	var batch []*common.User
	var timeout <-chan time.Time
	for {
		var recvErr error
		var missingEmail bool
		select {
		case item := <-incoming:
			recvErr = item.err
			if recvErr != nil {
				break
			}
			if item.user.GetEmail() == "" {
				missingEmail = true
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
				if fatal := recordSyncError(stream.Context(), &firstErr, err); fatal != nil {
					return fatal
				}
			}
			clear(batch)
			batch = batch[:0]
			timeout = nil
		}
		if missingEmail && firstErr == nil {
			firstErr = errors.New("email is required")
		}
		if recvErr == io.EOF {
			if firstErr != nil {
				return firstErr
			}
			return stream.SendAndClose(&common.Empty{})
		}
		if recvErr != nil {
			return recvErr
		}
	}
}
