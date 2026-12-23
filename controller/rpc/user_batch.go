package rpc

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/pasarguard/node/common"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// Bound the retained batch by encoded size. A larger legal message runs
// alone. Go object overhead and one in-progress Recv are additional.
const userBatchBytes = 1 << 20

// Bound both buffering and the wait for a slow sender. Only the receiver
// goroutine calls Recv. Returning from the RPC unblocks an outstanding Recv.
func syncUserBatches(stream grpc.ClientStreamingServer[common.User, common.Empty], apply func(context.Context, []*common.User) error) error {
	type result struct {
		user *common.User
		err  error
	}
	incoming := make(chan result)
	request := make(chan struct{})
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-request:
			case <-done:
				return
			}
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
	var batchBytes int
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		err := apply(stream.Context(), batch)
		clear(batch)
		batch = batch[:0]
		batchBytes = 0
		timeout = nil
		if err != nil {
			return recordSyncError(stream.Context(), &firstErr, err)
		}
		return nil
	}
	for {
		// Do not decode another message while a full batch waits on apply.
		request <- struct{}{}
		var item result
		select {
		case item = <-incoming:
		case <-timeout:
			if err := flush(); err != nil {
				return err
			}
			// The outstanding Recv may already have completed.
			item = <-incoming
		}
		if item.err != nil || item.user.GetEmail() == "" {
			if err := flush(); err != nil {
				return err
			}
			if item.err == io.EOF {
				if firstErr != nil {
					return firstErr
				}
				return stream.SendAndClose(&common.Empty{})
			}
			if item.err != nil {
				return item.err
			}
			if firstErr == nil {
				firstErr = errors.New("email is required")
			}
			continue
		}
		size := proto.Size(item.user)
		if batchBytes+size > userBatchBytes {
			if err := flush(); err != nil {
				return err
			}
		}
		batch = append(batch, item.user)
		batchBytes += size
		if len(batch) == limit || batchBytes >= userBatchBytes {
			if err := flush(); err != nil {
				return err
			}
		} else if len(batch) == 1 {
			timeout = time.After(10 * time.Millisecond)
		}
	}
}
