package rpc

import (
	"context"
	"errors"
	"io"
	"log"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
	"github.com/pasarguard/node/controller"
)

func (s *Service) SyncUser(stream grpc.ClientStreamingServer[common.User, common.Empty]) error {
	back, err := s.backend()
	if err != nil {
		return err
	}

	if batch, ok := back.(interface {
		SyncUserBatch(context.Context, []*common.User) error
	}); ok {
		return syncUserBatches(stream, batch.SyncUserBatch)
	}
	return syncUserStream(stream, back.SyncUser)
}

// Keep the first user-specific error while draining later updates.
// A fatal backend error takes precedence, even after a validation failure.
func recordSyncError(ctx context.Context, first *error, err error) error {
	if err == ctx.Err() {
		if *first == nil {
			*first = status.FromContextError(err).Err()
		}
		return nil
	}
	failure := status.Errorf(syncErrorCode(err), "failed to update user: %v", err)
	if !backend.IsUserSyncError(err) {
		return failure
	}
	if *first == nil {
		*first = failure
	}
	return nil
}

func syncUserStream(stream grpc.ClientStreamingServer[common.User, common.Empty], syncUser func(context.Context, *common.User) error) error {
	// Keep only the first user-specific failure while draining later updates.
	var firstErr error
	for {
		user, err := stream.Recv()
		if err == io.EOF {
			if firstErr != nil {
				return firstErr
			}
			return stream.SendAndClose(&common.Empty{})
		}
		if err != nil {
			return err
		}

		if user.GetEmail() == "" {
			if firstErr == nil {
				firstErr = errors.New("email is required")
			}
			continue
		}

		log.Printf("Got user: %v", user.GetEmail())

		if err = syncUser(stream.Context(), user); err != nil {
			log.Printf("Error syncing user: %v", err)
			if fatal := recordSyncError(stream.Context(), &firstErr, err); fatal != nil {
				return fatal
			}
		}
	}
}

func (s *Service) SyncUsers(ctx context.Context, users *common.Users) (*common.Empty, error) {
	backend, err := s.backend()
	if err != nil {
		return nil, err
	}

	if err := backend.SyncUsers(ctx, users.GetUsers()); err != nil {
		return nil, syncUsersError(err)
	}

	return nil, nil
}

func (s *Service) SyncUsersChunked(stream grpc.ClientStreamingServer[common.UsersChunk, common.Empty]) error {
	chunks := make(map[uint64][]*common.User)
	var (
		lastIndex uint64
		sawLast   bool
	)

	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return status.Errorf(codes.Internal, "failed to receive chunk: %v", err)
		}

		chunks[chunk.GetIndex()] = append(chunks[chunk.GetIndex()], chunk.GetUsers()...)

		if chunk.GetLast() {
			sawLast = true
			lastIndex = chunk.GetIndex()
			break
		}
	}

	users, err := controller.BuildUsersFromChunks(chunks, lastIndex, sawLast)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}

	backend, err := s.backend()
	if err != nil {
		return err
	}

	if err := controller.ApplyChunkedUserUpdate(stream.Context(), backend, users); err != nil {
		return status.Errorf(syncErrorCode(err), "failed to update users: %v", err)
	}

	return stream.SendAndClose(&common.Empty{})
}
