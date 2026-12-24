package rpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type batchStream struct {
	grpc.ClientStreamingServer[common.User, common.Empty]
	users      []*common.User
	closed     bool
	waitForEOF <-chan struct{}
}

func (s *batchStream) Context() context.Context { return context.Background() }
func (s *batchStream) Recv() (*common.User, error) {
	if len(s.users) == 0 {
		if s.waitForEOF != nil {
			<-s.waitForEOF
		}
		return nil, io.EOF
	}
	user := s.users[0]
	s.users = s.users[1:]
	return user, nil
}
func (s *batchStream) SendAndClose(*common.Empty) error { s.closed = true; return nil }

func TestSyncUserBatchesFlushesReceivedUpdates(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		stream := &batchStream{users: []*common.User{{Email: "alice"}, {Email: "bob"}}}
		if invalid {
			stream.users = append(stream.users, &common.User{})
		}
		var emails []string
		err := syncUserBatches(stream, func(_ context.Context, users []*common.User) error {
			for _, user := range users {
				emails = append(emails, user.Email)
			}
			return nil
		})
		if (err != nil) != invalid || stream.closed == invalid || len(emails) != 2 || emails[0] != "alice" || emails[1] != "bob" {
			t.Fatalf("emails=%v closed=%v err=%v", emails, stream.closed, err)
		}
	}
}

func TestSyncUserBatchesFlushesWhileSenderPauses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resume := make(chan struct{})
		stream := &batchStream{users: []*common.User{{Email: "alice"}, {Email: "bob"}}, waitForEOF: resume}
		start := time.Now()
		err := syncUserBatches(stream, func(_ context.Context, users []*common.User) error {
			if len(users) != 2 || time.Since(start) != 10*time.Millisecond {
				t.Fatalf("flushed %d users after %v", len(users), time.Since(start))
			}
			close(resume)
			return nil
		})
		if err != nil || !stream.closed {
			t.Fatalf("closed=%v err=%v", stream.closed, err)
		}
	})
}

func TestBatchStreamFailureScope(t *testing.T) {
	for _, failure := range []error{backend.UserValidationError("bad user"), fmt.Errorf("wrapped: %w", backend.UserRemovalError("unconfirmed")), backend.RetryLater(backend.UserRemovalError("busy")), errors.New("grant failed")} {
		synctest.Test(t, func(t *testing.T) {
			stream := &batchStream{users: make([]*common.User, 1025)}
			for i := range stream.users {
				stream.users[i] = &common.User{Email: fmt.Sprint(i)}
			}
			seen := 0
			err := syncUserBatches(stream, func(_ context.Context, users []*common.User) error {
				for _, user := range users {
					if user.Email != fmt.Sprint(seen) {
						t.Fatal("out of order")
					}
					seen++
				}
				if seen == 1024 {
					return failure
				}
				return backend.UserRemovalError("later error")
			})
			want := 1024
			if backend.IsUserSyncError(failure) {
				want++
			}
			if seen != want || stream.closed || status.Code(err) != syncErrorCode(failure) || !strings.Contains(err.Error(), failure.Error()) {
				t.Fatalf("seen=%d err=%v", seen, err)
			}
		})
	}
}

func TestStreamMissingEmailDrainsLaterUsers(t *testing.T) {
	for _, batch := range []bool{false, true} {
		stream := &batchStream{users: []*common.User{{}, {Email: "revoke"}}}
		seen := 0
		apply := func(_ context.Context, u []*common.User) error { seen += len(u); return nil }
		var err error
		if batch {
			err = syncUserBatches(stream, apply)
		} else {
			err = syncUserStream(stream, func(ctx context.Context, u *common.User) error { return apply(ctx, []*common.User{u}) })
		}
		if err == nil || seen != 1 || stream.closed {
			t.Fatalf("seen=%d err=%v", seen, err)
		}
	}
}

type canceledBatchStream struct {
	*batchStream
	ctx context.Context
}

func (s *canceledBatchStream) Context() context.Context { return s.ctx }

func TestBatchCancellationDrainsReceivedRevocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stream := &canceledBatchStream{&batchStream{users: make([]*common.User, 1025)}, ctx}
		for i := range stream.users {
			stream.users[i] = &common.User{Email: "grant"}
		}
		stream.users[1024].Email = "revoke"
		var revoked bool
		err := syncUserBatches(stream, func(got context.Context, users []*common.User) error {
			if len(users) == 1024 {
				// The receiver must wait for this apply before reading the next user.
				synctest.Wait()
				cancel()
				return got.Err()
			}
			revoked = got.Err() == context.Canceled && len(users) == 1 && users[0].Email == "revoke"
			return nil
		})
		if !revoked || status.Code(err) != codes.Canceled || stream.closed {
			t.Fatalf("revoked=%v err=%v", revoked, err)
		}
	})
}

func TestBatchByteLimitAndBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		medium := strings.Repeat("x", userBatchBytes/2)
		stream := &batchStream{users: []*common.User{
			{Email: "a", Inbounds: []string{medium}},
			{Email: "b", Inbounds: []string{medium}},
			{Email: "large", Inbounds: []string{strings.Repeat("x", userBatchBytes)}},
			{Email: "last"},
		}}
		var seen []string
		err := syncUserBatches(stream, func(_ context.Context, users []*common.User) error {
			if len(users) != 1 {
				t.Fatalf("oversized batch of %d users", len(users))
			}
			seen = append(seen, users[0].Email)
			if users[0].Email == "large" {
				synctest.Wait()
				if len(stream.users) != 1 {
					t.Fatal("receiver read ahead during oversized apply")
				}
			}
			return nil
		})
		if err != nil || !stream.closed || strings.Join(seen, ",") != "a,b,large,last" {
			t.Fatalf("seen=%v err=%v", seen, err)
		}
	})
}
