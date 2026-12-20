package rpc

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pasarguard/node/common"
	"google.golang.org/grpc"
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
