package rpc

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
)

func (s *Service) TestOutbounds(ctx context.Context, request *common.OutboundTestRequest) (*common.OutboundTestResponse, error) {
	b, err := s.backend()
	if err != nil {
		return nil, err
	}
	tester, ok := b.(backend.OutboundTester)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "outbound tests are only supported by the xray backend")
	}
	return tester.TestOutbounds(ctx, request)
}
