package rest

import (
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pasarguard/node/backend"
	"github.com/pasarguard/node/common"
)

func (s *Service) TestOutbounds(w http.ResponseWriter, r *http.Request) {
	tester, ok := s.Backend().(backend.OutboundTester)
	if !ok {
		writeRoutingError(w, status.Error(codes.Unimplemented, "outbound tests are only supported by the xray backend"))
		return
	}

	var request common.OutboundTestRequest
	if err := common.ReadProtoBody(r.Body, &request); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	resp, err := tester.TestOutbounds(r.Context(), &request)
	if err != nil {
		writeRoutingError(w, err)
		return
	}

	common.SendProtoResponse(w, resp)
}
