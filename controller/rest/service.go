package rest

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/pasarguard/node/config"
	"github.com/pasarguard/node/controller"
	"github.com/pasarguard/node/pkg/tlsutil"
)

func New(cfg *config.Config) *Service {
	s := &Service{
		Controller: *controller.New(cfg),
	}
	s.setRouter()
	return s
}

func (s *Service) setRouter() {
	router := chi.NewRouter()

	// Api Handlers
	router.Use(LogRequest)
	router.Use(s.validateApiKey)
	router.Use(s.trackRequest)
	router.Use(middleware.Recoverer)

	router.Post("/start", s.Start)
	router.Get("/info", s.Base)

	router.Group(func(private chi.Router) {
		private.Use(s.checkBackendMiddleware)

		private.Put("/stop", s.Stop)
		private.Get("/logs", s.GetLogs)
		// stats api
		private.Route("/stats", func(statsGroup chi.Router) {
			statsGroup.Get("/", s.GetStats)
			statsGroup.Get("/latency", s.GetOutboundsLatency)
			statsGroup.Get("/user/online", s.GetUserOnlineStat)
			statsGroup.Get("/user/online_ip", s.GetUserOnlineIpListStats)
			statsGroup.Get("/backend", s.GetBackendStats)
			statsGroup.Get("/system", s.GetSystemStats)
		})
		private.Put("/user/sync", s.SyncUser)
		private.Put("/users/sync", s.SyncUsers)
		private.Put("/users/sync/chunked", s.SyncUsersChunked)

		// routing api (xray-only; non-xray backends get codes.Unimplemented -> 501).
		// Balancer info and test-route carry protobuf request bodies, so they use
		// POST: GET-with-body breaks fetch()-style clients and may be dropped by
		// intermediaries (RFC 9110 discourages it).
		private.Route("/routing", func(routingGroup chi.Router) {
			routingGroup.Get("/rules", s.ListRoutingRules)
			routingGroup.Put("/rules", s.AddRoutingRule)
			routingGroup.Delete("/rules", s.RemoveRoutingRule)
			routingGroup.Post("/balancer", s.GetBalancerInfo)
			routingGroup.Put("/balancer/override", s.OverrideBalancerTarget)
			routingGroup.Post("/test", s.TestRoute)
		})
		private.Post("/outbounds/test", s.TestOutbounds)
	})

	s.Router = router
}

type Service struct {
	controller.Controller
	Router chi.Router
}

func StartHttpListener(tlsConfig *tls.Config, addr string, cfg *config.Config) (func(ctx context.Context) error, controller.Service, error) {
	if err := tlsutil.ValidateListener(tlsConfig, addr, cfg); err != nil {
		return nil, nil, err
	}
	s := New(cfg)

	httpServer := &http.Server{
		Addr:      addr,
		TLSConfig: tlsConfig,
		Handler:   s.Router,
	}

	// Test if we can listen on the port before starting the goroutine
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}

	go func() {
		log.Println("HTTP Server listening on", addr)
		log.Println("Press Ctrl+C to stop")
		if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	// Return a shutdown function for HTTP server
	return httpServer.Shutdown, s, nil
}
