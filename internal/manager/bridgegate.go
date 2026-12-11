package manager

import (
	"net"
	"net/http"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
)

// bridgeGate decides what a caller reaches by where it connects from.
//
// The manager listens on the host and on the container bridge. Every app
// request arrives from the host: Caddy, which terminates RA-TLS or marks the
// gateway and direct legs, dials the manager from loopback or a host address.
// A container reaches the manager straight over the bridge, with no TLS and
// no marker, so nothing about its request says which leg it came on. It gets
// the platform routes only (its own container-token routes and the egress
// tunnel; requireAuth refuses it every operator route), never an app host,
// the session relay or the gateway mux: a container that wants a sibling
// app goes out through the gateway like any other client.
func (s *Server) bridgeGate(full, platform http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil && isHostCaller(host) {
			full.ServeHTTP(w, r)
			return
		}
		if _, ok := s.lookupAppHost(hostOnly(r.Host)); ok {
			setRouteLabel(r, "app-refused")
			s.log.Warn("an app host was asked for from outside the host; refused",
				zap.String("remote", r.RemoteAddr),
				zap.String("host", hostOnly(r.Host)),
				zap.String("path", r.URL.Path))
			s.jsonError(w, http.StatusForbidden, "app hosts are reached through the gateway")
			return
		}
		// The headers only the runtime or Caddy may set mean nothing from
		// here; drop them so no platform route can ever read one.
		r.Header.Del(edge.Header)
		r.Header.Del(edge.SubHeader)
		r.Header.Del(edge.SubViaHeader)
		r.Header.Del(TransportHeader)
		stripPeerHeaders(r)
		platform.ServeHTTP(w, r)
		setRouteLabel(r, r.Pattern)
	})
}
