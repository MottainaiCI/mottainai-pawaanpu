/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package tui

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
)

// hostTLS returns the client configuration of a test server.
func hostTLS(s *httptest.Server) *tls.Config {
	c := s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	c.ServerName = "example.com" // On the certificate of httptest.
	return c
}
