package pprof

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unkeyed/unkey/pkg/config"
	"github.com/unkeyed/unkey/pkg/zen"
)

// TestNewRefusesEmptyCredentials documents the fix for the unauthenticated
// pprof exposure: the standalone constructor must refuse to start a server
// whose handler would skip basic-auth. Previously the [pprof] section of a
// service's TOML config could be present but unpopulated, registering a
// handler whose auth gate became a no-op.
func TestNewRefusesEmptyCredentials(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  *config.PprofConfig
	}{
		{
			name: "nil config",
			cfg:  nil,
		},
		{
			name: "empty username and password",
			cfg:  &config.PprofConfig{Username: "", Password: ""},
		},
		{
			name: "username set, password empty",
			cfg:  &config.PprofConfig{Username: "admin", Password: ""},
		},
		{
			name: "username empty, password set",
			cfg:  &config.PprofConfig{Username: "", Password: "secret"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, err := New(tt.cfg, "/debug")
			require.Error(t, err, "New must reject configurations that would expose pprof unauthenticated")
			require.Nil(t, srv)
		})
	}
}

// TestNewAcceptsConfiguredCredentials confirms the happy path is unaffected:
// when both username and password are populated, the constructor succeeds
// and the returned server's auth gate behaves as expected.
//
// We only assert on the auth state machine (401 vs not-401) - whether the
// underlying pprof.Index call returns 200 or some other status depends on
// the runtime and is irrelevant to the security contract this test
// exercises.
func TestNewAcceptsConfiguredCredentials(t *testing.T) {
	t.Parallel()

	srv, err := New(&config.PprofConfig{
		Username: "admin",
		Password: "correct-horse-battery-staple",
	}, "/debug")
	require.NoError(t, err)
	require.NotNil(t, srv)

	// Request without credentials must be rejected.
	req := httptest.NewRequest(http.MethodGet, "/debug/pprof/heap", nil)
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	require.Equal(t, http.StatusUnauthorized, rr.Code)
	require.NotEmpty(t, rr.Header().Get("WWW-Authenticate"))

	// Request with wrong credentials must be rejected.
	req = httptest.NewRequest(http.MethodGet, "/debug/pprof/heap", nil)
	req.SetBasicAuth("admin", "wrong-password")
	rr = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	require.Equal(t, http.StatusUnauthorized, rr.Code)

	// Request with the correct credentials must clear the auth gate.
	// We don't pin the exact downstream status code because pprof
	// runtime profiles can vary by build, but it must not be 401.
	req = httptest.NewRequest(http.MethodGet, "/debug/pprof/heap", nil)
	req.SetBasicAuth("admin", "correct-horse-battery-staple")
	rr = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	require.NotEqual(t, http.StatusUnauthorized, rr.Code)
}

// TestHandlerRefusesEmptyCredentials covers the in-process safety net: even
// if a Handler value is constructed directly with empty credentials and
// registered manually (bypassing [New]), every request must be rejected
// rather than served unauthenticated. This protects services that build
// their own routing instead of using the standalone helper.
func TestHandlerRefusesEmptyCredentials(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		username string
		password string
	}{
		{name: "both empty", username: "", password: ""},
		{name: "username only", username: "admin", password: ""},
		{name: "password only", username: "", password: "secret"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv, err := zen.New(zen.Config{
				ReadTimeout:  -1,
				WriteTimeout: -1,
			})
			require.NoError(t, err)

			srv.RegisterRoute(
				[]zen.Middleware{},
				&Handler{
					Username: tt.username,
					Password: tt.password,
					Prefix:   "/debug",
				},
			)

			// Even with valid-looking basic auth (which the attacker
			// could trivially supply), the handler must refuse because
			// no credential was configured server-side.
			req := httptest.NewRequest(http.MethodGet, "/debug/pprof/heap", nil)
			req.SetBasicAuth("admin", "anything")
			rr := httptest.NewRecorder()
			srv.Mux().ServeHTTP(rr, req)
			require.Equal(t, http.StatusUnauthorized, rr.Code,
				"Handler with unconfigured credentials must reject every request")
		})
	}
}

// TestHandlerWithCredentialsServes confirms the fix did not regress the
// happy path - a fully configured handler still passes the auth gate for
// an authenticated caller. As above we don't pin the exact downstream
// status code from pprof runtime profiles.
func TestHandlerWithCredentialsServes(t *testing.T) {
	t.Parallel()

	srv, err := zen.New(zen.Config{
		ReadTimeout:  -1,
		WriteTimeout: -1,
	})
	require.NoError(t, err)

	srv.RegisterRoute(
		[]zen.Middleware{},
		&Handler{
			Username: "admin",
			Password: "secret",
			Prefix:   "/debug",
		},
	)

	req := httptest.NewRequest(http.MethodGet, "/debug/pprof/heap", nil)
	req.SetBasicAuth("admin", "secret")
	rr := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rr, req)
	require.NotEqual(t, http.StatusUnauthorized, rr.Code)
}
