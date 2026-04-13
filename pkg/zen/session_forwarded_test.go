package zen

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSession_ForwardedChain documents the X-Forwarded-For handling contract
// used by the sentinel reverse proxy when forwarding upstream:
//
//   - Untrusted peers: the incoming header is dropped and only the direct
//     TCP peer is forwarded. This prevents an attacker who can reach the
//     proxy directly from handing upstream a fabricated hop list.
//   - Trusted peers: the incoming chain is preserved and the peer is
//     appended to the end, producing "client, proxy1, ..., peer".
//   - Chains originating inside the trust boundary remain intact across
//     multiple hops.
func TestSession_ForwardedChain(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		trustedProxies []*net.IPNet
		remoteAddr     string
		xForwardedFor  string
		expected       string
	}{
		{
			name:           "no trusted proxies: header dropped, only peer returned",
			trustedProxies: nil,
			remoteAddr:     "203.0.113.42:54321",
			xForwardedFor:  "10.0.0.5",
			expected:       "203.0.113.42",
		},
		{
			name:           "untrusted peer: header dropped even with multi-hop chain",
			trustedProxies: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
			remoteAddr:     "203.0.113.42:54321",
			xForwardedFor:  "10.0.0.5, 10.0.0.6",
			expected:       "203.0.113.42",
		},
		{
			name:           "trusted peer, no incoming header: only peer returned",
			trustedProxies: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
			remoteAddr:     "10.0.0.1:12345",
			xForwardedFor:  "",
			expected:       "10.0.0.1",
		},
		{
			name:           "trusted peer: existing chain preserved and peer appended",
			trustedProxies: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
			remoteAddr:     "10.0.0.1:12345",
			xForwardedFor:  "198.51.100.7",
			expected:       "198.51.100.7, 10.0.0.1",
		},
		{
			name: "trusted peer at end of multi-hop chain",
			trustedProxies: []*net.IPNet{
				mustCIDR(t, "10.0.0.0/8"),
				mustCIDR(t, "172.16.0.0/12"),
			},
			remoteAddr:    "10.0.0.1:12345",
			xForwardedFor: "203.0.113.7, 172.16.0.5",
			expected:      "203.0.113.7, 172.16.0.5, 10.0.0.1",
		},
		{
			name:           "IPv6 trusted peer: address is passed through without brackets",
			trustedProxies: []*net.IPNet{mustCIDR(t, "2001:db8::/32")},
			remoteAddr:     "[2001:db8::1]:8080",
			xForwardedFor:  "",
			expected:       "2001:db8::1",
		},
		{
			name:           "trusted peer, incoming header with whitespace preserved as-is",
			trustedProxies: []*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
			remoteAddr:     "10.0.0.1:12345",
			xForwardedFor:  "  198.51.100.7  ",
			expected:       "  198.51.100.7  , 10.0.0.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.xForwardedFor != "" {
				req.Header.Set("X-Forwarded-For", tt.xForwardedFor)
			}

			sess := &Session{}
			require.NoError(t, sess.Init(httptest.NewRecorder(), req, 0, tt.trustedProxies))

			require.Equal(t, tt.expected, sess.ForwardedChain())
		})
	}
}

// TestSession_ForwardedChain_RepeatedHeaders pins the contract that
// repeated X-Forwarded-For headers are joined in wire order, matching
// HTTP's multi-valued header semantics. Header.Get returns only the
// first value, so a naive implementation would silently drop later
// hops when a proxy chose to split the chain across multiple headers.
func TestSession_ForwardedChain_RepeatedHeaders(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:12345"
	req.Header.Add("X-Forwarded-For", "203.0.113.7")
	req.Header.Add("X-Forwarded-For", "172.16.0.5")

	sess := &Session{}
	require.NoError(t, sess.Init(
		httptest.NewRecorder(),
		req,
		0,
		[]*net.IPNet{mustCIDR(t, "10.0.0.0/8")},
	))

	require.Equal(t, "203.0.113.7, 172.16.0.5, 10.0.0.1", sess.ForwardedChain())
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	require.NoError(t, err)
	return n
}
