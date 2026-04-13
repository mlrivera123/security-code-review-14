package api

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestParseTrustedProxies covers the operator-facing contract for the
// trusted_proxies TOML field. The parser is the only place where a typo or
// loose CIDR will be caught before the server starts honoring an attacker's
// X-Forwarded-For header, so its accept/reject behavior is part of the
// security boundary and worth pinning down explicitly.
func TestParseTrustedProxies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     []string
		wantCount int
		wantErr   bool
	}{
		{
			name:      "nil input returns nil",
			input:     nil,
			wantCount: 0,
		},
		{
			name:      "empty slice returns nil",
			input:     []string{},
			wantCount: 0,
		},
		{
			name:      "single IPv4 CIDR",
			input:     []string{"10.0.0.0/8"},
			wantCount: 1,
		},
		{
			name:      "single IPv6 CIDR",
			input:     []string{"2001:db8::/32"},
			wantCount: 1,
		},
		{
			name:      "multiple CIDRs",
			input:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
			wantCount: 3,
		},
		{
			name:      "whitespace around entries is tolerated",
			input:     []string{"  10.0.0.0/8  ", "\t172.16.0.0/12\n"},
			wantCount: 2,
		},
		{
			name:      "blank entries are skipped",
			input:     []string{"10.0.0.0/8", "", "  ", "172.16.0.0/12"},
			wantCount: 2,
		},
		{
			name:    "bare IP without prefix is rejected",
			input:   []string{"10.0.0.1"},
			wantErr: true,
		},
		{
			name:    "garbage is rejected",
			input:   []string{"not-a-cidr"},
			wantErr: true,
		},
		{
			name:    "out-of-range mask is rejected",
			input:   []string{"10.0.0.0/33"},
			wantErr: true,
		},
		{
			name:    "one bad entry aborts the whole parse",
			input:   []string{"10.0.0.0/8", "garbage"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseTrustedProxies(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Len(t, got, tt.wantCount)
			for _, n := range got {
				require.NotNil(t, n)
				require.IsType(t, &net.IPNet{}, n)
			}
		})
	}
}

// TestParseTrustedProxiesContainsExpectedRanges is an integration-flavored
// sanity check that the parser produces CIDRs whose Contains semantics
// match what the documentation promises. We verify a representative IP
// inside and outside each parsed range.
func TestParseTrustedProxiesContainsExpectedRanges(t *testing.T) {
	t.Parallel()

	parsed, err := parseTrustedProxies([]string{"10.0.0.0/8", "192.168.1.0/24"})
	require.NoError(t, err)
	require.Len(t, parsed, 2)

	cases := []struct {
		ip       string
		expected bool
	}{
		{"10.0.0.1", true},
		{"10.255.255.254", true},
		{"192.168.1.42", true},
		{"192.168.2.1", false},
		{"172.16.0.1", false},
		{"203.0.113.7", false},
	}

	for _, c := range cases {
		t.Run(c.ip, func(t *testing.T) {
			t.Parallel()
			ip := net.ParseIP(c.ip)
			require.NotNil(t, ip)

			matched := false
			for _, n := range parsed {
				if n.Contains(ip) {
					matched = true
					break
				}
			}
			require.Equal(t, c.expected, matched)
		})
	}
}
