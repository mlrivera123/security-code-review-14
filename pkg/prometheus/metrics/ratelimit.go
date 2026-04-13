package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/unkeyed/unkey/pkg/prometheus/lazy"
)

var (
	// RatelimitFailOpenTotal tracks requests that bypassed a rate-limit
	// check because the rate-limit service itself was unavailable or
	// returned an error. The key service deliberately fails open in
	// these cases to avoid turning transient Redis outages into hard
	// 5xx cascades, but the trade-off is that unmetered traffic slips
	// through. Operators should alert on a sustained non-zero rate.
	//
	// Labels:
	//   - "scope": which rate-limit layer failed. One of:
	//       "key_ratelimit"       - per-key limits configured by the
	//                               customer on an individual key.
	//       "workspace_quota"     - Unkey's workspace-level API quota
	//                               from the quotas table.
	//
	// Example usage:
	//   metrics.RatelimitFailOpenTotal.WithLabelValues("workspace_quota").Inc()
	RatelimitFailOpenTotal = lazy.NewCounterVec(prometheus.CounterOpts{
		Namespace: "unkey",
		Subsystem: "keys",
		Name:      "ratelimit_fail_open_total",
		Help:      "Number of requests that bypassed a rate-limit check because the rate-limit service returned an error. Fail-open is a deliberate availability trade-off; alert on sustained non-zero values.",
	}, []string{"scope"})
)
