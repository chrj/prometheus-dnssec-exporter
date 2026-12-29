package main

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// scrapeTimeoutHeader is where Prometheus says how long it waits for a scrape.
const scrapeTimeoutHeader = "X-Prometheus-Scrape-Timeout-Seconds"

// scrapeMargin is the part of the scrape timeout that is left for the response
// to reach Prometheus. A very short timeout gives up half of itself instead.
const scrapeMargin = 500 * time.Millisecond

// scrape collects from the exporter for one request, within its context.
type scrape struct {
	*Exporter
	ctx context.Context
}

func (s scrape) Collect(ch chan<- prometheus.Metric) {
	s.collect(s.ctx, ch)
}

// metricsHandler serves the metrics of the exporter and those of base. The
// queries of a scrape stop shortly before Prometheus gives up on it, and when
// the client closes the connection.
func metricsHandler(exporter *Exporter, base prometheus.Gatherer, logger *slog.Logger) http.Handler {
	opts := promhttp.HandlerOpts{
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		if limit, ok := scrapeLimit(r.Header.Get(scrapeTimeoutHeader)); ok {
			var cancel context.CancelFunc

			ctx, cancel = context.WithTimeout(ctx, limit)
			defer cancel()
		}

		registry := prometheus.NewRegistry()
		registry.MustRegister(scrape{Exporter: exporter, ctx: ctx})

		promhttp.HandlerFor(prometheus.Gatherers{base, registry}, opts).ServeHTTP(w, r)
	})
}

// scrapeLimit returns how long the queries can take, given the value of the
// scrape timeout header. It reports false if there is no usable value.
func scrapeLimit(header string) (time.Duration, bool) {
	seconds, err := strconv.ParseFloat(header, 64)

	// The upper bound keeps the value within a time.Duration, and is false for NaN.
	if err != nil || seconds <= 0 || !(seconds < (24 * time.Hour).Seconds()) {
		return 0, false
	}

	timeout := time.Duration(seconds * float64(time.Second))

	return timeout - min(scrapeMargin, timeout/2), true
}
