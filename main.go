// Command prometheus-dnssec-exporter checks DNSSEC signatures for configured
// records and exposes their validity and expiration as Prometheus metrics.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coreos/go-systemd/v22/activation"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// shutdownTimeout is how long in-flight scrapes get to finish after a signal.
const shutdownTimeout = 10 * time.Second

// readHeaderTimeout bounds how long a client can take to send its headers.
const readHeaderTimeout = 10 * time.Second

func listeners(ctx context.Context, addr string) ([]net.Listener, error) {
	listeners, err := activation.Listeners()
	if err != nil {
		return nil, fmt.Errorf("systemd socket activation: %w", err)
	}

	var checkedListeners []net.Listener

	if len(listeners) > 0 {
		for _, l := range listeners {
			if l == nil {
				continue
			}

			checkedListeners = append(checkedListeners, l)
		}
	} else {
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp", addr)

		if err != nil {
			return nil, fmt.Errorf("failed to create tcp listener: %w", err)
		}

		checkedListeners = []net.Listener{l}
	}

	if len(checkedListeners) < 1 {
		return nil, errors.New("no listener to use was detected")
	}

	return checkedListeners, nil
}

func run(ctx context.Context, logger *slog.Logger) error {
	addr := flag.String("listen-address", ":9204", "Prometheus metrics port")
	conf := flag.String("config", "/etc/dnssec-checks", "Configuration file")
	resolvers := flag.String("resolvers", "8.8.8.8:53,1.1.1.1:53", "Resolvers to use (comma separated)")
	timeout := flag.Duration("timeout", 10*time.Second, "Timeout for network operations")
	showVersion := flag.Bool("version", false, "Print the version, then stop")
	check := flag.Bool("check", false, "Check the configuration file, then stop")

	flag.Parse()

	if *showVersion {
		_, err := fmt.Println(buildVersion())
		return err
	}

	r, err := parseResolvers(*resolvers)
	if err != nil {
		return err
	}

	exporter, err := loadExporter(*conf, *timeout, r, logger)
	if err != nil {
		return err
	}

	if *check {
		logger.Info("configuration is valid", "path", *conf, "records", len(exporter.Records), "zones", len(exporter.Zones), "chains", len(exporter.Chains))
		return nil
	}

	version := buildVersion()
	buildInfo := prometheus.NewGauge(prometheus.GaugeOpts{
		Name:        "dnssec_exporter_build_info",
		Help:        "Build information for the DNSSEC exporter",
		ConstLabels: prometheus.Labels{"version": version},
	})
	buildInfo.Set(1)

	registry := prometheus.NewRegistry()
	registry.MustRegister(
		buildInfo,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler(exporter, registry, logger))

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	listeners, err := listeners(ctx, *addr)
	if err != nil {
		return fmt.Errorf("failed to receive listeners: %w", err)
	}

	// Buffered so the goroutine can always report and exit, even after shutdown with one slot per Serve goroutine.
	serveErr := make(chan error, len(listeners))

	for _, l := range listeners {
		logger.Info("listening", "version", version, "address", l.Addr().String(), "records", len(exporter.Records), "zones", len(exporter.Zones), "chains", len(exporter.Chains), "resolvers", r)
		go func() {
			serveErr <- srv.Serve(l)
		}()
	}

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil

	case <-ctx.Done():
		logger.Info("shutting down", "timeout", shutdownTimeout)

		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()

		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shut down server: %w", err)
		}

		return nil
	}
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	err := run(ctx, logger)
	stop()

	if err != nil {
		logger.Error("exporter failed", "error", err)
		os.Exit(1)
	}
}
