package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
)

// Exporter collects DNSSEC signature data at scrape time. It holds no metric
// state between scrapes, so a failed query makes the affected series absent
// instead of leaving a stale value behind.
type Exporter struct {
	Records []Record
	Zones   []Zone
	Chains  []Chain
	Keys    []Key

	daysLeft  *prometheus.Desc
	resolves  *prometheus.Desc
	expiry    *prometheus.Desc
	transfers *prometheus.Desc
	chain     chainMetrics

	// keys indexes Keys by name, so a zone can name the key it needs.
	keys map[string]Key

	resolvers []string
	dnsClient *dns.Client
	timeout   time.Duration
	// queryLimits holds one channel per configured server and is read-only
	// after startup validation.
	queryLimits map[string]chan struct{}

	logger *slog.Logger
}

var _ prometheus.Collector = (*Exporter)(nil)

func NewDNSSECExporter(timeout time.Duration, resolvers []string, logger *slog.Logger) *Exporter {
	e := &Exporter{
		daysLeft: prometheus.NewDesc(
			"dnssec_zone_record_days_left",
			"Number of days the signature will be valid",
			[]string{"zone", "record", "type"},
			nil,
		),
		resolves: prometheus.NewDesc(
			"dnssec_zone_record_resolves",
			"Does the record resolve using the specified DNSSEC enabled resolvers",
			[]string{"resolver", "zone", "record", "type"},
			nil,
		),
		expiry: prometheus.NewDesc(
			"dnssec_zone_record_earliest_rrsig_expiry",
			"Earliest expiring RRSIG covering the record on resolver in unixtime",
			[]string{"resolver", "zone", "record", "type"},
			nil,
		),
		transfers: prometheus.NewDesc(
			"dnssec_zone_transfer_success",
			"Did the zone transfer from the configured server succeed",
			[]string{"server", "zone"},
			nil,
		),
		chain: newChainMetrics(),
		dnsClient: &dns.Client{
			Net:     "tcp",
			Timeout: timeout,
		},
		resolvers: resolvers,
		timeout:   timeout,
		logger:    logger,
	}
	e.initQueryLimits()
	return e
}

func (e *Exporter) Describe(ch chan<- *prometheus.Desc) {
	ch <- e.daysLeft
	ch <- e.resolves
	ch <- e.expiry
	ch <- e.transfers
	e.chain.describe(ch)
}

func (e *Exporter) Collect(ch chan<- prometheus.Metric) {
	e.collect(context.Background(), ch)
}

// collect runs all checks. They stop after the timeout, or when ctx ends.
func (e *Exporter) collect(ctx context.Context, ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	var wg sync.WaitGroup

	for _, rec := range e.Records {
		for _, resolver := range e.resolvers {
			wg.Go(func() {
				e.collectRecord(ctx, ch, rec, resolver)
			})
		}
	}

	for _, zone := range e.Zones {
		wg.Go(func() {
			e.collectZone(ctx, ch, zone)
		})
	}

	for _, chain := range e.Chains {
		wg.Go(func() {
			e.collectChain(ctx, ch, chain)
		})
	}

	wg.Wait()
}

// exchange acquires a connection slot, sends a query, and returns the response.
func (e *Exporter) exchange(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, error) {
	release, err := e.acquireQuerySlot(ctx, server)
	if err != nil {
		return nil, err
	}
	defer release()
	return e.exchangeWithSlot(ctx, msg, server)
}

// exchangeWithSlot sends a query for a caller that already holds a slot. The
// library observes only the deadline of a context, so cancellation closes the
// connection.
func (e *Exporter) exchangeWithSlot(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, error) {
	conn, err := e.dnsClient.DialContext(ctx, server)
	if err != nil {
		return nil, err
	}

	defer func() { _ = conn.Close() }()

	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	response, _, err := e.dnsClient.ExchangeWithConnContext(ctx, msg, conn)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	return response, err
}

// resolveWithSlot distinguishes slot acquisition failure from a record query
// that actually ran. The slot is released before reporting metrics.
func (e *Exporter) resolveWithSlot(ctx context.Context, rec Record, resolver string) (bool, time.Time, error) {
	release, err := e.acquireQuerySlot(ctx, resolver)
	if err != nil {
		return false, time.Time{}, err
	}
	defer release()
	resolves, expires := e.resolve(ctx, rec, resolver)
	return resolves, expires, nil
}

func (e *Exporter) collectRecord(ctx context.Context, ch chan<- prometheus.Metric, rec Record, resolver string) {
	resolves, expires, err := e.resolveWithSlot(ctx, rec, resolver)
	if errors.Is(err, errNoSlot) {
		e.logger.Warn("record not checked, no free connection slot", "record", rec, "resolver", resolver)
		return
	}

	var resolvesValue float64
	if resolves {
		resolvesValue = 1
	}

	ch <- prometheus.MustNewConstMetric(
		e.resolves, prometheus.GaugeValue, resolvesValue,
		resolver, rec.Zone, rec.Record, rec.Type,
	)

	// Without an RRSIG there is nothing to measure, so leave both signature
	// metrics absent rather than reporting a value derived from the zero time.
	if expires.IsZero() {
		return
	}

	// Authoritative servers serve RRSIGs but never set the AD bit, because they
	// do not validate. Report the expiry whenever the response carried an RRSIG
	// so those servers can be monitored too.
	ch <- prometheus.MustNewConstMetric(
		e.expiry, prometheus.GaugeValue, float64(expires.Unix()),
		resolver, rec.Zone, rec.Record, rec.Type,
	)

	// For compatibility with historical behaviour, record_days_left reports the
	// time until the earliest RRSIG expiration on the first configured resolver.
	if resolver == e.resolvers[0] {
		ch <- prometheus.MustNewConstMetric(
			e.daysLeft, prometheus.GaugeValue, time.Until(expires).Hours()/24,
			rec.Zone, rec.Record, rec.Type,
		)
	}
}

// collectZone transfers a zone and reports the record that expires first.
func (e *Exporter) collectZone(ctx context.Context, ch chan<- prometheus.Metric, zone Zone) {
	server := zone.Server
	if server == "" {
		server = e.resolvers[0]
	}

	earliest, err := e.transfer(ctx, zone, server)
	if errors.Is(err, errNoSlot) {
		e.logger.Warn("zone not checked, no free connection slot", "zone", zone.Zone, "server", server)
		return
	}

	var success float64
	if err == nil {
		success = 1
	} else {
		e.logger.Error("zone transfer failed",
			"zone", zone.Zone,
			"server", server,
			"error", err,
		)
	}

	ch <- prometheus.MustNewConstMetric(
		e.transfers, prometheus.GaugeValue, success,
		server, zone.Zone,
	)

	// A zone with no signed record has nothing to report. Leave the signature
	// metrics absent rather than reporting a value that was never measured.
	if err != nil || earliest.expires.IsZero() {
		return
	}

	ch <- prometheus.MustNewConstMetric(
		e.expiry, prometheus.GaugeValue, float64(earliest.expires.Unix()),
		server, zone.Zone, earliest.record, earliest.recordType,
	)

	ch <- prometheus.MustNewConstMetric(
		e.daysLeft, prometheus.GaugeValue, time.Until(earliest.expires).Hours()/24,
		zone.Zone, earliest.record, earliest.recordType,
	)
}
