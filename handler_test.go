package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func TestScrapeLimit(t *testing.T) {

	tests := []struct {
		header string
		want   time.Duration
		ok     bool
	}{
		{"10", 9500 * time.Millisecond, true},
		{"2.5", 2 * time.Second, true},
		{"0.5", 250 * time.Millisecond, true},
		{"", 0, false},
		{"0", 0, false},
		{"-1", 0, false},
		{"ten", 0, false},
		{"NaN", 0, false},
		{"Inf", 0, false},
		{"1e300", 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			got, ok := scrapeLimit(tt.header)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("scrapeLimit(%q) = %v, %v, want %v, %v", tt.header, got, ok, tt.want, tt.ok)
			}
		})
	}

}

// scrapeServer serves the metrics of an exporter with one resolver that answers
// and one that does not. done gets a value at the end of each request.
func scrapeServer(t *testing.T, timeout time.Duration) (server *httptest.Server, good, silent string, done chan struct{}) {

	addr, cancel := runServer(t, opts{})
	t.Cleanup(cancel)

	good, silent = addr[0], runSilentServer(t)

	e := NewDNSSECExporter(timeout, []string{good, silent}, nullLogger())
	e.Records = []Record{soaRecord()}

	handler := metricsHandler(e, prometheus.NewRegistry(), nullLogger())
	done = make(chan struct{}, 1)

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
		done <- struct{}{}
	}))
	t.Cleanup(server.Close)

	return server, good, silent, done

}

// A resolver that does not answer must not cost the metrics of the others, even
// if the exporter's own timeout is longer than that of Prometheus.
func TestScrapeAnswersBeforePrometheusGivesUp(t *testing.T) {

	server, good, silent, _ := scrapeServer(t, 5*time.Second)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatalf("couldn't make the request: %v", err)
	}

	req.Header.Set(scrapeTimeoutHeader, "1")

	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatalf("scrape failed: %v", err)
	}

	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("couldn't read the metrics: %v", err)
	}

	for _, want := range []string{
		`dnssec_zone_record_resolves{record="@",resolver="` + good + `",type="SOA",zone="example.org"} 1`,
		`dnssec_zone_record_resolves{record="@",resolver="` + silent + `",type="SOA",zone="example.org"} 0`,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("missing %s in:\n%s", want, body)
		}
	}

}

func TestScrapeStopsWhenClientLeaves(t *testing.T) {

	server, _, _, done := scrapeServer(t, 5*time.Second)

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatalf("couldn't make the request: %v", err)
	}

	if resp, err := server.Client().Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected the scrape to be cut off")
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the queries still run 2 seconds after the client left")
	}

}
