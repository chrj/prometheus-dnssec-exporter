package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
)

// Keep the expected fixed limit explicit so the regression can be run on the
// original code, which has no limit at all.
const expectedServerLimit = 16

// observedServer records every DNS question arriving over TCP. When held, it
// waits for the test to release the replies, keeping the client queries active.
func observedServer(t *testing.T, held bool) (string, <-chan uint16, func()) {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	seen := make(chan uint16, 256)
	replies := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(replies) }) }
	if !held {
		release()
	}

	server := &dns.Server{
		Listener: ln,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			question := req.Question[0]
			soa := &dns.SOA{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
				Ns:  "ns.example.org.", Mbox: "test.example.org.", Serial: 1,
			}
			msg := new(dns.Msg)
			msg.SetReply(req)
			msg.Authoritative, msg.AuthenticatedData = true, true
			msg.Answer = []dns.RR{soa}
			if question.Qtype == dns.TypeAXFR {
				if held {
					// Send the opening SOA now and hold the closing SOA. An
					// in-progress AXFR must still occupy a place between envelopes.
					if err := w.WriteMsg(msg); err != nil {
						t.Errorf("couldn't start AXFR: %v", err)
					}
				} else {
					msg.Answer = append(msg.Answer, soa)
				}
			}
			seen <- question.Qtype
			<-replies

			// A held client's context may have ended before replies are released.
			// Its closed socket is expected; the answering server must succeed.
			if err := w.WriteMsg(msg); err != nil && !held {
				t.Errorf("couldn't answer DNS query: %v", err)
			}
		}),
	}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started

	t.Cleanup(func() {
		release()
		_ = server.Shutdown()
	})

	return ln.Addr().String(), seen, release
}

func awaitQuestions(t *testing.T, seen <-chan uint16, n int) []uint16 {
	t.Helper()

	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	questions := make([]uint16, 0, n)
	for len(questions) < n {
		select {
		case q := <-seen:
			questions = append(questions, q)
		case <-deadline.C:
			t.Fatalf("received %d DNS questions, want %d", len(questions), n)
		}
	}

	return questions
}

func exchangeSOA(ctx context.Context, e *Exporter, server string) error {
	msg := new(dns.Msg)
	msg.SetQuestion("example.org.", dns.TypeSOA)
	_, err := e.exchange(ctx, msg, server)
	return err
}

func transferZone(ctx context.Context, e *Exporter, server string) error {
	_, err := e.transfer(ctx, Zone{Zone: "example.org"}, server)
	return err
}

func awaitQueryErrors(t *testing.T, results <-chan error, n int, want error) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for range n {
		select {
		case err := <-results:
			if !errors.Is(err, want) {
				t.Errorf("query returned %v, want %v", err, want)
			}
		case <-deadline.C:
			t.Fatal("query did not return")
		}
	}
}

// Record lookups, authoritative chain queries and AXFRs all consume the same
// per-server budget. A transfer occupies its place until it finishes, not
// just until its first DNS message, and canceled waiters must not dial.
func TestQueryLimitIncludesTransfersAndChain(t *testing.T) {
	silent, observed, release := observedServer(t, true)
	good, answered, _ := observedServer(t, false)
	e := NewDNSSECExporter(5*time.Second, []string{silent, good}, nullLogger())

	holding, cancelHolding := context.WithCancel(t.Context())
	defer cancelHolding()
	active := make(chan error, expectedServerLimit)
	go func() { active <- transferZone(holding, e, silent) }()
	for range expectedServerLimit - 1 {
		go func() { active <- exchangeSOA(holding, e, silent) }()
	}

	questions := awaitQuestions(t, observed, expectedServerLimit)
	var transfers int
	for _, q := range questions {
		if q == dns.TypeAXFR {
			transfers++
		}
	}
	if transfers != 1 {
		t.Fatalf("expected one active AXFR, got %d", transfers)
	}

	waiting, cancelWaiting := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancelWaiting()
	queued := make(chan error, 3)
	go func() { queued <- exchangeSOA(waiting, e, silent) }()
	go func() { queued <- transferZone(waiting, e, silent) }()
	go func() {
		_, _, err := e.queryAuthoritative(waiting, silent, "example.org.", dns.TypeDS)
		queued <- err
	}()

	other, cancelOther := context.WithTimeout(t.Context(), time.Second)
	defer cancelOther()
	if err := exchangeSOA(other, e, good); err != nil {
		t.Fatalf("a different server was blocked: %v", err)
	}
	awaitQuestions(t, answered, 1)
	awaitQueryErrors(t, queued, 3, context.DeadlineExceeded)
	select {
	case q := <-observed:
		t.Errorf("queued DNS question type %d reached a saturated server", q)
	default:
	}

	// A canceled batch frees every place, even the transfer's place. Fill
	// the budget again before letting the server send any successful replies.
	cancelHolding()
	awaitQueryErrors(t, active, expectedServerLimit, context.Canceled)
	fresh, cancelFresh := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelFresh()
	again := make(chan error, expectedServerLimit)
	go func() { again <- transferZone(fresh, e, silent) }()
	for range expectedServerLimit - 1 {
		go func() { again <- exchangeSOA(fresh, e, silent) }()
	}
	awaitQuestions(t, observed, expectedServerLimit)
	release()
	awaitQueryErrors(t, again, expectedServerLimit, nil)
}

// Multiple overlapping HTTP scrapes share the exporter's server limit. A
// saturated resolver must not starve another resolver or delay returning the
// already collected metrics when the scrape contexts end.
func TestConcurrentScrapesLimitQueriesPerServer(t *testing.T) {
	silent, observed, _ := observedServer(t, true)
	good, answered, _ := observedServer(t, false)
	e := NewDNSSECExporter(5*time.Second, []string{silent, good}, nullLogger())
	const records = expectedServerLimit + 4
	for i := range records {
		e.Records = append(e.Records, Record{Zone: "example.org", Record: fmt.Sprintf("record%d", i), Type: "SOA"})
	}

	handler := metricsHandler(e, prometheus.NewRegistry(), nullLogger())
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() {
			response := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil)
			handler.ServeHTTP(response, req)
			done <- response
		}()
	}

	awaitQuestions(t, observed, expectedServerLimit)
	awaitQuestions(t, answered, 2*records)
	select {
	case q := <-observed:
		t.Errorf("concurrent scrapes exceeded server limit: DNS question %d", q)
	case <-time.After(200 * time.Millisecond):
	}

	// Give the answering resolver until the same scrape deadline to finish,
	// rather than canceling as soon as its server receives the last query.
	for range 2 {
		select {
		case response := <-done:
			if response.Code != http.StatusOK {
				t.Fatalf("scrape status %d: %s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			for _, test := range []struct{ server, value string }{{good, "1"}, {silent, "0"}} {
				for i := range records {
					want := fmt.Sprintf("dnssec_zone_record_resolves{record=\"record%d\",resolver=\"%s\",type=\"SOA\",zone=\"example.org\"} %s\n", i, test.server, test.value)
					if !strings.Contains(body, want) {
						t.Errorf("missing %s", want)
					}
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatal("scrape failed to stop after its deadline")
		}
	}
	select {
	case q := <-observed:
		t.Errorf("canceled scrape opened an extra connection for DNS question %d", q)
	default:
	}
}
