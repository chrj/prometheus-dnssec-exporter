package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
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

func awaitQueryErrors(t *testing.T, results <-chan error, n int, want ...error) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for range n {
		select {
		case err := <-results:
			for _, cause := range want {
				if !errors.Is(err, cause) {
					t.Errorf("query returned %v, want %v", err, cause)
				}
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
	awaitQueryErrors(t, queued, 3, errNoSlot, context.DeadlineExceeded)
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
	// Only admitted silent-server queries can report a failure; waiting ones
	// never ran, so their metrics must be absent.
	var silentFailures int
	for range 2 {
		select {
		case response := <-done:
			if response.Code != http.StatusOK {
				t.Fatalf("scrape status %d: %s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			for i := range records {
				want := fmt.Sprintf("dnssec_zone_record_resolves{record=\"record%d\",resolver=\"%s\",type=\"SOA\",zone=\"example.org\"} 1\n", i, good)
				if !strings.Contains(body, want) {
					t.Errorf("missing %s", want)
				}
				prefix := fmt.Sprintf("dnssec_zone_record_resolves{record=\"record%d\",resolver=\"%s\",type=\"SOA\",zone=\"example.org\"} ", i, silent)
				if strings.Contains(body, prefix) {
					silentFailures++
					if !strings.Contains(body, prefix+"0\n") {
						t.Errorf("admitted silent query should report failure: %s", prefix)
					}
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatal("scrape failed to stop after its deadline")
		}
	}
	if silentFailures != expectedServerLimit {
		t.Errorf("reported %d silent failures across scrapes, want %d admitted queries only", silentFailures, expectedServerLimit)
	}
	select {
	case q := <-observed:
		t.Errorf("canceled scrape opened an extra connection for DNS question %d", q)
	default:
	}
}

// Every check type must distinguish a saturated server from one that is
// actually queried and fails. Exercise the real HTTP metrics handler.
func TestScrapeOmitsChecksWithoutConnectionSlots(t *testing.T) {
	silent, observed, _ := observedServer(t, true)
	good, _, _ := observedServer(t, false)
	failed, stopFailed := runServer(t, opts{rcode: dns.RcodeServerFailure, noedns0support: true})
	t.Cleanup(stopFailed)
	bad := failed[0]
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	e := NewDNSSECExporter(5*time.Second, []string{silent, good, bad}, logger)
	e.Records = []Record{soaRecord()}
	e.Zones = []Zone{
		{Zone: "silent.example.org", Server: silent},
		{Zone: "good.example.org", Server: good},
		{Zone: "bad.example.org", Server: bad},
	}
	e.Chains = []Chain{{Zone: "example.org", ParentServers: []string{silent, good, bad}, Servers: []string{silent, good, bad}}}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}

	// Occupy every connection slot before the scrape starts. These actual
	// DNS connections stay open until after its independent deadline.
	holding, cancelHolding := context.WithCancel(t.Context())
	defer cancelHolding()
	active := make(chan error, expectedServerLimit)
	for range expectedServerLimit {
		go func() { active <- exchangeSOA(holding, e, silent) }()
	}
	awaitQuestions(t, observed, expectedServerLimit)

	handler := metricsHandler(e, prometheus.NewRegistry(), logger)
	response := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	req.Header.Set(scrapeTimeoutHeader, "0.5")
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("scrape status %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{
		`dnssec_zone_record_resolves{record="@",resolver="` + good + `",type="SOA",zone="example.org"} 1`,
		`dnssec_zone_record_resolves{record="@",resolver="` + bad + `",type="SOA",zone="example.org"} 0`,
		`dnssec_zone_transfer_success{server="` + good + `",zone="good.example.org"} 1`,
		`dnssec_zone_transfer_success{server="` + bad + `",zone="bad.example.org"} 0`,
		`dnssec_chain_query_success{role="parent",server="` + good + `",zone="example.org"} 1`,
		`dnssec_chain_query_success{role="parent",server="` + bad + `",zone="example.org"} 0`,
		`dnssec_chain_query_success{role="zone",server="` + good + `",zone="example.org"} 1`,
		`dnssec_chain_query_success{role="zone",server="` + bad + `",zone="example.org"} 0`,
	} {
		if !strings.Contains(body, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	// All metric series carrying the saturated server's address, including
	// the three success metric families and any signature metrics, must be absent.
	if strings.Contains(body, `="`+silent+`"`) || strings.Contains(body, `zone="silent.example.org"`) {
		t.Errorf("unexecuted checks emitted metrics:\n%s", body)
	}
	if got := strings.Count(logs.String(), "level=WARN"); got != 4 {
		t.Errorf("skipped record, transfer and both chain checks should warn, got %d warnings:\n%s", got, logs.String())
	}
	select {
	case q := <-observed:
		t.Errorf("queued check reached saturated server: %d", q)
	default:
	}
	cancelHolding()
	awaitQueryErrors(t, active, expectedServerLimit, context.Canceled)
}

func TestUnconfiguredServerDoesNotAcquireConnectionSlot(t *testing.T) {
	known, _, _ := observedServer(t, false)
	unknown, observed, _ := observedServer(t, false)
	e := NewDNSSECExporter(time.Second, []string{known}, nullLogger())
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	if err := exchangeSOA(ctx, e, unknown); !errors.Is(err, errNoSlot) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("unconfigured server returned %v, want no slot and context deadline", err)
	}
	if len(e.queryLimits) != 1 || e.queryLimits[unknown] != nil {
		t.Errorf("unconfigured query modified the connection-slot map: %v", e.queryLimits)
	}
	select {
	case q := <-observed:
		t.Errorf("unconfigured server received DNS question %d", q)
	default:
	}
}

// A zone check needs both DNSKEY and SOA. A result from one admitted query
// cannot turn a skipped second query into a false failure for the whole check.
func TestChainOmitsPartiallyAdmittedZoneCheck(t *testing.T) {
	silent, observed, _ := observedServer(t, true)
	good, _, _ := observedServer(t, false)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	e := NewDNSSECExporter(5*time.Second, []string{silent, good}, logger)
	e.Chains = []Chain{{Zone: "example.org", ParentServers: []string{good}, Servers: []string{silent}}}
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}

	holding, cancelHolding := context.WithCancel(t.Context())
	defer cancelHolding()
	active := make(chan error, expectedServerLimit-1)
	for range expectedServerLimit - 1 {
		go func() { active <- exchangeSOA(holding, e, silent) }()
	}
	awaitQuestions(t, observed, expectedServerLimit-1)

	response := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil)
	req.Header.Set(scrapeTimeoutHeader, "0.5")
	metricsHandler(e, prometheus.NewRegistry(), logger).ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("scrape status %d: %s", response.Code, response.Body.String())
	}
	qtype := awaitQuestions(t, observed, 1)[0]
	if qtype != dns.TypeDNSKEY && qtype != dns.TypeSOA {
		t.Errorf("expected one admitted chain query, got %d", qtype)
	}
	select {
	case q := <-observed:
		t.Errorf("second zone check query reached saturated server: %d", q)
	default:
	}
	body := response.Body.String()
	if strings.Contains(body, `="`+silent+`"`) || !strings.Contains(body, `dnssec_chain_query_success{role="parent",server="`+good+`",zone="example.org"} 1`) {
		t.Errorf("partially admitted zone check should be absent but parent present:\n%s", body)
	}
	if got := strings.Count(logs.String(), "level=WARN"); got != 1 {
		t.Errorf("partial zone check should warn once, got %d warnings:\n%s", got, logs.String())
	}
	cancelHolding()
	awaitQueryErrors(t, active, expectedServerLimit-1, context.Canceled)
}

func TestQuerySlotsConfiguredBeforeScrapes(t *testing.T) {
	const data = `
[[records]]
  zone = "example.org"
  record = "@"
  type = "SOA"
[[zones]]
  zone = "default.example.org"
[[zones]]
  zone = "explicit.example.org"
  server = "127.0.0.1:55"
[[chains]]
  zone = "example.org"
  parent_servers = ["127.0.0.1:53", "127.0.0.1:56"]
  servers = ["127.0.0.1:55", "127.0.0.1:57"]
`
	path := filepath.Join(t.TempDir(), "dnssec-checks")
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := loadExporter(path, time.Second, []string{"127.0.0.1:53", "127.0.0.1:54"}, nullLogger())
	if err != nil {
		t.Fatal(err)
	}
	// Includes both resolvers, explicit zone server and both chain lists,
	// without duplicate channels or an empty address for the default zone.
	if len(e.queryLimits) != 5 {
		t.Fatalf("expected five unique configured servers, got %v", e.queryLimits)
	}
	for port := 53; port <= 57; port++ {
		server := fmt.Sprintf("127.0.0.1:%d", port)
		if slots := e.queryLimits[server]; cap(slots) != expectedServerLimit || len(slots) != 0 {
			t.Errorf("server %s: capacity=%d length=%d, want %d unused slots", server, cap(slots), len(slots), expectedServerLimit)
		}
	}
	// Invalid edits before startup must not add a channel or replace the
	// prepared channels. Validation is not a scrape-time operation.
	before := maps.Clone(e.queryLimits)
	e.Zones = append(e.Zones, Zone{Zone: "invalid.example.org", Server: "127.0.0.1:58"})
	e.Records = append(e.Records, Record{Zone: "example.org", Record: "@", Type: "INVALID"})
	if err := e.Validate(); err == nil {
		t.Fatal("invalid configuration was accepted")
	}
	if len(e.queryLimits) != len(before) || e.queryLimits["127.0.0.1:58"] != nil {
		t.Errorf("failed validation changed the query slots: %v", e.queryLimits)
	}
	for server, slots := range before {
		if e.queryLimits[server] != slots {
			t.Errorf("failed validation replaced channel for %s", server)
		}
	}
}

func TestAlreadyCanceledQueryCannotTakeFreeSlot(t *testing.T) {
	server, observed, _ := observedServer(t, false)
	e := NewDNSSECExporter(time.Second, []string{server}, nullLogger())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range expectedServerLimit * 2 {
		if err := exchangeSOA(ctx, e, server); !errors.Is(err, errNoSlot) || !errors.Is(err, context.Canceled) {
			t.Errorf("canceled query returned %v, want no slot and cancellation", err)
		}
	}
	if got := len(e.queryLimits[server]); got != 0 {
		t.Errorf("canceled query occupied %d slots", got)
	}
	select {
	case q := <-observed:
		t.Errorf("already canceled query reached server: %d", q)
	default:
	}
}

// pendingDeadlineContext models a deadline that has elapsed while the
// context's cancellation callback has not yet run.
type pendingDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c pendingDeadlineContext) Deadline() (time.Time, bool) {
	return c.deadline, true
}

func TestExpiredDeadlineCannotTakeFreeSlot(t *testing.T) {
	const server = "resolver.example:53"
	e := NewDNSSECExporter(time.Second, []string{server}, nullLogger())
	ctx := pendingDeadlineContext{Context: t.Context(), deadline: time.Now().Add(-time.Millisecond)}

	release, err := e.acquireQuerySlot(ctx, server)
	if release != nil {
		release()
	}
	if !errors.Is(err, errNoSlot) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired deadline returned %v, want no slot and deadline exceeded", err)
	}
}

func TestExpiredDeadlineCannotTakeReleasedSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const server = "resolver.example:53"
		e := NewDNSSECExporter(time.Second, []string{server}, nullLogger())
		slots := e.queryLimits[server]
		for range expectedServerLimit {
			slots <- struct{}{}
		}
		ctx := pendingDeadlineContext{
			Context:  t.Context(),
			deadline: time.Now().Add(time.Second),
		}
		result := make(chan error, 1)
		go func() {
			release, err := e.acquireQuerySlot(ctx, server)
			if release != nil {
				release()
			}
			result <- err
		}()
		synctest.Wait()
		// A socket can time out and free its slot before the context timer
		// closes Done. Reject the deadline even if Done is not yet closed.
		time.Sleep(time.Until(ctx.deadline))
		<-slots
		if err := <-result; !errors.Is(err, errNoSlot) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expired waiter returned %v, want no slot and deadline exceeded", err)
		}
		if got := len(slots); got != expectedServerLimit-1 {
			t.Fatalf("expired waiter leaked a slot: got %d", got)
		}
	})
}
