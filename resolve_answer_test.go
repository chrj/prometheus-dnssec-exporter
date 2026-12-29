package main

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
)

// The response's AD bit and synthetic signatures are supplied by this fixture,
// not cryptographically verified by the exporter. The chain check's own tests
// separately exercise signature verification with real keys.
func runAnswerServer(t *testing.T, answer []dns.RR, rcode int, ad, cd, aa bool) string {
	t.Helper()
	h := dns.HandlerFunc(func(rw dns.ResponseWriter, msg *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(msg)
		reply.Answer = answer
		reply.Rcode = rcode
		reply.AuthenticatedData = ad
		reply.CheckingDisabled = cd
		reply.Authoritative = aa
		if err := rw.WriteMsg(reply); err != nil {
			t.Errorf("couldn't write DNS answer: %v", err)
		}
	})
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: h}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() {
		_ = srv.Shutdown()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func TestRecordAnswerMetrics(t *testing.T) {
	const (
		name        = "www.example.org."
		alias       = "alias.example.net."
		target      = "target.example.net."
		signedEarly = 2000000000
		signedLate  = 2100000000
		unrelated   = 1900000000
	)
	a := func(owner string) string { return owner + " 60 IN A 192.0.2.1" }
	aaaa := func(owner string) string { return owner + " 60 IN AAAA 2001:db8::1" }
	cname := func(owner, dest string) string { return owner + " 60 IN CNAME " + dest }
	dname := func(owner, dest string) string { return owner + " 60 IN DNAME " + dest }
	sig := func(owner, covered string, expiry int) string {
		return fmt.Sprintf("%s 60 IN RRSIG %s 13 3 60 %d 1800000000 12345 example.org. AQID", owner, covered, expiry)
	}
	for _, tt := range []struct {
		title, qtype string
		answer       []string
		rcode        int
		noAD, cd, aa bool
		resolves     bool
		expiry       int
	}{
		{title: "empty authenticated response", qtype: "A"},
		{title: "wrong type at original owner", qtype: "A", answer: []string{aaaa(name), sig(name, "AAAA", signedEarly)}},
		{title: "requested type at unrelated owner", qtype: "A", answer: []string{a(target), sig(target, "A", signedEarly)}},
		{title: "only signature no record", qtype: "A", answer: []string{sig(name, "A", signedEarly)}},
		{title: "direct unsigned data with AD", qtype: "A", answer: []string{a(name)}, resolves: true},
		{title: "direct signature case insensitive owner", qtype: "A", answer: []string{a("WWW.Example.Org."), sig("wWW.eXAMPLE.ORG.", "A", signedLate), sig(name, "A", signedEarly)}, resolves: true, expiry: signedEarly},
		{title: "direct authoritative no AD", qtype: "A", answer: []string{a(name), sig(name, "A", signedEarly)}, noAD: true, expiry: signedEarly},
		{title: "checking disabled", qtype: "A", answer: []string{a(name), sig(name, "A", signedEarly)}, cd: true, expiry: signedEarly},
		{title: "other owner and covered type ignored", qtype: "A", answer: []string{a(name), sig(name, "A", signedLate), sig(target, "A", unrelated), sig(name, "AAAA", unrelated)}, resolves: true, expiry: signedLate},
		{title: "direct unsigned with unrelated signature", qtype: "A", answer: []string{a(name), sig(target, "A", unrelated)}, resolves: true},
		{title: "other class data does not count", qtype: "TXT", answer: []string{name + " 60 CH TXT value"}},
		{title: "NXDOMAIN signed alias", qtype: "A", answer: []string{cname(name, target), sig(name, "CNAME", signedEarly)}, rcode: dns.RcodeNameError},
		{title: "SERVFAIL signed answer", qtype: "A", answer: []string{a(name), sig(name, "A", signedEarly)}, rcode: dns.RcodeServerFailure},
		{title: "unsigned original alias signed target", qtype: "A", answer: []string{cname(name, target), a(target), sig(target, "A", signedEarly)}, noAD: true},
		{title: "signed alias before earliest terminal", qtype: "A", answer: []string{a(target), sig(target, "A", signedEarly), cname(name, target), sig(name, "CNAME", signedLate)}, resolves: true, expiry: signedEarly},
		{title: "signed multi alias earliest intermediate", qtype: "A", answer: []string{a(target), sig(target, "A", signedLate), cname(alias, target), sig(alias, "CNAME", signedEarly), cname(name, "ALIAS.EXAMPLE.NET."), sig(name, "CNAME", signedLate), sig("unrelated.example.net.", "CNAME", unrelated)}, resolves: true, expiry: signedEarly},
		{title: "signed original alias unsigned terminal", qtype: "A", answer: []string{cname(name, target), sig(name, "CNAME", signedEarly), a(target)}, noAD: true, expiry: signedEarly},
		{title: "signed original unsigned intermediate", qtype: "A", answer: []string{cname(name, alias), sig(name, "CNAME", signedLate), cname(alias, target), a(target), sig(target, "A", signedEarly)}, noAD: true, expiry: signedEarly},
		{title: "authoritative cross zone signed alias omits target", qtype: "A", answer: []string{cname(name, target), sig(name, "CNAME", signedEarly)}, noAD: true, aa: true, expiry: signedEarly},
		{title: "signed incomplete alias path keeps earliest relevant signature", qtype: "A", answer: []string{cname(name, alias), sig(name, "CNAME", signedLate), cname(alias, target), sig(alias, "CNAME", signedEarly), sig(target, "A", unrelated)}, noAD: true, aa: true, expiry: signedEarly},
		{title: "unsigned incomplete original alias cannot use later signature", qtype: "A", answer: []string{cname(name, alias), cname(alias, target), sig(alias, "CNAME", signedEarly)}, noAD: true, aa: true},
		{title: "partially answered alias without requested type", qtype: "A", answer: []string{cname(name, target), sig(name, "CNAME", signedEarly), aaaa(target), sig(target, "AAAA", unrelated)}, expiry: signedEarly},
		{title: "incomplete synthesized CNAME covered by signed DNAME", qtype: "A", answer: []string{dname("example.org.", "example.net."), sig("example.org.", "DNAME", signedEarly), cname(name, "www.example.net.")}, noAD: true, aa: true, expiry: signedEarly},
		{title: "signed original followed by conflicting alias targets", qtype: "A", answer: []string{cname(name, alias), sig(name, "CNAME", signedEarly), cname(alias, target), cname(alias, "other.example.net."), sig(alias, "CNAME", signedLate)}},
		{title: "alias loop", qtype: "A", answer: []string{cname(name, alias), sig(name, "CNAME", signedEarly), cname(alias, name), sig(alias, "CNAME", signedEarly), a(target), sig(target, "A", signedEarly)}},
		{title: "conflicting alias targets", qtype: "A", answer: []string{cname(name, alias), cname(name, target), sig(name, "CNAME", signedEarly), a(target), sig(target, "A", signedEarly)}},
		{title: "CNAME query stops at original", qtype: "CNAME", answer: []string{cname(name, target), sig(name, "CNAME", signedLate), a(target), sig(target, "A", signedEarly)}, resolves: true, expiry: signedLate},
		{title: "CNAME query must not count unrelated alias", qtype: "CNAME", answer: []string{cname(alias, target), sig(alias, "CNAME", signedEarly)}},
		{title: "CNAME query conflicting targets", qtype: "CNAME", answer: []string{cname(name, target), cname(name, alias), sig(name, "CNAME", signedEarly)}},
		{title: "ANY query conflicting targets", qtype: "ANY", answer: []string{cname(name, target), cname(name, alias), sig(name, "CNAME", signedEarly)}},
		{title: "signed DNAME covers synthesized CNAME", qtype: "A", answer: []string{dname("example.org.", "example.net."), sig("Example.org.", "DNAME", signedEarly), cname(name, "www.example.net."), a("www.example.net."), sig("www.example.net.", "A", signedLate)}, resolves: true, expiry: signedEarly},
		{title: "unsigned DNAME can't cover synthesized CNAME", qtype: "A", answer: []string{dname("example.org.", "example.net."), cname(name, "www.example.net."), a("www.example.net."), sig("www.example.net.", "A", signedEarly)}, noAD: true},
		{title: "DNAME above name with mismatched synthesized target", qtype: "A", answer: []string{dname("example.org.", "example.net."), sig("example.org.", "DNAME", signedEarly), cname(name, target), a(target), sig(target, "A", signedLate)}, noAD: true},
		{title: "DNAME at owner not above it", qtype: "A", answer: []string{dname(name, "example.net."), sig(name, "DNAME", signedEarly), cname(name, target), a(target), sig(target, "A", signedLate)}, noAD: true},
		{title: "unrelated signed DNAME", qtype: "A", answer: []string{dname("other.org.", "example.net."), sig("other.org.", "DNAME", signedEarly), cname(name, target), a(target), sig(target, "A", signedLate)}, noAD: true},
		{title: "DNAME target root", qtype: "A", answer: []string{dname("example.org.", "."), sig("example.org.", "DNAME", signedEarly), cname(name, "www."), a("www."), sig("www.", "A", signedLate)}, resolves: true, expiry: signedEarly},
		{title: "synthesized CNAME query", qtype: "CNAME", answer: []string{dname("example.org.", "example.net."), sig("example.org.", "DNAME", signedLate), cname(name, "www.example.net."), a("www.example.net."), sig("www.example.net.", "A", signedEarly)}, resolves: true, expiry: signedLate},
		{title: "DNAME query at owner", qtype: "DNAME", answer: []string{dname(name, "example.net."), sig(name, "DNAME", signedEarly)}, resolves: true, expiry: signedEarly},
		{title: "ANY existing owner RRsets", qtype: "ANY", answer: []string{a(name), aaaa(name), sig(name, "A", signedLate), sig(name, "AAAA", signedEarly), sig(target, "A", unrelated)}, resolves: true, expiry: signedEarly},
		{title: "ANY only unrelated record", qtype: "ANY", answer: []string{a(target), sig(target, "A", unrelated)}},
		{title: "ANY only RRSIG", qtype: "ANY", answer: []string{sig(name, "A", signedEarly)}},
		{title: "explicit RRSIG query", qtype: "RRSIG", answer: []string{sig(name, "A", signedEarly)}, resolves: true},
		{title: "closer unsigned DNAME must not use more distant signature", qtype: "A", answer: []string{dname("org.", "net."), sig("org.", "DNAME", signedEarly), dname("example.org.", "example.net."), cname(name, "www.example.net."), a("www.example.net."), sig("www.example.net.", "A", signedLate)}, noAD: true},
		{title: "later DNAME in signed alias path", qtype: "A", answer: []string{cname(name, alias), sig(name, "CNAME", signedLate), dname("example.net.", "example.com."), sig("example.net.", "DNAME", signedEarly), cname(alias, "alias.example.com."), a("alias.example.com."), sig("alias.example.com.", "A", signedLate)}, resolves: true, expiry: signedEarly},
	} {
		t.Run(tt.title, func(t *testing.T) {
			var rr []dns.RR
			for _, text := range tt.answer {
				record, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("bad test record: %v", err)
				}
				rr = append(rr, record)
			}
			addr := runAnswerServer(t, rr, tt.rcode, !tt.noAD, tt.cd, tt.aa)
			e := NewDNSSECExporter(time.Second, []string{addr}, nullLogger())
			e.Records = []Record{{Zone: "example.org", Record: "www", Type: tt.qtype}}
			registry := prometheus.NewPedanticRegistry()
			registry.MustRegister(e)
			before := time.Now()
			families, err := registry.Gather()
			after := time.Now()
			if err != nil {
				t.Fatal(err)
			}
			metrics := make(map[string]float64)
			for _, family := range families {
				if len(family.GetMetric()) != 1 {
					t.Fatalf("unexpected series count for %s", family.GetName())
				}
				metrics[family.GetName()] = family.GetMetric()[0].GetGauge().GetValue()
			}
			got, found := metrics["dnssec_zone_record_resolves"]
			var want float64
			if tt.resolves {
				want = 1
			}
			if !found || got != want {
				t.Errorf("resolves metric = %v (present %t), want %v", got, found, want)
			}
			got, found = metrics["dnssec_zone_record_earliest_rrsig_expiry"]
			if found != (tt.expiry != 0) || (found && got != float64(tt.expiry)) {
				t.Errorf("expiry metric = %v (present %t), want %d", got, found, tt.expiry)
			}
			got, found = metrics["dnssec_zone_record_days_left"]
			if found != (tt.expiry != 0) {
				t.Errorf("days_left metric present %t, want %t", found, tt.expiry != 0)
			}
			if found && tt.expiry != 0 {
				expiration := time.Unix(int64(tt.expiry), 0)
				minDays := expiration.Sub(after).Hours() / 24
				maxDays := expiration.Sub(before).Hours() / 24
				if got < minDays || got > maxDays {
					t.Errorf("days_left metric = %v, want between %v and %v", got, minDays, maxDays)
				}
			}
		})
	}
}
