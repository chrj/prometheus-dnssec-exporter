package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

const chainZone = "example.com."

// chainKey is a DNSKEY with its private key, so a test can sign with it.
type chainKey struct {
	key  *dns.DNSKEY
	priv crypto.Signer
}

func newChainKey(t *testing.T, flags uint16) chainKey {

	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: chainZone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Algorithm: dns.ECDSAP256SHA256,
		Flags:     flags,
		Protocol:  3,
	}

	priv, err := key.Generate(256)
	if err != nil {
		t.Fatalf("couldn't generate key: %v", err)
	}

	return chainKey{key: key, priv: priv.(*ecdsa.PrivateKey)}
}

func (k chainKey) sign(t *testing.T, rrset []dns.RR, expires time.Time) *dns.RRSIG {

	hdr := rrset[0].Header()

	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: hdr.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: hdr.Ttl},
		TypeCovered: hdr.Rrtype,
		Algorithm:   k.key.Algorithm,
		Labels:      uint8(dns.CountLabel(hdr.Name)),
		OrigTtl:     hdr.Ttl,
		Expiration:  uint32(expires.Unix()),
		Inception:   uint32(time.Now().Add(-time.Hour).Unix()),
		KeyTag:      k.key.KeyTag(),
		SignerName:  chainZone,
	}

	if err := sig.Sign(k.priv, rrset); err != nil {
		t.Fatalf("couldn't sign %s: %v", dns.TypeToString[hdr.Rrtype], err)
	}

	return sig
}

// chainZoneData is what the test servers answer. The parent server answers DS,
// the zone server answers DNSKEY and SOA.
type chainZoneData struct {
	ds         []dns.RR
	dsNs       []dns.RR // the authority section of the DS answer
	dnskey     []dns.RR
	dnskeySigs []dns.RR
	soa        []dns.RR
	soaSigs    []dns.RR
}

// signedZone builds a zone the usual way: the KSK signs the DNSKEY RRset, the
// ZSK signs the SOA, and the parent holds a DS for the KSK.
func signedZone(t *testing.T) (chainZoneData, chainKey, chainKey) {

	ksk := newChainKey(t, dns.ZONE|dns.SEP)
	zsk := newChainKey(t, dns.ZONE)

	soa := chainSOA(chainZone)
	expires := time.Unix(2100000000, 0)
	dnskey := []dns.RR{ksk.key, zsk.key}

	return chainZoneData{
		ds:         []dns.RR{ksk.key.ToDS(dns.SHA256)},
		dnskey:     dnskey,
		dnskeySigs: []dns.RR{ksk.sign(t, dnskey, expires)},
		soa:        []dns.RR{soa},
		soaSigs:    []dns.RR{zsk.sign(t, []dns.RR{soa}, expires)},
	}, ksk, zsk
}

// chainSOA is a SOA record for the zone name.
func chainSOA(name string) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
		Ns:      "ns1." + name,
		Mbox:    "hostmaster." + name,
		Serial:  1,
		Refresh: 14400,
		Retry:   3600,
		Expire:  604800,
		Minttl:  300,
	}
}

// chainServerMode says how a test server answers.
type chainServerMode int

const (
	serveAuthoritative    chainServerMode = iota
	serveRefused                          // REFUSED to everything
	serveNotAuthoritative                 // the data, but without the AA bit
)

// runChainServer answers queries for example.com from data, the way mode says.
func runChainServer(t *testing.T, data chainZoneData, mode chainServerMode) (string, func()) {

	h := dns.NewServeMux()
	h.HandleFunc(chainZone, func(rw dns.ResponseWriter, msg *dns.Msg) {

		reply := &dns.Msg{}
		reply.SetReply(msg)
		reply.Authoritative = mode != serveNotAuthoritative

		if mode == serveRefused {
			reply.SetRcode(msg, dns.RcodeRefused)
		} else {
			switch msg.Question[0].Qtype {
			case dns.TypeDS:
				reply.Answer = append(reply.Answer, data.ds...)
				reply.Ns = append(reply.Ns, data.dsNs...)
			case dns.TypeDNSKEY:
				reply.Answer = append(append(reply.Answer, data.dnskey...), data.dnskeySigs...)
			case dns.TypeSOA:
				reply.Answer = append(append(reply.Answer, data.soa...), data.soaSigs...)
			}
		}

		if err := rw.WriteMsg(reply); err != nil {
			t.Errorf("couldn't write reply: %v", err)
		}

	})

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	server := &dns.Server{Listener: ln, Handler: h}

	go func() {
		_ = server.ActivateAndServe()
	}()

	done := make(chan bool)

	go func() {
		<-done
		_ = server.Shutdown()
		_ = ln.Close()
	}()

	return ln.Addr().String(), func() { done <- true }

}

// chainExporter serves data from a parent and a zone server and returns an
// exporter for the chain, plus the two server addresses.
func chainExporter(t *testing.T, data chainZoneData) (*Exporter, string, string) {

	parent, stopParent := runChainServer(t, data, serveAuthoritative)
	t.Cleanup(stopParent)

	server, stopServer := runChainServer(t, data, serveAuthoritative)
	t.Cleanup(stopServer)

	e := NewDNSSECExporter(2*time.Second, []string{"127.0.0.1:53"}, nullLogger())
	e.Chains = []Chain{{Zone: "example.com", ParentServers: []string{parent}, Servers: []string{server}}}

	if err := e.Validate(); err != nil {
		t.Fatalf("expected a valid configuration, got: %v", err)
	}

	return e, parent, server
}

func chainValue(t *testing.T, e *Exporter, name string) float64 {
	return testutil.ToFloat64(collectOne(t, e, name))
}

func TestChainValid(t *testing.T) {

	data, _, _ := signedZone(t)
	e, parent, server := chainExporter(t, data)

	expected := `
# HELP dnssec_chain_dnskey_records Number of DNSKEY records the server publishes for the zone
# TYPE dnssec_chain_dnskey_records gauge
dnssec_chain_dnskey_records{server="` + server + `",zone="example.com"} 2
# HELP dnssec_chain_ds_match Does a DS record at the parent match a DNSKEY on the server that validly signs the DNSKEY RRset
# TYPE dnssec_chain_ds_match gauge
dnssec_chain_ds_match{server="` + server + `",zone="example.com"} 1
# HELP dnssec_chain_ds_records Number of DS records for the zone at the parent
# TYPE dnssec_chain_ds_records gauge
dnssec_chain_ds_records{zone="example.com"} 1
# HELP dnssec_chain_earliest_rrsig_expiry Earliest expiring RRSIG over the DNSKEY and SOA RRsets on the server in unixtime
# TYPE dnssec_chain_earliest_rrsig_expiry gauge
dnssec_chain_earliest_rrsig_expiry{server="` + server + `",zone="example.com"} 2.1e+09
# HELP dnssec_chain_query_success Did the server answer the queries for the chain check
# TYPE dnssec_chain_query_success gauge
dnssec_chain_query_success{role="parent",server="` + parent + `",zone="example.com"} 1
dnssec_chain_query_success{role="zone",server="` + server + `",zone="example.com"} 1
# HELP dnssec_chain_soa_signature_valid Does the SOA on the server carry a valid RRSIG from one of the server's DNSKEYs
# TYPE dnssec_chain_soa_signature_valid gauge
dnssec_chain_soa_signature_valid{server="` + server + `",zone="example.com"} 1
`

	if err := testutil.CollectAndCompare(e, strings.NewReader(expected)); err != nil {
		t.Fatalf("unexpected metrics: %v", err)
	}

}

// The case this check exists for: the parent still publishes a DS for a key the
// zone no longer serves. Every signature in the zone is valid, and a resolver
// with the old key in its cache keeps validating, but the chain is broken.
func TestChainDSForRetiredKey(t *testing.T) {

	data, _, _ := signedZone(t)
	retired := newChainKey(t, dns.ZONE|dns.SEP)
	data.ds = []dns.RR{retired.key.ToDS(dns.SHA256)}

	e, _, _ := chainExporter(t, data)

	if got := chainValue(t, e, "dnssec_chain_ds_match"); got != 0 {
		t.Fatalf("ds_match = %v, want 0", got)
	}

	if got := chainValue(t, e, "dnssec_chain_soa_signature_valid"); got != 1 {
		t.Fatalf("soa_signature_valid = %v, want 1", got)
	}

}

// A DS with the right key tag and algorithm but a different digest must not
// count as a match. The key tag is a 16 bit checksum, not an identity.
func TestChainDSDigestMismatch(t *testing.T) {

	data, _, _ := signedZone(t)
	ds := data.ds[0].(*dns.DS)
	ds.Digest = strings.Repeat("0", len(ds.Digest))

	e, _, _ := chainExporter(t, data)

	if got := chainValue(t, e, "dnssec_chain_ds_match"); got != 0 {
		t.Fatalf("ds_match = %v, want 0", got)
	}

}

// The key the DS points to must itself sign the DNSKEY RRset. A KSK that is
// published but signs nothing does not anchor the zone.
func TestChainAnchoredKeyDoesNotSignDNSKEY(t *testing.T) {

	data, _, zsk := signedZone(t)
	data.dnskeySigs = []dns.RR{zsk.sign(t, data.dnskey, time.Unix(2100000000, 0))}

	e, _, _ := chainExporter(t, data)

	if got := chainValue(t, e, "dnssec_chain_ds_match"); got != 0 {
		t.Fatalf("ds_match = %v, want 0", got)
	}

}

func TestChainExpiredSOASignature(t *testing.T) {

	data, _, zsk := signedZone(t)
	data.soaSigs = []dns.RR{zsk.sign(t, data.soa, time.Now().Add(-time.Minute))}

	e, _, _ := chainExporter(t, data)

	if got := chainValue(t, e, "dnssec_chain_soa_signature_valid"); got != 0 {
		t.Fatalf("soa_signature_valid = %v, want 0", got)
	}

	if got := chainValue(t, e, "dnssec_chain_ds_match"); got != 1 {
		t.Fatalf("ds_match = %v, want 1", got)
	}

}

// A signature made by a key that the zone does not publish must not count.
func TestChainSOASignedByUnpublishedKey(t *testing.T) {

	data, _, _ := signedZone(t)
	foreign := newChainKey(t, dns.ZONE)
	data.soaSigs = []dns.RR{foreign.sign(t, data.soa, time.Unix(2100000000, 0))}

	e, _, _ := chainExporter(t, data)

	if got := chainValue(t, e, "dnssec_chain_soa_signature_valid"); got != 0 {
		t.Fatalf("soa_signature_valid = %v, want 0", got)
	}

}

// A zone without a DS at the parent is signed but not anchored.
func TestChainNoDSAtParent(t *testing.T) {

	data, _, _ := signedZone(t)
	data.ds = nil

	e, _, _ := chainExporter(t, data)

	if got := chainValue(t, e, "dnssec_chain_ds_records"); got != 0 {
		t.Fatalf("ds_records = %v, want 0", got)
	}

	if got := chainValue(t, e, "dnssec_chain_ds_match"); got != 0 {
		t.Fatalf("ds_match = %v, want 0", got)
	}

}

// A parent without a DS for the zone answers NODATA with its own SOA. A server
// of the zone itself answers a DS query the same way, also with the AA bit, but
// with the SOA of the zone (RFC 4035, section 3.1.4.1). Only the first answer
// comes from the parent. The second must count as a failed query. Otherwise a
// server of the zone in parent_servers reports a broken chain.
func TestChainEmptyDSAnswer(t *testing.T) {

	tests := []struct {
		name          string
		soa           string
		parentSuccess int
		dsSeries      int
	}{
		{name: "SOA of the parent", soa: "com.", parentSuccess: 1, dsSeries: 1},
		{name: "SOA of the zone itself", soa: chainZone, parentSuccess: 0, dsSeries: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			data, _, _ := signedZone(t)
			data.ds = nil
			data.dsNs = []dns.RR{chainSOA(tt.soa)}

			e, parent, server := chainExporter(t, data)

			expected := fmt.Sprintf(`
# HELP dnssec_chain_query_success Did the server answer the queries for the chain check
# TYPE dnssec_chain_query_success gauge
dnssec_chain_query_success{role="parent",server="%s",zone="example.com"} %d
dnssec_chain_query_success{role="zone",server="%s",zone="example.com"} 1
`, parent, tt.parentSuccess, server)

			if err := testutil.CollectAndCompare(e, strings.NewReader(expected), "dnssec_chain_query_success"); err != nil {
				t.Fatalf("unexpected metrics: %v", err)
			}

			for _, name := range []string{"dnssec_chain_ds_records", "dnssec_chain_ds_match"} {
				if count := testutil.CollectAndCount(e, name); count != tt.dsSeries {
					t.Fatalf("%s: got %d series, want %d", name, count, tt.dsSeries)
				}
			}

		})
	}

}

// unverifiableKey is a KSK of an algorithm that miekg/dns cannot verify, and a
// function that signs an RRset with it. The library cannot make signatures for
// it either, so the key and the signatures are fixed bytes.
func unverifiableKey() (*dns.DNSKEY, func([]dns.RR) *dns.RRSIG) {

	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: chainZone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Algorithm: dns.ED448,
		Flags:     dns.ZONE | dns.SEP,
		Protocol:  3,
		PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 57)),
	}

	sign := func(rrset []dns.RR) *dns.RRSIG {
		hdr := rrset[0].Header()

		return &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: hdr.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: hdr.Ttl},
			TypeCovered: hdr.Rrtype,
			Algorithm:   dns.ED448,
			Labels:      uint8(dns.CountLabel(hdr.Name)),
			OrigTtl:     hdr.Ttl,
			Expiration:  2100000000,
			Inception:   uint32(time.Now().Add(-time.Hour).Unix()),
			KeyTag:      key.KeyTag(),
			SignerName:  chainZone,
			Signature:   base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 114)),
		}
	}

	return key, sign
}

// unverifiableZone is a zone with one key, of an algorithm that miekg/dns
// cannot verify. The key signs both the DNSKEY RRset and the SOA.
func unverifiableZone(*testing.T) chainZoneData {

	key, sign := unverifiableKey()
	soa := chainSOA(chainZone)
	dnskey := []dns.RR{key}

	return chainZoneData{
		ds:         []dns.RR{key.ToDS(dns.SHA256)},
		dnskey:     dnskey,
		dnskeySigs: []dns.RR{sign(dnskey)},
		soa:        []dns.RR{soa},
		soaSigs:    []dns.RR{sign([]dns.RR{soa})},
	}
}

// mixedAlgorithmZone is signedZone with a KSK of an algorithm that miekg/dns
// cannot verify. The ZSK is still ECDSA and signs the SOA.
func mixedAlgorithmZone(t *testing.T) chainZoneData {

	data, _, zsk := signedZone(t)
	ksk, sign := unverifiableKey()

	data.dnskey = []dns.RR{ksk, zsk.key}
	data.dnskeySigs = []dns.RR{sign(data.dnskey)}
	data.ds = []dns.RR{ksk.ToDS(dns.SHA256)}

	return data
}

// miekg/dns cannot verify every algorithm, for example ED448. The exporter does
// not know if a check over such signatures fails, so the metric of that check
// must be absent, not 0. Each check stands alone: a ZSK that can be verified
// still gives a result for the SOA.
func TestChainUnverifiableAlgorithm(t *testing.T) {

	tests := []struct {
		name      string
		zone      func(t *testing.T) chainZoneData
		dnskeys   float64
		soaSeries int
	}{
		{name: "every key is ED448", zone: unverifiableZone, dnskeys: 1, soaSeries: 0},
		{name: "ED448 KSK and ECDSA ZSK", zone: mixedAlgorithmZone, dnskeys: 2, soaSeries: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			e, _, _ := chainExporter(t, tt.zone(t))

			if count := testutil.CollectAndCount(e, "dnssec_chain_ds_match"); count != 0 {
				t.Fatalf("expected no ds_match series for a KSK that cannot be verified, got %d", count)
			}

			if count := testutil.CollectAndCount(e, "dnssec_chain_soa_signature_valid"); count != tt.soaSeries {
				t.Fatalf("soa_signature_valid: got %d series, want %d", count, tt.soaSeries)
			}

			if tt.soaSeries == 1 {
				if got := chainValue(t, e, "dnssec_chain_soa_signature_valid"); got != 1 {
					t.Fatalf("soa_signature_valid = %v, want 1", got)
				}
			}

			if got := chainValue(t, e, "dnssec_chain_dnskey_records"); got != tt.dnskeys {
				t.Fatalf("dnskey_records = %v, want %v", got, tt.dnskeys)
			}

		})
	}

}

// A server that refuses must report the failure and leave every other metric
// for it absent, so an alert cannot read a value that was never measured.
func TestChainServerRefuses(t *testing.T) {

	data, _, _ := signedZone(t)

	parent, stopParent := runChainServer(t, data, serveAuthoritative)
	defer stopParent()

	server, stopServer := runChainServer(t, data, serveRefused)
	defer stopServer()

	e := NewDNSSECExporter(2*time.Second, []string{"127.0.0.1:53"}, nullLogger())
	e.Chains = []Chain{{Zone: "example.com", ParentServers: []string{parent}, Servers: []string{server}}}

	if err := e.Validate(); err != nil {
		t.Fatalf("expected a valid configuration, got: %v", err)
	}

	expected := `
# HELP dnssec_chain_ds_records Number of DS records for the zone at the parent
# TYPE dnssec_chain_ds_records gauge
dnssec_chain_ds_records{zone="example.com"} 1
# HELP dnssec_chain_query_success Did the server answer the queries for the chain check
# TYPE dnssec_chain_query_success gauge
dnssec_chain_query_success{role="parent",server="` + parent + `",zone="example.com"} 1
dnssec_chain_query_success{role="zone",server="` + server + `",zone="example.com"} 0
`

	if err := testutil.CollectAndCompare(e, strings.NewReader(expected)); err != nil {
		t.Fatalf("unexpected metrics: %v", err)
	}

}

// When no parent server answers, the DS set is unknown. The match must then be
// absent, not 0, or an outage at the parent would look like a broken chain.
func TestChainParentUnreachable(t *testing.T) {

	data, _, _ := signedZone(t)

	parent, stopParent := runChainServer(t, data, serveRefused)
	defer stopParent()

	server, stopServer := runChainServer(t, data, serveAuthoritative)
	defer stopServer()

	e := NewDNSSECExporter(2*time.Second, []string{"127.0.0.1:53"}, nullLogger())
	e.Chains = []Chain{{Zone: "example.com", ParentServers: []string{parent}, Servers: []string{server}}}

	if err := e.Validate(); err != nil {
		t.Fatalf("expected a valid configuration, got: %v", err)
	}

	if count := testutil.CollectAndCount(e, "dnssec_chain_ds_match"); count != 0 {
		t.Fatalf("expected no ds_match series without a DS answer, got %d", count)
	}

	if count := testutil.CollectAndCount(e, "dnssec_chain_ds_records"); count != 0 {
		t.Fatalf("expected no ds_records series without a DS answer, got %d", count)
	}

	if got := chainValue(t, e, "dnssec_chain_soa_signature_valid"); got != 1 {
		t.Fatalf("soa_signature_valid = %v, want 1", got)
	}

}

// A server that is authoritative for both the parent and the zone reports one
// query_success series per role. Without the role label both would carry the
// same labels and the whole scrape would fail.
func TestChainServerIsParentAndZone(t *testing.T) {

	data, _, _ := signedZone(t)

	server, stopServer := runChainServer(t, data, serveAuthoritative)
	defer stopServer()

	e := NewDNSSECExporter(2*time.Second, []string{"127.0.0.1:53"}, nullLogger())
	e.Chains = []Chain{{Zone: "example.com", ParentServers: []string{server}, Servers: []string{server}}}

	if err := e.Validate(); err != nil {
		t.Fatalf("expected a valid configuration, got: %v", err)
	}

	expected := `
# HELP dnssec_chain_query_success Did the server answer the queries for the chain check
# TYPE dnssec_chain_query_success gauge
dnssec_chain_query_success{role="parent",server="` + server + `",zone="example.com"} 1
dnssec_chain_query_success{role="zone",server="` + server + `",zone="example.com"} 1
`

	if err := testutil.CollectAndCompare(e, strings.NewReader(expected), "dnssec_chain_query_success"); err != nil {
		t.Fatalf("unexpected metrics: %v", err)
	}

	if got := chainValue(t, e, "dnssec_chain_ds_match"); got != 1 {
		t.Fatalf("ds_match = %v, want 1", got)
	}

}

// A parent server that answers without the AA bit, for example a resolver or a
// server that only refers onwards, must count as a failed query. Read as "no DS"
// it would report an unanchored zone that was never checked.
func TestChainParentNotAuthoritative(t *testing.T) {

	data, _, _ := signedZone(t)

	parent, stopParent := runChainServer(t, data, serveNotAuthoritative)
	defer stopParent()

	server, stopServer := runChainServer(t, data, serveAuthoritative)
	defer stopServer()

	e := NewDNSSECExporter(2*time.Second, []string{"127.0.0.1:53"}, nullLogger())
	e.Chains = []Chain{{Zone: "example.com", ParentServers: []string{parent}, Servers: []string{server}}}

	if err := e.Validate(); err != nil {
		t.Fatalf("expected a valid configuration, got: %v", err)
	}

	expected := `
# HELP dnssec_chain_query_success Did the server answer the queries for the chain check
# TYPE dnssec_chain_query_success gauge
dnssec_chain_query_success{role="parent",server="` + parent + `",zone="example.com"} 0
dnssec_chain_query_success{role="zone",server="` + server + `",zone="example.com"} 1
`

	if err := testutil.CollectAndCompare(e, strings.NewReader(expected), "dnssec_chain_query_success"); err != nil {
		t.Fatalf("unexpected metrics: %v", err)
	}

	for _, name := range []string{"dnssec_chain_ds_records", "dnssec_chain_ds_match"} {
		if count := testutil.CollectAndCount(e, name); count != 0 {
			t.Fatalf("expected no %s series without an authoritative DS answer, got %d", name, count)
		}
	}

}

// The same for a server of the zone: without the AA bit its answer says
// nothing about the keys the zone publishes.
func TestChainServerNotAuthoritative(t *testing.T) {

	data, _, _ := signedZone(t)

	parent, stopParent := runChainServer(t, data, serveAuthoritative)
	defer stopParent()

	server, stopServer := runChainServer(t, data, serveNotAuthoritative)
	defer stopServer()

	e := NewDNSSECExporter(2*time.Second, []string{"127.0.0.1:53"}, nullLogger())
	e.Chains = []Chain{{Zone: "example.com", ParentServers: []string{parent}, Servers: []string{server}}}

	if err := e.Validate(); err != nil {
		t.Fatalf("expected a valid configuration, got: %v", err)
	}

	for _, name := range []string{"dnssec_chain_dnskey_records", "dnssec_chain_ds_match", "dnssec_chain_soa_signature_valid"} {
		if count := testutil.CollectAndCount(e, name); count != 0 {
			t.Fatalf("expected no %s series without an authoritative answer, got %d", name, count)
		}
	}

}

// runSilentServer accepts TCP connections and never answers, like a server
// whose replies get lost.
func runSilentServer(t *testing.T) string {

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	var (
		mu    sync.Mutex
		conns []net.Conn
	)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()

		mu.Lock()
		defer mu.Unlock()

		for _, conn := range conns {
			_ = conn.Close()
		}
	})

	return ln.Addr().String()

}

// A parent server that does not answer must not use up the deadline for the
// others. It is listed first, so asking the parents one after the other would
// leave no time for the second parent or for the zone's server.
func TestChainSilentParentDoesNotBlockOthers(t *testing.T) {

	data, _, _ := signedZone(t)

	silent := runSilentServer(t)

	parent, stopParent := runChainServer(t, data, serveAuthoritative)
	defer stopParent()

	server, stopServer := runChainServer(t, data, serveAuthoritative)
	defer stopServer()

	e := NewDNSSECExporter(time.Second, []string{"127.0.0.1:53"}, nullLogger())
	e.Chains = []Chain{{Zone: "example.com", ParentServers: []string{silent, parent}, Servers: []string{server}}}

	if err := e.Validate(); err != nil {
		t.Fatalf("expected a valid configuration, got: %v", err)
	}

	expected := `
# HELP dnssec_chain_ds_match Does a DS record at the parent match a DNSKEY on the server that validly signs the DNSKEY RRset
# TYPE dnssec_chain_ds_match gauge
dnssec_chain_ds_match{server="` + server + `",zone="example.com"} 1
# HELP dnssec_chain_ds_records Number of DS records for the zone at the parent
# TYPE dnssec_chain_ds_records gauge
dnssec_chain_ds_records{zone="example.com"} 1
# HELP dnssec_chain_query_success Did the server answer the queries for the chain check
# TYPE dnssec_chain_query_success gauge
dnssec_chain_query_success{role="parent",server="` + parent + `",zone="example.com"} 1
dnssec_chain_query_success{role="parent",server="` + silent + `",zone="example.com"} 0
dnssec_chain_query_success{role="zone",server="` + server + `",zone="example.com"} 1
`

	if err := testutil.CollectAndCompare(e, strings.NewReader(expected),
		"dnssec_chain_ds_match", "dnssec_chain_ds_records", "dnssec_chain_query_success"); err != nil {
		t.Fatalf("unexpected metrics: %v", err)
	}

}

func TestValidateChains(t *testing.T) {

	tests := []struct {
		name    string
		chains  []Chain
		wantErr string
	}{
		{
			name:   "valid chain",
			chains: []Chain{{Zone: "example.com", ParentServers: []string{"192.0.2.1:53"}, Servers: []string{"192.0.2.2:53"}}},
		},
		{
			name:    "chain without a zone",
			chains:  []Chain{{ParentServers: []string{"192.0.2.1:53"}, Servers: []string{"192.0.2.2:53"}}},
			wantErr: "a chain has no zone",
		},
		{
			name:    "chain without parent servers",
			chains:  []Chain{{Zone: "example.com", Servers: []string{"192.0.2.2:53"}}},
			wantErr: "parent_servers is required",
		},
		{
			name:    "chain without servers",
			chains:  []Chain{{Zone: "example.com", ParentServers: []string{"192.0.2.1:53"}}},
			wantErr: "servers is required",
		},
		{
			name:    "server without a port",
			chains:  []Chain{{Zone: "example.com", ParentServers: []string{"192.0.2.1"}, Servers: []string{"192.0.2.2:53"}}},
			wantErr: "needs a port",
		},
		{
			name:   "server is parent and zone",
			chains: []Chain{{Zone: "example.com", ParentServers: []string{"192.0.2.1:53"}, Servers: []string{"192.0.2.1:53"}}},
		},
		{
			name:    "parent server listed twice",
			chains:  []Chain{{Zone: "example.com", ParentServers: []string{"192.0.2.1:53", "192.0.2.1:53"}, Servers: []string{"192.0.2.2:53"}}},
			wantErr: "listed more than once in parent_servers",
		},
		{
			name:    "zone server listed twice",
			chains:  []Chain{{Zone: "example.com", ParentServers: []string{"192.0.2.1:53"}, Servers: []string{"192.0.2.2:53", "192.0.2.2:53"}}},
			wantErr: "listed more than once in servers",
		},
		{
			name: "duplicate chain",
			chains: []Chain{
				{Zone: "example.com", ParentServers: []string{"192.0.2.1:53"}, Servers: []string{"192.0.2.2:53"}},
				{Zone: "example.com.", ParentServers: []string{"192.0.2.1:53"}, Servers: []string{"192.0.2.2:53"}},
			},
			wantErr: "configured more than once",
		},
		{
			name: "duplicate chain with different case",
			chains: []Chain{
				{Zone: "Example.com", ParentServers: []string{"192.0.2.1:53"}, Servers: []string{"192.0.2.2:53"}},
				{Zone: "example.COM.", ParentServers: []string{"192.0.2.1:53"}, Servers: []string{"192.0.2.2:53"}},
			},
			wantErr: "configured more than once",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			e := NewDNSSECExporter(time.Second, []string{"127.0.0.1:53"}, nullLogger())
			e.Chains = tt.chains

			err := e.Validate()

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}

				return
			}

			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected an error containing %q, got: %v", tt.wantErr, err)
			}

		})
	}

}

// An RRSIG from a different owner can have the same covered type but cannot
// describe the expiration of the configured zone's RRset.
func TestChainExpiryIgnoresOtherOwnerSignatures(t *testing.T) {
	data, ksk, zsk := signedZone(t)
	otherDNSKEY := dns.Copy(ksk.key).(*dns.DNSKEY)
	otherDNSKEY.Hdr.Name = "other.example.com."
	otherSOA := chainSOA("other.example.com.")
	data.dnskeySigs = append(data.dnskeySigs, ksk.sign(t, []dns.RR{otherDNSKEY}, time.Unix(1900000000, 0)))
	data.soaSigs = append(data.soaSigs, zsk.sign(t, []dns.RR{otherSOA}, time.Unix(1900000000, 0)))
	e, _, _ := chainExporter(t, data)
	if got := chainValue(t, e, "dnssec_chain_earliest_rrsig_expiry"); got != 2100000000 {
		t.Fatalf("chain expiry = %v, want configured zone's expiration", got)
	}
}
