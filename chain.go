package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
)

// Chain is one entry from the [[chains]] table. The exporter follows the chain
// of trust from the DS records at the parent to the keys and signatures on each
// of the zone's authoritative servers, without asking a recursive resolver.
type Chain struct {
	Zone          string
	ParentServers []string `toml:"parent_servers"`
	Servers       []string
}

// chainMetrics are the descriptors for the [[chains]] checks.
type chainMetrics struct {
	querySuccess  *prometheus.Desc
	dsRecords     *prometheus.Desc
	dnskeyRecords *prometheus.Desc
	dsMatch       *prometheus.Desc
	soaValid      *prometheus.Desc
	expiry        *prometheus.Desc
}

func newChainMetrics() chainMetrics {
	return chainMetrics{
		querySuccess: prometheus.NewDesc(
			"dnssec_chain_query_success",
			"Did the server answer the queries for the chain check",
			[]string{"role", "server", "zone"},
			nil,
		),
		dsRecords: prometheus.NewDesc(
			"dnssec_chain_ds_records",
			"Number of DS records for the zone at the parent",
			[]string{"zone"},
			nil,
		),
		dnskeyRecords: prometheus.NewDesc(
			"dnssec_chain_dnskey_records",
			"Number of DNSKEY records the server publishes for the zone",
			[]string{"server", "zone"},
			nil,
		),
		dsMatch: prometheus.NewDesc(
			"dnssec_chain_ds_match",
			"Does a DS record at the parent match a DNSKEY on the server that validly signs the DNSKEY RRset",
			[]string{"server", "zone"},
			nil,
		),
		soaValid: prometheus.NewDesc(
			"dnssec_chain_soa_signature_valid",
			"Does the SOA on the server carry a valid RRSIG from one of the server's DNSKEYs",
			[]string{"server", "zone"},
			nil,
		),
		expiry: prometheus.NewDesc(
			"dnssec_chain_earliest_rrsig_expiry",
			"Earliest expiring RRSIG over the DNSKEY and SOA RRsets on the server in unixtime",
			[]string{"server", "zone"},
			nil,
		),
	}
}

func (m chainMetrics) describe(ch chan<- *prometheus.Desc) {
	ch <- m.querySuccess
	ch <- m.dsRecords
	ch <- m.dnskeyRecords
	ch <- m.dsMatch
	ch <- m.soaValid
	ch <- m.expiry
}

// validateChains checks the [[chains]] table.
func (e *Exporter) validateChains() error {
	seen := make(map[string]bool, len(e.Chains))

	for _, chain := range e.Chains {
		if chain.Zone == "" {
			return errors.New("a chain has no zone: give every [[chains]] entry a zone")
		}

		if len(chain.ParentServers) == 0 {
			return fmt.Errorf("chain %s: parent_servers is required, list the authoritative servers of the parent zone", chain.Zone)
		}

		if len(chain.Servers) == 0 {
			return fmt.Errorf("chain %s: servers is required, list the authoritative servers of the zone", chain.Zone)
		}

		for _, servers := range []struct {
			key  string
			list []string
		}{{"parent_servers", chain.ParentServers}, {"servers", chain.Servers}} {
			// A server may appear in both lists, the role label tells the
			// series apart. Twice in the same list would collide.
			listed := make(map[string]bool, len(servers.list))

			for _, server := range servers.list {
				if _, _, err := net.SplitHostPort(server); err != nil {
					return fmt.Errorf("chain %s: server %q needs a port, for example %q",
						chain.Zone, server, net.JoinHostPort(server, defaultDNSPort))
				}

				if listed[server] {
					return fmt.Errorf("chain %s: server %q is listed more than once in %s, remove the duplicate",
						chain.Zone, server, servers.key)
				}

				listed[server] = true
			}
		}

		name := dns.CanonicalName(chain.Zone)
		if seen[name] {
			return fmt.Errorf("chain %s is configured more than once, remove the duplicate", chain.Zone)
		}

		seen[name] = true
	}

	return nil
}

// queryAuthoritative asks a server directly, without recursion, and returns the
// records of the requested type and the RRSIGs that cover them.
func (e *Exporter) queryAuthoritative(ctx context.Context, server, name string, qtype uint16) ([]dns.RR, []*dns.RRSIG, error) {
	msg := &dns.Msg{}
	msg.SetQuestion(name, qtype)
	msg.RecursionDesired = false
	msg.SetEdns0(4096, true)

	response, err := e.exchange(ctx, msg, server)
	if err != nil {
		return nil, nil, err
	}

	if response.Rcode != dns.RcodeSuccess {
		return nil, nil, fmt.Errorf("%s %s: %s", name, dns.TypeToString[qtype], dns.RcodeToString[response.Rcode])
	}

	// A referral or an answer from a resolver also comes back as NOERROR,
	// usually with an empty answer section. Counting that as "no records"
	// would report a missing DS or DNSKEY that was never asked of the zone.
	if !response.Authoritative {
		return nil, nil, fmt.Errorf("%s %s: %s is not authoritative for the name", name, dns.TypeToString[qtype], server)
	}

	var (
		records []dns.RR
		sigs    []*dns.RRSIG
	)

	owner := dns.CanonicalName(name)
	for _, rr := range response.Answer {
		if dns.CanonicalName(rr.Header().Name) != owner {
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok {
			if sig.TypeCovered == qtype {
				sigs = append(sigs, sig)
			}

			continue
		}

		if rr.Header().Rrtype == qtype {
			records = append(records, rr)
		}
	}

	// A server of the zone itself answers a DS query with no records, the AA
	// bit and the SOA of the zone (RFC 4035, section 3.1.4.1). That answer comes
	// from below the zone cut and says nothing about the DS set at the parent.
	if qtype == dns.TypeDS && len(records) == 0 && hasSOA(response.Ns, name) {
		return nil, nil, fmt.Errorf("%s DS: %s answers for the zone itself, not for its parent: list the servers of the parent zone in parent_servers", name, server)
	}

	return records, sigs, nil
}

// hasSOA reports whether the section holds the SOA of the zone name.
func hasSOA(section []dns.RR, name string) bool {
	for _, rr := range section {
		if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, name) {
			return true
		}
	}

	return false
}

// Values of the role label on dnssec_chain_query_success. A server can be
// authoritative for both the parent and the zone.
const (
	roleParent = "parent"
	roleZone   = "zone"
)

// parentAnswer is the DS set from the parent. ready is closed once it is known.
type parentAnswer struct {
	ready chan struct{}
	ds    []*dns.DS
	known bool
}

func (p *parentAnswer) wait() ([]*dns.DS, bool) {
	<-p.ready
	return p.ds, p.known
}

// collectChain checks one [[chains]] entry. All servers are asked at the same
// time, so one that does not answer cannot use up the scrape deadline for the
// others. The zone's servers only wait for the DS set once their own answers
// are in.
func (e *Exporter) collectChain(ctx context.Context, ch chan<- prometheus.Metric, chain Chain) {
	zone := dns.Fqdn(chain.Zone)

	parent := &parentAnswer{ready: make(chan struct{})}

	go func() {
		defer close(parent.ready)

		parent.ds, parent.known = e.parentDS(ctx, ch, chain, zone)
		if parent.known {
			ch <- prometheus.MustNewConstMetric(
				e.chain.dsRecords, prometheus.GaugeValue, float64(len(parent.ds)),
				chain.Zone,
			)
		}
	}()

	var wg sync.WaitGroup

	for _, server := range chain.Servers {
		wg.Go(func() {
			e.collectChainServer(ctx, ch, chain, zone, server, parent)
		})
	}

	wg.Wait()
	<-parent.ready
}

// parentDS asks every parent server for the DS records at once and returns the
// answer of the first server in the configured order that replied, so the
// result does not depend on which server is fastest. Each parent server reports
// its own success, so a single unreachable server does not hide behind the
// others.
func (e *Exporter) parentDS(ctx context.Context, ch chan<- prometheus.Metric, chain Chain, zone string) ([]*dns.DS, bool) {
	type result struct {
		records []dns.RR
		err     error
	}

	results := make([]result, len(chain.ParentServers))

	var wg sync.WaitGroup

	for i, server := range chain.ParentServers {
		wg.Go(func() {
			records, _, err := e.queryAuthoritative(ctx, server, zone, dns.TypeDS)
			results[i] = result{records: records, err: err}
			if errors.Is(err, errNoSlot) {
				e.logger.Warn("parent not checked, no free connection slot", "zone", chain.Zone, "server", server)
				return
			}

			var success float64
			if err == nil {
				success = 1
			} else {
				e.logger.Error("querying DS at the parent failed",
					"zone", chain.Zone,
					"server", server,
					"error", err,
				)
			}

			ch <- prometheus.MustNewConstMetric(
				e.chain.querySuccess, prometheus.GaugeValue, success,
				roleParent, server, chain.Zone,
			)
		})
	}

	wg.Wait()

	for _, r := range results {
		if r.err != nil {
			continue
		}

		var ds []*dns.DS

		for _, rr := range r.records {
			if d, ok := rr.(*dns.DS); ok {
				ds = append(ds, d)
			}
		}

		return ds, true
	}

	return nil, false
}

// collectChainServer checks the keys and signatures that one authoritative
// server of the zone publishes.
func (e *Exporter) collectChainServer(ctx context.Context, ch chan<- prometheus.Metric, chain Chain, zone, server string, parent *parentAnswer) {
	var (
		keyRecords, soaRecords []dns.RR
		keySigs, soaSigs       []*dns.RRSIG
		keyErr, soaErr         error
		wg                     sync.WaitGroup
	)

	wg.Go(func() {
		keyRecords, keySigs, keyErr = e.queryAuthoritative(ctx, server, zone, dns.TypeDNSKEY)
	})

	wg.Go(func() {
		soaRecords, soaSigs, soaErr = e.queryAuthoritative(ctx, server, zone, dns.TypeSOA)
	})

	wg.Wait()

	err := errors.Join(keyErr, soaErr)
	if errors.Is(err, errNoSlot) {
		e.logger.Warn("zone server not checked, no free connection slot", "zone", chain.Zone, "server", server)
		return
	}

	var success float64
	if err == nil {
		success = 1
	} else {
		e.logger.Error("querying the zone's server failed",
			"zone", chain.Zone,
			"server", server,
			"error", err,
		)
	}

	ch <- prometheus.MustNewConstMetric(
		e.chain.querySuccess, prometheus.GaugeValue, success,
		roleZone, server, chain.Zone,
	)

	// Without both answers nothing can be judged. Leave the other metrics
	// absent rather than reporting a failure that was never measured.
	if err != nil {
		return
	}

	keys := make([]*dns.DNSKEY, 0, len(keyRecords))
	for _, rr := range keyRecords {
		if key, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, key)
		}
	}

	ch <- prometheus.MustNewConstMetric(
		e.chain.dnskeyRecords, prometheus.GaugeValue, float64(len(keys)),
		server, chain.Zone,
	)

	ds, dsKnown := parent.wait()
	now := time.Now()

	// Without a DS answer from any parent server there is nothing to compare
	// against, so the match is unknown rather than false.
	if dsKnown {
		e.reportVerdict(ch, e.chain.dsMatch, "dnssec_chain_ds_match",
			anchored(zone, ds, keys, keyRecords, keySigs, now), keys, chain.Zone, server)
	}

	e.reportVerdict(ch, e.chain.soaValid, "dnssec_chain_soa_signature_valid",
		signedByAny(zone, soaRecords, soaSigs, keys, now), keys, chain.Zone, server)

	var earliest time.Time

	for _, sig := range append(append([]*dns.RRSIG{}, keySigs...), soaSigs...) {
		expires := time.Unix(int64(sig.Expiration), 0)
		if earliest.IsZero() || expires.Before(earliest) {
			earliest = expires
		}
	}

	if !earliest.IsZero() {
		ch <- prometheus.MustNewConstMetric(
			e.chain.expiry, prometheus.GaugeValue, float64(earliest.Unix()),
			server, chain.Zone,
		)
	}
}

// verdict is the result of a signature check. The values are in order: a
// better result has a higher value, so max gives the best of two results.
type verdict int

const (
	// invalid means that no signature verifies.
	invalid verdict = iota
	// unverifiable means that no signature verifies, but some use an
	// algorithm that miekg/dns cannot verify. The check has no result.
	unverifiable
	// valid means that a signature verifies.
	valid
)

// anchored checks whether a DS record from the parent matches a DNSKEY on the
// server by its digest, and that key signs the DNSKEY RRset with a signature
// that verifies and is valid now. A matching key tag alone is not enough: the
// tag is a 16 bit checksum and says nothing about the signature.
func anchored(zone string, ds []*dns.DS, keys []*dns.DNSKEY, keyRecords []dns.RR, keySigs []*dns.RRSIG, now time.Time) verdict {
	result := invalid

	for _, d := range ds {
		for _, key := range keys {
			if key.KeyTag() != d.KeyTag || key.Algorithm != d.Algorithm {
				continue
			}

			digest := key.ToDS(d.DigestType)
			if digest == nil || !strings.EqualFold(digest.Digest, d.Digest) {
				continue
			}

			result = max(result, signedBy(zone, keyRecords, keySigs, key, now))
			if result == valid {
				return valid
			}
		}
	}

	return result
}

// signedByAny checks whether one of the keys validly signs the RRset.
func signedByAny(zone string, rrset []dns.RR, sigs []*dns.RRSIG, keys []*dns.DNSKEY, now time.Time) verdict {
	result := invalid

	for _, key := range keys {
		result = max(result, signedBy(zone, rrset, sigs, key, now))
		if result == valid {
			return valid
		}
	}

	return result
}

// signedBy checks whether one of the signatures is made by the key, verifies
// over the RRset and is valid now.
func signedBy(zone string, rrset []dns.RR, sigs []*dns.RRSIG, key *dns.DNSKEY, now time.Time) verdict {
	if len(rrset) == 0 {
		return invalid
	}

	result := invalid

	for _, sig := range sigs {
		if sig.KeyTag != key.KeyTag() || sig.Algorithm != key.Algorithm || !strings.EqualFold(sig.SignerName, zone) {
			continue
		}

		if !sig.ValidityPeriod(now) {
			continue
		}

		err := sig.Verify(key, rrset)
		if err == nil {
			return valid
		}

		if errors.Is(err, dns.ErrAlg) {
			result = unverifiable
		}
	}

	return result
}

// reportVerdict sends 1 for a valid and 0 for an invalid verdict. For an
// unverifiable verdict it sends nothing, because the exporter cannot tell if
// the chain is broken.
func (e *Exporter) reportVerdict(ch chan<- prometheus.Metric, desc *prometheus.Desc, metric string, v verdict, keys []*dns.DNSKEY, zone, server string) {
	switch v {
	case valid:
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, 1, server, zone)
	case invalid:
		ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, 0, server, zone)
	case unverifiable:
		e.logger.Warn("cannot verify the signatures: miekg/dns does not support the key algorithm",
			"zone", zone,
			"server", server,
			"metric", metric,
			"algorithms", keyAlgorithms(keys),
		)
	}
}

// keyAlgorithms gives the names of the algorithms of the keys, without
// duplicates.
func keyAlgorithms(keys []*dns.DNSKEY) []string {
	var names []string

	for _, key := range keys {
		name := dns.AlgorithmToString[key.Algorithm]
		if name == "" {
			name = strconv.Itoa(int(key.Algorithm))
		}

		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}

	return names
}
