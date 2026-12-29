package main

import (
	"context"
	"time"

	"github.com/miekg/dns"
)

// resolve checks the record for a caller that already holds a connection slot.
func (e *Exporter) resolve(ctx context.Context, rec Record, resolver string) (resolves bool, expires time.Time) {
	name := hostname(rec.Zone, rec.Record)

	msg := &dns.Msg{}
	msg.SetQuestion(name, dns.StringToType[rec.Type])
	msg.SetEdns0(4096, true)

	response, err := e.exchangeWithSlot(ctx, msg, resolver)
	if err != nil {
		e.logger.Error("resolving record failed",
			"name", name,
			"type", rec.Type,
			"zone", rec.Zone,
			"resolver", resolver,
			"error", err,
		)
		return
	}

	if response.Rcode != dns.RcodeSuccess {
		return false, time.Time{}
	}

	found, expires := answerRecords(response.Answer, name, msg.Question[0].Qtype)
	resolves = found && response.AuthenticatedData && !response.CheckingDisabled
	return resolves, expires
}

// answerKey identifies an RRset by its canonical owner and type, not by the
// position of the record or signature in the answer section.
type answerKey struct {
	name  string
	qtype uint16
}

type answerIndex struct {
	records map[answerKey][]dns.RR
	expiry  map[answerKey]time.Time
}

func indexAnswer(answer []dns.RR) answerIndex {
	idx := answerIndex{
		records: make(map[answerKey][]dns.RR),
		expiry:  make(map[answerKey]time.Time),
	}
	for _, rr := range answer {
		hdr := rr.Header()
		if hdr.Class != dns.ClassINET {
			continue
		}
		name := dns.CanonicalName(hdr.Name)
		key := answerKey{name, hdr.Rrtype}
		idx.records[key] = append(idx.records[key], rr)

		if sig, ok := rr.(*dns.RRSIG); ok {
			covered := answerKey{name, sig.TypeCovered}
			idx.expiry[covered] = earlierExpiry(idx.expiry[covered], time.Unix(int64(sig.Expiration), 0))
		}
	}
	return idx
}

func earlierExpiry(current, next time.Time) time.Time {
	if !next.IsZero() && (current.IsZero() || next.Before(current)) {
		return next
	}
	return current
}

// answerRecords follows only the relevant CNAME chain to the requested RRset.
// The original name must be signed before we can report an expiration; a
// signature on a later target of an unsigned original alias is not enough.
// Once the original is signed, the earliest signature of the relevant chain
// (including its terminal RRset) is useful even if later links are unsigned.
func answerRecords(answer []dns.RR, name string, qtype uint16) (bool, time.Time) {
	idx := indexAnswer(answer)
	name = dns.CanonicalName(name)
	seen := make(map[string]bool)
	var earliest time.Time
	var signedOriginal bool

	for !seen[name] {
		seen[name] = true
		first := len(seen) == 1
		key := answerKey{name, qtype}

		// ANY does not have an RRset of its own. Require a data RRset at
		// the requested owner, not a standalone RRSIG or an unrelated name.
		if qtype == dns.TypeANY {
			return idx.anyRecord(name)
		}

		if idx.hasRecord(key) {
			expiry := idx.recordExpiry(key)
			if first {
				signedOriginal = !expiry.IsZero()
			}
			if !signedOriginal {
				return true, time.Time{}
			}
			return true, earlierExpiry(earliest, expiry)
		}

		// A CNAME query asks for the alias itself, so it stops at its
		// own owner as above. Other queries can follow the alias target.
		alias := answerKey{name, dns.TypeCNAME}
		aliases := idx.records[alias]
		target, ok := cnameTarget(aliases)
		if !ok {
			// An authoritative server can omit a target in another zone.
			// The signatures of the observed alias path are still useful,
			// unlike a contradictory RRset with multiple targets.
			if len(aliases) == 0 && signedOriginal {
				return false, earliest
			}
			break
		}

		expiry := idx.recordExpiry(alias)
		if first {
			signedOriginal = !expiry.IsZero()
		}
		earliest = earlierExpiry(earliest, expiry)
		name = target
	}

	// Contradictory aliases or an alias loop cannot identify the answer's
	// relevant signature path, even if the response claims to be secure.
	return false, time.Time{}
}

func (idx answerIndex) anyRecord(name string) (bool, time.Time) {
	var found bool
	var earliest time.Time
	for key := range idx.records {
		if key.name != name || key.qtype == dns.TypeRRSIG || !idx.hasRecord(key) {
			continue
		}
		found = true
		earliest = earlierExpiry(earliest, idx.recordExpiry(key))
	}
	return found, earliest
}

func (idx answerIndex) hasRecord(key answerKey) bool {
	if key.qtype == dns.TypeCNAME {
		_, ok := cnameTarget(idx.records[key])
		return ok
	}
	return len(idx.records[key]) > 0
}

func cnameTarget(records []dns.RR) (string, bool) {
	var target string
	for _, rr := range records {
		cname := rr.(*dns.CNAME)
		next := dns.CanonicalName(cname.Target)
		if target != "" && next != target {
			return "", false
		}
		target = next
	}
	return target, target != ""
}

func (idx answerIndex) recordExpiry(key answerKey) time.Time {
	expires := idx.expiry[key]
	if key.qtype != dns.TypeCNAME || !expires.IsZero() {
		return expires
	}

	// A CNAME synthesized from a DNAME is not signed itself. Accept the
	// signature of the closest enclosing DNAME only if its substitution
	// actually produces this CNAME's target.
	target, ok := cnameTarget(idx.records[key])
	if !ok {
		return time.Time{}
	}
	for _, offset := range dns.Split(key.name) {
		if offset == 0 {
			continue
		}
		ancestor := answerKey{key.name[offset:], dns.TypeDNAME}
		records := idx.records[ancestor]
		if len(records) == 0 {
			continue
		}
		for _, rr := range records {
			dest := dns.CanonicalName(rr.(*dns.DNAME).Target)
			synthesized := key.name[:offset]
			if dest != "." {
				synthesized += dest
			}
			if synthesized != target {
				return time.Time{}
			}
		}
		return idx.expiry[ancestor]
	}
	return time.Time{}
}

func hostname(zone, record string) string {
	if record == "@" {
		return dns.Fqdn(zone)
	}

	return dns.Fqdn(record + "." + zone)
}
