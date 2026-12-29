package main

import (
	"context"
	"fmt"
	"time"

	"github.com/miekg/dns"
)

// tsigFudge is the time difference in seconds that a TSIG signature tolerates
// between the two clocks. 300 is the value that BIND and Knot use.
const tsigFudge = 300

// signature is the RRSIG in a zone that expires first, and the record it covers.
type signature struct {
	record     string
	recordType string
	expires    time.Time
}

// transfer reads a whole zone over AXFR and returns the signature that expires
// first. The caller decides what an error means for the metrics.
func (e *Exporter) transfer(ctx context.Context, zone Zone, server string) (signature, error) {
	var earliest signature

	release, err := e.queryLimit.acquire(ctx, server)
	if err != nil {
		return earliest, fmt.Errorf("start transfer: %w", err)
	}
	defer release()

	msg := &dns.Msg{}
	msg.SetAxfr(dns.Fqdn(zone.Zone))

	// Dial with the scrape context, since Transfer.In does not accept one.
	conn, err := e.dnsClient.DialContext(ctx, server)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return earliest, fmt.Errorf("start transfer: %w", err)
	}

	// The library resets its read deadline before each envelope. Closing the
	// connection on cancellation enforces the overall scrape deadline instead.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stop()
		_ = conn.Close()
	}()

	tr := &dns.Transfer{
		Conn:         conn,
		ReadTimeout:  e.timeout,
		WriteTimeout: e.timeout,
	}

	if zone.Key != "" {
		key := e.keys[dns.CanonicalName(zone.Key)]

		tr.TsigSecret = map[string]string{key.Name: key.Secret}
		msg.SetTsig(key.Name, key.Algorithm, tsigFudge, time.Now().Unix())
	}

	envelopes, err := tr.In(msg, server)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return earliest, fmt.Errorf("start transfer: %w", err)
	}

	return readTransfer(ctx, envelopes)
}

// readTransfer collects the earliest signature from the completed transfer.
func readTransfer(ctx context.Context, envelopes <-chan *dns.Envelope) (signature, error) {
	var earliest signature
	// The channel must be drained to the end, or the reading goroutine inside
	// the library never stops. Record the first error and keep reading.
	var transferErr error

	for envelope := range envelopes {
		if envelope.Error != nil {
			if transferErr == nil {
				transferErr = envelope.Error
			}

			continue
		}

		if ctx.Err() != nil {
			if transferErr == nil {
				transferErr = ctx.Err()
			}

			continue
		}

		for _, rr := range envelope.RR {
			rrsig, ok := rr.(*dns.RRSIG)
			if !ok {
				continue
			}

			expires := time.Unix(int64(rrsig.Expiration), 0)
			if !earliest.expires.IsZero() && !expires.Before(earliest.expires) {
				continue
			}

			earliest = signature{
				record:     rrsig.Hdr.Name,
				recordType: dns.TypeToString[rrsig.TypeCovered],
				expires:    expires,
			}
		}
	}

	if transferErr != nil {
		// Prefer the context cause over the socket error caused by closing it,
		// but do not turn a completed successful transfer into a failure.
		if err := ctx.Err(); err != nil {
			transferErr = err
		}
		return signature{}, fmt.Errorf("read zone: %w", transferErr)
	}

	return earliest, nil
}
