# DNSSEC Exporter for Prometheus

Check for validity and expiration in DNSSEC signatures and expose metrics for Prometheus

## Installation

    $ go install github.com/chrj/prometheus-dnssec-exporter@latest

### Container

Each release has an image for `linux/amd64`, `linux/arm64` and `linux/arm/v7`.

The container runs as the user ID 65532, not as root. This user must be able to
read the configuration file. If the file holds a TSIG key, do not make it
readable for all users. Give it to this user:

    $ sudo chown 65532 /etc/dnssec-checks
    $ sudo chmod 400 /etc/dnssec-checks

1. Write your [configuration file](#configuration), for example
   `/etc/dnssec-checks`.
2. Start the exporter:

       $ docker run -d --name dnssec-exporter --restart unless-stopped \
           -p 9204:9204 \
           -v /etc/dnssec-checks:/etc/dnssec-checks:ro \
           ghcr.io/chrj/prometheus-dnssec-exporter:latest

3. Read the log:

       $ docker logs dnssec-exporter

To use other flags, add them after the name of the image.

| Tag | Image |
|---|---|
| `0.1.0` | One release. This tag does not change. |
| `0.1` | The newest `0.1.x` release. |
| `latest` | The newest release. |

Each image has a signed attestation of its source and one with the list of its
contents (SBOM). To make sure that an image comes from this repository, use the
GitHub CLI:

    $ gh attestation verify oci://ghcr.io/chrj/prometheus-dnssec-exporter:latest --owner chrj

## Usage

    Usage of prometheus-dnssec-exporter:
      -check
        	Check the configuration file, then stop
      -config string
        	Configuration file (default "/etc/dnssec-checks")
      -listen-address string
        	Prometheus metrics port (default ":9204")
      -resolvers string
        	Resolvers to use (comma separated) (default "8.8.8.8:53,1.1.1.1:53")
      -timeout duration
        	Timeout for network operations (default 10s)
      -version
        	Print the version, then stop

You can give resolvers with or without a port. `8.8.8.8` and `8.8.8.8:53` are
equal.

The exporter reads its configuration file once at start. If the file is missing,
has a syntax error, or lists a record with an unknown type, the exporter stops
with an error. To validate a file before a restart, run:

    $ prometheus-dnssec-exporter -check -config /etc/dnssec-checks

Use the same `-resolvers` options as the running exporter. The check uses the
same configuration validation as startup, exits with status 0 on success or a
nonzero status on error, and does not listen for scrapes or make DNS queries.
The startup log reports the number of configured records, zones and chains.

The queries of a scrape take at most `-timeout`. Prometheus sends its own
`scrape_timeout` with each scrape. If that is shorter, the exporter stops the
queries 0.5 seconds before it, so one resolver that does not answer does not cost
you the metrics of the others. The queries also stop when the client closes the
connection.

The exporter opens at most 16 concurrent TCP connections to each configured
server address, shared between record lookups, zone transfers and chain checks,
even across overlapping scrapes. Other servers have their own limit, so a silent
server does not block them. Checks waiting for a connection are also bounded by
the scrape deadline. If a record, zone transfer or chain check cannot obtain
a connection slot before the deadline, the exporter logs a warning and omits
the affected `dnssec_zone_record_resolves`, `dnssec_zone_transfer_success` or
`dnssec_chain_query_success` series, along with the other metrics that depend
on that check. A query or transfer that obtained a slot and failed still reports
0 in its success metric.

The exporter stops on `SIGINT` or `SIGTERM`. Scrapes that are in progress get up
to 10 seconds to finish. The exporter respects systemd sockets (`LISTEN_FDS`) and
uses them instead of the cli argument.

## Metrics

### Gauge: `dnssec_exporter_build_info`

Information about the running exporter binary. The value is always 1, with a
`version` label matching the output of `-version` (`dev` when no version information is
available).

    dnssec_exporter_build_info{version="v0.1.0"} 1

### Gauge: `dnssec_zone_record_days_left`

Number of days the signature will be valid.

Labels:

* `zone`
* `record`
* `type`

The exporter calculates this metric from the first resolver in the list. If more
than one RRSIG covers the record, this metric shows the days until the first
expiration.

This metric is absent under the same conditions as
`dnssec_zone_record_earliest_rrsig_expiry`. The exporter does not report a value
that it cannot measure.

### Gauge: `dnssec_zone_record_earliest_rrsig_expiry`

Earliest expiring RRSIG covering the record on resolver in unixtime.

Labels:

* `resolver`
* `zone`
* `record`
* `type`

The answer must be NOERROR and include an RRSIG that covers the configured
name, either on the requested record type or on its CNAME. If more than one
signature covers the record, this metric shows the earliest expiration.

For a signed CNAME, the exporter follows the alias chain and reports the
earliest expiration over the relevant CNAMEs and any terminal RRset of the
requested type, including available signatures when later links are unsigned.
If the final target is omitted, the signatures on the observed alias path
still count, but `dnssec_zone_record_resolves` remains 0. A synthesized CNAME
can be covered by the signature of a DNAME above the name, if that DNAME
produces the same alias target. If the original alias is unsigned, signatures
of its targets alone do not count. A CNAME query monitors the alias itself.

The metric is also reported when the resolver does not set the AD bit.
Authoritative servers do not validate and may answer with just a signed CNAME
pointing into another zone, so you can point `-resolvers` at one and still
monitor signature expiration. NXDOMAIN, contradictory or looping alias paths,
and answers without a signature covering the configured name have no expiration
metric.

### Gauge: `dnssec_zone_transfer_success`

Did the zone transfer from the configured server succeed.

Labels:

* `server`
* `zone`

This metric is 1 only when the exporter transferred the whole zone. A refused
transfer, a wrong TSIG key, or a server that cannot be reached makes it 0.

The exporter reports this metric only for a `[[zones]]` entry.

### Chain metrics

A `[[chains]]` entry reports these gauges. Every query goes straight to an
authoritative server, without recursion, so no resolver cache is involved.

* `dnssec_chain_query_success{role,server,zone}`: did the server give an
  authoritative answer. Reported for every parent server (`role="parent"`) and
  every server of the zone (`role="zone"`). A server that is authoritative for
  both appears once per role. An answer without the AA bit counts as a failure.
  So does a parent server that answers the DS query with the SOA of the zone
  itself: it is a server of the zone, not of the parent.
* `dnssec_chain_ds_records{zone}`: the number of DS records at the parent, from
  the first parent server that answered. 0 means the zone is not anchored.
* `dnssec_chain_dnskey_records{server,zone}`: the number of DNSKEY records the
  server publishes.
* `dnssec_chain_ds_match{server,zone}`: 1 when a DS record at the parent matches
  a DNSKEY on the server by its digest, and that key signs the DNSKEY RRset with
  a signature that verifies and is valid now. A matching key tag alone does not
  count.
* `dnssec_chain_soa_signature_valid{server,zone}`: 1 when the SOA carries a
  signature from one of the server's DNSKEYs that verifies and is valid now.
* `dnssec_chain_earliest_rrsig_expiry{server,zone}`: the earliest expiration of
  the RRSIGs over the DNSKEY and SOA RRsets, in unixtime.

When a server does not answer, only `dnssec_chain_query_success` is reported for
it. When no parent server answers, `dnssec_chain_ds_records` and
`dnssec_chain_ds_match` are absent, so an outage at the parent does not look like
a broken chain. All servers are asked at the same time, so one that does not
answer cannot use up the `-timeout` for the others.

The exporter verifies signatures with
[miekg/dns](https://github.com/miekg/dns), which does not support every
algorithm. ED448 (algorithm 16) is an example. `dnssec_chain_ds_match` and
`dnssec_chain_soa_signature_valid` each check their own signatures. When no
signature of a check verifies and some use such an algorithm, the metric of
that check is absent, and the exporter logs a warning. For example, with an
ED448 KSK and an ECDSA ZSK, `dnssec_chain_ds_match` is absent, but
`dnssec_chain_soa_signature_valid` is still reported.

### Gauge: `dnssec_zone_record_resolves`

Does the record resolve using the specified DNSSEC enabled resolvers.

Labels:

* `resolver`
* `zone`
* `record`
* `type`

This metric is 1 only when a NOERROR answer contains the requested record
type at the configured name or its CNAME target, has the AD bit set, and
does not have the CD bit set. An empty authenticated answer, an answer with
only other types, or a CNAME chain without the requested type reports 0.
For ANY queries, any data RRset at the configured name counts; an RRSIG
alone does not.

An authoritative server does not validate, so it never sets the AD bit. This
metric stays 0 when you use an authoritative server as a resolver.

### Examples

    # HELP dnssec_zone_record_days_left Number of days the signature will be valid
    # TYPE dnssec_zone_record_days_left gauge
    dnssec_zone_record_days_left{record="@",type="SOA",zone="ietf.org"} 320.3333333333333
    dnssec_zone_record_days_left{record="@",type="SOA",zone="verisigninc.com"} 9.333333333333334
    # HELP dnssec_zone_record_resolves Does the record resolve using the specified DNSSEC enabled resolvers
    # TYPE dnssec_zone_record_resolves gauge
    dnssec_zone_record_resolves{record="@",resolver="1.1.1.1:53",type="SOA",zone="ietf.org"} 1
    dnssec_zone_record_resolves{record="@",resolver="1.1.1.1:53",type="SOA",zone="verisigninc.com"} 1
    dnssec_zone_record_resolves{record="@",resolver="8.8.8.8:53",type="SOA",zone="ietf.org"} 1
    dnssec_zone_record_resolves{record="@",resolver="8.8.8.8:53",type="SOA",zone="verisigninc.com"} 1
    # HELP dnssec_zone_record_earliest_rrsig_expiry Earliest expiring RRSIG covering the record on resolver in unixtime
    # TYPE dnssec_zone_record_earliest_rrsig_expiry gauge
    dnssec_zone_record_earliest_rrsig_expiry{record="@",resolver="1.1.1.1:53",type="SOA",zone="ietf.org"} 1.664872679e+09
    dnssec_zone_record_earliest_rrsig_expiry{record="@",resolver="1.1.1.1:53",type="SOA",zone="verisigninc.com"} 1.664778306e+09
    dnssec_zone_record_earliest_rrsig_expiry{record="@",resolver="8.8.8.8:53",type="SOA",zone="ietf.org"} 1.664872679e+09
    dnssec_zone_record_earliest_rrsig_expiry{record="@",resolver="8.8.8.8:53",type="SOA",zone="verisigninc.com"} 1.664778306e+09

## Configuration

Supply a configuration file path with `-config` (optionally, defaults to `/etc/dnssec-checks`). Uses [TOML](https://github.com/toml-lang/toml).

[Sample configuration file](config.sample)

The exporter rejects a setting that it does not know, and names it in the error.
A misspelled setting is therefore an error at start, not a record that is
silently not checked.

### Records

A `[[records]]` entry checks one record against the resolvers given with
`-resolvers`. Use this to see what the public internet sees. Write the record
name relative to its zone, such as `www` or `api.v2`, without a trailing dot.
Use `@` for the zone apex.

### Zones

A `[[zones]]` entry transfers a whole zone with AXFR and reports the record whose
signature expires first. Use this to find one expiring record among thousands,
which a per-record check cannot do.

    [[zones]]
      zone = "example.com"
      server = "ns1.example.com:53"
      key = "mysecretkey."

`server` is the server to transfer from. It defaults to the first `-resolvers`
entry. Give each zone its own server to check zones on your authoritative
servers and records on public resolvers in the same process.

`key` is optional. It names a `[[keys]]` entry that signs the transfer with TSIG.

### Chains

A `[[chains]]` entry follows the chain of trust of one zone: the DS records at
the parent, the DNSKEY RRset on each of the zone's servers, and the signatures
over the DNSKEY and SOA RRsets. Use this to catch a DS that points to a key the
zone no longer publishes. A validating resolver can keep answering with the AD
bit set from its cache until the cached records expire, so a check through a
resolver stays green in that case.

    [[chains]]
      zone = "example.com"
      parent_servers = ["a.gtld-servers.net:53", "b.gtld-servers.net:53"]
      servers = ["ns1.example.com:53", "ns2.example.com:53"]

`parent_servers` are the authoritative servers of the parent zone, where the DS
records live. `servers` are the authoritative servers of the zone itself. Both
need a port. The exporter checks every server in `servers` on its own, so one
server with an old key set shows up in the metrics.

The exporter trusts the DS answer of the parent servers you configure. It does
not validate the parent's own signatures.

### Keys

A `[[keys]]` entry holds a TSIG key. Get the secret from `tsig-keygen(1)`.

    [[keys]]
      name = "mysecretkey."
      algorithm = "hmac-sha256."
      secret = "mvgDxfYTSe8L+pp7h4r+PIeTc67YTPhGWZrhmIi2Rpo="

`algorithm` must be one of `hmac-sha1`, `hmac-sha224`, `hmac-sha256`,
`hmac-sha384` or `hmac-sha512`. HMAC-MD5 is not supported, because it is broken.
Key names and algorithms are case-insensitive. The secret must be valid base64.

The exporter never writes a secret to its log. The configuration file holds the
secret in clear text, so give it the same protection as a private key.

## Prometheus target

Supply a listen address with `-listen-address` (optional, defaults to `:9204`), and configure a Prometheus job:

    - job_name: "dnssec"
      scrape_interval: "1m"
      static_configs:
        - targets:
            - "server:9204"

## Prometheus alert

The real benefit is an alert when a signature is near expiration, or is no longer
valid. See this [sample alert definition](dnssec.rules).

The sample alerts use a `for` window of 15 minutes. A shorter window pages on a
single failed scrape, because a temporary resolver failure makes the metric
absent.

Expiration alerts calculate the remaining days from the Unix timestamps in
`dnssec_zone_record_earliest_rrsig_expiry` (per resolver or zone-transfer server)
and `dnssec_chain_earliest_rrsig_expiry` (per authoritative server). Both alerts
default to a threshold of 10 days. Some zones use much shorter signature
lifetimes, so choose a threshold that allows sufficient time to react without
alerting during normal signing cycles. To use a one-day threshold, for example,
change `/ 86400 < 10` to `/ 86400 < 1` in both expiration expressions. Fractional
days are also supported, such as `< 0.25` for six hours. Adjust the sample rules
as appropriate for your zones before deploying them.

`DNSSECRecordMissing` checks for the absence of all record, zone-transfer and
chain-check status metrics across all exporter targets, not for missing
individual records. `DNSSECExporterDown` alerts for each unreachable exporter
target in the sample `dnssec` scrape job. Change the `job="dnssec"` selector in
that rule if your scrape job has a different name.

Check the rules and run their unit tests with Prometheus's `promtool`:

    $ promtool check rules dnssec.rules
    $ promtool test rules dnssec.rules.test.yml

## Development

    $ make build
    $ make test
    $ make lint
    $ make docker

### Releases

[release-please](https://github.com/googleapis/release-please) reads the titles
of the merged pull requests, which must be
[conventional commits](https://www.conventionalcommits.org). It keeps a release
pull request with the next version and the changelog. The merge of that pull
request makes the tag and the GitHub release. The tag then starts the workflow
that publishes the image.

Before 1.0, a breaking change increases the second number and not the first one.
