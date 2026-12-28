# Changelog

## 0.1.0 (2026-12-28)


### Features

* [8] monitor whole zones with AXFR and TSIG ([#17](https://github.com/chrj/prometheus-dnssec-exporter/issues/17)) ([3f6bc2a](https://github.com/chrj/prometheus-dnssec-exporter/commit/3f6bc2a26056b94e8305e5c356975881435add3e))
* add a container image and releases with release-please ([#34](https://github.com/chrj/prometheus-dnssec-exporter/issues/34)) ([65bda42](https://github.com/chrj/prometheus-dnssec-exporter/commit/65bda42618c6644989dc2e8480d9701c52d64908))
* add a resolver-independent DNSSEC chain check ([#28](https://github.com/chrj/prometheus-dnssec-exporter/issues/28)) ([04619cd](https://github.com/chrj/prometheus-dnssec-exporter/commit/04619cd25ca746e4cbd58d2db441ac46bdf15796))


### Bug Fixes

* [1] [12] modernize the exporter and correct the signature metrics ([#14](https://github.com/chrj/prometheus-dnssec-exporter/issues/14)) ([282152a](https://github.com/chrj/prometheus-dnssec-exporter/commit/282152a5544798b4b9715614a089a7bf892f367a))
* build with Go 1.27.3 for GO-2026-6809 ([#23](https://github.com/chrj/prometheus-dnssec-exporter/issues/23)) ([54545f0](https://github.com/chrj/prometheus-dnssec-exporter/commit/54545f0e5a2ed1331926f2f23ad65c3c6d857019))
* build with Go 1.27.4 for GO-2026-6859 ([#26](https://github.com/chrj/prometheus-dnssec-exporter/issues/26)) ([97d19c4](https://github.com/chrj/prometheus-dnssec-exporter/commit/97d19c4bfad256d899eddfa0a8b69bc98dad7f3e))
* build with Go 1.27.5 ([#30](https://github.com/chrj/prometheus-dnssec-exporter/issues/30)) ([19fefd9](https://github.com/chrj/prometheus-dnssec-exporter/commit/19fefd9bbf9e1cd0cd186873c2906377ce7ffb09))
* bump the Go toolchain to 1.27.2 ([#21](https://github.com/chrj/prometheus-dnssec-exporter/issues/21)) ([bb08f2a](https://github.com/chrj/prometheus-dnssec-exporter/commit/bb08f2a386b89453aad018c58981116d29d9c549))
* **security:** bump golang.org/x/net to v0.62.0 ([#27](https://github.com/chrj/prometheus-dnssec-exporter/issues/27)) ([e7e1b53](https://github.com/chrj/prometheus-dnssec-exporter/commit/e7e1b538eb6840b29816dcc8a1c6b3f1d7c33d1c))
* **security:** bump the Go toolchain to 1.27.0 ([#20](https://github.com/chrj/prometheus-dnssec-exporter/issues/20)) ([9da02ae](https://github.com/chrj/prometheus-dnssec-exporter/commit/9da02ae959c5f7098c775968d5f835ac4c449bf0))
* two extra edge cases in the chain check ([#32](https://github.com/chrj/prometheus-dnssec-exporter/issues/32)) ([8f82841](https://github.com/chrj/prometheus-dnssec-exporter/commit/8f828418b3b5357ad3a73a51b685be9ea92bc694))
