# Changelog

## [0.2.0](https://github.com/chrj/prometheus-dnssec-exporter/compare/v0.1.0...v0.2.0) (2026-12-29)


### Features

* add build information, config check and zone count ([#45](https://github.com/chrj/prometheus-dnssec-exporter/issues/45)) (@Pablo-Loyola-Tantaruna) ([2cd74db](https://github.com/chrj/prometheus-dnssec-exporter/commit/2cd74db3df1c67a5b9b10e7fe902b7ccecde4417))


### Bug Fixes

* answer a scrape before Prometheus gives up on it ([#49](https://github.com/chrj/prometheus-dnssec-exporter/issues/49)) (@Henry-lge) ([d55ee5a](https://github.com/chrj/prometheus-dnssec-exporter/commit/d55ee5af90ff6a57fa0a16c5267ebe755f5c904e))
* cover DNSSEC exporter, resolver and chain alert failures ([#48](https://github.com/chrj/prometheus-dnssec-exporter/issues/48)) (@Pablo-Loyola-Tantaruna) ([029f5be](https://github.com/chrj/prometheus-dnssec-exporter/commit/029f5be91695ea3ae7568fe16fe2e230cb570926))
* honor context deadlines during AXFR transfers ([#43](https://github.com/chrj/prometheus-dnssec-exporter/issues/43)) (@Pablo-Loyola-Tantaruna) ([ab94073](https://github.com/chrj/prometheus-dnssec-exporter/commit/ab9407316f48995b91fb9284d09a343d5f09077e))
* limit concurrent DNS queries per server ([#51](https://github.com/chrj/prometheus-dnssec-exporter/issues/51)) (@Pablo-Loyola-Tantaruna) ([ce7654a](https://github.com/chrj/prometheus-dnssec-exporter/commit/ce7654a2ec44f39e31603d81807c07bd6cd18e69))
* require requested record type for DNSSEC resolve success ([#47](https://github.com/chrj/prometheus-dnssec-exporter/issues/47)) (@Pablo-Loyola-Tantaruna) ([197ad05](https://github.com/chrj/prometheus-dnssec-exporter/commit/197ad0543f05c573c05f8cc96c1b1be3ad84c1b9))
* validate DNSSEC configuration at startup ([#46](https://github.com/chrj/prometheus-dnssec-exporter/issues/46)) (@Pablo-Loyola-Tantaruna) ([0cbbd37](https://github.com/chrj/prometheus-dnssec-exporter/commit/0cbbd3750da30005cbc19d82b2f941ac7cfbcf15))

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
