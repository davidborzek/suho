# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/).

## [0.3.2](https://github.com/davidborzek/suho/compare/v0.3.1...v0.3.2) (2026-12-26)


### Bug Fixes

* **deps:** drop unmaintained chrono and patch advisories ([#45](https://github.com/davidborzek/suho/issues/45)) ([0a2ad33](https://github.com/davidborzek/suho/commit/0a2ad3359626ebf9ecc408e7ccc0248642df6ac7))
* **deps:** update dependencies to clear cargo-deny failures ([#53](https://github.com/davidborzek/suho/issues/53)) ([6331453](https://github.com/davidborzek/suho/commit/6331453f8f622c84ca9c83aa024e96f79f6a8642))
* **deps:** update rust crate nix to 0.32 ([#40](https://github.com/davidborzek/suho/issues/40)) ([96d3008](https://github.com/davidborzek/suho/commit/96d3008f899523e6a065817e77c94473efe594a3))
* **deps:** update rust crate prometheus-client to 0.26 ([#37](https://github.com/davidborzek/suho/issues/37)) ([bf4b15b](https://github.com/davidborzek/suho/commit/bf4b15b9d972fae56142558a26d94de2b4f37cc7))
* reconcile immediately on Docker events and retry failures ([#54](https://github.com/davidborzek/suho/issues/54)) ([41fbf6d](https://github.com/davidborzek/suho/commit/41fbf6df6e54a9488d20932eace73b5dfc96a7f1))

## [0.3.1](https://github.com/davidborzek/suho/compare/v0.3.0...v0.3.1) (2026-10-18)


### Bug Fixes

* **deps:** bump syn to 3.0.9 for bindgen 0.73 compat ([0f0ace0](https://github.com/davidborzek/suho/commit/0f0ace06ad583fa932c4d6ff35228a5020c5c340))
* **deps:** update rust crate etherparse to 0.21 ([#13](https://github.com/davidborzek/suho/issues/13)) ([df0a697](https://github.com/davidborzek/suho/commit/df0a697fe3df46eff398a13d2dfac83bcdd9f42c))
* **deps:** update rust crate prometheus-client to 0.25 ([#14](https://github.com/davidborzek/suho/issues/14)) ([ed5b9e3](https://github.com/davidborzek/suho/commit/ed5b9e3f84108ffd96aeba9988c6cf918b604ea1))
* **deps:** update rust crate rustables to v0.9.0 ([#23](https://github.com/davidborzek/suho/issues/23)) ([daf0a89](https://github.com/davidborzek/suho/commit/daf0a8996c667d17b9adc8287ecc4e9c7d98b3aa))
* renovate config casing (lockFileMaintenance) ([4ed3eff](https://github.com/davidborzek/suho/commit/4ed3eff8a00036761324589ea6eb495aec4522d1))
* replace unmaintained serde_yaml_ng with serde-saphyr ([8279c6d](https://github.com/davidborzek/suho/commit/8279c6deeed16b18ba650dbf0494c27b88fbcc00))

## [0.3.0](https://github.com/davidborzek/suho/compare/v0.2.0...v0.3.0) (2026-09-19)


### Features

* **policy:** explicit deny rules with per-rule flow-log opt-out ([#10](https://github.com/davidborzek/suho/issues/10)) ([ae7aa84](https://github.com/davidborzek/suho/commit/ae7aa843b0e986e0d258edd8095125acf29bc224)), closes [#7](https://github.com/davidborzek/suho/issues/7)


### Bug Fixes

* **nft:** force a large netlink send buffer to avoid EMSGSIZE ([#8](https://github.com/davidborzek/suho/issues/8)) ([0286cd4](https://github.com/davidborzek/suho/commit/0286cd433214142904e6d3cabc533e7ec6d73372))

## [0.2.0](https://github.com/davidborzek/suho/compare/v0.1.1...v0.2.0) (2026-08-16)


### Features

* **flowlog:** add event timestamp and per-flow dedup window ([8addac5](https://github.com/davidborzek/suho/commit/8addac50f5f9758e1026d2c6001ff9b4c73f707b))
* NFLOG-based flow log with pluggable sink ([#5](https://github.com/davidborzek/suho/issues/5)) ([97d0f31](https://github.com/davidborzek/suho/commit/97d0f31ce4ea9214b65b6ba1ce2054bf61e494d6))


### Bug Fixes

* **flowlog:** use nfnetlink subsystem 4 (ULOG) for NFLOG ([71245d3](https://github.com/davidborzek/suho/commit/71245d3ec0e1d64de0e443ea65d8365e93c086a3))


### Performance Improvements

* **flowlog:** cap NFLOG copy_range to 256 bytes (headers only) ([058c3c2](https://github.com/davidborzek/suho/commit/058c3c2b93d7f4d19a6d011250ea12afee73a71f))

## [0.1.1](https://github.com/davidborzek/suho/compare/v0.1.0...v0.1.1) (2026-08-16)


### Bug Fixes

* **nft:** force a large netlink receive buffer to avoid ENOBUFS ([#2](https://github.com/davidborzek/suho/issues/2)) ([41550c6](https://github.com/davidborzek/suho/commit/41550c60fcf5857fefbd60b23a3aa80351f2cc06))
## 0.1.0 (2026-07-22)

Initial release.

### Features

* Kubernetes-`NetworkPolicy`-style policy model: per-container
  `suho.networkpolicy.<name>` labels and label-selected globals in
  `policies/suho.yaml`, with `endpointSelector`, `policyTypes`, and additive
  ingress/egress rules.
* Peer matchers: `selector` (labels), `container` (Docker name), `network`
  (Docker network), and `cidr` with `ipBlock.except`. `container`/`network`/
  `selector` combine with AND within one peer (intersection).
* Port ranges (`"32000-32768/tcp"`) alongside single/all ports.
* **IPv6 dual-stack** enforcement (IPv4 and IPv6 side by side).
* nftables backend over netlink (no `nft` binary); stateless reconcile that
  atomically replaces suho's own `inet suho` table each run.
* Observability: opt-in Prometheus `/metrics` plus `/healthz` and `/readyz`
  (`SUHO_METRICS_ADDR`).
* Fail-closed startup: exit non-zero if the initial reconcile cannot establish
  enforcement.
* CLI subcommands: `suho schema` (JSON Schema), `suho validate` (offline policy
  check), and `suho status` (governed containers + resolved ruleset); plus
  `--help`, `--version`, and `--dry-run` on the daemon.
* Stateful enforcement: reply traffic of established/related connections is
  accepted up front, so bidirectional flows work even when both ends are
  isolated (Kubernetes-like conntrack semantics).
