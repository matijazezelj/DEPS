# Changelog

## v0.1.0 · 2026-12-29

Initial source release for a single DEPS application instance.

- Import bounded CycloneDX and SPDX JSON documents with scoped credentials, immutable revisions and transactional publication.
- Inspect project history, package versions, dependency paths, reverse edges, licence decisions and release differences.
- Match operator-selected local OSV records. Optionally enrich CVE aliases using the TIB schema 1 batch API with separate KEV and EPSS provenance.
- Explore reports in six Grafana dashboards, the HTTP API and the CLI. Keep build and runtime evidence distinct.
- Deploy with Docker Compose and back up or restore local PostgreSQL inventories. The initial release applies migrations 1–6.

VIB auto-submission and the XIB shared composer require separate sibling changes. No advisory dataset or container image is distributed in this release. Review [coverage](docs/model.md), [security](SECURITY.md) and [verification](docs/verification.md) before deployment.
