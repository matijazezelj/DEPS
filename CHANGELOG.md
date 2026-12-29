# Changelog

## Unreleased

- Add an explicit [PostgreSQL 18 to 19 migration](docs/operations.md#postgresql-18-to-19) for local Compose installations. Verify the restored inventory before switching and retain the original cluster for recovery.

## v0.1.1 · 2026-12-29

- Reconcile all dependency depths with the inventory total. Link project and import gap counts to individual reasons.
- Compare the latest imports with an optional offline Go and npm release catalogue. Show higher versions observed in other SBOMs separately. Migration 7 adds reporting views and reconstructs gap details.
- Keep exact package identity when opening Component Explorer, including packages that share a display name.
- Wait for standalone Grafana's health endpoint during Compose startup. Raise the PostgreSQL shared memory limit to 256 MiB for large version changes.

## v0.1.0 · 2026-12-29

Initial source release for a single DEPS application instance.

- Import bounded CycloneDX and SPDX JSON documents with scoped credentials, immutable revisions and transactional publication.
- Inspect project history, package versions, dependency paths, reverse edges, licence decisions and release differences.
- Match operator-selected local OSV records. Optionally enrich CVE aliases using the TIB schema 1 batch API with separate KEV and EPSS provenance.
- Explore reports in six Grafana dashboards, the HTTP API and the CLI. Keep build and runtime evidence distinct.
- Deploy with Docker Compose and back up or restore local PostgreSQL inventories. The initial release applies migrations 1–6.

VIB auto-submission and the XIB shared composer require separate sibling changes. No advisory dataset or container image is distributed in this release. Review [coverage](docs/model.md), [security](SECURITY.md) and [verification](docs/verification.md) before deployment.
