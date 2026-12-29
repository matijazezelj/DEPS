# v0.1.1 assessment · 29 December 2026

The patch was tested on isolated ARM64 Docker Desktop installations. The [inventory](evidence/inventory-freshness.png) and [gap details](evidence/inventory-gaps.png) screenshots show the release binary alongside synthetic projects and a synthetic release catalogue.

* A separate agent held the first candidate because two npm scopes with the same package name led to the same Explorer search. The review also identified an inconsistent canonical identity length limit. A second agent verified the corrections at 81cbf1a and cleared the hold. Live browser checks followed both scoped package links and both kinds of gap link. CI checks the link template and filtered query results.
* Restoring a v0.1.0 backup and running make update retained all 13 gaps across seven documents. A clean v0.1.1 installation passed smoke tests and a backup restore with all 18 gaps across 15 documents. All 44 Grafana queries passed after restore and after a standalone Grafana restart.
* The changing-version benchmark reproduced a PostgreSQL shared memory failure at the previous 64 MiB container limit. Only the original release remained. With 256 MiB the second 100,000-component snapshot succeeded in 9.86 seconds. Across 222,089 occurrences, all 42 gaps reconciled across 29 documents and [44 dashboard queries](evidence/queries-v0.1.1.txt) took 4.476 seconds in one run. These figures describe a synthetic workload.
* Go race tests, vet, Staticcheck, gosec, govulncheck, Ruff, module checks, OpenAPI validation, secret scanning and an amd64 cross-build passed. Syft produced the [CycloneDX SBOM](evidence/deps-v0.1.1-linux-arm64.cdx.json) from the Linux ARM64 application binary, SHA-256 `7cf9c79ba79069b272de1f8eaa3ca30ea2b77991a92b27ca36f066d751c5bfb2`. Import reported four metadata gaps, including the differing Go standard library version strings `go1.27.5` and `1.27.5`. The inventory excludes the other service images.
* This patch retested standalone Grafana. The shared, external, VIB and TIB results below belong to v0.1.0. Catalogue ordering covers stable three-part Go and npm releases only. Back up before applying migration 7, which re-parses stored snapshots with gaps during startup. See [recovery](operations.md) and [catalogue management](api.md#release-catalogue).

# v0.1.0 assessment · 29 December 2026

**Single-instance source release.** The DEPS application works independently with its own PostgreSQL, VictoriaMetrics and Grafana. The integration demonstration used separate local sibling changes and controlled data. No production service was migrated. See [final verification output](evidence/release.txt), [reproduction steps](lab.md) and [ownership decision](adr-001.md).

## Local branches

| Checkout | Branch | Scope |
|---|---|---|
| DEPS | feat/deps-v0.1.0 | Original Go application, schema, operations, tests, UI and documentation |
| vib-deps | feat/deps-export | Based on VIB 4347813. Delivery 9462665 and Grafana opt-in b28af89, evidence and locking through 1781119 |
| tib-deps | feat/deps-grafana | Based on TIB 26a7712. Grafana opt-in 220f086. Fixture clock correction 4898f71. No enrichment API changes |
| xib-deps | feat/shared-grafana | Based on origin/master 1f20991. Offline composition 00946b0 and tests ba4a92c, typed removal guard fd72e8e |

The owner selected the existing matijazezelj/DEPS repository. The Go module uses that same path. Only DEPS is included in the release. Existing XIB, AIB and CAIB edits were preserved, as were the original VIB and TIB checkouts. No v0.4 VIB lifecycle branch was present in the local or remote heads inspected. VIB lifecycle alignment remains open.

## Release checks after independent review

The initial review of df9abba identified ten issues. Fixes at a70a983 and the sibling heads above cover token name collisions and concurrent revocation, ambiguous identities, runtime digest validation, CVE alias coverage, future dates, OSV status, separate KEV and EPSS provenance, typed Grafana resource removal, concurrent backups and delivery locking. A second agent verified all ten fixes and identified missing evidence labels in Component Explorer. A third agent cleared that hold at aef62bf. The follow-up at 7f8c68d also prevents duplicate panel rows when several advisories match one component. The live Grafana test expects exactly one build and one Kubernetes observation for the same host, image and timestamp.

[Release test output](evidence/release.txt) records the following checks on ARM64 Docker Desktop.

* A fresh Compose install applied six migrations. A separate restore matched 49 documents, 197 occurrences, 39 findings, four observations and the ordered hash checksum. The Grafana regression passed after restore. A separate concurrent backup test retained both archives.
* The live VIB scanner matched the Docker configuration ID and retried a queued submission after the API stopped. The lab supplied a replay of a real Alpine container through a restricted fixture. TIB enriched a secondary CVE alias, ignored a malformed ID, retained the earlier KEV timestamp through a partial feed and recovered. The EPSS source advanced independently. All 71 VIB, 90 TIB and four XIB tests passed. A clock-dependent TIB test initially failed and now uses the same fixed clock as its feed.
* PostgreSQL reported TLS 1.3 for both application and reporting roles with a dedicated lab CA and verify-full on the separate client stack. The final Grafana checks ran 42 standalone targets plus a targeted evidence assertion, then 139 shared targets across 16 dashboards with two live DEPS instances, VIB and TIB. Two reconciliations returned unchanged.
* The restored schema 5 load check exercised 1,000 synthetic local advisories, two simultaneous writers submitting 20 releases of 1,000 components and eight paced readers completing 320 requests. The run lasted 21.35 seconds. This short run cannot establish sustained capacity.
* Go race tests, vet, Staticcheck, gosec, govulncheck, Ruff, OpenAPI validation, history secret scanning and an amd64 cross-build passed. The [CycloneDX inventory](evidence/deps.cdx.json) covers the Linux ARM64 application binary extracted from the tested image and ingested back into DEPS. Its SHA-256 is 58a5254980df9663adf4c4a6eabc239cd757c47315c59a740c156d5325c80370. This inventory excludes separately pulled service images.

## Earlier development observations

| Check | Result and evidence |
|---|---|
| Standalone | Four services, fresh PostgreSQL 18, VictoriaMetrics v1.159.0 and Grafana 13.4.0. Repeated setup preserved generated secrets. [Acceptance](evidence/acceptance.txt) |
| Code and contracts | Go module verification, race tests, vet, Staticcheck v0.8.2, gosec v2.31.0, Ruff and OpenAPI validation [passed](evidence/checks.txt). Go unit coverage excludes black-box HTTP tests. [69 VIB and 90 TIB tests](evidence/siblings.txt) passed. |
| SBOM and diff | Trivy CycloneDX, Syft SPDX, real local Go dependency change and [compiled container binary SBOM](evidence/deps.cdx.json) imported. [x/time upgrade](evidence/project.txt) plus conservative churn in unmatched roots. Scope denial, revocation, cycle, concurrent duplicates, pagination and invalid rollback passed. [Oversize, registration and withdrawals](evidence/updates.txt). |
| VIB | Ran the VIB scanner on one Alpine image. Initial replay lacked history, triggering VIB's existing registry fallback for the same digest. After completing history replay, local Docker export succeeded. With DEPS stopped, scanning continued, one file queued and repeated delivery reused the same document. [Upload and automatic retry logs](evidence/vib.txt). |
| Intelligence | [GO-2022-0646](https://osv.dev/vulnerability/GO-2022-0646) matched a controlled Go package version. Two synthetic alias records yielded one CVE per occurrence. Synthetic TIB feeds changed KEV without a new upload or scan. Outage returned 503, kept known KEV and EPSS and allowed a new SPDX import. Recovery cleared staleness. [Evidence](evidence/intelligence.txt) and [retest](evidence/acceptance.txt). |
| Shared Grafana | XIB generated ten dashboards and four data sources. [Composer tests](evidence/composer.txt) covered multiple registrations, outage, duplicate and UID conflicts, removal refusal, rollback and repeated reconciliation. A separate [Grafana API install](evidence/external.txt) preserved one manual dashboard and rejected a second install. Tested with a short-lived organisation-admin service account in a disposable OSS instance. |
| Dashboard queries | [Grafana query API](evidence/queries.txt) executed 42 standalone targets, 96 shared and 96 external with default filters. These include real SQL and PromQL responses, even where an unavailable series or no matching rows returned empty frames. Counts are target executions, not a guarantee of query semantics for every variable combination. |
| Recovery | [Restart and restore](evidence/restart.txt) preserved the tested inventory. Source and target had 24 documents, 168 occurrences, ten findings, schema 4 and matching ordered document-hash checksums at backup time. [Earlier restore](evidence/restore.txt) also matched. A [migration rehearsal](evidence/migration.txt) reapplied migration 4 on the restored copy and rejected simulated schema 999. Reporter read inventory and was denied documents, audit and inventory writes. |
| External services | An [application-only Compose project](evidence/external-services.txt) connected to a separate restored database. Uninstall preserved that PostgreSQL and VictoriaMetrics. Separate Grafana instances queried the lab data sources. Production TLS, managed databases and network topologies remain unverified. |
| Architectures | [Pinned image manifests and cross-build](evidence/architectures.txt) covered Linux amd64 and arm64. Only ARM64 ran the full demo. |

## Screenshots

[In-a-Box Overview](evidence/overview.png) · [Software Inventory](evidence/inventory.png) · [Component Explorer](evidence/explorer.png) · [Vulnerability Exposure](evidence/exposure.png) · [Licence Inventory](evidence/licenses.png) · [Supply Chain Changes](evidence/changes.png) · [Platform Health](evidence/health.png) · [VIB](evidence/vib.png) · [TIB](evidence/tib.png)

Captured in the provisioned shared Grafana during development, before subsequent test imports and the evidence column corrections. Results reflect the dataset at capture time. TIB's optional VIB correlation was disabled. The VIB, TIB and DEPS totals must not be added together.

## Measured performance

[Final benchmark](evidence/cgroups.txt) on fresh PostgreSQL volumes. Each cell represents one measured HTTP request for a generated CycloneDX star graph, including the root. These are wall times, not percentiles or load-test guarantees. Other isolated services were running on the same laptop.

| Components | First import | Duplicate | Second release |
|---:|---:|---:|---:|
| 1,000 | 0.1251 s | 0.0062 s | 0.1044 s |
| 10,000 | 0.8877 s | 0.0360 s | 0.9478 s |
| 100,000 | 11.7973 s | 0.4215 s | 14.3028 s |

The [first run](evidence/benchmark.txt) and [warm rerun](evidence/benchmark-repeat.txt) hid a planner issue. A subsequent fresh database hit the [120-second timeout](evidence/timeout.txt) on its second 100,000-item release. Import failed without publishing a partial snapshot. The query plan underestimated the number of recently inserted rows and used nested loops that rescanned edges or child rows. The final implementation combines the three input streams before aggregation and explicitly updates PostgreSQL statistics on large imports. The 10k second release fell from 7.77 s to 0.95 s. The second 100k release completed in 14.30 s.

Startup with cached layers took 3.975 s to Compose wait in the first run. PostgreSQL grew from 8,795,839 bytes to 99,776,191 after 122,000 occurrences in that run. Final database size was 151,320,255 bytes for 222,000 occurrences. The larger run returned an empty diff for identical releases and [42 queries in 3.047 s](evidence/large-queries.txt). At the final small-lab check, 42 standalone targets took 0.844 s, 96 shared took 1.999 s and 96 external took 6.291 s. This compares different workloads under varying contention. It does not quantify savings from replacing three equivalent Grafanas.

At 100,000 components, one root path took 6.8 ms and a reverse edge lookup 2.0 ms. A local two-record OSV refresh took 319.8 ms, CVE impact 32 ms and small-lab TIB refreshes 5.7–12.9 ms. [VictoriaMetrics cardinality](evidence/cardinality.json) was 15 series for one target, including eight DEPS metrics and seven scrape metrics.

[Resource samples](evidence/resources.txt) show roughly 9.5 MiB for the idle application, 60 MiB PostgreSQL, 123 MiB VictoriaMetrics, 372 MiB standalone Grafana and 289 MiB shared Grafana at different uptimes. During the final benchmark, cgroup memory.peak reached 234.7 MiB for DEPS and 346.6 MiB for PostgreSQL, including cache. CPU accounting increased by 3.38 and 28.19 CPU seconds respectively. The counters include two small measurement processes. These figures are for a single synthetic workload. Docker reported a local 11.2 MB application image, 310 MB PostgreSQL, 35.9 MB VictoriaMetrics and 1.38 GB Grafana. No minimum hardware guarantee.

## Supported scope and residual limits

* **Runtime evidence** comes from individual observations. No v0.4 VIB lifecycle branch was available for alignment. The project makes no claim of current deployment, tag immutability or remediation. VIB auto-delivery and XIB shared provisioning remain separate local work.
* **Scale and coverage** are limited to one app replica, synchronous imports, serialized writes and full local re-evaluation. There is no full schema validator, OSV mirror, distribution backport matching, universal ordering or legal interpretation. See the [matching profile](model.md).
* **Unverified environments** include real Kubernetes, multi-host VIB, managed database services, enterprise Grafana permissions, partial provisioning failure recovery at every step and sustained production loads. The local demonstration used ARM64. Refer to the tagged commit’s CI for the hosted Linux check.
* **Operations** use file generation for shared upgrades. The external API installer is create-only and refuses collisions. Backups preserve inventory and source configuration. Back up historical VictoriaMetrics samples and Grafana’s own database separately.
* **Deployment decisions** include approved advisory sources and their terms, refresh frequency, retention, private connectivity and viewer trust boundaries. Agent reviews and scanners cannot certify security. No independent human audit was conducted.
