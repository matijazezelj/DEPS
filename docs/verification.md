# v0.1.0 assessment · 29 December 2026

**Development candidate. Hold release.** These are local observations from isolated Compose projects on ARM64 Docker Desktop, with synthetic tokens, controlled feed data and one public OSV record. No public repository, branch push, image publish, release or live migration was performed. [Reproduction steps](lab.md) and [ownership decision](adr-001.md).

## Local branches

| Checkout | Branch | Scope |
|---|---|---|
| DEPS | feat/deps-v0.1.0 | Original Go application, schema, operations, tests, UI and documentation |
| vib-deps | feat/deps-export | Based on VIB 4347813. Delivery 9462665 and Grafana opt-in b28af89 |
| tib-deps | feat/deps-grafana | Based on TIB 26a7712. Grafana opt-in 220f086. No enrichment API changes |
| xib-deps | feat/shared-grafana | Based on origin/master 1f20991. Offline composition 00946b0 and tests ba4a92c |

Repository module name is deps-in-a-box. The provided checkout and origin are named DEPS. No remote rename was attempted. Existing XIB, AIB and CAIB edits were preserved, as were the original VIB and TIB checkouts. No v0.4 VIB lifecycle branch was present in the local or remote heads inspected. VIB lifecycle alignment remains open.

## Observed results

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

Captured in the provisioned shared Grafana before subsequent test imports. Results reflect the dataset at capture time. TIB's optional VIB correlation was disabled. The VIB, TIB and DEPS totals must not be added together.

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

## Review and remaining gates

A separate automated review and manual failure-path pass found unchecked job recovery, response writes and collector state errors, a bind-mount initialization issue and a token propagation race in the smoke harness. Corrected and retested. The local offline Trivy module scan listed ten dependency licences and zero reported vulnerabilities with a 25 December database. It cannot certify current security or all image layers. A different human or agent has not independently approved this code.

* **Blocked by missing source** — reconcile runtime event and prioritisation semantics with the actual VIB lifecycle implementation when available. Runtime observations are point-in-time evidence. No claim of current deployment, tag immutability or remediation is made.
* **Implemented with limits** — one app replica, synchronous imports, global write serialization and full local re-evaluation. Large advisory collections and concurrent imports need sustained profiling. No full schema validation, full OSV mirror, distro backport matching, universal version ordering or legal interpretation. See [model](model.md).
* **Unverified** — full AMD64 runtime, real Kubernetes and multi-host VIB, enterprise permissions, external database TLS, live hosted CI, recovery after every possible partial provisioning failure, sustained throughput, long-term data growth and performance under many simultaneous readers. Multiple same-product instances were exercised in composer tests, not separate live product installations.
* **Deferred** — a shared API upgrade or unattended rollback path, live migrations and changes to other products. Use file generation for upgrades. API installation refuses collisions. Backups preserve the inventory and source configuration. Historical VictoriaMetrics samples and Grafana's own database require separate operator backups.
* **Owner decisions** — confirm repository naming, MIT attribution and redistributable notices, approved advisory sources and refresh expectations, retention requirements and the shared Grafana trust boundary. Obtain a separate reviewer and rerun the gates before tagging.
