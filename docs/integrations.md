# Integrations

## CI and local files

Issue a token with python3 scripts/setup.py issue shopci upload:shop. Store only its value in your CI secret manager or provide the protected file to a trusted runner. Rotate by issuing the same name and updating the runner. Do not trust unreviewed forks with secrets. See [GitHub Actions](examples/github.yml) and [GitLab CI](examples/gitlab.yml). These examples assume a private runner with reviewed, pinned scanner binaries. No administrative token or external account is needed by DEPS.

For generic CI with the CLI installed, set DEPS_URL to the trusted HTTPS base URL and DEPS_TOKEN_FILE to a protected file path. For example

```sh
trivy fs --format cyclonedx --output /tmp/shop.cdx.json .
make import PROJECT=shop VERSION="$BUILD_SHA" FILE=/tmp/shop.cdx.json
syft dir:. -o spdx-json=/tmp/shop.spdx.json
```

Use either output as the input file. Uploading both for one release creates distinct revisions. Builds never imply live deployments. Use scanner-specific privacy settings for offline operation. The API does no URL retrieval from SBOM fields.

## VIB

This capability was verified with the separate local VIB export changes. They are outside the DEPS source release. Configure SBOM_FORMAT=cyclonedx or spdx-json. Set DEPS_ENABLED=true, DEPS_URL to the trusted app endpoint, DEPS_TOKEN_FILE to a host file, and DEPS_SOURCE, DEPS_PROJECT_PREFIX and DEPS_ENVIRONMENT to deployment-specific values. Default timeout is 30 seconds. Include docker-compose.deps.yml with VIB's original Compose file to mount the secret. Use trusted connectivity and a project-specific upload token matching prefix plus repository. Configure each scanner for the repositories it may submit. Multiple unrelated repositories currently need separate upload credentials or a trusted administrative bridge. Never supply an admin token to CI.

VIB first completes its existing atomic export. The delivery worker reuses the bytes, preferring repository digest and falling back to image configuration ID. Tags, host or cluster, observed time and platform are evidence. Additional images are builds. Delivery is optional, with a persistent .deps directory on the SBOM volume. Docker delivery compares the observed configuration ID to the scanned ID. Kubernetes delivery checks the observed digest reference against the scan. Mismatches and mutable tag fallbacks are build evidence only. The queue uses separate local file locks for writers and delivery. It is capped at 64 entries and 256 MiB. A full queue logs a dropped submission. Monitor VIB logs and protect the volume. Rejected 4xx uploads require operator attention. DEPS receives reports of observations, not live container heartbeats. No automated runtime closure is implemented.

## TIB

Point TIB_URL at the trusted collector base and put the matching API token in .secrets/server/tib.token. Recreate DEPS with make up. The collector branch serving schema 1 accepts POST /api/v1/enrich with a cves array. No changes were needed to that interface. DEPS sends only relevant CVE IDs in batches of 1,000. Run make refresh after new advisories or finding changes. A background refresh also runs at startup and hourly. No SBOM re-upload is needed.

KEV, ransomware association, CISA dates, guidance, EPSS, percentile and TIB snapshot information are correlated across every valid CVE alias. The findings and impact reports accept any member of cves. One row represents a canonical match. A known KEV positive wins, prioritising a known ransomware association. The highest available EPSS score wins independently. kev_cve and epss_cve identify their sources. Findings retain separate checked times and snapshot IDs for each feed. A mixed result has no common snapshot. A batch that crosses a snapshot change fails and can be retried. A complete fresh negative can supersede an earlier positive. Missing or partial responses can retain prior evidence with stale flags. Numeric zero is reserved for an actual score. On outage, refresh reports 503 while ingestion, inventory and local advisory matching continue. Review per-feed metadata in make integration-status. A successful refresh of stale feeds is still partial. Cached intelligence older than two hours is flagged. The queue orders known exploitation ahead of other records then EPSS descending, with nulls last. No competing risk score or VIB runtime lifecycle is inferred.

## Shared Grafana

The separate XIB composer and its shared/README.md are outside the DEPS source release. When available, use that composer with the included manifest. Supply local reviewed manifests using instances.json. Run make discover, make validate and make plan from XIB before make apply. File generation is offline. Optional PROBE=yes requests only configured endpoints. Use make reconcile to check idempotency. Choose one trust environment per configuration. File rollback uses make rollback CONFIRM=yes. External API installation needs GRAFANA_URL, a short-lived GRAFANA_TOKEN_FILE and make install-grafana CONFIRM=yes. Existing names or UIDs abort creation. API writes are not atomic. After partial failure compare live resources against the plan before any manual cleanup. No automatic pruning or silent adoption of existing dashboards.

The provisioned [overview](evidence/overview.png) links to the product dashboards. VIB counts observations, TIB provides feed state and DEPS counts inventory matches. Do not sum those counts. The overview is generated from registrations and last observations. Use explicit health checks to establish current availability.
