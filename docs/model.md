# Input and data model

## Import contract

Send one UTF-8 JSON object. The parser accepts CycloneDX 1.4–1.7 JSON or SPDX 2.2/2.3 JSON with a nonempty component inventory. VIB's Trivy 0.70.0 produced CycloneDX 1.6 and SPDX 2.3 locally. Trivy 0.77.0 and Syft 1.57.2 also produced CycloneDX 1.7. This is a bounded extraction profile, not full standard schema validation. XML, archives, signed envelopes, SPDX 3, file-only SPDX, service-only BOMs and embedded vulnerability claims are outside the profile.

Defaults are 32 MiB, 100,000 components including the CycloneDX root, 300,000 relationships, 64 levels of JSON, two million aggregate array entries, two concurrent document submissions and 120 seconds. Depth, UTF-8 and duplicate keys are checked before typed decoding. The decoder may finish its bounded current operation after cancellation. Invalid or interrupted documents never update a previous snapshot. Dangling edges, missing versions, identifiers and unsupported identity data can leave gaps. Zero gaps is not a guarantee of completeness. Conflicting SPDX PURLs and duplicate JSON keys under case folding invalidate a submission. The original bytes remain private in PostgreSQL. Metadata includes document version or namespace, serial, generator records and generated time where present. Fields such as external URLs, download locations and source information are untrusted text.

```mermaid
erDiagram
  PROJECT ||--o{ RELEASE : has
  RELEASE ||--o{ DOCUMENT : revisions
  DOCUMENT ||--o{ OBSERVATION : evidence
  DOCUMENT ||--o{ OCCURRENCE : lists
  DOCUMENT ||--o{ EDGE : reports
  IDENTITY ||--o{ VERSION : versions
  VERSION ||--o{ OCCURRENCE : installed
  OCCURRENCE ||--o{ DECLARATION : licences
  VERSION ||--o{ AFFECTED : matches
  OCCURRENCE ||--o{ FINDING : exposures
  ADVISORY ||--o{ AFFECTED : supplies
```

A project can have a group name. Release labels are opaque. The key for retry is project, release and SHA-256 of exact bytes. Formatting, new serials or regenerated timestamps can create revisions. Same bytes under different releases are distinct snapshots. The highest revision is the default for a release comparison. Ordering in history and dashboards uses ingestion order. Build timestamps can be missing or supplied by an untrusted author. The coverage API uses the newest generation timestamp, capped at trusted ingestion time and falling back to it if missing, and the configured STALE_DAYS. Coverage flags future timestamps in future_dates and counts those snapshots as incomplete. The health dashboard shows a fixed 30-day window. Register expected projects to identify missing SBOMs.

## Identity and graph

Canonical PURL without version is the identity. Qualifiers, namespace and subpath remain significant. A separate version row holds the installed version. A missing, conflicting or unparseable PURL uses local:SHA256:document-ref. A missing ref uses a reserved ordinal. This is conservative and can produce additions/removals across builds for otherwise similar components. Never join these by name. Component type, supplier, publisher, scope, hashes, CPE and references are occurrence metadata. Unknown strings may be empty, absent dates/depth and unverified intelligence are null. SPDX NOASSERTION and NONE remain visible.

CycloneDX dependsOn and SPDX DEPENDS_ON or inverse DEPENDENCY_OF supply edges. Metadata component and document-described packages seed a breadth-first search. Root has depth 0, direct 1, transitive 2–64. Beyond the bound, unreachable and missing root cases are unknown. Nested package membership and CONTAINS do not create edges. A path is one shortest path of document refs, with input order breaking ties. Query edges with parent or child for immediate forward or reverse edges. Cycles do not expand indefinitely.

Diff compares identity sets, version sets, supplier values, hashes, licence expressions and outgoing target identities. For single Go and npm semantic versions, ordering may establish upgrade or downgrade. Multiple versions or unsupported orderings return version_changed. The exposure part uses currently active advisories on both snapshots. A removed vulnerable version can coexist with a vulnerable replacement. First/last observed times and releases describe imports. No result implies deployment remediation.

## Local advisories

The administrative OSV endpoint accepts an array of up to 10,000 selected records per request. Follow the [OSV schema](https://ossf.github.io/osv-schema/) and review the [per-source licences](https://google.github.io/osv.dev/data/) before downloading, caching or redistributing data. A full mirror would require updates, withdrawals, source-specific rights and much more storage. DEPS stores only submitted records. Selection and refresh are operator responsibilities. The service never sends package data to OSV. For a public single-record example, use the public ID directly and review the response before importing.

```sh
curl -fsS https://api.osv.dev/v1/vulns/GO-2022-0646 -o advisory.json
jq -s . advisory.json > records.json
make osv FILE=records.json
make vulnerabilities
```

A newer modified time supersedes the same source ID. Withdrawals remove active matches, retaining history. Alias chains collapse to one canonical ID preferring a CVE. Source bodies and timestamps remain in advisories. Findings and changes are recomputed from stored versions without new uploads. Severity is the highest recognized database_specific.severity string, otherwise UNKNOWN. Missing fix information does not mean no fix exists. Coverage is always partial. The integration status reports local import age and latest source modification separately. It cannot certify upstream freshness.

The matching profile supports explicit package versions for unqualified Go, npm, PyPI, RubyGems, Maven and crates.io PURLs. Go/npm also support ordered SEMVER or ECOSYSTEM events with introduced, fixed or last_affected and ordinary three-part semantic versions. No GIT, limit events, distribution range comparison, backport inference, CVSS vector conversion or package rename inference. Unsupported ranges, platforms and ecosystem-specific constraints need manual review. Qualified packages and source-specific ranges may be missed. Source restrictions beyond package and version are not evaluated. Treat results as candidates for triage. The coverage field in component results describes matcher capability, not database contents.

## Licence decisions

Set .secrets/server/policy.json to a JSON object mapping exact expressions to allowed, review, restricted or unknown. For example

```json
{"MIT":"allowed","MIT OR Apache-2.0":"allowed","LicenseRef-Internal":"review"}
```

Unmapped recognized SPDX expressions default to review. Missing, NONE, NOASSERTION and unrecognized values default to unknown. AND, OR and WITH are preserved and checked using go-spdx. Set a rule for the whole expression. Separate entries receive separate decisions. SPDX declared and concluded values are independent. Unqualified CycloneDX licence values are treated as declarations. Changes affect future snapshots. This is organisational triage, never a legal determination.
