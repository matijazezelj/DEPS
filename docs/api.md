# API and operator commands

See [OpenAPI](../openapi.yaml). GET /healthz, /readyz and /metrics are unauthenticated on the private listener. Everything under /api/v1/ requires Authorization with the Bearer scheme. POST endpoints are synchronous. Use application/json with raw SBOM bytes, never multipart or a fetch URL. A successful response includes job, document, revision and duplicate. X-Import-ID identifies a started attempt even if parsing fails. Use GET /api/v1/imports?id=1 to inspect it. After a network interruption, retry identical bytes with the same project and release.

```sh
python3 scripts/setup.py issue shopci upload:shop
DEPS_TOKEN_FILE=.secrets/shopci.token make import PROJECT=shop VERSION=build-1 FILE=tests/one.json
make register PROJECT=future GROUP_NAME=platform
make coverage
make releases PROJECT=shop
make documents PROJECT=shop
make components PROJECT=shop VERSION=build-1 LIMIT=50 OFFSET=0
make history IDENTITY=pkg:npm/paper
make paths PROJECT=shop PACKAGE=ink
make edges DOCUMENT=1 CHILD=a
make licenses POLICY=review PROJECT=shop
make findings KEV=true
make impact PACKAGE=paper INSTALLED=1.0.0
make impact CVE=CVE-2099-10001 JSON=true
make diff PROJECT=shop FROM=one TO=two
make integration-status
python3 scripts/setup.py revoke shopci
```

Each GET report is /api/v1/ followed by the command name. Read tokens see inventory across projects. Upload tokens can only POST /api/v1/sboms for their exact project. Admin adds POST projects, osv and refresh plus PUT catalogue. Token names are 1–63 lowercase ASCII letters, digits or underscores and start with a letter. Registry changes use POSIX file locking. Repeat issue with the same token name to rotate. Revocation removes the verifier and the local token. The app reloads verifiers per request. Allow bind mount synchronization before checking a change. Use DEPS_URL and DEPS_TOKEN_FILE with python3 scripts/deps.py or make for a remote instance. Local defaults select reader for GET and admin for POST and PUT. Keep the admin file off CI hosts.

| GET report | Result |
|---|---|
| projects, coverage | Registered groups, import coverage and missing or stale projects |
| releases, documents | Revisions, format, gaps and document identity. Documents adds generator metadata |
| components, details | Occurrences and matching capability. Details adds hashes and references |
| paths, edges | Root path or individual graph edges |
| history | Identity/version use across projects and releases |
| observations | Source, environment, host, image, platform and observation time |
| licenses | Declared, concluded and missing licences with policy |
| changes, exposure-changes | Adjacent inventory imports and current advisory differences |
| diff | Arbitrary two releases of one project. Use from_revision and to_revision for specific revisions |
| vulnerabilities, findings, finding-history | Advisory IDs and aliases, matched occurrences and transitions |
| impact | Components with optional observations, path and findings |
| integration-status, imports | Collector freshness, failures and job records |

GET returns JSON arrays. Use exact filters listed in OpenAPI. The default limit is 100, maximum 500, offset starts at 0. Results are limited to 8 MiB. Pagination can shift during writes. Use the document ID for a stable snapshot. Use lowercase true for kev. Unknown parameters outside the filter list are ignored. Unknown fields in a supported filter can return 400. A project upload without evidence is a build. Optional observation fields are source, environment, host, image, platform, observed (RFC 3339) and kind (build, docker or kubernetes). Runtime evidence requires a sha256 digest release, source, image and host or cluster. Evidence is supplied by the uploader and must be corroborated.

Errors include 400 invalid parameters, 401 missing or revoked token, 403 scope denied, 404 unknown report or snapshot, 413 too large or interrupted, 422 invalid document or unsupported version, 429 global API budget or busy writers, and 503 storage, timeout or integration failure. Back off and retry transient failures with bounded attempts. The global budget is 30 requests per second with burst 60. The operational endpoints have no project or component labels.

## Release catalogue

Prepare a JSON file from your trusted release source. This example uses synthetic packages.

```json
{
  "as_of": "2026-01-01T00:00:00Z",
  "versions": ["pkg:npm/paper@1.10.0", "pkg:golang/example.org/tool@v2.0.0"]
}
```

Run `make catalogue FILE=releases.json CONFIRM=yes` with an admin token or send the file to `PUT /api/v1/catalogue`. Each successful request **replaces the full catalogue**, including removal of omitted entries. Supply a nonempty array of versioned PURLs with one stable three-part Go or npm release per identity. Qualifiers and subpaths must match. Both the input PURL and the canonical identity must fit in 1,024 bytes. Select a component in Dependency freshness to open Explorer filtered by that exact identity, including its scope. Use an RFC 3339 timestamp no later than the server clock. Older snapshots (409) and invalid files (422) leave the existing catalogue intact. Upload size and component limits apply. DEPS never queries registries.

In Software Inventory, **Newer available** shows a higher catalogue version and **Catalogue date** gives its vintage. “No newer listed” applies only to that snapshot. Unlisted packages are unknown. Missing installed versions and unsupported comparisons are labelled separately. Prereleases and distribution versions are excluded from ordering. Build metadata has no precedence.

**Seen elsewhere** shows the highest stable version in any other stored SBOM if it exceeds the installed version. This includes earlier imports of the same project. An observation alone never establishes availability. **Versions** and **Projects** appear when multiple known version strings occur across multiple projects' latest imports. These two counts remain global when you filter by project. **Unknown** in the licence column means at least one occurrence has missing licence data or a declaration classified as unknown by policy.
