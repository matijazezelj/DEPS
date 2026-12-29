# Dependencies in a Box (DEPS)

Self-hosted SBOM inventory, dependency history and local advisory correlation. **v0.1.0**. Run one Go application, PostgreSQL, VictoriaMetrics and Grafana with Docker Compose. No account, external vulnerability lookup, Docker socket or Kubernetes cluster is required.

[Quick start](#quick-start) · [API and CLI](docs/api.md) · [Architecture](docs/adr-001.md) · [Operations](docs/operations.md) · [Security](SECURITY.md) · [Verification](docs/verification.md)

![Software Inventory in Grafana](docs/evidence/inventory.png)

## Quick start

Use a non-root account on Linux or macOS with Docker Compose v2+, Make, Python 3.11+ and free loopback ports 18440 and 13440. From the repository root run

```sh
make setup
make up
curl -fsS http://127.0.0.1:18440/readyz
make import PROJECT=shop VERSION=one FILE=tests/one.json
make import PROJECT=shop VERSION=two FILE=tests/two.json
make projects
make diff PROJECT=shop FROM=one TO=two
make impact PACKAGE=paper
```

Open [Grafana](http://127.0.0.1:13440) as admin using GRAFANA_PASSWORD from the local .env file. Allow a few seconds for dashboard provisioning. Synthetic fixtures contain a cycle, an upgrade, a removed relationship and a licence change. For an isolated demo only, run make osv FILE=tests/osv.json then make impact CVE=CVE-2099-10001. This advisory is synthetic. The application starts with **no advisory dataset**. Empty findings do not establish safety.

For a real software inventory, install Syft and Go 1.27.5 locally. Run make sbom then make import PROJECT=deps VERSION=0.1.0 FILE=bin/deps.cdx.json. This scans the compiled application. Compose services have their own software and licences.

## Architecture

```mermaid
flowchart LR
  CI[CLI or CI] -->|SBOM| D[DEPS]
  V[VIB scan and export] -->|Optional SBOM and evidence| D
  A[Operator-selected OSV records] --> D
  D -->|Optional CVE batch| T[TIB]
  D --> P[(PostgreSQL)]
  M[(VictoriaMetrics)] -->|Scrape| D
  G[Grafana] -->|Read-only views| P
  G --> M
```

**Integration availability.** This is the standalone DEPS source distribution. Automatic VIB submission and XIB shared provisioning use separate sibling changes. The TIB client requires a compatible schema 1 endpoint. You can import exported files directly without those integrations.

An immutable document belongs to a release. Versions belong to package identities. Occurrences and edges belong to one document. Observations attach a source, host or cluster, timestamp and image evidence to that document. Scanning and runtime vulnerability closure remain VIB responsibilities. TIB owns KEV and EPSS feeds. CIB owns container compliance. XIB can provision a shared Grafana from reviewed local manifests.

The six dashboards cover [inventory](docs/evidence/inventory.png), [components](docs/evidence/explorer.png), [exposure](docs/evidence/exposure.png), [licences](docs/evidence/licenses.png), [changes](docs/evidence/changes.png) and [health](docs/evidence/health.png). Counts span stored snapshots, including superseded revisions. Use release filters in the API to scope investigations. A historical observation cannot tell you what is running now.

## Before deployment

Read [operations and recovery](docs/operations.md), [formats and matching](docs/model.md), [integrations](docs/integrations.md), [limitations](docs/verification.md) and [licensing](LICENSING.md). Use one instance per trust boundary. Keep the synthetic test suite away from live data. The local lab ran on ARM64 Docker Desktop with 3.824 GiB available to Docker. Budget storage for all snapshots and backups. Measurements are examples, not minimum requirements.
