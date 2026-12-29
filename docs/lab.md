# Reproduce the isolated checks

Use a fresh disposable checkout on a test Docker context with no live services. Keep credentials and fixtures separate from real installations. Run from DEPS with reviewed sibling worktrees named vib-deps, tib-deps and xib-deps. Have jq, requests, Syft, Trivy and the Go toolchain available. Use a private Docker context with free loopback ports. The scanner overlay expects a locally built VIB scanner base tagged vib-scanner:latest with the v0.3.0 pinned tools and a populated, reviewed Trivy database. Check its provenance before use. It copies in the branch's Python files without accessing the host socket.

```sh
export COMPOSE_PROJECT_NAME=depslab29
make setup
make up
make test
ISOLATED=yes make smoke
make sbom
make import FILE=bin/deps.cdx.json PROJECT=deps VERSION=0.1.1
make import FILE=tests/one.json PROJECT=shop VERSION=one
make import FILE=tests/two.json PROJECT=shop VERSION=two
make diff PROJECT=shop FROM=one TO=two
make osv FILE=tests/osv.json
CHECK_EVIDENCE=yes python3 tests/grafana.py
```

The smoke suite inserts synthetic advisories and replaces the full release catalogue with a fixture. The Grafana checks verify totals, the gap breakdown and the distinction between catalogue and observed versions. For a real module comparison copy go.mod to a disposable directory, generate a CycloneDX file with trivy fs --offline-scan --skip-db-update --scanners vuln -f cyclonedx against the copy, change the x/time version in the copy and regenerate. Import the two files as different releases and compare. The recorded test used v0.15.0 then v0.16.0.

## Scanner and intelligence

In the same disposable directory with a fresh .lab folder, use one local Alpine test container. The HTTP fixture replays Docker metadata for that one container and serves its actual saved image. The fixture does not need socket access. Ensure the local alpine:3.18.0 tag points to the pinned digest in tests/lab.yaml. The sample is deliberately old. Keep it isolated.

```sh
umask 077
mkdir -p .lab/fixture .lab/sboms
python3 scripts/setup.py issue scanner upload:alpine
openssl rand -hex 32 >.secrets/server/tib.token
export LAB_TOKEN="$(cat .secrets/server/tib.token)"
export TIB_URL=http://tib:8080
lab_compose() { docker compose -f compose.yaml -f tests/lab.yaml "$@"; }
lab_compose up -d sample fixture vib-vm tib-vm
docker inspect "$(lab_compose ps -q sample)" >.lab/fixture/container.json
docker image inspect alpine:3.18.0 >.lab/fixture/image.json
docker history --no-trunc --format '{{json .}}' alpine:3.18.0 |
  jq -s 'map({Id:.ID,CreatedBy:.CreatedBy,Tags:[],Size:0,Created:0,Comment:.Comment})' >.lab/fixture/history.json
docker save alpine:3.18.0 >.lab/fixture/alpine.tar
lab_compose up -d --build vib
lab_compose logs vib
make observations
lab_compose up -d --build tib deps
```

Wait for TIB's first successful sync in the collector log. Check make refresh and make findings PROJECT=shop JSON=true. Verify EPSS 0.87 and KEV false for the synthetic CVE. Run touch .lab/fixture/updated and lab_compose restart tib. Wait for publication then repeat the refresh. Expect KEV true on the same document. Run TEST_TIB=yes ISOLATED=yes make smoke to check secondary CVE enrichment. Create .lab/fixture/partial, restart tib, wait for the next publication, then run make refresh. For CVE-2099-10001 the stale KEV positive should retain its earlier kev_checked and kev_snapshot while epss_checked advances. Remove the partial marker and repeat the restart and refresh to restore completeness. Stop tib, observe a 503 from refresh and confirm retained stale data. Restart tib, refresh and check freshness. Stop deps, restart vib, confirm pending files under .lab/sboms/.deps then restart deps. Check the VIB retry log after one minute. Never connect this test feed to production.

Use XIB shared/README.md and the sample registration. Supply DEPS PostgreSQL and metrics hostnames postgres and metrics, plus vib-vm and tib-vm on the disposable network. Set the report password and a generated Grafana admin password through the separate environment file. Point GRAFANA at the loopback shared server and run tests/grafana.py with MIN_BOARDS=10 using the lab admin password. Run the composer tests and reconcile twice. Test make backup and the isolated restore in [operations](operations.md). Stop the shared Grafana before removing the lab network.

## Scale check

Run ISOLATED=yes API_PORT=18442 python3 tests/benchmark.py against a separate empty disposable stack on that port. It creates star graphs, uploads repeat documents and changes dependency versions from 1.0.0 to 1.10.0 in the second release. Use docker stats, pg_database_size and VictoriaMetrics /api/v1/label/__name__/values on the test network for samples. Timing is wall-clock at the HTTP client. Keep benchmarking separate from the demonstration inventory. Only explicitly discard volumes after verifying the project names and that the data is disposable.

## PostgreSQL major upgrade

In the disposable checkout after `make setup`, install the same Python requests dependency used in CI. Run `ISOLATED=yes bash tests/migrate-postgres.sh`. The test uses a random Compose project, ports 18449 and 13449 by default, and the checkout's test credentials. It removes its own volumes on exit. Use a dedicated checkout with synthetic credentials only.

The test loads PostgreSQL 18, injects a grant to a role absent on 19, and checks that the failed restore publishes no tables. It restarts 18, compares document hashes, removes the test grant and retries. It verifies database version, retained source, repeat execution, downgrade refusal, container recreation, Grafana queries, writes and backup. Before the base image switches to 19, the target comes from the pinned test override. Once the base uses 19 the test exercises that image directly.
