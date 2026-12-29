# Installation and recovery

## Local installation

Run make setup once from a clean checkout as the non-root owner of this directory. It creates .env, random 256-bit secrets, a read token, an admin token and an empty policy. Repeating setup retains existing secrets. Keep files private. Supply real values for empty fields in an existing .env. Do not lose .env when data volumes exist. Regenerating passwords does not rotate existing PostgreSQL or Grafana users.

Run make up. Compose waits for the standalone Grafana health endpoint. Local PostgreSQL can use up to 256 MiB of shared memory for parallel queries. This is a ceiling on /dev/shm, separate from the database volume. The application uses a minimal non-root Linux image, a read-only configuration mount and no persistent writable application filesystem. PostgreSQL, VictoriaMetrics and Grafana use separate named volumes. The app binds host loopback 18440 and Grafana loopback 13440. PostgreSQL and metrics are internal only. Change ports in .env before startup. PGHOST, PGPORT, PGSSLMODE, METRICS_URL, TIB_URL and GRAFANA_MODE are operator settings. See [.env.example](../.env.example). Keep secret files readable by APP_UID. On systems with UID remapping verify access from the container. Never expose the Docker daemon.

Use make status, make logs, make integration-status and make imports. A first Grafana login or scrape can lag readiness. No data warrants investigation. Check the time picker, project and component variables, data source health, SQL permissions and the latest import job. For 422 verify supported versions, unique refs, timestamps and limits. For 503 check database readiness and TIB status, then retry identical bytes. If a power outage interrupts initial role creation, inspect PostgreSQL logs and roles before retrying. Do not delete the volume to force initialization.

## External and shared services

Service selection is in make up. Direct docker compose up starts the full standalone model. The selection never removes an existing service. Use separate Compose project names for separate installations. Changing mode is not a migration.

* For external PostgreSQL, provision an isolated database called deps and roles deps and deps_report with permissions equivalent to [init.sql](../scripts/init.sql). Modify the role creation steps for managed services. Set PGHOST, PGPORT, PGSSLMODE=verify-full, APP_PASSWORD and REPORT_PASSWORD. For a private CA, save the public CA bundle as .secrets/server/db.crt, ensure the Grafana container can read that single file and run COMPOSE_FILE=compose.yaml:docs/examples/postgres-ca.yaml make up. Use a server DNS name matching the certificate. The [override](examples/postgres-ca.yaml) supplies roots to both clients. Keep the CA private key off these hosts. Only the application role may create in public. The role and schema names are currently fixed. Protect backups and version upgrades with the external operator's tools.
* Set METRICS_URL to the trusted VictoriaMetrics endpoint for standalone Grafana. Configure external scraping of /metrics every 10 seconds over a protected path. Replace deps:8080 in [scrape.yml](../scrape.yml) with the appropriate reachable target. The app does not push to that URL. Do not open the API publicly just to scrape it.
* GRAFANA_MODE=shared or external omits local Grafana. Use the reviewed XIB shared composer with [grafana-product.json](../grafana-product.json). Register the trusted dashboard directory, instance name, environment and optional health probe. Supply a dedicated reporting role through separate secret references. See [integration notes](integrations.md).

## Backup and restore

Run make backup to create a mode-0600 archive under backups. It contains a consistent pg_dump including evidence, jobs, advisory state, history, migrations, deployment settings, tokens, policy and the supplied dashboard files. Encrypt and test backups off-host. No third-party service state, VictoriaMetrics history, Grafana user state or external databases are copied. Use native volume backups for those. Stop writers during coordinated backups of multiple stores.

For isolated recovery use a second checkout of the same version, separate ports and a fresh Compose project. Run make setup first. Use a **trusted** archive. pg_restore runs as the local PostgreSQL administrator. Confirm the target context and project before running

```sh
COMPOSE_PROJECT_NAME=deps-recovery API_PORT=18443 GRAFANA_PORT=13443 \
  make restore CONFIRM=yes FILE=/secure/path/deps-backup.tar.gz
API_PORT=18443 make projects
```

The command stops only the target application and restores PostgreSQL in a single transaction using clean and if-exists. It retains the target role passwords, secrets, policy and files. Recover configuration from the archive separately after review. Do not blindly enable integrations from a restored environment. On failure inspect the error and restart the prior compatible version. Check document counts and digests before switching clients. Never connect the test installation to a live collector.

## PostgreSQL 18 to 19

Use this procedure once for an existing DEPS installation with the bundled PostgreSQL 18 volume. Fresh installations start with `make up`. External database operators manage their own [major upgrades](https://www.postgresql.org/docs/19/upgrading.html).

1. Schedule downtime. Pause CI uploads, collectors and any other writers. The bundled database must be dedicated to DEPS with the standard roles from [init.sql](../scripts/init.sql). The migration copies the `deps` database only. Custom roles, databases, extensions and server settings require separate planning.
2. On the old checkout, run `make backup`. Save the protected archive off-host and rehearse a restore on a separate project. Allow space for both clusters, a new archive and temporary dump files. Keep the same Compose project name, volume, .env, secrets and policy during the actual upgrade.
3. Switch to the checkout that specifies PostgreSQL 19. Check `docker compose config --images postgres`. Before running the normal upgrade commands, run

   ```sh
   make migrate-postgres CONFIRM=yes
   make status
   make projects
   make documents
   ```

4. Verify the expected inventory and Grafana reports before resuming uploads. Retain the pre-upgrade backup and old data directory until the recovery window closes. Both data directories share the same disk and volume. Never use `docker compose down -v` on this installation.

The command stops DEPS, starts the pinned 18 image, validates the application and reporting logins, and captures a second backup. It restores in a single transaction into a network-isolated 19 cluster at `19/deps-staging` under `/var/lib/postgresql`. It compares public table counts, schema version and every document ID and raw SBOM SHA-256. Only after verification does it stop the staging server, rename the directory to `19/docker` and start the configured services. Repeating the command after promotion leaves 19 unchanged. The Make targets refuse a direct major switch or a return to a stale 18 cluster. Use the Make targets throughout the upgrade.

### Interrupted migration and recovery

Keep writers paused. Inspect the same volume before choosing a recovery path.

```sh
docker compose run --rm -T --no-deps --entrypoint sh postgres -ec \
  'cd /var/lib/postgresql && ls -l */docker/PG_VERSION && cat */docker/PG_VERSION'
```

**Before promotion** there is no `19/docker/PG_VERSION`. PostgreSQL 18 is still authoritative. Stop the failed server, quarantine any incomplete staging directory and restart with the bundled 18 override.

```sh
docker compose stop deps postgres
docker compose run --rm -T --no-deps --entrypoint sh postgres -ec '
  cd /var/lib/postgresql
  test -s 18/docker/PG_VERSION && test ! -e 19/docker/PG_VERSION || exit 1
  if [ -d 19/deps-staging ]; then
    mv -T 19/deps-staging "19/failed-$(date +%s)"
  fi'
COMPOSE_FILE=compose.yaml:scripts/postgres18.yaml make up
make projects
```

Correct the failure and repeat the migration from 18. The failed directory can contain sensitive data. Protect it like the source database. The command refuses to overwrite an existing staging directory.

**After promotion** the file `19/docker/PG_VERSION` exists. Retry `make up` with 19 and inspect `make logs`. The retained 18 copy stops at the migration cutoff. For a rollback restore the pre-upgrade backup in a separate PostgreSQL 18 installation and reconcile any later writes before switching clients. Starting the old image directly can silently expose stale inventory.

## Upgrade and uninstall

Back up before changing versions. Rehearse on an isolated copy. Check out the reviewed target locally, review .env.example changes and run make update. It takes an additional local inventory backup before rebuilding. For external PostgreSQL use the operator's backup then make up. Startup applies ordered transactional migrations under a writer lock. Use a single application replica. A newer database schema blocks startup. For rollback restore a pre-upgrade backup into a separate installation at the compatible version. Never edit schema_versions to force a downgrade.

Run make uninstall CONFIRM=yes to stop the selected Compose project. This retains volumes, secrets and backups. It never removes externally managed resources. Remove data only through a separately reviewed explicit storage operation.

## Capacity

The lab ran in Docker Desktop on ARM64. Allow several GiB for containers, build cache, indexes and retained backups. The supplied 100,000-item star graph used about 11.3 MB of input. A maximum-sized real document can require substantially more memory. Limit concurrent senders and monitor job time and disk growth. Snapshots and history have no automatic retention deletion. VictoriaMetrics retains 90 days. Adjust upload limits and the application memory budget together. See [actual measurements](verification.md).
