#!/usr/bin/env bash
# Run only in a disposable checkout with synthetic credentials.
set -euo pipefail
[[ ${ISOLATED:-} == yes ]] || { echo "Requires ISOLATED=yes" >&2; exit 1; }
export COMPOSE_PROJECT_NAME
COMPOSE_PROJECT_NAME="deps-migration-$(openssl rand -hex 8)"
export API_PORT=${API_PORT:-18449} GRAFANA_PORT=${GRAFANA_PORT:-13449}
export GRAFANA="http://127.0.0.1:$GRAFANA_PORT"
export PGHOST=postgres GRAFANA_MODE=standalone METRICS_URL=http://metrics:8428 TIB_URL=
export COMPOSE_FILE=compose.yaml
target=compose.yaml
if [[ $(docker compose config --images postgres) == postgres:18-* ]]; then
    target=compose.yaml:tests/postgres19.yaml
fi
source_config=compose.yaml:scripts/postgres18.yaml
trap 'docker compose down -v --rmi local' EXIT

sql() {
    docker compose exec -T postgres psql -XAt -U postgres -d deps -v ON_ERROR_STOP=1 -c "$1"
}
inventory() {
    sql "SELECT id,project,release,revision,sha256,encode(sha256(raw),'hex') FROM documents ORDER BY id"
}
reject() {
    if "$@"; then echo "Unexpected success: $*" >&2; exit 1; fi
}

export COMPOSE_FILE=$source_config
make up
make smoke
before=$(inventory)
[[ -n $before ]]
# This extra grant needs a cluster role that init.sql won't create on the target.
sql 'CREATE ROLE fixture_only; GRANT SELECT ON snapshots TO fixture_only;'
export COMPOSE_FILE=$target
reject make migrate-postgres CONFIRM=no
reject make migrate-postgres CONFIRM=yes PGHOST=external
reject make update
curl -fsS "http://127.0.0.1:$API_PORT/readyz"
reject make migrate-postgres CONFIRM=yes
docker compose exec -T postgres sh -ec '
    test "$PGDATA" = /var/lib/postgresql/19/deps-staging
    test ! -f /var/lib/postgresql/19/docker/PG_VERSION'
[[ $(sql "SELECT to_regclass('public.documents') IS NULL") == t ]]
reject make migrate-postgres CONFIRM=yes
docker compose stop postgres
docker compose run --rm -T --no-deps --entrypoint sh postgres -ec \
    'cd /var/lib/postgresql/19 && mv -T deps-staging failed-test'
COMPOSE_FILE=$source_config make up
[[ $(inventory) == "$before" ]]
sql 'REVOKE SELECT ON snapshots FROM fixture_only; DROP ROLE fixture_only;'

make migrate-postgres CONFIRM=yes
[[ $(sql "SHOW data_directory") == /var/lib/postgresql/19/docker ]]
[[ $(sql "SELECT current_setting('server_version_num')::int/10000") == 19 ]]
[[ $(inventory) == "$before" ]]
docker compose exec -T postgres test -s /var/lib/postgresql/18/docker/PG_VERSION
make migrate-postgres CONFIRM=yes
reject make up COMPOSE_FILE="$source_config"
docker compose down
make up
[[ $(inventory) == "$before" ]]
CHECK_EVIDENCE=yes python3 tests/grafana.py
make smoke
make backup
echo "PASS PostgreSQL 18 rollback, 19 migration, persistence and writes"
