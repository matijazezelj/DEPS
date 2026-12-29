import fcntl
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path

os.umask(0o077)
cmd = sys.argv[1]
env = dict(
    line.split("=", 1) for line in Path(".env").read_text().splitlines() if "=" in line
)
env.update(os.environ)
mode = env["GRAFANA_MODE"]
if mode not in ("standalone", "external", "shared"):
    sys.exit("Invalid GRAFANA_MODE")
local = env["PGHOST"] == "postgres"
services = ["deps"]
if local:
    services.append("postgres")
if env["METRICS_URL"] == "http://metrics:8428":
    services.append("metrics")
if mode == "standalone":
    services.append("grafana")


def compose(*args, overlay=None, **kwargs):
    files = []
    if overlay:
        for path in env.get("COMPOSE_FILE", "compose.yaml").split(os.pathsep):
            files.extend(["-f", path])
        files.extend(["-f", overlay])
    return subprocess.run(["docker", "compose", *files, *args], check=True, **kwargs)


def backup():
    if not local:
        sys.exit("Use the external PostgreSQL operator backup procedure")
    folder = Path("backups")
    folder.mkdir(exist_ok=True)
    name = folder / datetime.now(UTC).strftime(
        f"deps-%Y%m%dT%H%M%SZ-{secrets.token_hex(6)}.tar.gz"
    )
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        dump = Path(temp) / "inventory.dump"
        with dump.open("wb") as f:
            compose(
                "exec",
                "-T",
                "postgres",
                "pg_dump",
                "-U",
                "postgres",
                "-Fc",
                "-d",
                "deps",
                stdout=f,
            )
        archive = Path(temp) / "backup.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(dump, "inventory.dump")
            for path in (
                ".env",
                ".secrets",
                "grafana",
                "grafana-product.json",
                "compose.yaml",
                "scrape.yml",
                "migrations",
            ):
                tar.add(path)
        os.link(archive, name)
    print(name, flush=True)
    return name


def restore(archive, overlay=None):
    if not archive or not local or env.get("CONFIRM") != "yes":
        sys.exit(
            "Local database restore requires CONFIRM=yes FILE=trusted-backup.tar.gz"
        )
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember("inventory.dump")
        if not member.isfile():
            sys.exit("Invalid archive")
        with tar.extractfile(member) as f, tempfile.TemporaryFile() as dump:
            shutil.copyfileobj(f, dump)
            dump.seek(0)
            if not overlay:
                compose("stop", "deps")
            compose("up", "--wait", "-d", "postgres", overlay=overlay)
            if overlay:
                compose(
                    "exec",
                    "-T",
                    "postgres",
                    "sh",
                    "-ec",
                    'test "$PGDATA" = /var/lib/postgresql/19/deps-staging',
                )
            compose(
                "exec",
                "-T",
                "postgres",
                "pg_restore",
                "-U",
                "postgres",
                "--single-transaction",
                "--clean",
                "--if-exists",
                "-d",
                "deps",
                stdin=dump,
            )
    print("Restored inventory. Target secrets, dashboards and API tokens retained.")


def volume(script):
    return compose(
        "run",
        "--rm",
        "-T",
        "--no-deps",
        "--entrypoint",
        "sh",
        "postgres",
        "-ec",
        'cd /var/lib/postgresql; test "$PGDATA" = "/var/lib/postgresql/$PG_MAJOR/docker"; '
        + script,
        stdout=subprocess.PIPE,
    ).stdout.strip()


def inventory(major):
    def sql(role, password, query):
        return compose(
            "exec",
            "-T",
            "postgres",
            "sh",
            "-ec",
            f'PGPASSWORD="${password}" exec psql -XAtw -h 127.0.0.1 -U {role} -d deps -v ON_ERROR_STOP=1',
            input=query.encode(),
            stdout=subprocess.PIPE,
        ).stdout

    version = "SELECT current_setting('server_version_num')::int/10000;"
    if sql("deps", "APP_PASSWORD", version).strip() != major:
        sys.exit("Unexpected PostgreSQL version")
    sql("deps_report", "REPORT_PASSWORD", "SELECT 1 FROM snapshots LIMIT 1;")
    return sql(
        "deps",
        "APP_PASSWORD",
        r"""
        SELECT format('SELECT %L, count(*) FROM public.%I', tablename, tablename)
        FROM pg_tables WHERE schemaname='public' ORDER BY tablename
        \gexec
        SELECT max(version) FROM schema_versions;
        SELECT id, encode(sha256(raw),'hex') FROM documents ORDER BY id;
    """,
    )


def migrate():
    if not local or env.get("CONFIRM") != "yes":
        sys.exit("Local PostgreSQL migration requires CONFIRM=yes")
    state = cluster()
    if state == b"19:19":
        print("PostgreSQL 19 already initialized. No changes.")
        return
    if state != b"19:18":
        sys.exit(
            "Expected a PostgreSQL 19 Compose target and an existing PostgreSQL 18 volume"
        )
    if volume("if [ -e 19/deps-staging ]; then echo exists; fi"):
        sys.exit("Existing staging directory. Follow recovery in docs/operations.md")
    compose("stop", "deps")
    compose("up", "-d", "--wait", "postgres", overlay="scripts/postgres18.yaml")
    before = inventory(b"18")
    archive = backup()
    restore(archive, overlay="scripts/postgres-stage.yaml")
    if inventory(b"19") != before:
        sys.exit(
            "Restored inventory differs. PostgreSQL 18 retained. See docs/operations.md"
        )
    compose("stop", "postgres")
    # The official image can leave an empty 19/docker after an attempted direct upgrade.
    volume("""
        test "$(cat 19/deps-staging/PG_VERSION)" = 19
        if [ -e 19/docker ]; then rmdir 19/docker; fi
        mv -T 19/deps-staging 19/docker
    """)
    print("Verified PostgreSQL 19 inventory. PostgreSQL 18 retained.", flush=True)
    compose("up", "-d", "--build", "--wait", *services)


def cluster():
    # Report the selected image major and the newest initialized cluster.
    return volume("""
        printf '%s:' "$PG_MAJOR"
        if [ -s 19/docker/PG_VERSION ]; then cat 19/docker/PG_VERSION
        elif [ -s 18/docker/PG_VERSION ]; then cat 18/docker/PG_VERSION
        fi
    """)


def run():
    if local and cmd in ("up", "update", "restore"):
        state = cluster()
        if state == b"19:18":
            sys.exit(
                "PostgreSQL 18 data found. Run make migrate-postgres CONFIRM=yes first."
            )
        if state == b"18:19":
            sys.exit(
                "PostgreSQL 19 data found. Refusing to start a stale PostgreSQL 18 cluster."
            )
    if cmd == "migrate-postgres":
        try:
            migrate()
        except subprocess.CalledProcessError:
            sys.exit(
                "Migration failed. Check the active cluster before restarting. See docs/operations.md"
            )
    elif cmd == "backup":
        backup()
    elif cmd == "restore":
        restore(env.get("FILE"))
        compose("up", "-d", "--build", "--wait", *services)
    elif cmd in ("up", "update"):
        if cmd == "update":
            backup()
        compose("up", "-d", "--build", "--wait", *services)
    elif cmd == "uninstall":
        if env.get("CONFIRM") != "yes":
            sys.exit("Use CONFIRM=yes to uninstall. Volumes will be retained.")
        compose("down")


with Path(".secrets/.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_SH if cmd == "backup" else fcntl.LOCK_EX)
    run()
