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


def compose(*args, **kwargs):
    subprocess.run(["docker", "compose", *args], check=True, **kwargs)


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
    print(name)


def restore():
    if not local or env.get("CONFIRM") != "yes":
        sys.exit(
            "Local database restore requires CONFIRM=yes FILE=trusted-backup.tar.gz"
        )
    with tarfile.open(env["FILE"], "r:gz") as tar:
        member = tar.getmember("inventory.dump")
        if not member.isfile():
            sys.exit("Invalid archive")
        with tar.extractfile(member) as f, tempfile.TemporaryFile() as dump:
            shutil.copyfileobj(f, dump)
            dump.seek(0)
            compose("stop", "deps")
            compose("up", "--wait", "-d", "postgres")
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


if cmd == "backup":
    backup()
elif cmd == "restore":
    restore()
    compose("up", "-d", "--build", "--wait", *services)
elif cmd in ("up", "update"):
    if cmd == "update":
        backup()
    compose("up", "-d", "--build", "--wait", *services)
elif cmd == "uninstall":
    if env.get("CONFIRM") != "yes":
        sys.exit("Use CONFIRM=yes to uninstall. Volumes will be retained.")
    compose("down")
