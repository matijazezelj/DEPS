import fcntl
import hashlib
import json
import os
import re
import secrets
import sys
from pathlib import Path

os.umask(0o077)
root = Path(".secrets")
root.mkdir(exist_ok=True)
lock = (root / ".lock").open("a")
fcntl.flock(lock, fcntl.LOCK_EX)
server = root / "server"
server.mkdir(exist_ok=True)
auth = server / "tokens.json"
tokens = json.loads(auth.read_text()) if auth.exists() else {}


def issue(name, scope):
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", name) or any(
        k != name and k.casefold() == name for k in tokens
    ):
        raise SystemExit("invalid token name")
    key = secrets.token_hex(32)
    tokens[name] = {"digest": hashlib.sha256(key.encode()).hexdigest(), "scope": scope}
    Path(".secrets", name + ".token").write_text(key + "\n")


def save():
    tmp = auth.with_suffix(".tmp")
    tmp.write_text(json.dumps(tokens))
    tmp.replace(auth)


if len(sys.argv) > 1:
    cmd, name, *args = sys.argv[1:]
    if (
        cmd == "issue"
        and len(args) == 1
        and (args[0] in ("read", "admin") or args[0].startswith("upload:"))
    ):
        issue(name, args[0])
    elif cmd == "revoke" and name in tokens:
        del tokens[name]
        (root / (name + ".token")).unlink(missing_ok=True)
    else:
        raise SystemExit("issue NAME read|admin|upload:PROJECT or revoke NAME")
    save()
else:
    env = Path(".env")
    if not env.exists():
        env.write_text(Path(".env.example").read_text())
    fields = {line.partition("=")[0] for line in env.read_text().splitlines()}
    with env.open("a") as f:
        for name in [
            "POSTGRES_PASSWORD",
            "APP_PASSWORD",
            "REPORT_PASSWORD",
            "GRAFANA_PASSWORD",
        ]:
            if name not in fields:
                print(name + "=" + secrets.token_hex(32), file=f)
        if "APP_UID" not in fields:
            print("APP_UID=" + str(os.getuid() or 10001), file=f)
    env.chmod(0o600)
    if not auth.exists():
        issue("admin", "admin")
        issue("reader", "read")
        save()
    for name in ("tib.token", "policy.json"):
        if not (server / name).exists():
            (server / name).write_text("{}" if name.endswith("json") else "")
