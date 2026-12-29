"""Integration tests against a disposable Compose deployment with generated credentials."""

import concurrent.futures
import functools
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

if os.getenv("ISOLATED") != "yes":
    raise SystemExit(
        "Set ISOLATED=yes on a disposable deployment. This test imports synthetic records."
    )
env = dict(
    line.split("=", 1) for line in Path(".env").read_text().splitlines() if "=" in line
)
base = "http://127.0.0.1:" + os.getenv("API_PORT", env["API_PORT"]) + "/api/v1/"
project = "smoke-" + uuid.uuid4().hex[:8]


@functools.cache
def auth(user):
    return Path(".secrets", user + ".token").read_text().strip()


def request(path, data=None, user="admin", status=200):
    token = auth(user) if user else "invalid"
    req = urllib.request.Request(
        base + path,
        data=data,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=140) as r:
            assert r.status == status
            return json.load(r)
    except urllib.error.HTTPError as e:
        assert e.code == status, (path, e.code, status)


def fixture(name):
    return Path("tests", name + ".json").read_bytes()


prefix = "sboms?project=" + project + "&release="
q = "?project=" + project
request("projects", user="", status=401)
request(prefix + "a", fixture("one"), "reader", 403)
subprocess.run(
    [
        "python3",
        "scripts/setup.py",
        "issue",
        project.replace("-", "_"),
        "upload:" + project,
    ],
    check=True,
)
user = project.replace("-", "_")
time.sleep(0.5)
request("projects", user=user, status=403)
request("sboms?project=other&release=a", fixture("one"), user, 403)
with concurrent.futures.ThreadPoolExecutor(2) as pool:
    receipts = list(
        pool.map(lambda _: request(prefix + "a", fixture("one"), user), range(2))
    )
assert receipts[0]["document"] == receipts[1]["document"] and {
    x["duplicate"] for x in receipts
} == {True, False}
subprocess.run(["python3", "scripts/setup.py", "revoke", user], check=True)
time.sleep(0.5)
request(prefix + "a", fixture("one"), user, 401)
request(prefix + "a", b"{}", status=422)
assert len(request("releases" + q)) == 1
assert request("paths" + q + "&name=ink")[0]["path"] == ["root", "a", "b"]
assert len(request("edges?document=" + str(receipts[0]["document"]) + "&child=a")) == 2
request(prefix + "b", fixture("two"))
diff = request("diff" + q + "&from=a&to=b")
assert {c["Change"] for c in diff} >= {
    "upgrade",
    "licence_changed",
    "relationship_changed",
}
assert request(prefix + "b", fixture("spdx"))["revision"] == 2
assert len(request("components" + q + "&limit=2", user="reader")) == 2
request("osv", fixture("osv"))
assert len(request("findings" + q)) == 2
assert len(request("impact" + q + "&cve=CVE-2099-10001")) == 2
print(
    "PASS scopes, revocation, duplicate concurrency, invalid rollback, graph, diff, SPDX revision, pagination, aliases, re-evaluation"
)
