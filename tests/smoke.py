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


def request(path, data=None, user="admin", status=200, method=None):
    token = auth(user) if user else "invalid"
    req = urllib.request.Request(
        base + path,
        data=data,
        method=method,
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
request("catalogue", fixture("catalogue"), user=user, status=403, method="PUT")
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
osv = next(s for s in request("integration-status") if s["source"] == "osv")
assert osv["status"] == "ok" and not osv["stale"], osv
print("PASS local advisory import status")
future = json.loads(fixture("one"))
future["metadata"]["timestamp"] = "2126-01-01T00:00:00Z"
request(prefix + "future", json.dumps(future).encode())
coverage = request("coverage" + q)[0]
assert (
    coverage["document_time"] <= coverage["last_import"]
    and coverage["future_dates"] == 1
), coverage
print("PASS future SBOM date bounded and flagged")

aliases = json.loads(fixture("osv"))[:1]
aliases[0].update(id="TEST-ALIASES", aliases=["CVE-2099-0001", "CVE-2099-9999"])
aliases[0]["affected"][0]["package"]["name"] = "binder"
invalid = {
    "id": "CVE-invalid",
    "modified": aliases[0]["modified"],
    "affected": [
        {"package": {"ecosystem": "npm", "name": "binder"}, "versions": ["1.0.0"]}
    ],
}
request("osv", json.dumps([*aliases, invalid]).encode())
request(prefix + "aliases", fixture("one").replace(b"paper", b"binder"))
for report in ("findings", "impact"):
    rows = request(report + q + "&cve=CVE-2099-9999")
    assert len(rows) == 1 and rows[0]["cves"] == aliases[0]["aliases"], rows
if os.getenv("TEST_TIB") == "yes":
    request("refresh", b"")
    match = request("findings" + q + "&cve=CVE-2099-0001")[0]
    assert match["kev"] and match["kev_cve"] == "CVE-2099-9999", match
    print("PASS TIB enrichment includes secondary CVEs and excludes malformed IDs")
print("PASS alias impact and findings retain one occurrence")

for kind in ("build", "kubernetes"):
    request(
        "sboms?project=evidence-test&release=sha256:"
        + "a" * 64
        + "&source=fixture&host=cluster&image=sample&observed=2026-01-01T00:00:00Z&kind="
        + kind,
        fixture("one").replace(b"paper", b"binder"),
    )
observed = request("impact?project=evidence-test&name=binder")
assert {row["evidence"] for row in observed} == {"build", "kubernetes"}, observed
print("PASS build and runtime evidence with coinciding timestamps")

catalogue = fixture("catalogue")
request("catalogue", catalogue, user="reader", status=403, method="PUT")
request("catalogue", catalogue, method="PUT")
request("catalogue", catalogue.replace(b"1.10.0", b"vague"), status=422, method="PUT")
request("catalogue", catalogue.replace(b"2026-", b"2025-"), status=409, method="PUT")
request("sboms?project=fresh-old&release=one", fixture("one"))
request("sboms?project=fresh-new&release=two", fixture("two"))
dual = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [
        {"name": "local", "bom-ref": v, "purl": "pkg:npm/local@" + v}
        for v in ("1.0.0", "2.0.0")
    ],
}
request("sboms?project=fresh-dual&release=one", json.dumps(dual).encode())
dual["components"] = [
    {"name": "core", "bom-ref": team, "purl": f"pkg:npm/%40{team}/core@1.0.0"}
    for team in ("team-a", "team-b")
]
request("sboms?project=fresh-scoped&release=one", json.dumps(dual).encode())
print("PASS operator catalogue scope and invalid or older replacement rejection")
