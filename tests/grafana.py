import os
import time
from pathlib import Path

import requests as r

env = dict(x.split("=", 1) for x in Path(".env").read_text().splitlines() if "=" in x)
g = os.getenv("GRAFANA", "http://localhost:13440")
assert g.startswith(("http://127.0.0.1:", "http://localhost:"))
s = r.Session()
s.auth = ("admin", env["GRAFANA_PASSWORD"])


def get(path):
    res = s.get(g + path)
    res.raise_for_status()
    return res.json()


start = time.perf_counter()
count = 0
boards = get("/api/search?type=dash-db")
assert len(boards) >= int(os.getenv("MIN_BOARDS", "6"))
print([i["uid"] for i in boards])
for d in boards:
    dash = get("/api/dashboards/uid/" + d["uid"])["dashboard"]
    for p in dash["panels"]:
        for t in p.get("targets", []):
            if "rawSql" in t:
                t["rawSql"] = (
                    t["rawSql"]
                    .replace("${project:sqlstring}", "''")
                    .replace("${component:sqlstring}", "''")
                )
            if "expr" in t:
                t["expr"] = (
                    t["expr"]
                    .replace("$__rate_interval", "5m")
                    .replace("$__interval", "1m")
                )
            if not "datasource" in t:
                t["datasource"] = p["datasource"]
            t.update(intervalMs=60000, maxDataPoints=500)
            a = s.post(
                g + "/api/ds/query",
                json={
                    "queries": [t],
                    "from": str(int(time.time() - 86400) * 1000),
                    "to": str(int(time.time()) * 1000),
                },
            )
            assert a.ok and "error" not in a.json()["results"][t["refId"]], (
                d["uid"],
                p["title"],
                a.status_code,
            )
            count += 1
            f = a.json()["results"][t["refId"]]["frames"]
            print(d["uid"], p["title"], len(f), "frames")

print(count, "queries verified in", round(time.perf_counter() - start, 3), "seconds")

if os.getenv("CHECK_EVIDENCE") == "yes":
    explorer = get("/api/dashboards/uid/deps-explorer")["dashboard"]
    panel = next(p for p in explorer["panels"] if p["id"] == 2)
    query = panel["targets"][0]
    query["rawSql"] = (
        query["rawSql"]
        .replace("${project:sqlstring}", "'evidence-test'")
        .replace("${component:sqlstring}", "'binder'")
    )
    response = s.post(
        g + "/api/ds/query", json={"queries": [query], "from": "now-1h", "to": "now"}
    )
    response.raise_for_status()
    frame = response.json()["results"]["A"]["frames"][0]
    columns = {
        field["name"]: values
        for field, values in zip(
            frame["schema"]["fields"], frame["data"]["values"], strict=True
        )
    }
    assert sorted(columns["evidence"]) == ["build", "kubernetes"], columns["evidence"]
    assert set(columns["source"]) == {"fixture"}
    print("PASS Component Explorer distinguishes build and Kubernetes observations")
