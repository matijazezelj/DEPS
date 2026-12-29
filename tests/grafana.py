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
                    .replace("${identity:sqlstring}", "''")
                    .replace("${component:sqlstring}", "''")
                    .replace("${document:sqlstring}", "''")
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
        .replace("${identity:sqlstring}", "''")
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

    inventory = get("/api/dashboards/uid/deps-inventory")["dashboard"]
    panels = {p["id"]: p for p in inventory["panels"]}

    def inventory_rows(panel, project="", document=""):
        q = panels[panel]["targets"][0].copy()
        q["rawSql"] = (
            q["rawSql"]
            .replace("${project:sqlstring}", f"'{project}'")
            .replace("${document:sqlstring}", f"'{document}'")
        )
        result = s.post(g + "/api/ds/query", json={"queries": [q]})
        result.raise_for_status()
        frame = result.json()["results"]["A"]["frames"][0]
        names = [f["name"] for f in frame["schema"]["fields"]]
        return [
            dict(zip(names, row, strict=True))
            for row in zip(*frame["data"]["values"], strict=True)
        ]

    for project in ("", "fresh-old"):
        total = inventory_rows(4, project)[0]["count"]
        summary, *groups = inventory_rows(6, project)
        assert summary["total"] == total == sum(row["total"] for row in groups)
        assert (
            sum(summary[k] for k in ("roots", "direct", "transitive", "unknown"))
            == total
        )
    scoped = inventory_rows(9, "fresh-scoped")
    assert any(
        link["url"]
        == "/d/deps-explorer?var-identity=${__data.fields.identity:percentencode}"
        for field in panels[9]["fieldConfig"]["overrides"]
        if field["matcher"]["options"] == "component"
        for prop in field["properties"]
        if prop["id"] == "links"
        for link in prop["value"]
    )
    assert len(scoped) == 2 and {r["component"] for r in scoped} == {"core"}
    assert {r["identity"]: r["Newer available"] for r in scoped} == {
        "pkg:npm/%40team-a/core": "2.0.0",
        "pkg:npm/%40team-b/core": "Unknown",
    }
    identity = "pkg:npm/%40team-a/core"
    query = explorer["panels"][0]["targets"][0].copy()
    query["rawSql"] = (
        query["rawSql"]
        .replace("${project:sqlstring}", "''")
        .replace("${component:sqlstring}", "''")
        .replace("${identity:sqlstring}", f"'{identity}'")
    )
    response = s.post(g + "/api/ds/query", json={"queries": [query]})
    response.raise_for_status()
    frame = response.json()["results"]["A"]["frames"][0]
    fields = [f["name"] for f in frame["schema"]["fields"]]
    assert set(frame["data"]["values"][fields.index("identity")]) == {identity}
    print("PASS freshness and Explorer distinguish scoped packages with the same name")
    rows = {r["identity"]: r for r in inventory_rows(9, "fresh-old")}
    paper = rows["pkg:npm/paper"]
    assert paper["Newer available"] == "1.10.0" and paper["Seen elsewhere"] == "1.1.0"
    assert paper["Versions"] == 2 and paper["Projects"] >= 2
    assert rows["pkg:npm/ink"]["Newer available"] == "No newer listed"
    dual = inventory_rows(9, "fresh-dual")
    assert len(dual) == 2 and all(
        row["Newer available"] == "Unknown"
        and row["Seen elsewhere"] is None
        and row["Versions"] is None
        for row in dual
    )
    assert (
        rows["pkg:npm/shop"]["installed"] == "Missing"
        and rows["pkg:npm/shop"]["licence"] == "Unknown"
    )
    source = inventory_rows(8, "fresh-old")[0]
    gaps = inventory_rows(10, "fresh-old", source["document"])
    assert sum(g["gaps"] for g in gaps) == source["gaps"] == 1
    assert gaps[0]["reason"] == "Missing version" and gaps[0]["component"] == "shop"
    print(
        "PASS depth reconciliation, catalogue vs observed versions, cross-project spread, missing metadata and gap details"
    )
