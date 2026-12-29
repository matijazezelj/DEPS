"""Generate star graphs and submit to a disposable local instance."""

import json
import os
import time
import urllib.request
from pathlib import Path

if os.getenv("ISOLATED") != "yes":
    raise SystemExit("Set ISOLATED=yes and API_PORT for an expendable stack")
url = "http://127.0.0.1:" + os.environ["API_PORT"] + "/api/v1/"
token = Path(".secrets/admin.token").read_text().strip()


def request(path, body=None):
    req = urllib.request.Request(
        url + path,
        data=body,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
    )
    start = time.perf_counter()
    with urllib.request.urlopen(req, timeout=160) as response:
        result = json.load(response)
    print(
        path,
        round(time.perf_counter() - start, 4),
        len(result) if isinstance(result, list) else result,
        flush=True,
    )
    return result


for size in (1000, 10000, 100000):
    data = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "name": "app",
                    "bom-ref": "root",
                    "type": "application",
                    "purl": "pkg:npm/app",
                }
            },
            "components": [
                {
                    "name": "pkg" + str(i),
                    "version": "1.0.0",
                    "type": "library",
                    "bom-ref": str(i),
                    "purl": f"pkg:npm/pkg{i}@1.0.0",
                }
                for i in range(1, size)
            ],
            "dependencies": [
                {"ref": "root", "dependsOn": [str(i) for i in range(1, size)]}
            ],
        },
        separators=(",", ":"),
    ).encode()
    path = f"sboms?project=bench{size}&release=1"
    result = request(path, data)
    assert request(path, data)["duplicate"]
    assert request(f"paths?project=bench{size}&name=pkg99")[0]["depth"] == 1
    assert request(f"edges?child=99&document={result['document']}")
    request(path[:-1] + "2", data.replace(b"1.0.0", b"1.10.0"))
request("osv", Path("tests/osv.json").read_bytes().replace(b"paper", b"pkg99"))
assert request("impact?cve=CVE-2099-10001")
