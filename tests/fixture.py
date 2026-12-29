"""Read-only replay of one lab image, never expose a Docker socket to the scanner."""

import gzip
import json
import re
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Replay(BaseHTTPRequestHandler):
    def do_GET(self):
        path = re.sub("^/v[0-9.]+/", "/", self.path.split("?")[0])
        now = datetime.now(UTC).isoformat()
        if path == "/version":
            data = {
                "ApiVersion": "1.47",
                "MinAPIVersion": "1.24",
                "Os": "linux",
                "Arch": "arm64",
                "Version": "27.0.0",
            }
        elif path == "/_ping":
            data = b"OK"
        elif path == "/containers/json":
            data = json.loads(Path("container.json").read_text())
        elif path.startswith("/containers/"):
            data = json.loads(Path("container.json").read_text())[0]
        elif path.startswith("/images/") and path.endswith("/json"):
            data = json.loads(Path("image.json").read_text())[0]
        elif path.startswith("/images/") and path.endswith("/history"):
            data = json.loads(Path("history.json").read_text())
        elif path.startswith("/images/") and path.endswith("/get"):
            data = Path("alpine.tar").read_bytes()
        elif path == "/kev":
            entries = [{"cveID": "CVE-2099-9999", "dateAdded": now[:10]}]
            entries.extend(
                {"cveID": f"CVE-2099-{i}", "dateAdded": now[:10]}
                for i in range(20000, 20100)
            )
            if Path("partial").exists():
                entries.append({"cveID": "invalid", "dateAdded": now[:10]})
            elif Path("updated").exists():
                entries.append(
                    {
                        "cveID": "CVE-2099-10001",
                        "dateAdded": now[:10],
                        "knownRansomwareCampaignUse": "Known",
                        "requiredAction": "Test only. Upgrade paper.",
                    }
                )
            data = {
                "catalogVersion": str(len(entries)),
                "dateReleased": now,
                "count": len(entries),
                "vulnerabilities": entries,
            }
        elif path == "/epss":
            data = gzip.compress(
                f"#model_version:test,score_date:{now}\ncve,epss,percentile\nCVE-2099-10001,0.87,0.99\n".encode()
            )
        else:
            return self.send_error(404)
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("API-Version", "1.47")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_HEAD = do_GET


ThreadingHTTPServer(("", 8000), Replay).serve_forever()
