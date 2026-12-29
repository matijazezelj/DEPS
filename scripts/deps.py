import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


action = sys.argv[1]
method = "POST" if action in ("import", "osv", "refresh", "register") else "GET"
if action == "catalogue":
    if os.getenv("CONFIRM") != "yes":
        sys.exit("Replacing the full release catalogue requires CONFIRM=yes")
    method = "PUT"
endpoint = {"import": "sboms", "register": "projects"}.get(action, action)
env = {}
if Path(".env").exists():
    env.update(
        line.split("=", 1)
        for line in Path(".env").read_text().splitlines()
        if "=" in line
    )
env.update(os.environ)
url = env.get("DEPS_URL", "http://127.0.0.1:" + env.get("API_PORT", "18440"))
key = "reader" if method == "GET" else "admin"
token = (
    Path(env.get("DEPS_TOKEN_FILE", ".secrets/" + key + ".token")).read_text().strip()
)
fields = {
    "PROJECT": "project",
    "VERSION": "release",
    "PACKAGE": "name",
    "INSTALLED": "version",
    "CVE": "cve",
    "FROM": "from",
    "TO": "to",
    "FROM_REVISION": "from_revision",
    "TO_REVISION": "to_revision",
    "GROUP_NAME": "group",
    "DOCUMENT": "document",
    "PARENT": "parent",
    "CHILD": "child",
    "KEV": "kev",
    "POLICY": "policy",
    "IDENTITY": "identity",
    "LIMIT": "limit",
    "OFFSET": "offset",
    "DEPENDENCY": "dependency",
}
query = urllib.parse.urlencode({v: env[k] for k, v in fields.items() if env.get(k)})
data = (
    Path(env["FILE"]).read_bytes() if action in ("import", "osv", "catalogue") else None
)
req = urllib.request.Request(
    url.rstrip("/") + "/api/v1/" + endpoint + "?" + query,
    method=method,
    data=data,
    headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
)
try:
    with urllib.request.build_opener(NoRedirect).open(req, timeout=150) as resp:
        result = json.load(resp)
except urllib.error.HTTPError as e:
    sys.exit("DEPS returned HTTP " + str(e.code))
if env.get("JSON") == "true" or not isinstance(result, list):
    print(json.dumps(result, indent=2))
elif result:
    print("  ".join(result[0]))
    for row in result:
        print(
            "  ".join(
                json.dumps(value) if value is not None else "—"
                for value in row.values()
            )
        )
else:
    print("No matching records")
