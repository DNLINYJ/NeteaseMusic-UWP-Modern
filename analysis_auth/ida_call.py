import json
import sys

import requests

port = 13338
name = sys.argv[1]
args = json.loads(sys.argv[2])
r = requests.post(
    f"http://127.0.0.1:{port}/mcp",
    json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}},
    timeout=180,
)
r.raise_for_status()
d = r.json()
print(json.dumps(d, ensure_ascii=True, indent=2))
