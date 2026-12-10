"""Read-only queries against this task's local IDA analysis service."""

import argparse
import json
from pathlib import Path

import requests


def query(name, **arguments):
    response = requests.post(
        "http://127.0.0.1:13338/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
        timeout=120,
    )
    response.raise_for_status()
    payload = response.json()
    result = payload.get("result", payload)
    if result.get("isError") or "error" in payload:
        raise RuntimeError(result)
    if "structuredContent" in result:
        return result["structuredContent"]
    return json.loads(result["content"][0]["text"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("addresses", nargs="*")
    parser.add_argument("--code-file", type=Path)
    args = parser.parse_args()
    if args.code_file:
        print(query("py_eval", code=args.code_file.read_text(encoding="utf-8")))
    else:
        out = Path(__file__).parent / "analysis_network"
        out.mkdir(exist_ok=True)
        for address in args.addresses:
            result = query("decompile", addr=address)
            target = out / (address + ".c")
            target.write_text(result.get("code", json.dumps(result)), encoding="utf-8")
            print(target)
