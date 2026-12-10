"""Anonymous fixed-route music comment probe. Persists counts and schema only."""

import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "api_research"))
from protocol_adapter import decode_eapi_response, encode_eapi

SONG = 186016  # Public example in the upstream API documentation.
THREAD = f"R_SO_4_{SONG}"
SIZE = 5
GET = "/api/v1/resource/comments/get"
KNOWN_THREAD = f"/api/v1/resource/comments/{THREAD}"


def fetch(route, fields):
    if route not in (GET, KNOWN_THREAD):
        raise ValueError("Only fixed comment-list reads are allowed")
    # Use a separate request for every sample, with no cookie persistence.
    wire = encode_eapi(route, dict(fields, header={}, e_r=True))
    response = requests.post(
        "https://music.163.com/eapi/" + route[5:], data={"params": wire}, timeout=15, allow_redirects=False
    )
    body = decode_eapi_response(response.content)
    records = body.get("comments") or []
    ids = [int(row["commentId"]) for row in records]
    times = [int(row["time"]) for row in records]
    stats = {
        "route": route,
        "http": response.status_code,
        "code": body.get("code"),
        "latestCount": len(ids),
        "hotCount": len(body.get("hotComments") or []),
        "uniqueLatestIDs": len(set(ids)),
        "more": body.get("more"),
        "numAboveInt32": sum(i > 2**31 - 1 for i in ids),
        "numAboveUint32": sum(i > 2**32 - 1 for i in ids),
        "timeDescending": times == sorted(times, reverse=True),
        "cacheControl": response.headers.get("Cache-Control"),
    }
    return stats, ids, times


def main():
    base = {
        "resourceType": 4,
        "resourceId": SONG,
        "limit": SIZE,
        "offset": 0,
        "beforeTime": 0,
        "commentId": 0,
        "compareUserLocation": False,
    }
    first, first_ids, first_times = fetch(GET, base)
    if not first_ids:
        print(json.dumps(first))
        raise SystemExit("Expected a populated song thread; no further requests sent")
    time.sleep(0.7)
    reference, ref_ids, _ = fetch(KNOWN_THREAD, {"rid": str(SONG), "limit": SIZE, "offset": 0, "beforeTime": 0})
    first["overlapWithNamedSongThread"] = len(set(first_ids) & set(ref_ids))
    first["sameOrderAsNamedSongThread"] = first_ids == ref_ids
    if not first["overlapWithNamedSongThread"]:
        raise SystemExit("Resource type did not resolve the named song thread")
    time.sleep(0.7)
    following, next_ids, next_times = fetch(GET, dict(base, offset=SIZE, beforeTime=first_times[-1]))
    following["overlapWithFirst"] = len(set(first_ids) & set(next_ids))
    following["olderThanOrAtFirstBoundary"] = bool(next_times and max(next_times) <= first_times[-1])
    time.sleep(0.7)
    refresh, refreshed_ids, _ = fetch(GET, base)
    refresh["overlapWithFirst"] = len(set(first_ids) & set(refreshed_ids))
    result = {
        "utc": datetime.now(UTC).isoformat(),
        "publicSongId": SONG,
        "originalFields": base,
        "authenticated": False,
        "first": first,
        "knownSongThreadControl": reference,
        "next": following,
        "refresh": refresh,
    }
    Path(__file__).with_name("native-get-read-probe.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
