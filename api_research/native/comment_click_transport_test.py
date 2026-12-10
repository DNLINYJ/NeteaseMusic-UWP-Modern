"""Drive the local WinRT filter and independently verify every outgoing form."""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from protocol_adapter import decode_eapi_request, encode_eapi

CSRF = "0123456789abcdef0123456789abcdef"
USER = "fixture-active"
COOKIE = f"fixture_extra=keep; MUSIC_U={USER}; __csrf={CSRF}"
LIKE = "/eapi/v1/comment/like"
UNLIKE = "/eapi/v1/comment/unlike"
READ = "/eapi/v1/resource/comments/get"


def main():
    requests = []
    expected = []

    def add(
        name,
        path,
        header,
        expected_code,
        expected_liked,
        *,
        change=False,
        cookie=COOKIE,
        deny=False,
        string_header=False,
    ):
        fields = {
            "threadId": "R_SO_4_314159",
            # The local server's authoritative ID cannot round-trip through a double.
            "commentId": 9007199254740993,
            "e_r": False,
            "fixtureExtra": {"items": ["雪", True, None, 9007199254740995]},
        }
        header = {**header, "requestId": "fixture-id-42", "os": "uwp-fixture"}
        fields["header"] = json.dumps(header, ensure_ascii=False) if string_header else header
        signed_path = "/api/" + path.removeprefix("/eapi/")
        requests.append(
            {
                "path": path,
                "form": "params=" + encode_eapi(signed_path, fields),
                "cookie": cookie,
                "deny": deny,
                "expectCode": expected_code,
                "expectLiked": expected_liked,
                "change": change,
            }
        )
        expected.append((name, signed_path, fields, string_header, change))

    authenticated = {"MUSIC_U": USER}
    add("like without inner CSRF", LIKE, authenticated, 200, True, change=True)
    add("refresh after accepted like", READ, authenticated, 200, True)
    add(
        "unlike with empty inner CSRF and string header",
        UNLIKE,
        {**authenticated, "__csrf": ""},
        200,
        False,
        change=True,
        string_header=True,
    )
    add("refresh after accepted unlike", READ, authenticated, 200, False)
    add("explicit refusal with fully valid request", LIKE, authenticated, 250, False, change=True, deny=True)
    add("refresh after refused like", READ, authenticated, 200, False)
    add("different outer user", LIKE, authenticated, 401, False, cookie=f"MUSIC_U=fixture-other; __csrf={CSRF}")
    add("guest only", LIKE, {"MUSIC_A": "fixture-guest"}, 401, False, cookie=f"MUSIC_A=fixture-guest; __csrf={CSRF}")
    add("mixed signed user and guest", LIKE, {**authenticated, "MUSIC_A": "fixture-guest"}, 401, False)
    add("conflicting signed CSRF", LIKE, {**authenticated, "__csrf": "fixture-different"}, 250, False)
    add("missing outer CSRF", LIKE, authenticated, 250, False, cookie=f"MUSIC_U={USER}")
    add("unchanged valid pair", LIKE, {**authenticated, "__csrf": CSRF}, 200, True)
    add("final persisted like state", READ, authenticated, 200, True)

    result = subprocess.run(
        [str(Path(sys.argv[1]).resolve())],
        check=False,
        input="".join(json.dumps(r) + "\n" for r in requests),
        stdout=subprocess.PIPE,
        text=True,
        timeout=60,
    )
    wires = result.stdout.splitlines()
    if result.returncode:
        stage = expected[len(wires)][0] if len(wires) < len(expected) else "teardown"
        raise SystemExit(f"WinRT fixture failed at {stage}, exit {result.returncode}.")
    assert len(wires) == len(expected), "one wire form per explicit operation"
    for wire, (name, path, fields, string_header, changed) in zip(wires, expected, strict=True):
        assert wire.startswith("params=") and "&" not in wire, name
        actual_path, actual = decode_eapi_request(wire.removeprefix("params="))
        assert actual_path == path, name
        assert isinstance(actual["header"], str) == string_header, name
        if string_header:
            fields["header"] = json.loads(fields["header"])
            actual["header"] = json.loads(actual["header"])
        if changed:
            fields["header"]["__csrf"] = CSRF
        assert actual == fields, f"{name}: outgoing payload before server differs in another field"
        assert type(actual["commentId"]) is int, f"{name}: original 64-bit commentId type"
    print(
        f"PASS {len(wires)} offline WinRT sends, independent form and 64-bit IDs, "
        "accepted like/unlike and refreshed state, definitive refusal, guest and conflicting sessions."
    )


if __name__ == "__main__":
    main()
