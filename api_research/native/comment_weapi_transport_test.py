"""Exercise the actual WinRT send adapter against an in-process comment server."""

import base64
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from protocol_adapter import decode_eapi_request, encode_eapi

USER = "fixture-active"
CSRF = "0123456789abcdef0123456789abcdef"
COOKIE = f"fixture_extra=keep; MUSIC_U={USER}; __csrf={CSRF}"
LIKE = "/eapi/v1/comment/like"
UNLIKE = "/eapi/v1/comment/unlike"
READ = "/eapi/v1/resource/comments/get"
AGENT = "LocalUwpFixture/1"
SELF_AGENT = "NeteaseMusicUWPRebuild/3.1.0"
SECRET = b"abcdefghijklmnop"
IV = b"0102030405060708"
PRESET = b"0CoJUm6Qyw8W8jud"
MODULUS = int(
    "e0b509f6259df8642dbc35662901477df22677ec152b5ff68ace615bb7b72515"
    "2b3ab17a876aea8a5aa76d2e417629ec4ee341f56135fccf695280104e0312ec"
    "bda92557c93870114af6c9d05c4f7f0c3685b7a46bee255932575cce10b424d8"
    "13cfe4875d3e82047b97ddef52741d546b8e289dc6935b3ece0462db0a22b8e7",
    16,
)


def main():
    scenarios = []

    def add(
        name,
        path=LIKE,
        *,
        code=200,
        http=200,
        liked=False,
        convert=True,
        header=None,
        cookie=COOKIE,
        quoted_header=False,
        identifier=9007199254740993,
        transport_error=False,
        user_agent=AGENT,
        expected_csrf=CSRF,
    ):
        if header is None:
            header = {"MUSIC_U": USER}
        header = {**header, "requestId": "fixture-request", "os": "uwp"}
        fields = {
            "threadId": "R_SO_4_314159",
            "commentId": identifier,
            "header": json.dumps(header) if quoted_header else header,
            "e_r": False,
        }
        wire_path = path.replace("/eapi/", "/weapi/", 1) if convert else path
        scenarios.append(
            {
                "name": name,
                "path": path,
                "wirePath": wire_path,
                "form": "params=" + encode_eapi(path.replace("/eapi/", "/api/", 1), fields),
                "cookie": cookie,
                "commentId": str(identifier),
                "converted": convert,
                "code": code,
                "http": http,
                "expectLiked": liked,
                "transportError": transport_error,
                "userAgent": user_agent,
                "expectedUserAgent": user_agent or SELF_AGENT,
                "expectedCsrf": expected_csrf,
            }
        )

    add("accepted like with 64-bit numeric target", liked=True)
    add("refresh after accepted like", READ, liked=True, convert=False)
    add("accepted unlike of the same comment with quoted header", UNLIKE, quoted_header=True)
    add("refresh after accepted unlike", READ, convert=False)
    add("security refusal", code=250)
    add("refresh after refusal", READ, convert=False)
    add("expired login", code=301)
    add("HTTP unauthorized overrides body success", http=401)
    add("HTTP service error", code=500, http=500)
    add("aborted transport", transport_error=True)
    add(
        "guest identity",
        code=301,
        convert=False,
        header={"MUSIC_A": "fixture-guest"},
        cookie=f"MUSIC_A=fixture-guest; __csrf={CSRF}",
    )
    add("different inner and outer users", code=301, convert=False, cookie=f"MUSIC_U=fixture-other; __csrf={CSRF}")
    add("conflicting csrf", code=250, convert=False, header={"MUSIC_U": USER, "__csrf": "other"})
    add("duplicate user cookie", code=301, convert=False, cookie=COOKIE + f"; MUSIC_U={USER}")
    add(
        "missing outer csrf when inner signed csrf exists",
        code=301,
        convert=False,
        header={"MUSIC_U": USER, "__csrf": CSRF},
        cookie=f"MUSIC_U={USER}",
    )
    add(
        "qr eapi session without csrf converts cleanly",
        liked=True,
        convert=True,
        header={"MUSIC_U": USER},
        cookie=f"MUSIC_U={USER}",
        expected_csrf="",
    )
    add(
        "already paired csrf with string ID",
        liked=True,
        header={"MUSIC_U": USER, "__csrf": CSRF},
        identifier="9007199254740993",
    )
    add("final authoritative refresh", READ, liked=True, convert=False)
    add("accepted like on independent max int64 comment", liked=True, identifier=9223372036854775807)
    add("max int64 authoritative refresh", READ, liked=True, convert=False, identifier=9223372036854775807)
    add("first comment remains liked", READ, liked=True, convert=False)
    add("accepted unlike on independent max int64 comment", UNLIKE, identifier=9223372036854775807)
    add("max int64 refresh after unlike", READ, convert=False, identifier=9223372036854775807)
    add("first comment still remains liked", READ, liked=True, convert=False)
    add("missing UA gets self product only on prepared request", UNLIKE, user_agent=None)
    add("empty UA gets self product only on prepared request", liked=True, user_agent="")

    result = subprocess.run(
        [str(Path(sys.argv[1]).resolve())],
        input="".join(json.dumps(row) + "\n" for row in scenarios),
        text=True,
        stdout=subprocess.PIPE,
        timeout=60,
    )
    lines = result.stdout.splitlines()
    if result.returncode:
        stage = scenarios[len(lines)]["name"] if len(lines) < len(scenarios) else "teardown"
        raise SystemExit(f"WinRT test failed at {stage}, exit {result.returncode}.")
    assert len(lines) == len(scenarios), "one report per user operation"
    expected_key = f"{pow(int.from_bytes(SECRET[::-1], 'big'), 65537, MODULUS):0256x}"
    random_keys = []
    for source, line in zip(scenarios, lines, strict=True):
        actual = json.loads(line)
        if not source["converted"]:
            if source["path"] == READ:
                route, payload = decode_eapi_request(parse_qs(actual["wire"], strict_parsing=True)["params"][0])
                assert route == "/api/v1/resource/comments/get" and actual["plaintext"] is None, source["name"]
                assert payload["header"]["__csrf"] == CSRF and payload["header"]["MUSIC_U"] == USER, source["name"]
            else:
                assert actual["wire"] == source["form"] and actual["plaintext"] is None, source["name"]
            continue
        expected = {
            "threadId": "R_SO_4_314159",
            "commentId": source["commentId"],
            "csrf_token": source["expectedCsrf"],
        }
        assert actual["plaintext"] == expected, source["name"]
        assert actual["vectorKey"] == expected_key, source["name"]
        first = unpad(AES.new(SECRET, AES.MODE_CBC, IV).decrypt(base64.b64decode(actual["vectorParams"])), 16)
        plain = unpad(AES.new(PRESET, AES.MODE_CBC, IV).decrypt(base64.b64decode(first)), 16)
        assert json.loads(plain) == expected, source["name"]
        form = parse_qs(actual["wire"], strict_parsing=True)
        assert set(form) == {"params", "encSecKey"} and all(len(v) == 1 for v in form.values()), source["name"]
        assert len(bytes.fromhex(form["encSecKey"][0])) == 128, source["name"]
        cipher = base64.b64decode(form["params"][0], validate=True)
        assert cipher and len(cipher) % 16 == 0, source["name"]
        random_keys.append(form["encSecKey"][0])
    assert len(set(random_keys)) == len(random_keys), "production encryption uses fresh random keys"
    print(
        f"PASS {len(scenarios)} offline WEAPI WinRT operations, exact 64-bit IDs, independent AES/RSA, "
        "original UA/cookie, absent and empty UA completion, authoritative like/unlike refresh, "
        "rejection and transport errors sent once."
    )


if __name__ == "__main__":
    main()
