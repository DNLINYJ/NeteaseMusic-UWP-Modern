"""Optional HTTPS protocol core for the legacy UWP rebuild.

This module is not injected into UWP. It does not change proxy/certificates/hosts,
read existing app cookies, start a service, or log credentials. The caller must
explicitly supply a session and bridge its cookie store to the app.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass

import requests

EAPI_KEY = b"e82ckenh8dichen8"
EAPI_SEPARATOR = "-36cd479b6b5-"


def encode_eapi(endpoint: str, data: dict) -> str:
    """Return the params form value for the existing UWP EAPI protocol."""
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad

    if not endpoint.startswith("/api/"):
        raise ValueError("EAPI signs the internal /api/ route")
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    digest = hashlib.md5(("nobody" + endpoint + "use" + text + "md5forencrypt").encode()).hexdigest()
    payload = EAPI_SEPARATOR.join((endpoint, text, digest)).encode()
    return AES.new(EAPI_KEY, AES.MODE_ECB).encrypt(pad(payload, 16)).hex().upper()


def decode_eapi_request(params: str) -> tuple[str, dict]:
    """Strict decryption for user-owned legacy captures; never prints secrets."""
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad

    payload = unpad(AES.new(EAPI_KEY, AES.MODE_ECB).decrypt(bytes.fromhex(params)), 16).decode()
    endpoint, rest = payload.split(EAPI_SEPARATOR, 1)
    text, digest = rest.rsplit(EAPI_SEPARATOR, 1)
    expected = hashlib.md5(("nobody" + endpoint + "use" + text + "md5forencrypt").encode()).hexdigest()
    if digest != expected:
        raise ValueError("EAPI checksum mismatch")
    result = json.loads(text)
    if not isinstance(result, dict):
        raise ValueError("EAPI object expected")
    return endpoint, result


def decode_eapi_response(body: bytes) -> dict:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad

    try:
        value = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        plain = unpad(AES.new(EAPI_KEY, AES.MODE_ECB).decrypt(body), 16)
        if plain.startswith(b"\x1f\x8b"):
            plain = gzip.decompress(plain)
        value = json.loads(plain)
    if not isinstance(value, dict):
        raise ValueError("EAPI response object expected")
    return value


class ApiError(RuntimeError):
    def __init__(self, endpoint: str, code):
        super().__init__(f"{endpoint}: API code {code}")
        self.endpoint, self.code = endpoint, code


class IncompletePlaylist(RuntimeError):
    def __init__(self, expected: int, received: int, missing_ids: list[int]):
        super().__init__(f"Incomplete playlist: expected {expected}, received {received}")
        self.expected, self.received, self.missing_ids = expected, received, missing_ids


@dataclass
class PlaylistResult:
    body: dict
    expected: int
    received: int
    missing_ids: list[int]
    detail_requests: int


class NeteaseProtocol:
    """Read metadata and explicitly requested auth operations over verified HTTPS.

    Default transport uses the publicly reachable /api routes; a native caller
    can inject an EAPI transport with the same callable signature. Requests are
    serial and bounded to avoid aggressive concurrency. Auth persistence is
    deliberately delegated to the caller rather than writing tokens to disk.
    """

    def __init__(self, session=None, transport: Callable | None = None, timeout=25):
        self.session = session if session is not None else requests.Session()
        self.session.headers.update({"Accept-Encoding": "gzip, deflate"})
        self.timeout = timeout
        self.transport = transport or self._post_https

    def _post_https(self, endpoint: str, data: dict) -> dict:
        if not endpoint.startswith("/api/") or "?" in endpoint or ".." in endpoint:
            raise ValueError("Only fixed /api/ routes are supported")
        r = self.session.post(
            "https://music.163.com" + endpoint,
            data=data,
            timeout=self.timeout,
            allow_redirects=False,
        )
        r.raise_for_status()
        if r.is_redirect:
            raise ApiError(endpoint, r.status_code)
        body = r.json()
        if not isinstance(body, dict):
            raise ApiError(endpoint, "non-object response")
        return body

    def _ok(self, endpoint: str, data: dict) -> dict:
        body = self.transport(endpoint, data)
        if body.get("code") != 200:
            raise ApiError(endpoint, body.get("code"))
        return body

    def complete_playlist(self, playlist_id: int, batch_size=400, *, strict=True) -> PlaylistResult:
        """Return the old v3 response shape with tracks and privileges completed.

        The server's trackIds determine order; song-detail responses may reorder
        entries or omit unavailable songs. Never report success with a silently
        truncated list. In strict mode an incomplete result raises.
        """
        if not 1 <= batch_size <= 1000:
            raise ValueError("batch_size must be between 1 and 1000")
        if int(playlist_id) <= 0:
            raise ValueError("playlist_id must be positive")
        body = deepcopy(
            self._ok(
                "/api/v3/playlist/detail",
                {
                    "id": int(playlist_id),
                    "n": 100000,
                    "s": 8,
                },
            )
        )
        playlist = body.get("playlist")
        if not isinstance(playlist, dict) or not isinstance(playlist.get("trackIds"), list):
            raise ApiError("/api/v3/playlist/detail", "missing playlist.trackIds")
        order = [int(row["id"]) for row in playlist["trackIds"]]
        expected = int(playlist.get("trackCount", len(order)))
        songs = {int(row["id"]): row for row in playlist.get("tracks", [])}
        privileges = {int(row["id"]): row for row in body.get("privileges", [])}
        todo = list(dict.fromkeys(i for i in order if i not in songs))
        detail_requests = 0
        for offset in range(0, len(todo), batch_size):
            ids = todo[offset : offset + batch_size]
            detail = self._ok(
                "/api/v3/song/detail",
                {
                    "c": json.dumps([{"id": i} for i in ids], separators=(",", ":")),
                },
            )
            detail_requests += 1
            songs.update((int(row["id"]), row) for row in detail.get("songs", []))
            privileges.update((int(row["id"]), row) for row in detail.get("privileges", []))
        missing = list(dict.fromkeys(i for i in order if i not in songs))
        playlist["tracks"] = [songs[i] for i in order if i in songs]
        body["privileges"] = [privileges[i] for i in order if i in privileges]
        received = len(playlist["tracks"])
        if strict and (missing or expected != len(order) or received != expected):
            raise IncompletePlaylist(expected, received, missing)
        return PlaylistResult(body, expected, received, missing, detail_requests)

    def refresh_login(self) -> dict:
        """Explicit renewal of an existing session, never anonymous registration.

        Requests.Session consumes Set-Cookie automatically. The hosting adapter
        must propagate that cookie jar back to the UWP network and WebView stores.
        A 200 response alone is not proof that a previously expired login revived.
        """
        if not any(c.name == "MUSIC_U" and c.value and not c.is_expired() for c in self.session.cookies):
            raise ValueError("A non-expired MUSIC_U session is required")
        return self._ok("/api/login/token/refresh", {})

    def login_status(self) -> dict:
        return self._ok("/api/w/nuser/account/get", {})

    def qr_key(self) -> dict:
        return self._ok("/api/login/qrcode/unikey", {"type": 3})

    def qr_check(self, key: str) -> dict:
        if not key:
            raise ValueError("QR key is required")
        result = self.transport("/api/login/qrcode/client/login", {"key": key, "type": 3})
        if result.get("code") not in (200, 800, 801, 802, 803):
            raise ApiError("/api/login/qrcode/client/login", result.get("code"))
        return result


def main():
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Public playlist completeness probe; does not access UWP credentials")
    parser.add_argument("playlist_id", type=int)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--batch-size", type=int, default=400)
    args = parser.parse_args()
    result = NeteaseProtocol().complete_playlist(args.playlist_id, args.batch_size)
    args.output.write_text(json.dumps(result.body, ensure_ascii=False), encoding="utf-8")
    print(
        json.dumps(
            {
                "expected": result.expected,
                "received": result.received,
                "detail_requests": result.detail_requests,
                "missing": len(result.missing_ids),
            }
        )
    )


if __name__ == "__main__":
    main()
