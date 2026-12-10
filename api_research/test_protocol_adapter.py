import json
import unittest

from protocol_adapter import ApiError, IncompletePlaylist, NeteaseProtocol, decode_eapi_request, encode_eapi


class ProtocolTests(unittest.TestCase):
    def test_over_1000_order_and_privileges(self):
        ids = list(range(1, 2508))
        calls = []

        def transport(endpoint, data):
            if "playlist" in endpoint:
                return {
                    "code": 200,
                    "playlist": {
                        "trackCount": len(ids),
                        "trackIds": [{"id": i} for i in ids],
                        "tracks": [{"id": i} for i in ids[:10]],
                    },
                    "privileges": [{"id": i} for i in ids[:10]],
                }
            requested = [row["id"] for row in json.loads(data["c"])]
            calls.append(requested)
            return {
                "code": 200,
                "songs": [{"id": i} for i in reversed(requested)],
                "privileges": [{"id": i, "st": -1} for i in reversed(requested)],
            }

        result = NeteaseProtocol(transport=transport).complete_playlist(1)
        self.assertEqual([r["id"] for r in result.body["playlist"]["tracks"]], ids)
        self.assertEqual([r["id"] for r in result.body["privileges"]], ids)
        self.assertEqual(result.expected, 2507)
        self.assertEqual(result.detail_requests, 7)
        self.assertLessEqual(max(map(len, calls)), 400)
        self.assertEqual(result.body["privileges"][-1]["st"], -1)

    def test_missing_song_is_reported(self):
        def transport(endpoint, data):
            return (
                {"code": 200, "playlist": {"trackCount": 2, "trackIds": [{"id": 1}, {"id": 2}], "tracks": [{"id": 1}]}}
                if "playlist" in endpoint
                else {"code": 200, "songs": []}
            )

        api = NeteaseProtocol(transport=transport)
        with self.assertRaises(IncompletePlaylist) as raised:
            api.complete_playlist(1)
        self.assertEqual(raised.exception.missing_ids, [2])
        self.assertEqual(api.complete_playlist(1, strict=False).received, 1)

    def test_truncated_track_ids_are_not_claimed_complete(self):
        api = NeteaseProtocol(
            transport=lambda p, d: {"code": 200, "playlist": {"trackCount": 2000, "trackIds": [], "tracks": []}}
        )
        with self.assertRaises(IncompletePlaylist):
            api.complete_playlist(1)

    def test_server_error_is_not_an_empty_playlist(self):
        api = NeteaseProtocol(transport=lambda p, d: {"code": 301})
        with self.assertRaises(ApiError):
            api.complete_playlist(1)

    def test_refresh_requires_existing_session(self):
        api = NeteaseProtocol(transport=lambda p, d: self.fail("Anonymous refresh must not send a request"))
        with self.assertRaises(ValueError):
            api.refresh_login()

    def test_refresh_does_not_mask_rejected_session(self):
        api = NeteaseProtocol(transport=lambda p, d: {"code": 301})
        api.session.cookies.set("MUSIC_U", "fake-test-value", domain="music.163.com", path="/")
        with self.assertRaises(ApiError):
            api.refresh_login()

    def test_eapi_unicode_and_embedded_separator(self):
        data = {"name": "中文-36cd479b6b5-", "e_r": True}
        self.assertEqual(decode_eapi_request(encode_eapi("/api/test", data)), ("/api/test", data))


if __name__ == "__main__":
    unittest.main()
