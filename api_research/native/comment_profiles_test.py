"""Offline end-to-end verification of all 3 comment protocol profiles (3.1.0.22/23/24)."""

import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from protocol_adapter import decode_eapi_request, encode_eapi

USER = "fixture-active"
CSRF = "0123456789abcdef0123456789abcdef"
UWP_COOKIE = f"NMTID=keep-nmtid; __remember_me=true; MUSIC_U={USER}; __csrf={CSRF}; os=uwp; osver=10.0.19045.7548; appver=3.1.0; deviceId=dev-123"
CLEAN_WEB_COOKIE = f"NMTID=keep-nmtid; __remember_me=true; MUSIC_U={USER}; __csrf={CSRF}"
APPVER141_COOKIE = f"NMTID=keep-nmtid; __remember_me=true; MUSIC_U={USER}; __csrf={CSRF}; os=uwp; osver=10.0.19045.7548; appver=1.4.1; deviceId=dev-123"
CHALLENGE_250 = json.dumps(
    {
        "code": 250,
        "msg": "系统检测到您的设备存在安全风险",
        "data": {
            "verifyId": "vid",
            "verifyType": "1",
            "verifyToken": "vtok",
            "params": {"event_id": "ev1", "sign": "sg1"},
        },
    },
    ensure_ascii=False,
)
OK_200 = json.dumps({"code": 200, "comments": [], "total": 0, "more": False})


def eapi_form(path, fields):
    return "params=" + encode_eapi(path.replace("/eapi/", "/api/", 1), fields)


def run_profile(exe_path, profile):
    scenarios = []
    # 1. Like with UWP cookies, no UA, explicit Host, 64-bit numeric commentId, complete challenge on 250
    like_fields = {
        "threadId": "R_SO_4_186016",
        "commentId": 9223372036854775807,
        "header": json.dumps({"MUSIC_U": USER, "os": "uwp", "appver": "3.1.0", "deviceId": "dev-123"}),
        "e_r": False,
    }
    scenarios.append(
        (
            "like-uwp-no-ua-challenge",
            {
                "path": "/eapi/v1/comment/like",
                "form": eapi_form("/eapi/v1/comment/like", like_fields),
                "cookie": UWP_COOKIE,
                "userAgent": None,
                "setHost": True,
                "responseBody": CHALLENGE_250,
            },
        )
    )
    # 2. Unlike with existing custom UA preserved
    unlike_fields = {
        "threadId": "A_PL_0_5027615630",
        "commentId": 9007199254740993,
        "header": {"MUSIC_U": USER, "os": "uwp", "appver": "3.1.0"},
        "e_r": False,
    }
    scenarios.append(
        (
            "unlike-preserve-ua",
            {
                "path": "/eapi/v1/comment/unlike",
                "form": eapi_form("/eapi/v1/comment/unlike", unlike_fields),
                "cookie": UWP_COOKIE,
                "userAgent": "ExistingClient/2.0",
                "setHost": False,
                "responseBody": OK_200,
            },
        )
    )
    # 3. Authenticated comment refresh (/eapi/v1/resource/comments/get), no UA, large 64-bit resourceId & beforeTime
    list_fields = {
        "resourceType": 4,
        "resourceId": 9007199254740995,
        "limit": 20,
        "offset": 0,
        "beforeTime": 9007199254740997,
        "commentId": 0,
        "compareUserLocation": False,
        "header": json.dumps({"MUSIC_U": USER, "os": "uwp", "appver": "3.1.0", "deviceId": "dev-123"}),
        "e_r": False,
    }
    scenarios.append(
        (
            "list-auth-get",
            {
                "path": "/eapi/v1/resource/comments/get",
                "form": eapi_form("/eapi/v1/resource/comments/get", list_fields),
                "cookie": UWP_COOKIE,
                "userAgent": None,
                "setHost": True,
                "responseBody": OK_200,
            },
        )
    )
    # 4. Playlist thread comment refresh (A_PL_0_!) anonymous, only UWP metadata cookies, no UA
    pl_fields = {
        "rid": "A_PL_0_5027615630",
        "limit": 20,
        "offset": 0,
        "beforeTime": 0,
        "header": {"os": "uwp", "appver": "3.1.0"},
        "e_r": False,
    }
    scenarios.append(
        (
            "list-anon-playlist-A_PL_0",
            {
                "path": "/eapi/v1/resource/comments/A_PL_0_5027615630",
                "form": eapi_form("/eapi/v1/resource/comments/A_PL_0_5027615630", pl_fields),
                "cookie": "os=uwp; appver=3.1.0; deviceId=dev-123",
                "userAgent": "",
                "setHost": False,
                "responseBody": OK_200,
            },
        )
    )
    # 5. Encrypted-response list (e_r=True) must NOT be converted to plain-JSON WEAPI in profile 2
    list_er_fields = dict(list_fields, e_r=True)
    scenarios.append(
        (
            "list-auth-er-true",
            {
                "path": "/eapi/v1/resource/comments/get",
                "form": eapi_form("/eapi/v1/resource/comments/get", list_er_fields),
                "cookie": UWP_COOKIE,
                "userAgent": None,
                "setHost": False,
                "responseBody": OK_200,
            },
        )
    )
    # 6. Conflicting MUSIC_U on like must NOT be prepared in any profile
    scenarios.append(
        (
            "like-conflict-user",
            {
                "path": "/eapi/v1/comment/like",
                "form": eapi_form("/eapi/v1/comment/like", like_fields),
                "cookie": UWP_COOKIE.replace(USER, "other-user"),
                "userAgent": None,
                "setHost": False,
                "responseBody": OK_200,
            },
        )
    )

    # 7. Comment Add from Song Player (threadId=None, resourceType=4, 64-bit resourceId,
    #    Chinese UTF-8 "晚安", QR-login session WITHOUT __csrf cookie, 250 challenge offer!)
    qr_no_csrf_cookie = f"NMTID=keep-nmtid; __remember_me=true; MUSIC_U={USER}; os=uwp; osver=10.0.19045.7548; appver=3.1.0; deviceId=dev-123"
    add_fields = {
        "threadId": None,
        "resourceType": 4,
        "resourceId": 9007199254740995,
        "content": "晚安",
        "header": json.dumps({"MUSIC_U": USER, "os": "uwp", "appver": "3.1.0", "deviceId": "dev-123"}),
        "e_r": False,
    }
    scenarios.append(
        (
            "add-qr-no-csrf-null-thread",
            {
                "path": "/eapi/v1/resource/comments/add",
                "form": eapi_form("/eapi/v1/resource/comments/add", add_fields),
                "cookie": qr_no_csrf_cookie,
                "userAgent": None,
                "setHost": False,
                "responseBody": CHALLENGE_250,
            },
        )
    )
    # 8. Comment Reply on Playlist (threadId="", resourceType=0 -> A_PL_0_, 64-bit commentId)
    reply_fields = {
        "threadId": "",
        "resourceType": 0,
        "resourceId": 5027615630,
        "commentId": 9223372036854775807,
        "content": "收到回复！",
        "header": {"MUSIC_U": USER, "os": "uwp", "appver": "3.1.0"},
        "e_r": False,
    }
    scenarios.append(
        (
            "reply-playlist-empty-thread",
            {
                "path": "/eapi/v1/resource/comments/reply",
                "form": eapi_form("/eapi/v1/resource/comments/reply", reply_fields),
                "cookie": UWP_COOKIE,
                "userAgent": None,
                "setHost": False,
                "responseBody": OK_200,
            },
        )
    )
    # 9. Comment Delete (/eapi/resource/comments/delete -> /weapi/resource/comments/delete)
    delete_fields = {
        "threadId": "R_AL_3_888888",
        "resourceType": 3,
        "resourceId": 888888,
        "commentId": 9007199254740999,
        "header": {"MUSIC_U": USER, "os": "uwp", "appver": "3.1.0"},
        "e_r": False,
    }
    scenarios.append(
        (
            "delete-comment",
            {
                "path": "/eapi/resource/comments/delete",
                "form": eapi_form("/eapi/resource/comments/delete", delete_fields),
                "cookie": UWP_COOKIE,
                "userAgent": None,
                "setHost": False,
                "responseBody": OK_200,
            },
        )
    )
    # 10. User inbox comment reply & delete (/eapi/user/comments/reply & /eapi/user/comments/delete)
    user_reply_fields = {
        "combindId": "12345_67890_1",
        "content": "谢谢",
        "header": {"MUSIC_U": USER, "os": "uwp", "appver": "3.1.0"},
        "e_r": False,
    }
    scenarios.append(
        (
            "user-comment-reply",
            {
                "path": "/eapi/user/comments/reply",
                "form": eapi_form("/eapi/user/comments/reply", user_reply_fields),
                "cookie": UWP_COOKIE,
                "userAgent": None,
                "setHost": False,
                "responseBody": OK_200,
            },
        )
    )
    user_delete_fields = {
        "combindId": "12345_67890_1",
        "header": {"MUSIC_U": USER, "os": "uwp", "appver": "3.1.0"},
        "e_r": False,
    }
    scenarios.append(
        (
            "user-comment-delete",
            {
                "path": "/eapi/user/comments/delete",
                "form": eapi_form("/eapi/user/comments/delete", user_delete_fields),
                "cookie": UWP_COOKIE,
                "userAgent": None,
                "setHost": False,
                "responseBody": OK_200,
            },
        )
    )

    proc = subprocess.run(
        [str(exe_path)],
        input="".join(json.dumps(s) + "\n" for _, s in scenarios),
        text=True,
        capture_output=True,
        timeout=60,
    )
    if proc.returncode:
        raise SystemExit(f"Profile {profile} test executable failed ({proc.returncode}): {proc.stderr}")
    outputs = [json.loads(line) for line in proc.stdout.splitlines()]
    assert len(outputs) == len(scenarios), (profile, len(outputs), len(scenarios))
    by_name = {name: out for (name, _), out in zip(scenarios, outputs, strict=True)}
    for name, out in by_name.items():
        assert out["profile"] == profile, (profile, name, out["profile"])

    # Common check: conflicting user never modified
    conflict = by_name["like-conflict-user"]
    assert conflict["uri"] == "https://music.163.com/eapi/v1/comment/like"
    assert conflict["weapiCount"] == 0
    assert not conflict["hasUa"]

    if profile in (1, 2):
        # Like -> clean WEAPI
        like = by_name["like-uwp-no-ua-challenge"]
        assert like["uri"] == "https://music.163.com/weapi/v1/comment/like", like
        assert like["cookie"] == CLEAN_WEB_COOKIE, like["cookie"]
        assert like["ua"] == "NeteaseMusicUWPRebuild/3.1.0", like["ua"]
        assert like["referer"] == "https://music.163.com/", like["referer"]
        assert like["origin"] == "https://music.163.com", like["origin"]
        assert like["weapiCount"] == 1
        assert json.loads(like["weapiPlain"]) == {
            "threadId": "R_SO_4_186016",
            "commentId": "9223372036854775807",
            "csrf_token": CSRF,
        }
        assert like["offersAdded"] == 1, "verification gate must still accept sanitized cookie session"
        assert like["wireProtocolLike"] == 2
        form = parse_qs(like["wire"], strict_parsing=True)
        assert set(form) == {"params", "encSecKey"} and len(bytes.fromhex(form["encSecKey"][0])) == 128

        # Unlike preserves existing UA
        unlike = by_name["unlike-preserve-ua"]
        assert unlike["uri"] == "https://music.163.com/weapi/v1/comment/unlike"
        assert unlike["ua"] == "ExistingClient/2.0"
        assert unlike["cookie"] == CLEAN_WEB_COOKIE
        assert json.loads(unlike["weapiPlain"])["commentId"] == "9007199254740993"

        # Add from QR session (no __csrf) + null threadId -> synthesized R_SO_4_ + csrf_token="" + verification offer!
        added = by_name["add-qr-no-csrf-null-thread"]
        assert added["uri"] == "https://music.163.com/weapi/resource/comments/add", added
        assert added["cookie"] == f"NMTID=keep-nmtid; __remember_me=true; MUSIC_U={USER}", added["cookie"]
        assert added["ua"] == "NeteaseMusicUWPRebuild/3.1.0"
        assert added["referer"] == "https://music.163.com/"
        assert added["origin"] == "https://music.163.com"
        assert added["weapiCount"] == 1
        assert json.loads(added["weapiPlain"]) == {
            "threadId": "R_SO_4_9007199254740995",
            "content": "晚安",
            "csrf_token": "",
        }, added["weapiPlain"]
        assert added["offersAdded"] == 1, "QR session comment/add 250 challenge must trigger verification offer"
        assert "系统检测到您的设备存在安全风险（服务端代码 250）" in json.loads(added["responseBody"])["message"]

        # Reply on playlist with empty threadId -> synthesized A_PL_0_ + 64-bit commentId
        replied = by_name["reply-playlist-empty-thread"]
        assert replied["uri"] == "https://music.163.com/weapi/v1/resource/comments/reply"
        assert json.loads(replied["weapiPlain"]) == {
            "threadId": "A_PL_0_5027615630",
            "commentId": "9223372036854775807",
            "content": "收到回复！",
            "csrf_token": CSRF,
        }

        # Delete -> /weapi/resource/comments/delete
        deleted = by_name["delete-comment"]
        assert deleted["uri"] == "https://music.163.com/weapi/resource/comments/delete"
        assert json.loads(deleted["weapiPlain"]) == {
            "threadId": "R_AL_3_888888",
            "commentId": "9007199254740999",
            "csrf_token": CSRF,
        }

        # User inbox reply & delete
        urep = by_name["user-comment-reply"]
        assert urep["uri"] == "https://music.163.com/weapi/user/comments/reply"
        assert json.loads(urep["weapiPlain"]) == {
            "combindId": "12345_67890_1",
            "content": "谢谢",
            "csrf_token": CSRF,
        }
        udel = by_name["user-comment-delete"]
        assert udel["uri"] == "https://music.163.com/weapi/user/comments/delete"
        assert json.loads(udel["weapiPlain"]) == {
            "combindId": "12345_67890_1",
            "csrf_token": CSRF,
        }

    if profile == 1:
        # List stays EAPI with inner __csrf synced + UA added + exact 64-bit ints
        lst = by_name["list-auth-get"]
        assert lst["uri"] == "https://music.163.com/eapi/v1/resource/comments/get"
        assert lst["ua"] == "NeteaseMusicUWPRebuild/3.1.0"
        assert lst["wireProtocolList"] == 1
        route, payload = decode_eapi_request(parse_qs(lst["wire"])["params"][0])
        assert route == "/api/v1/resource/comments/get"
        assert payload["resourceId"] == 9007199254740995 and payload["beforeTime"] == 9007199254740997
        hdr = json.loads(payload["header"])
        assert hdr["__csrf"] == CSRF and hdr["MUSIC_U"] == USER

        pl = by_name["list-anon-playlist-A_PL_0"]
        assert pl["uri"] == "https://music.163.com/eapi/v1/resource/comments/A_PL_0_5027615630"
        assert pl["ua"] == "NeteaseMusicUWPRebuild/3.1.0"
        assert pl["wireProtocolList"] == 1

    elif profile == 2:
        # List converts to clean WEAPI preserving exact 64-bit ints
        lst = by_name["list-auth-get"]
        assert lst["uri"] == "https://music.163.com/weapi/v1/resource/comments/get"
        assert lst["cookie"] == CLEAN_WEB_COOKIE
        assert lst["ua"] == "NeteaseMusicUWPRebuild/3.1.0"
        assert lst["referer"] == "https://music.163.com/"
        assert lst["origin"] == "https://music.163.com"
        assert lst["weapiCount"] == 1
        assert lst["wireProtocolList"] == 2
        plain = json.loads(lst["weapiPlain"])
        assert "header" not in plain and "e_r" not in plain
        assert plain["resourceId"] == 9007199254740995 and plain["beforeTime"] == 9007199254740997
        assert plain["csrf_token"] == CSRF

        # Anon playlist A_PL_0_ -> WEAPI, UWP-only cookies stripped -> no Cookie header!
        pl = by_name["list-anon-playlist-A_PL_0"]
        assert pl["uri"] == "https://music.163.com/weapi/v1/resource/comments/A_PL_0_5027615630"
        assert not pl["hasCookie"], f"expected empty cookie omitted, got {pl['cookie']!r}"
        assert pl["ua"] == "NeteaseMusicUWPRebuild/3.1.0"
        assert json.loads(pl["weapiPlain"])["csrf_token"] == ""
        assert pl["wireProtocolList"] == 2

        # e_r=True safely stays EAPI (never hands plain JSON to encrypted-response caller)
        er = by_name["list-auth-er-true"]
        assert er["uri"] == "https://music.163.com/eapi/v1/resource/comments/get"
        assert er["weapiCount"] == 0

    elif profile == 3:
        # Both like and list route to interfacepc.music.163.com EAPI with appver=1.4.1 + inner __csrf + dropped Host
        like = by_name["like-uwp-no-ua-challenge"]
        assert like["uri"] == "https://interfacepc.music.163.com/eapi/v1/comment/like"
        assert not like["hasHost"], "explicit Host: music.163.com must be dropped"
        assert like["cookie"] == APPVER141_COOKIE, like["cookie"]
        assert like["ua"] == "NeteaseMusicUWPRebuild/1.4.1"
        assert like["weapiCount"] == 0
        assert like["offersAdded"] == 1, "verification gate must still work on interfacepc EAPI"
        assert like["wireProtocolLike"] == 3
        route, payload = decode_eapi_request(parse_qs(like["wire"])["params"][0])
        assert route == "/api/v1/comment/like" and payload["commentId"] == 9223372036854775807
        hdr = json.loads(payload["header"])
        assert hdr["appver"] == "1.4.1" and hdr["__csrf"] == CSRF and hdr["MUSIC_U"] == USER

        lst = by_name["list-auth-get"]
        assert lst["uri"] == "https://interfacepc.music.163.com/eapi/v1/resource/comments/get"
        assert not lst["hasHost"]
        assert lst["cookie"] == APPVER141_COOKIE
        assert lst["ua"] == "NeteaseMusicUWPRebuild/1.4.1"
        assert lst["wireProtocolList"] == 3
        route, payload = decode_eapi_request(parse_qs(lst["wire"])["params"][0])
        assert payload["resourceId"] == 9007199254740995 and payload["beforeTime"] == 9007199254740997
        hdr = json.loads(payload["header"])
        assert hdr["appver"] == "1.4.1" and hdr["__csrf"] == CSRF

        pl = by_name["list-anon-playlist-A_PL_0"]
        assert pl["uri"] == "https://interfacepc.music.163.com/eapi/v1/resource/comments/A_PL_0_5027615630"
        assert pl["cookie"] == "os=uwp; appver=1.4.1; deviceId=dev-123"
        route, payload = decode_eapi_request(parse_qs(pl["wire"])["params"][0])
        assert payload["header"]["appver"] == "1.4.1"

        added = by_name["add-qr-no-csrf-null-thread"]
        assert added["uri"] == "https://interfacepc.music.163.com/eapi/v1/resource/comments/add"
        assert added["offersAdded"] == 1
        route, payload = decode_eapi_request(parse_qs(added["wire"])["params"][0])
        assert route == "/api/v1/resource/comments/add" and payload["content"] == "晚安"
        assert json.loads(payload["header"])["appver"] == "1.4.1"

    print(f"PASS profile {profile}: all {len(scenarios)} WinRT ABI scenarios verified.")


if __name__ == "__main__":
    run_profile(Path(sys.argv[1]).resolve(), int(sys.argv[2]))
