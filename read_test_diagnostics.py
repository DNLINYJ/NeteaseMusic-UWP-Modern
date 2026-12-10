"""Read only this test package's non-secret diagnostic counters (no remote code execution).

Never reads cookies, tokens, or the original installation's process memory.
"""

import ctypes
import hashlib
import json
import struct
from ctypes import wintypes as w
from datetime import UTC, datetime
from pathlib import Path

import capstone
import pefile
import psutil

ROOT = Path(__file__).resolve().parent
IDENTITY = "1F8B0F94.122165AE053F.RebuildTest_"
AUTH_NAMES = [
    "dispatches",
    "loginMatches",
    "resetStarted",
    "resetCompleted",
    "navigated",
    "failures",
    "deletedCookies",
    "lastHRESULT",
    "executionModePlusOne",
]
REFRESH_NAMES = [
    "observed",
    "noCookie",
    "fromSettings",
    "loginBlocked",
    "wrongHost",
    "sensitive",
    "liveMismatch",
    "scheduled",
    "completed",
    "renewed",
    "rejected",
    "discarded",
    "injected",
    "failures",
    "http2xx",
    "http3xx",
    "http4xx",
    "http5xx",
]


class MODULEENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", w.DWORD),
        ("th32ModuleID", w.DWORD),
        ("th32ProcessID", w.DWORD),
        ("GlblcntUsage", w.DWORD),
        ("ProccntUsage", w.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", w.DWORD),
        ("hModule", w.HMODULE),
        ("szModule", w.WCHAR * 256),
        ("szExePath", w.WCHAR * 260),
    ]


kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.CreateToolhelp32Snapshot.argtypes = [w.DWORD, w.DWORD]
kernel.CreateToolhelp32Snapshot.restype = w.HANDLE
kernel.Module32FirstW.argtypes = [w.HANDLE, ctypes.POINTER(MODULEENTRY32)]
kernel.Module32NextW.argtypes = [w.HANDLE, ctypes.POINTER(MODULEENTRY32)]
kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
kernel.OpenProcess.restype = w.HANDLE
kernel.ReadProcessMemory.argtypes = [
    w.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel.CloseHandle.argtypes = [w.HANDLE]


def find_module(pid):
    snapshot = kernel.CreateToolhelp32Snapshot(0x8 | 0x10, pid)
    if snapshot == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = MODULEENTRY32()
        entry.dwSize = ctypes.sizeof(entry)
        present = kernel.Module32FirstW(snapshot, ctypes.byref(entry))
        while present:
            if entry.szModule.lower() == "ncmmodern.dll":
                return entry.modBaseAddr, Path(entry.szExePath)
            present = kernel.Module32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    raise RuntimeError("The test process has not loaded NcmModern.dll")


def inspect():
    matches = []
    for process in psutil.process_iter(["pid", "name", "exe"]):
        if (
            process.info["name"].lower() == "neteasemusic.exe"
            and IDENTITY.lower() in (process.info["exe"] or "").lower()
        ):
            matches.append(process.info)
    if len(matches) != 1:
        raise RuntimeError(f"Expected one isolated test process; found {len(matches)}")
    process = matches[0]
    base, path = find_module(process["pid"])
    if IDENTITY.lower() not in str(path).lower():
        raise RuntimeError("Unexpected DLL origin; no memory will be read")
    binary = path.read_bytes()
    pe = pefile.PE(data=binary)
    exports = {e.name.decode(): e.address for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    proc = kernel.OpenProcess(0x10, False, process["pid"])
    if not proc:
        raise ctypes.WinError(ctypes.get_last_error())

    def read(rva, count):
        if not 0 <= rva < pe.OPTIONAL_HEADER.SizeOfImage or count > 64:
            raise ValueError("Counter read escaped its fixed bounds")
        buffer = ctypes.create_string_buffer(count * 8)
        got = ctypes.c_size_t()
        if (
            not kernel.ReadProcessMemory(proc, base + rva, buffer, count * 8, ctypes.byref(got))
            or got.value != count * 8
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        return struct.unpack("<" + "Q" * count, buffer.raw)

    result = {
        "capturedAtUtc": datetime.now(UTC).isoformat(),
        "pid": process["pid"],
        "testExecutable": process["exe"],
        "helperSHA256": hashlib.sha256(binary).hexdigest(),
    }
    try:
        if "NcmAuthCounter" in exports:
            decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            decoder.detail = True
            ea = exports["NcmAuthCounter"]
            for ins in decoder.disasm(pe.get_data(ea, 40), ea):
                if (
                    ins.mnemonic == "lea"
                    and ins.operands[1].type == capstone.CS_OP_MEM
                    and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP
                ):
                    rva = ins.address + ins.size + ins.operands[1].mem.disp
                    result["auth"] = dict(zip(AUTH_NAMES, read(rva, len(AUTH_NAMES)), strict=False))
                    break
                if ins.mnemonic == "ret":
                    break
        if "NcmRefreshCounters" in exports:
            names = REFRESH_NAMES.copy()
            if "NcmRefreshAcknowledged" not in exports:
                names[2:4] = ["fromEapi", "contentPending"]
            result["refresh"] = dict(zip(names, read(exports["NcmRefreshCounters"], len(names)), strict=False))
        if "NcmRefreshAcknowledged" in exports:
            result["refresh"]["acknowledged"] = read(exports["NcmRefreshAcknowledged"], 1)[0]
        if "NcmRefreshAuthorityState" in exports:
            flags, containers, keys, entries = read(exports["NcmRefreshAuthorityState"], 4)
            flag_names = [
                "localSettingsRead",
                "hasUserSettings",
                "hasCookiesKey",
                "isString",
                "isNonempty",
                "rawContainsMusicU",
                "splitContainsMusicU",
                "mergedContainsMusicU",
                "hasToken",
                "rootHasCookies",
            ]
            result["authority"] = {
                "flags": flags,
                "containerCount": containers,
                "userKeyCount": keys,
                "cookieEntryCount": entries,
                **{name: bool(flags & (1 << i)) for i, name in enumerate(flag_names)},
            }
        if "NcmRefreshTokenRotations" in exports:
            returned, confirmed = read(exports["NcmRefreshTokenRotations"], 2)
            result["refresh"]["serverTokenRotations"] = returned
            result["refresh"]["persistedTokenRotations"] = confirmed
        if "NcmRefreshLastResult" in exports:
            http, code, count, has_user = read(exports["NcmRefreshLastResult"], 4)
            result["refresh"]["lastResult"] = {
                "httpStatus": http,
                "businessCode": ctypes.c_int32(code).value,
                "acceptedCookieCount": count,
                "hasMusicUUpdate": bool(has_user),
            }
        if "NcmRefreshTransportInfo" in exports:
            raw, accepted, rejected, identity, body = read(exports["NcmRefreshTransportInfo"], 5)
            identity_names = ["MUSIC_U", "MUSIC_A", "csrf", "os", "appver", "deviceId", "osver", "requestId", "channel"]
            body_names = ["MUSIC_U", "cookie", "token", "data", "account", "profile"]
            result["refresh"]["transport"] = {
                "rawCookieCount": raw,
                "acceptedCookieCount": accepted,
                "unacceptedCookieCount": rejected,
                "identityFields": {name: bool(identity & (1 << i)) for i, name in enumerate(identity_names)},
                "responseFields": {name: bool(body & (1 << i)) for i, name in enumerate(body_names)},
            }
        if "NcmRefreshScopeCounts" in exports:
            names = [
                "rawMusicU",
                "rawCsrf",
                "rawOther",
                "domainMusic163",
                "domain163",
                "domainInterfacePC",
                "hostOnly",
                "otherDomain",
                "rootPath",
                "nonRootPath",
                "omittedOrInvalidPath",
                "expiredOrDeletion",
                "musicUWrongDomain",
                "musicUWrongPath",
                "liveApplicableMusicU",
                "duplicateSuppressed",
            ]
            result["refresh"]["cookieScopes"] = dict(
                zip(names, read(exports["NcmRefreshScopeCounts"], len(names)), strict=False)
            )
        if "NcmRefreshWriteback" in exports:
            names = ["fullSessionDelivered", "ordinaryRequestsChecked", "rotationsSeenOnRequest", "priorTokenRequests"]
            result["refresh"]["writeback"] = dict(
                zip(names, read(exports["NcmRefreshWriteback"], len(names)), strict=False)
            )
        if "NcmRefreshMusicUScopes" in exports:
            paths, domains = read(exports["NcmRefreshMusicUScopes"], 2)
            result["refresh"]["musicUPathFlags"] = paths
            result["refresh"]["musicUDomainFlags"] = domains
        if "NcmRefreshRoutes" in exports:
            values = read(exports["NcmRefreshRoutes"], 18)
            routes = {}
            for i, name in enumerate(("eapi", "api", "weapi")):
                attempts, http, code, biz, issued, grant = values[i * 6 : i * 6 + 6]
                if attempts:
                    routes[name] = {
                        "attempts": attempts,
                        "httpStatus": http,
                        "outerCode": ctypes.c_int32(code).value,
                        "innerBizCode": ctypes.c_int32(biz).value,
                        "updateIssued": bool(issued),
                        "pathGrantSent": bool(grant),
                    }
            result["refresh"]["routes"] = routes
        if "NcmRefreshCascade" in exports:
            values = read(exports["NcmRefreshCascade"], 30)
            cascade = {}
            for i, name in enumerate(("eapi_iphone", "eapi_pc", "weapi_pc", "eapi_legacy", "api_legacy")):
                attempts, http, code, biz, issued, grant = values[i * 6 : i * 6 + 6]
                if attempts:
                    cascade[name] = {
                        "attempts": attempts,
                        "httpStatus": http,
                        "outerCode": ctypes.c_int32(code).value,
                        "innerBizCode": ctypes.c_int32(biz).value,
                        "updateIssued": bool(issued),
                        "pathGrantSent": bool(grant),
                    }
            result["refresh"]["cascade"] = cascade
        if "NcmRefreshAutoInfo" in exports:
            names = [
                "persistedCooldownSkips",
                "persistedAckWrites",
                "timerTicks",
                "timerRefreshLaunches",
                "grantlessExpiryAttempts",
                "cascadeFallbacks",
            ]
            result["refresh"]["autoRefresh"] = dict(
                zip(names, read(exports["NcmRefreshAutoInfo"], len(names)), strict=False)
            )
        if "NcmRefreshOnlyInfo" in exports:
            names = [
                "eapiGrantSent",
                "apiGrantSent",
                "receivedGrants",
                "eapiPathUpdates",
                "apiPathUpdates",
                "grantRemovals",
                "clientLogMusicAT",
                "clientLogMusicRT",
            ]
            result["refresh"]["refreshOnly"] = dict(zip(names, read(exports["NcmRefreshOnlyInfo"], 8), strict=False))
        if "NcmRefreshGrantCounters" in exports:
            names = [
                "loginStarts",
                "verifiedCallbackSeen",
                "rootUserSeenAtCallback",
                "scopedGrantAtCallback",
                "boundAfterAccountCommit",
                "eapiGrantInJar",
                "apiGrantInJar",
                "webGrantInJar",
                "eapiGrantSelected",
                "apiGrantSelected",
                "webGrantSelected",
                "unboundGrantIgnored",
                "serverGrantStored",
                "serverGrantDeleted",
                "anonymousCaptureInvalidated",
                "errors",
            ]
            result["refresh"]["grantStore"] = dict(
                zip(names, read(exports["NcmRefreshGrantCounters"], len(names)), strict=False)
            )
        comment_ops = ("list", "like", "unlike", "add", "reply", "delete", "userReply", "userDelete")
        comment_write_ops = comment_ops[1:]
        if "NcmCommentResults" in exports:
            values = read(exports["NcmCommentResults"], 5 * len(comment_ops))
            result["comments"] = {}
            for i, name in enumerate(comment_ops):
                count, http, code, message, fail = values[5 * i : 5 * i + 5]
                result["comments"][name] = {
                    "responses": count,
                    "httpStatus": http,
                    "businessCode": None if code == 0xFFFFFFFF or not count else ctypes.c_int32(code).value,
                    "hasMessage": bool(message),
                    "failed": fail,
                }
        if "NcmCommentErrorDetails" in exports:
            values = read(exports["NcmCommentErrorDetails"], 6 * len(comment_ops))
            categories = [
                "none",
                "unspecified",
                "verification",
                "rate_limit",
                "state_conflict",
                "login",
                "unavailable",
                "other",
            ]
            for i, name in enumerate(comment_ops):
                fields, placeholder, encoding, category, adapted, errors = values[6 * i : 6 * i + 6]
                result["comments"][name].update(
                    {
                        "messageFields": fields,
                        "placeholderFields": placeholder,
                        "wireEncoding": encoding,
                        "reason": categories[category] if category < len(categories) else "other",
                        "adapted": adapted,
                        "decodeOrAdaptErrors": errors,
                    }
                )
        if "NcmCommentSessionFlags" in exports:
            for name, mask in zip(comment_ops, read(exports["NcmCommentSessionFlags"], len(comment_ops)), strict=False):
                result["comments"][name]["requestSession"] = {
                    "observed": bool(mask & 1),
                    "musicU": bool(mask & 2) if mask & 1 else None,
                    "musicA": bool(mask & 4) if mask & 1 else None,
                    "csrf": bool(mask & 8) if mask & 1 else None,
                }
                if mask & (1 << 11):
                    explicit = bool(mask & (1 << 4))
                    parsed = bool(mask & (1 << 5))
                    has_user = parsed and bool(mask & (1 << 6))
                    has_guest = parsed and bool(mask & (1 << 7))
                    has_csrf = parsed and bool(mask & (1 << 8))
                    paired = has_user and (mask & 3) == 3
                    same = bool(mask & (1 << 9)) if paired else None
                    compare = bool(same and has_csrf and mask & 8 and not has_guest and not mask & 4)
                    result["comments"][name]["explicitCookie"] = {
                        "present": explicit,
                        "parsed": parsed,
                        "musicU": has_user if parsed else None,
                        "musicA": has_guest if parsed else None,
                        "csrf": has_csrf if parsed else None,
                        "sameMusicUAsSigned": same,
                        "sameCsrfAsSigned": bool(mask & (1 << 10)) if compare else None,
                    }
        if "NcmCommentCsrfResult" in exports:
            outcomes = (
                "notSeen",
                "unsupportedHttp",
                "noExplicitSession",
                "unsupportedContent",
                "formUnchanged",
                "commitFailed",
                "bound",
            )
            for name, status in zip(("like", "unlike"), read(exports["NcmCommentCsrfResult"], 2), strict=False):
                result["comments"][name]["csrfBinding"] = outcomes[status] if status < len(outcomes) else "unknown"
        if "NcmCommentWebResult" in exports:
            outcomes = (
                "notSeen",
                "unsupportedHttp",
                "noExplicitSession",
                "unsupportedContent",
                "formUnchanged",
                "commitFailed",
                "converted",
            )
            for name, status in zip(
                comment_write_ops, read(exports["NcmCommentWebResult"], len(comment_write_ops)), strict=False
            ):
                result["comments"][name]["webPreparation"] = outcomes[status] if status < len(outcomes) else "unknown"
        if "NcmCommentWireProtocol" in exports:
            protocols = ("unobserved", "eapi", "weapi", "eapi-interfacepc")
            for name, protocol in zip(
                comment_ops, read(exports["NcmCommentWireProtocol"], len(comment_ops)), strict=False
            ):
                result["comments"][name]["requestProtocol"] = (
                    protocols[protocol] if protocol < len(protocols) else "unknown"
                )
                if protocol in (2, 3):
                    result["comments"][name]["requestSessionSource"] = "originalEapiBeforeMigration"
        if "NcmCommentProfile" in exports:
            result["comments"]["profile"] = read(exports["NcmCommentProfile"], 1)[0]
        if "NcmCommentListResult" in exports:
            outcomes = (
                "notSeen",
                "unsupportedHttp",
                "noExplicitSession",
                "unsupportedContent",
                "formUnchanged",
                "commitFailed",
                "converted",
            )
            status = read(exports["NcmCommentListResult"], 1)[0]
            result["comments"]["list"]["preparation"] = outcomes[status] if status < len(outcomes) else "unknown"
        if "NcmCommentUaFlags" in exports:
            for name, mask in zip(
                comment_write_ops, read(exports["NcmCommentUaFlags"], len(comment_write_ops)), strict=False
            ):
                converted = bool(mask & 16)
                result["comments"][name]["userAgent"] = {
                    "explicitHeaderPresent": bool(mask & 1),
                    "nonempty": bool(mask & 2),
                    "parsedByWinrt": bool(mask & 4),
                    "preservedOnWebRequest": bool(mask & 8) if converted else None,
                    "webRequestPrepared": converted,
                    "selfIdentificationAdded": bool(mask & 32) if mask & 256 else None,
                    "outgoingNonempty": bool(mask & 64) if mask & 256 else None,
                    "outgoingParsedByWinrt": bool(mask & 128) if mask & 256 else None,
                }
        if "NcmCommentChallengeCounts" in exports:
            names = [
                "refusalsInspected",
                "completeChallenges",
                "offersDispatched",
                "sessionOrShapeMismatch",
                "qrRequestedByUser",
                "statusRequestedByUser",
            ]
            result["commentVerification"] = dict(
                zip(names, read(exports["NcmCommentChallengeCounts"], 6), strict=False)
            )
        if "NcmSongWriteResults" in exports:
            values = read(exports["NcmSongWriteResults"], 15)
            result["songWrites"] = {}
            for i, name in enumerate(("songLike", "radioLike", "playlistTracks")):
                count, http, code, message, fail = values[5 * i : 5 * i + 5]
                result["songWrites"][name] = {
                    "responses": count,
                    "httpStatus": http,
                    "businessCode": None if code == 0xFFFFFFFF or not count else ctypes.c_int32(code).value,
                    "hasMessage": bool(message),
                    "failed": fail,
                }
            if "NcmSongWriteErrorDetails" in exports:
                ev = read(exports["NcmSongWriteErrorDetails"], 18)
                cats = [
                    "none",
                    "unspecified",
                    "verification",
                    "rate_limit",
                    "state_conflict",
                    "login",
                    "unavailable",
                    "env_risk",
                    "other",
                ]
                for i, name in enumerate(("songLike", "radioLike", "playlistTracks")):
                    fields, placeholder, encoding, category, adapted, errors = ev[6 * i : 6 * i + 6]
                    result["songWrites"][name].update(
                        {
                            "messageFields": fields,
                            "placeholderFields": placeholder,
                            "wireEncoding": encoding,
                            "reason": cats[category] if category < len(cats) else "other",
                            "adapted": adapted,
                            "decodeOrAdaptErrors": errors,
                        }
                    )
            if "NcmSongWritePrepResult" in exports:
                outcomes = (
                    "notSeen",
                    "unsupportedHttp",
                    "noExplicitSession",
                    "unsupportedContent",
                    "formUnchanged",
                    "commitFailed",
                    "converted",
                )
                for name, status in zip(
                    ("songLike", "radioLike", "playlistTracks"),
                    read(exports["NcmSongWritePrepResult"], 3),
                    strict=False,
                ):
                    result["songWrites"][name]["webPreparation"] = (
                        outcomes[status] if status < len(outcomes) else "unknown"
                    )
            if "NcmSongWriteWireProtocol" in exports:
                protocols = ("unobserved", "eapi", "weapi")
                for name, protocol in zip(
                    ("songLike", "radioLike", "playlistTracks"),
                    read(exports["NcmSongWriteWireProtocol"], 3),
                    strict=False,
                ):
                    result["songWrites"][name]["requestProtocol"] = (
                        protocols[protocol] if protocol < len(protocols) else "unknown"
                    )
            if "NcmSongWriteSessionFlags" in exports:
                for name, mask in zip(
                    ("songLike", "radioLike", "playlistTracks"),
                    read(exports["NcmSongWriteSessionFlags"], 3),
                    strict=False,
                ):
                    result["songWrites"][name]["requestSession"] = {
                        "observed": bool(mask & 1),
                        "musicU": bool(mask & 2) if mask & 1 else None,
                        "musicA": bool(mask & 4) if mask & 1 else None,
                        "csrf": bool(mask & 8) if mask & 1 else None,
                    }
                    if mask & (1 << 11):
                        explicit = bool(mask & (1 << 4))
                        parsed = bool(mask & (1 << 5))
                        has_user = parsed and bool(mask & (1 << 6))
                        has_guest = parsed and bool(mask & (1 << 7))
                        has_csrf = parsed and bool(mask & (1 << 8))
                        paired = has_user and (mask & 3) == 3
                        same = bool(mask & (1 << 9)) if paired else None
                        result["songWrites"][name]["explicitCookie"] = {
                            "present": explicit,
                            "parsed": parsed,
                            "musicU": has_user if parsed else None,
                            "musicA": has_guest if parsed else None,
                            "csrf": has_csrf if parsed else None,
                            "sameMusicUAsSigned": same,
                        }
            if "NcmSongWriteUaFlags" in exports:
                for name, mask in zip(
                    ("songLike", "radioLike", "playlistTracks"), read(exports["NcmSongWriteUaFlags"], 3), strict=False
                ):
                    converted = bool(mask & 16)
                    result["songWrites"][name]["userAgent"] = {
                        "explicitHeaderPresent": bool(mask & 1),
                        "nonempty": bool(mask & 2),
                        "webRequestPrepared": converted,
                        "selfIdentificationAdded": bool(mask & 32) if mask & 256 else None,
                        "outgoingNonempty": bool(mask & 64) if mask & 256 else None,
                        "outgoingParsedByWinrt": bool(mask & 128) if mask & 256 else None,
                    }
        if "NcmExpiryCounters" in exports:
            names = [
                "eligibleRead",
                "expiredResponse",
                "sessionMismatch",
                "refreshUnavailable",
                "replayAttempt",
                "replayRejected",
                "recovered",
                "recoveredWithRotation",
                "inspectionFailure",
                "nativeSend",
                "wrappedRead",
                "noBoundGrant",
                "urgentRefresh",
                "joinedInFlight",
                "deliveredOnReplay",
                "adapterErrors",
            ]
            result["afterExpiry"] = dict(zip(names, read(exports["NcmExpiryCounters"], len(names)), strict=False))
        if "NcmNativeLoginGrantCounters" in exports:
            names = [
                "originalLoginSent",
                "originalLoginHttpOk",
                "pairedIssuerRecords",
                "bindingAfterCommit",
                "staleLoginIgnored",
                "noValidPair",
                "errors",
            ]
            result["nativeLoginGrant"] = dict(
                zip(names, read(exports["NcmNativeLoginGrantCounters"], len(names)), strict=False)
            )
        if "NcmPrivilegeCounters" in exports:
            names = [
                "matched",
                "wrapped",
                "unsupportedRequest",
                "materialized",
                "completed",
                "failed",
                "originalError",
                "lastOriginalCount",
                "lastCompletedCount",
                "lastTrackCount",
                "lastApiCode",
                "lastFailureHresult",
            ]
            result["privileges"] = dict(zip(names, read(exports["NcmPrivilegeCounters"], 12), strict=False))
        if "NcmBannerCounters" in exports:
            names = ["batchObserved", "bannerRewritten", "bannerRewrittenOk", "errors"]
            result["banner"] = dict(zip(names, read(exports["NcmBannerCounters"], len(names)), strict=False))
        if "NcmDailyHistoryCounters" in exports:
            names = [
                "todayObserved",
                "localArchiveWrites",
                "cloudRecentFetches",
                "cloudRecentDatesCount",
                "cloudDetailFetches",
                "localDetailLoads",
                "interceptedResponses",
                "uiButtonsAttached",
                "switchReloads",
                "errors",
                "lastUiAttachStage",
                "lastScopeSource",
                "lastReloadResult",
            ]
            result["dailyHistory"] = dict(
                zip(names, read(exports["NcmDailyHistoryCounters"], len(names)), strict=False)
            )
        if "NcmStartupMediaCounters" in exports:
            names = ["uiPrimed", "bgDeferredToUi", "primeSucceeded", "primeErrors", "lastPrimeHresult", "primeStage"]
            result["startupMedia"] = dict(
                zip(names, read(exports["NcmStartupMediaCounters"], len(names)), strict=False)
            )
        if "NcmPlayModeCounters" in exports:
            names = [
                "interceptedDoubleClicks",
                "jumpedExistingCount",
                "insertedNextCount",
                "settingsViewOpens",
                "settingsTogglesAttached",
                "settingsToggleChanges",
                "lastSettingsAttachStage",
                "errors",
            ]
            pm = dict(zip(names, read(exports["NcmPlayModeCounters"], len(names)), strict=False))
            if "NcmSinglePlayMode" in exports:
                buf = ctypes.create_string_buffer(4)
                got = ctypes.c_size_t()
                if (
                    kernel.ReadProcessMemory(proc, base + exports["NcmSinglePlayMode"], buf, 4, ctypes.byref(got))
                    and got.value == 4
                ):
                    pm["singlePlayModeEnabled"] = bool(struct.unpack("<I", buf.raw)[0])
            result["playMode"] = pm
        if "NcmDesktopLyricCounters" in exports:
            names = [
                "enabled",
                "trackChangesObserved",
                "lyricsFetchedOk",
                "lyricsCacheHits",
                "lyricsFetchErrors",
                "fullTrustLaunchCalls",
                "lastFullTrustHr",
                "ipcReady",
                "commandsHandled",
                "bottomBtnAttached",
                "settingsToggleAttached",
                "errors",
            ]
            dl = dict(zip(names, read(exports["NcmDesktopLyricCounters"], len(names)), strict=False))
            dl["lastFullTrustHrHex"] = hex(dl["lastFullTrustHr"])
            if "NcmLyricTrackSnapshot" in exports:
                buf = ctypes.create_string_buffer(24)
                got = ctypes.c_size_t()
                if (
                    kernel.ReadProcessMemory(proc, base + exports["NcmLyricTrackSnapshot"], buf, 24, ctypes.byref(got))
                    and got.value == 24
                ):
                    seq, sid, etype, tlen = struct.unpack("<QqII", buf.raw)
                    dl["snapshotSeq"] = seq
                    dl["snapshotSongId"] = sid
                    dl["snapshotEntryType"] = etype
                    dl["snapshotTitleLen"] = tlen
            result["desktopLyric"] = dl
        if "NcmQrCounters" in exports:
            names = [
                "offerCalls",
                "unsupportedParent",
                "buttonsAdded",
                "started",
                "rendered",
                "polls",
                "verified",
                "uriBridged",
                "cancelled",
                "expired",
                "failures",
                "localNavigation",
                "rolledBackCookies",
                "persistedLoginConfirmed",
                "cleanupFailures",
                "lastHRESULT",
            ]
            result["qr"] = dict(zip(names, read(exports["NcmQrCounters"], 16), strict=False))
            if "NcmQrDetailCounters" in exports:
                dnames = [
                    "snsHttpUpgraded",
                    "lastQrFailStage",
                    "lastQrFailBizCode",
                    "autoQrStarts",
                    "lastQrHttpStatus",
                    "lastQrRawCookieCount",
                    "lastQrBodyEncrypted",
                    "lastQrHresult",
                ]
                result["qr"].update(dict(zip(dnames, read(exports["NcmQrDetailCounters"], 8), strict=False)))
        if "NcmLoginCounters" in exports:
            names = [
                "emailConverted",
                "phonePrepared",
                "smsLoginUsed",
                "responsesObserved",
                "lastHttpStatus",
                "lastBizCode",
                "loginSucceeded",
                "smsSentAttempts",
                "smsSentOk",
                "redundantDeletesCleaned",
                "errors",
            ]
            vals = read(exports["NcmLoginCounters"], len(names))
            d = dict(zip(names, vals, strict=False))
            d["lastBizCode"] = ctypes.c_int32(d["lastBizCode"]).value if d["responsesObserved"] else None
            result["login"] = d
        if "NcmLoginUiCounters" in exports:
            names = [
                "scans",
                "microsoftHidden",
                "qrButtonsInserted",
                "qrButtonsClicked",
                "smsUiAttached",
                "smsModeToggled",
                "smsSendClicked",
                "errors",
            ]
            result["loginUi"] = dict(zip(names, read(exports["NcmLoginUiCounters"], len(names)), strict=False))
    finally:
        kernel.CloseHandle(proc)
    return result


if __name__ == "__main__":
    result = inspect()
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    (ROOT / "runtime-diagnostics.json").write_text(rendered, encoding="utf-8")
    print(rendered)
